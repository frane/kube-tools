//! kube-passkey — self-contained WireGuard interceptor that recovers the KUBE/AVO
//! passkey. Pure synchronous event loop: std UDP + boringtun (WireGuard) ->
//! smoltcp (userspace TCP/IP) -> rustls TLS-MITM -> std upstream TLS. A DNS
//! responder points the target hosts at the netstack; only those are tunnelled.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpStream, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant as StdInstant};

use base64::Engine;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{IpAddress, IpCidr, Ipv4Address};

// firestore.googleapis.com is gRPC (HTTP/2 + protobuf). Earlier this session the
// AVO Flutter app's Firestore pinned to bundled roots -> our handshake didn't
// complete. We now intercept it to TEST whether Key Easy honors our CA: if the
// handshake completes (alpn=h2, "-> bytes"), the decrypted stream is dumped and
// we decode the enrollment RPC offline; if it fails, pinning is confirmed and the
// route is a Frida pin-bypass. Remove this line to go back to forwarding it.
const TARGETS: &[&str] = &[
    "identitytoolkit.googleapis.com",  // Firebase Auth login (REST) -> idToken
    "securetoken.googleapis.com",      // token refresh (REST) -> refresh_token + id_token
    "firebaseappcheck.googleapis.com", // App Check token (REST)
    "firebasedatabase.app",            // RTDB (WebSocket/REST)
    "cloudfunctions.net",              // Cloud Functions 1st gen (REST)
    "run.app",                         // Cloud Functions 2nd gen / Cloud Run (*.a.run.app, REST)
    "firestore.googleapis.com",        // Firestore gRPC (h2) — enrollment installation write (TEST)
    "keyautomation",                   // legacy websvc/sviluppo.keyautomation.it (REST)
];
const MARKERS: &[&[u8]] = &[b"blekey", b"bleKey", b"blename", b"bleName", b"passkey",
    b"passKey", b"secretCode", b"secretcode", b"masterKey", b"masterkey"];
const NET_IP: Ipv4Address = Ipv4Address::new(10, 13, 13, 1);
const WG_APP: &str = "https://apps.apple.com/app/wireguard/id1441195209";
const INDEX_HTML: &str = r##"<!doctype html><html><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>kube-passkey setup</title>
<style>body{font:17px -apple-system,sans-serif;margin:24px;line-height:1.5;color:#111}
h1{font-size:22px}a.btn{display:block;background:#0a7;color:#fff;text-align:center;
padding:14px;border-radius:10px;text-decoration:none;margin:16px 0;font-weight:600}
ol{padding-left:20px}code{background:#eee;padding:1px 5px;border-radius:4px}</style></head>
<body><h1>kube-passkey</h1>
<p>You are connected through the WireGuard tunnel. Two taps to finish:</p>
<a class=btn href="/ca">1 &middot; Download the certificate</a>
<ol>
<li>Tap <b>Allow</b>, then <b>Close</b>.</li>
<li>Open <b>Settings &rsaquo; General &rsaquo; VPN &amp; Device Management</b> &rarr; tap the
<b>kube-passkey</b> profile &rarr; <b>Install</b>.</li>
<li>Open <b>Settings &rsaquo; General &rsaquo; About &rsaquo; Certificate Trust Settings</b> &rarr;
turn <b>kube-passkey CA</b> <b>on</b>.</li>
<li>Open the KUBE / AVO app and <b>sign out, then back in</b>.</li>
</ol>
<p>Watch the terminal on your computer &mdash; the passkey appears there.</p>
</body></html>"##;

fn b64(b: &[u8]) -> String { base64::engine::general_purpose::STANDARD.encode(b) }

// ---------- CA / dynamic leaf certs ----------
struct Ca { key: rcgen::KeyPair, cert: rcgen::Certificate }
fn ca_params() -> rcgen::CertificateParams {
    let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    p.distinguished_name.push(rcgen::DnType::CommonName, "kube-passkey CA");
    p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    p.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign,
                        rcgen::KeyUsagePurpose::CrlSign,
                        rcgen::KeyUsagePurpose::DigitalSignature];
    p.not_before = rcgen::date_time_ymd(2026, 1, 1);
    p.not_after = rcgen::date_time_ymd(2035, 1, 1);
    p
}
fn make_ca() -> Ca {
    // Reuse a persisted CA key so the phone installs the profile only ONCE.
    // Leaves are signed by this key; the installed cert (same key + subject)
    // stays a valid trust anchor across restarts.
    if let Ok(key_pem) = std::fs::read_to_string("kube-passkey-ca.key") {
        if let Ok(key) = rcgen::KeyPair::from_pem(&key_pem) {
            if let Ok(cert) = ca_params().self_signed(&key) {
                eprintln!("[ca] reused persisted CA (kube-passkey-ca.key)");
                return Ca { key, cert };
            }
        }
        eprintln!("[ca] persisted CA key unreadable - regenerating");
    }
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = ca_params().self_signed(&key).unwrap();
    let _ = std::fs::write("kube-passkey-ca.pem", cert.pem());
    let _ = std::fs::write("kube-passkey-ca.key", key.serialize_pem());
    eprintln!("[ca] generated new CA - install/trust the fresh profile on the phone");
    Ca { key, cert }
}
struct Resolver { ca: Arc<Ca> }
impl std::fmt::Debug for Resolver { fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { write!(f, "Resolver") } }
impl ResolvesServerCert for Resolver {
    fn resolve(&self, hello: ClientHello) -> Option<Arc<CertifiedKey>> {
        let sni = hello.server_name()?.to_string();
        let key = rcgen::KeyPair::generate().ok()?;
        let mut p = rcgen::CertificateParams::new(vec![sni.clone()]).ok()?;
        p.distinguished_name.push(rcgen::DnType::CommonName, &sni);
        p.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        p.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature,
                            rcgen::KeyUsagePurpose::KeyEncipherment];
        p.not_before = rcgen::date_time_ymd(2026, 6, 1);
        p.not_after = rcgen::date_time_ymd(2027, 6, 1);
        let leaf = p.signed_by(&key, &self.ca.cert, &self.ca.key).ok()?;
        let chain: Vec<CertificateDer<'static>> = vec![leaf.der().clone(), self.ca.cert.der().clone()];
        let pk = PrivateKeyDer::Pkcs8(key.serialize_der().into());
        let signing = rustls::crypto::ring::sign::any_supported_type(&pk).ok()?;
        Some(Arc::new(CertifiedKey::new(chain, signing)))
    }
}

// ---------- smoltcp device backed by two packet queues ----------
#[derive(Default)]
struct ChanDevice { rx: std::collections::VecDeque<Vec<u8>>, tx: std::collections::VecDeque<Vec<u8>> }
struct RxTok(Vec<u8>);
struct TxTok<'a>(&'a mut std::collections::VecDeque<Vec<u8>>);
impl RxToken for RxTok { fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R { f(&self.0) } }
impl<'a> TxToken for TxTok<'a> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut b = vec![0u8; len]; let r = f(&mut b); self.0.push_back(b); r
    }
}
impl Device for ChanDevice {
    type RxToken<'a> = RxTok;
    type TxToken<'a> = TxTok<'a>;
    fn receive(&mut self, _t: Instant) -> Option<(RxTok, TxTok<'_>)> {
        self.rx.pop_front().map(move |p| (RxTok(p), TxTok(&mut self.tx)))
    }
    fn transmit(&mut self, _t: Instant) -> Option<TxTok<'_>> { Some(TxTok(&mut self.tx)) }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip; c.max_transmission_unit = 1400; c
    }
}

// ---------- per-connection MITM state ----------
struct Conn {
    server: rustls::ServerConnection,
    upstream: Option<(TcpStream, rustls::ClientConnection)>,
    up_cfg: Arc<rustls::ClientConfig>,
    sni: Option<String>,
    done_sni: bool,
    hs_logged: bool,
    up_pending: Option<std::sync::mpsc::Receiver<Option<TcpStream>>>,
    up_started: bool,
}
impl Conn {
    fn new(up_cfg: Arc<rustls::ClientConfig>, sc: rustls::ServerConnection) -> Self {
        Conn { server: sc, upstream: None, up_cfg, sni: None, done_sni: false, hs_logged: false,
               up_pending: None, up_started: false }
    }
}

fn capture_token(sni: &str, data: &[u8]) {
    // Pull refresh/id tokens out of Firebase Auth REST responses so the tool can
    // later do its own Firestore REST read. Saved to kube-passkey-token.json.
    if !(sni.contains("identitytoolkit") || sni.contains("securetoken")) { return; }
    let s = String::from_utf8_lossy(data);
    for key in ["refresh_token", "refreshToken", "id_token", "idToken"] {
        let pat = format!("\"{key}\"");
        if let Some(i) = s.find(&pat) {
            let rest = &s[i + pat.len()..];
            if let Some(q1) = rest.find('"') {
                let after = &rest[q1 + 1..];
                if let Some(q2) = after.find('"') {
                    let val = &after[..q2];
                    if val.len() > 20 {
                        eprintln!("[token] captured {key} ({} chars) from {sni}", val.len());
                        use std::io::Write;
                        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true)
                            .open("kube-passkey-token.json") {
                            let _ = writeln!(f, "{{\"{key}\":\"{val}\",\"src\":\"{sni}\"}}");
                        }
                    }
                }
            }
        }
    }
}

fn dump_rest(sni: &str, dir: &str, data: &[u8]) {
    // Dump every MITM'd target's decrypted payload so we can find the passkey,
    // whichever channel carries it. One file per host; binary (gRPC/WS) is kept
    // raw and stays greppable for ASCII fields like "passkey"/"blekey".
    use std::io::Write;
    let host: String = sni.chars().map(|c| if c.is_ascii_alphanumeric() || c=='.' || c=='-' {c} else {'_'}).collect();
    let path = format!("kube-passkey-dump-{host}.bin");
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let _ = writeln!(f, "\n===== {dir}  {sni}  ({} bytes)  t={ts} =====", data.len());
        let _ = f.write_all(data);
        let _ = writeln!(f);
    }
}

fn scan(sni: &str, data: &[u8], hits: &mut Vec<String>) {
    let low: Vec<u8> = data.iter().map(|b| b.to_ascii_lowercase()).collect();
    for m in MARKERS {
        let ml: Vec<u8> = m.iter().map(|b| b.to_ascii_lowercase()).collect();
        if let Some(i) = low.windows(ml.len()).position(|w| w == &ml[..]) {
            let after = &data[usize::min(i + ml.len(), data.len())..];
            let val: Vec<u8> = after.iter().cloned()
                .skip_while(|c| !c.is_ascii_alphanumeric())
                .take_while(|c| c.is_ascii_alphanumeric() || *c == b':').collect();
            let line = format!("{} = {}  ({})", String::from_utf8_lossy(m),
                String::from_utf8_lossy(&val), sni);
            println!("\n================ PASSKEY HIT ================\n{line}\n=============================================\n");
            if !hits.contains(&line) { hits.push(line); }
        }
    }
}

fn load_or_gen(path: &str) -> StaticSecret {
    if let Ok(b) = std::fs::read(path) {
        if b.len() == 32 {
            let mut k = [0u8; 32]; k.copy_from_slice(&b);
            return StaticSecret::from(k);
        }
    }
    let s = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let _ = std::fs::write(path, s.to_bytes());
    s
}

fn detect_lan_ip() -> Option<String> {
    // No packets are sent; this just picks the interface the OS would route out.
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("8.8.8.8:80").ok()?;
    match s.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_unspecified() => Some(v4.to_string()),
        _ => None,
    }
}

fn open_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(url).spawn();
    #[cfg(target_os = "windows")]
    let _ = std::process::Command::new("cmd").args(["/C", "start", "", url]).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = std::process::Command::new("xdg-open").arg(url).spawn();
}

fn main() {
    rustls::crypto::ring::default_provider().install_default().ok();
    // LAN IP: use the arg if given, else auto-detect (no beginner needs to pass it).
    let endpoint_ip = std::env::args().nth(1).unwrap_or_else(|| {
        match detect_lan_ip() {
            Some(ip) => { eprintln!("Auto-detected this machine's LAN IP: {ip}  (override: kube-passkey <ip>)"); ip }
            None => {
                eprintln!("Could not auto-detect the LAN IP. Run: kube-passkey <this-machine-LAN-IP>  (e.g. 192.168.1.50)");
                std::process::exit(1);
            }
        }
    });

    // WireGuard keys + config + QR
    let (udp, wg_port) = {
        let mut sock = None; let mut port = 0u16;
        for p in [51820u16, 51821, 51822, 51823, 51900] {
            if let Ok(x) = UdpSocket::bind(("0.0.0.0", p)) { sock = Some(x); port = p; break; }
        }
        (sock.expect("no free UDP port for WireGuard"), port)
    };
    udp.set_nonblocking(true).unwrap();

    let server_secret = load_or_gen("kube-passkey-srv.key");
    let server_pub = PublicKey::from(&server_secret);
    let client_secret = load_or_gen("kube-passkey-cli.key");
    let client_pub = PublicKey::from(&client_secret);
    let cfg = format!(
        "[Interface]\nPrivateKey = {}\nAddress = 10.13.13.2/32\nDNS = 10.13.13.1\n\n\
         [Peer]\nPublicKey = {}\nAllowedIPs = 10.13.13.1/32\nEndpoint = {}:{}\nPersistentKeepalive = 15\n",
        b64(&client_secret.to_bytes()), b64(server_pub.as_bytes()), endpoint_ip, wg_port);
    std::fs::write("kube-passkey-wg.conf", &cfg).unwrap();
    if let Ok(code) = qrcode::QrCode::new(cfg.as_bytes()) {
        println!("{}", code.render::<qrcode::render::unicode::Dense1x2>().quiet_zone(true).build());
    }
    println!("Scan the QR in the WireGuard app (config also in kube-passkey-wg.conf), enable the tunnel.");
    println!("Then sign out/in in the app to force a cloud sync.\n");

    // TLS configs
    let ca = Arc::new(make_ca());  // persists/reuses kube-passkey-ca.pem + .key itself
    let mut server_cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Resolver { ca: ca.clone() }));
    server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let server_cfg = Arc::new(server_cfg);
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut up_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots).with_no_client_auth();
    up_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let up_cfg = Arc::new(up_cfg);

    // WireGuard + UDP
    let mut tunn = Tunn::new(server_secret, client_pub, None, Some(15), 0, None).expect("Tunn");
    eprintln!("WireGuard on :{wg_port} (endpoint {endpoint_ip}:{wg_port}); netstack 10.13.13.1");
    eprintln!("MITM targets: {}", TARGETS.join(", "));
    eprintln!("If the phone's tunnel shows no handshake, allow kube-passkey through your firewall");
    eprintln!("(incoming UDP {wg_port}) or briefly turn the firewall off.");

    // smoltcp
    let mut device = ChanDevice::default();
    let mut iface = Interface::new(
        Config::new(smoltcp::wire::HardwareAddress::Ip), &mut device, Instant::now());
    iface.update_ip_addrs(|a| { a.push(IpCidr::new(IpAddress::Ipv4(NET_IP), 24)).unwrap(); });
    let mut sockets = SocketSet::new(vec![]);

    // listening TCP sockets pool on :443
    let mut listeners: Vec<SocketHandle> = Vec::new();
    for _ in 0..8 {
        let s = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 65536]), tcp::SocketBuffer::new(vec![0; 65536]));
        listeners.push(sockets.add(s));
    }
    for h in &listeners { sockets.get_mut::<tcp::Socket>(*h).listen(443).unwrap(); }

    let ca_der: Vec<u8> = ca.cert.der().to_vec();
    let mut http_listeners: Vec<SocketHandle> = Vec::new();
    for _ in 0..4 {
        let s = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 16384]), tcp::SocketBuffer::new(vec![0; 16384]));
        let h = sockets.add(s);
        sockets.get_mut::<tcp::Socket>(h).listen(80).unwrap();
        http_listeners.push(h);
    }

    // DNS UDP socket on :53
    let dns_h = {
        let rx = smoltcp::socket::udp::PacketBuffer::new(
            vec![smoltcp::socket::udp::PacketMetadata::EMPTY; 16], vec![0; 8192]);
        let tx = smoltcp::socket::udp::PacketBuffer::new(
            vec![smoltcp::socket::udp::PacketMetadata::EMPTY; 16], vec![0; 8192]);
        let mut s = smoltcp::socket::udp::Socket::new(rx, tx);
        s.bind(53).unwrap();
        sockets.add(s)
    };

    let mut conns: HashMap<SocketHandle, Conn> = HashMap::new();
    let mut http_active: Vec<SocketHandle> = Vec::new();
    let mut hits: Vec<String> = Vec::new();
    let mut captured = Captured::default();
    let (dns_tx, dns_rx) = std::sync::mpsc::channel::<(Vec<u8>, smoltcp::wire::IpEndpoint)>();
    let qr_svg = qrcode::QrCode::new(cfg.as_bytes()).ok()
        .map(|c| c.render::<qrcode::render::svg::Color>().min_dimensions(260,260).build())
        .unwrap_or_default();
    let (ctrl, ctrl_port) = {
        let mut l = None; let mut port = 0u16;
        for p in [7337u16, 8765, 8910, 9191, 0] {
            if let Ok(x) = std::net::TcpListener::bind(("127.0.0.1", p)) {
                port = x.local_addr().map(|a| a.port()).unwrap_or(p); l = Some(x); break;
            }
        }
        (l.expect("no free TCP port for control panel"), port)
    };
    ctrl.set_nonblocking(true).unwrap();
    let ctrl_url = format!("http://localhost:{ctrl_port}");
    println!("Control panel: {ctrl_url}  (QR, steps, live passkey)\n");
    open_browser(&ctrl_url);
    let start = StdInstant::now();
    let mut udpbuf = [0u8; 65535];
    let mut wgout = [0u8; 65535];
    let mut peer: Option<std::net::SocketAddr> = None;
    let mut last_timer = StdInstant::now();

    loop {
        // 1) WireGuard: read UDP, decapsulate into device.rx
        loop {
            match udp.recv_from(&mut udpbuf) {
                Ok((n, src)) => {
                    peer = Some(src);
                    match tunn.decapsulate(None, &udpbuf[..n], &mut wgout) {
                        TunnResult::WriteToNetwork(p) => {
                            let _ = udp.send_to(p, src);
                            loop {
                                match tunn.decapsulate(None, &[], &mut wgout) {
                                    TunnResult::WriteToNetwork(p2) => { let _ = udp.send_to(p2, src); }
                                    _ => break,
                                }
                            }
                        }
                        TunnResult::WriteToTunnelV4(pkt, _) => device.rx.push_back(pkt.to_vec()),
                        _ => {}
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }

        // 2) smoltcp poll
        let t = Instant::from_millis(start.elapsed().as_millis() as i64);
        iface.poll(t, &mut device, &mut sockets);

        // 3) DNS: answer queries
        {
            // send back any responses that the forwarder threads produced
            while let Ok((resp, ep)) = dns_rx.try_recv() {
                let s = sockets.get_mut::<smoltcp::socket::udp::Socket>(dns_h);
                let _ = s.send_slice(&resp[..], ep);
            }
            // collect incoming queries (drop the &mut borrow before spawning)
            let mut queries: Vec<(Vec<u8>, smoltcp::wire::IpEndpoint)> = Vec::new();
            {
                let s = sockets.get_mut::<smoltcp::socket::udp::Socket>(dns_h);
                while let Ok((data, meta)) = s.recv() {
                    queries.push((data.to_vec(), meta.endpoint));
                }
            }
            for (q, ep) in queries {
                if let Some(resp) = dns_target_answer(&q) {
                    eprintln!("[dns] {} -> 10.13.13.1 (MITM)", dns_qname(&q));
                    let s = sockets.get_mut::<smoltcp::socket::udp::Socket>(dns_h);
                    let _ = s.send_slice(&resp[..], ep);
                } else {
                    eprintln!("[dns] {} -> forward", dns_qname(&q));
                    let tx = dns_tx.clone();
                    std::thread::spawn(move || {
                        if let Some(r) = forward_dns(&q) { let _ = tx.send((r, ep)); }
                    });
                }
            }
        }

        // 4) accept new TCP connections
        let mut new_listeners = Vec::new();
        for h in listeners.drain(..) {
            let sock = sockets.get_mut::<tcp::Socket>(h);
            if sock.is_active() && !conns.contains_key(&h) {
                eprintln!("[tcp] :443 accept (conn #{})", conns.len() + 1);
                let sc = rustls::ServerConnection::new(server_cfg.clone()).unwrap();
                conns.insert(h, Conn::new(up_cfg.clone(), sc));
                // replace with a fresh listener
                let ns = tcp::Socket::new(
                    tcp::SocketBuffer::new(vec![0; 65536]), tcp::SocketBuffer::new(vec![0; 65536]));
                let nh = sockets.add(ns);
                sockets.get_mut::<tcp::Socket>(nh).listen(443).unwrap();
                new_listeners.push(nh);
            } else {
                new_listeners.push(h);
            }
        }
        listeners = new_listeners;

        // :80 accept -> move to active, replenish listener
        let mut new_http = Vec::new();
        for h in http_listeners.drain(..) {
            if sockets.get_mut::<tcp::Socket>(h).is_active() {
                http_active.push(h);
                let ns = tcp::Socket::new(
                    tcp::SocketBuffer::new(vec![0; 16384]), tcp::SocketBuffer::new(vec![0; 16384]));
                let nh = sockets.add(ns);
                sockets.get_mut::<tcp::Socket>(nh).listen(80).unwrap();
                new_http.push(nh);
            } else {
                new_http.push(h);
            }
        }
        http_listeners = new_http;
        // serve active :80 conns once the request bytes have arrived
        let mut http_done = Vec::new();
        for h in http_active.iter().cloned().collect::<Vec<_>>() {
            let sock = sockets.get_mut::<tcp::Socket>(h);
            if sock.can_recv() {
                eprintln!("[http] serving cert/instructions page");
                serve_http(sock, &ca_der);
                http_done.push(h);
            } else if !sock.is_active() {
                http_done.push(h);
            }
        }
        http_active.retain(|h| !http_done.contains(h));

        // 5) drive each MITM connection
        let handles: Vec<SocketHandle> = conns.keys().cloned().collect();
        for h in handles {
            pump(&mut sockets, h, &mut conns, &mut hits, &mut captured);
        }
        // 5b) reap fully-closed connections (avoid unbounded growth + log close)
        let dead: Vec<SocketHandle> = conns.keys().cloned().filter(|h| {
            let s = sockets.get_mut::<tcp::Socket>(*h);
            !s.is_active() && !s.may_recv() && !s.may_send()
        }).collect();
        for h in dead {
            if let Some(c) = conns.remove(&h) {
                eprintln!("[tcp] closed {}", c.sni.clone().unwrap_or_else(|| "?".into()));
            }
            sockets.remove(h);
        }

        // 6) timers
        if last_timer.elapsed() >= Duration::from_millis(200) {
            last_timer = StdInstant::now();
            if let Some(src) = peer {
                if let TunnResult::WriteToNetwork(p) = tunn.update_timers(&mut wgout) {
                    let _ = udp.send_to(p, src);
                }
            }
        }

        // 7) encapsulate device.tx -> phone
        if let Some(src) = peer {
            while let Some(ippkt) = device.tx.pop_front() {
                if let TunnResult::WriteToNetwork(p) = tunn.encapsulate(&ippkt, &mut wgout) {
                    let _ = udp.send_to(p, src);
                }
            }
        }

        // desktop control web app
        if let Ok((mut cs, _)) = ctrl.accept() {
            cs.set_read_timeout(Some(Duration::from_millis(80))).ok();
            let mut buf = [0u8; 2048];
            let n = std::io::Read::read(&mut cs, &mut buf).unwrap_or(0);
            let req = &buf[..n];
            let body = if req.windows(3).any(|w| w == b"/ca") {
                let mut h = format!("HTTP/1.0 200 OK\r\nContent-Type: application/x-x509-ca-cert\r\nContent-Disposition: attachment; filename=\"kube-passkey.cer\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", ca_der.len()).into_bytes();
                h.extend_from_slice(&ca_der); h
            } else {
                let page = control_html(&qr_svg, &hits);
                let mut h = format!("HTTP/1.0 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", page.len()).into_bytes();
                h.extend_from_slice(page.as_bytes()); h
            };
            let _ = std::io::Write::write_all(&mut cs, &body);
        }

        std::thread::sleep(Duration::from_millis(1));
    }
}

struct SockIo<'a, 'b> { sock: &'a mut tcp::Socket<'b> }
impl<'a, 'b> std::io::Read for SockIo<'a, 'b> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if !self.sock.can_recv() { return Err(std::io::ErrorKind::WouldBlock.into()); }
        match self.sock.recv_slice(buf) {
            Ok(0) => Err(std::io::ErrorKind::WouldBlock.into()),
            Ok(n) => Ok(n),
            Err(_) => Err(std::io::ErrorKind::Other.into()),
        }
    }
}
impl<'a, 'b> std::io::Write for SockIo<'a, 'b> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if !self.sock.can_send() { return Err(std::io::ErrorKind::WouldBlock.into()); }
        match self.sock.send_slice(buf) {
            Ok(0) => Err(std::io::ErrorKind::WouldBlock.into()),
            Ok(n) => Ok(n),
            Err(_) => Err(std::io::ErrorKind::Other.into()),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
}

// ---------- token capture + Firestore REST passkey fetch ----------
#[derive(Default)]
struct Acct {
    id: String, id_exp: u64, email: String,
    appcheck: Option<String>, ac_exp: u64,
    seen: Option<StdInstant>, fetched: bool,
}
#[derive(Default)]
struct Captured { accts: HashMap<String, Acct> } // keyed by Firebase project id

fn b64url_payload(tok: &str) -> Option<String> {
    let p = tok.split('.').nth(1)?;
    let b = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(p).ok()?;
    Some(String::from_utf8_lossy(&b).into_owned())
}
fn json_str(js: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\"");
    let i = js.find(&pat)? + pat.len();
    let rest = js[i..].trim_start().strip_prefix(':')?.trim_start();
    let r = rest.strip_prefix('"')?;
    let end = r.find('"')?;
    Some(r[..end].to_string())
}
fn json_num(js: &str, key: &str) -> u64 {
    let pat = format!("\"{key}\"");
    let Some(i) = js.find(&pat) else { return 0 };
    let rest = js[i + pat.len()..].trim_start();
    let Some(rest) = rest.strip_prefix(':') else { return 0 };
    rest.trim_start().chars().take_while(|c| c.is_ascii_digit()).collect::<String>().parse().unwrap_or(0)
}
fn find_jwts(data: &[u8]) -> Vec<String> {
    let s = String::from_utf8_lossy(data);
    let b = s.as_bytes();
    let isb = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b'-';
    let mut out = Vec::new();
    let mut i = 0;
    while i + 3 < b.len() {
        if &b[i..i + 3] == b"eyJ" {
            let mut j = i; let mut dots = 0;
            while j < b.len() && (isb(b[j]) || (b[j] == b'.' && dots < 2)) {
                if b[j] == b'.' { dots += 1; }
                j += 1;
            }
            if dots == 2 && j - i > 40 { out.push(s[i..j].to_string()); i = j; continue; }
        }
        i += 1;
    }
    out
}
// Unmask WebSocket client->server frames so the RTDB auth frame ("cred":"<idToken>")
// becomes readable (client frames are XOR-masked; server frames are not).
fn ws_unmask_text(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 2 <= data.len() {
        let b1 = data[i + 1];
        let masked = b1 & 0x80 != 0;
        let mut len = (b1 & 0x7f) as usize;
        let mut j = i + 2;
        if len == 126 {
            if j + 2 > data.len() { break; }
            len = u16::from_be_bytes([data[j], data[j + 1]]) as usize; j += 2;
        } else if len == 127 {
            if j + 8 > data.len() { break; }
            len = u64::from_be_bytes(data[j..j + 8].try_into().unwrap()) as usize; j += 8;
        }
        let mask = if masked {
            if j + 4 > data.len() { break; }
            let m = [data[j], data[j + 1], data[j + 2], data[j + 3]]; j += 4; Some(m)
        } else { None };
        if len > 1 << 20 || j + len > data.len() { break; }
        let payload = &data[j..j + len];
        match mask {
            Some(m) => out.extend(payload.iter().enumerate().map(|(k, b)| b ^ m[k % 4])),
            None => out.extend_from_slice(payload),
        }
        i = j + len;
    }
    out
}
// gzip is just compression, not a wall: find each gzip member (1f 8b 08) and inflate
// it. securetoken/identitytoolkit responses are gzipped and carry the raw id_token.
fn gunzip_all(data: &[u8]) -> Vec<u8> {
    use std::io::Read;
    let mut out = Vec::new();
    let mut i = 0;
    while i + 3 < data.len() {
        if data[i] == 0x1f && data[i + 1] == 0x8b && data[i + 2] == 0x08 {
            let mut dec = flate2::read::MultiGzDecoder::new(&data[i..]);
            let mut buf = Vec::new();
            if dec.read_to_end(&mut buf).is_ok() && !buf.is_empty() {
                out.extend_from_slice(&buf);
                // one member usually covers the whole body; stop after a good inflate
                break;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    out
}
// App Check aud is an array like ["projects/190112965146","projects/kube-avo-8af76"];
// pick the named project (contains a letter), not the numeric one.
fn appcheck_project(pl: &str) -> Option<String> {
    let mut found = None;
    for (i, _) in pl.match_indices("projects/") {
        let name: String = pl[i + 9..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '-').collect();
        if name.chars().any(|c| c.is_ascii_alphabetic()) { found = Some(name); }
    }
    found
}
fn capture_jwts(data: &[u8], cap: &mut Captured) {
    for t in find_jwts(data) {
        let Some(pl) = b64url_payload(&t) else { continue };
        let exp = json_num(&pl, "exp");
        if pl.contains("securetoken.google.com") {
            if let Some(project) = json_str(&pl, "aud") {
                let a = cap.accts.entry(project.clone()).or_default();
                if exp >= a.id_exp {
                    if a.id.is_empty() { a.seen = Some(StdInstant::now()); }
                    a.id = t; a.id_exp = exp;
                    a.email = json_str(&pl, "email").unwrap_or_default();
                    eprintln!("[key] captured idToken  project={project}  email={}", a.email);
                }
            }
        } else if pl.contains("firebaseappcheck") {
            if let Some(project) = appcheck_project(&pl) {
                let a = cap.accts.entry(project.clone()).or_default();
                if exp >= a.ac_exp { a.appcheck = Some(t); a.ac_exp = exp;
                    eprintln!("[key] captured App Check token  project={project}"); }
            }
        }
    }
}
fn decode_passkey(raw: &str, ble: &str) -> String {
    if !raw.contains(':') { return raw.to_string(); }
    let data: Vec<u8> = match raw.split(':').map(|x| x.parse::<u8>()).collect::<Result<_, _>>() {
        Ok(v) => v, Err(_) => return raw.to_string(),
    };
    let bb = ble.as_bytes();
    if data.len() != 16 || bb.len() < 16 { return raw.to_string(); }
    let mask = &bb[bb.len() - 16..];
    let out: Vec<u8> = data.iter().zip(mask).map(|(a, b)| a ^ b).collect();
    String::from_utf8(out).unwrap_or_else(|_| raw.to_string())
}
fn find_colon_blob(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_digit() {
            let mut j = i; let mut groups = 1;
            while j < b.len() && (b[j].is_ascii_digit() || b[j] == b':') {
                if b[j] == b':' { groups += 1; }
                j += 1;
            }
            let seg = &s[i..j];
            if groups == 16 && seg.split(':').all(|x| x.parse::<u8>().is_ok()) { return Some(seg.to_string()); }
            i = j;
        } else { i += 1; }
    }
    None
}
fn https_post(host: &str, path: &str, auth: &str, appcheck: Option<&str>, body: &str) -> Option<Vec<u8>> {
    use std::net::ToSocketAddrs;
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut cfg = rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let cfg = Arc::new(cfg);
    let addr = (host, 443u16).to_socket_addrs().ok()?.next()?;
    let mut sock = TcpStream::connect_timeout(&addr, Duration::from_secs(10)).ok()?;
    let srv = ServerName::try_from(host.to_string()).ok()?;
    let mut cc = rustls::ClientConnection::new(cfg, srv).ok()?;
    let mut tls = rustls::Stream::new(&mut cc, &mut sock);
    let mut req = format!("POST {path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {auth}\r\n");
    if let Some(ac) = appcheck { req.push_str(&format!("X-Firebase-AppCheck: {ac}\r\n")); }
    req.push_str(&format!("Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()));
    tls.write_all(req.as_bytes()).ok()?;
    let mut resp = Vec::new();
    let _ = tls.read_to_end(&mut resp);
    Some(resp)
}
fn try_fetch(cap: &mut Captured, hits: &mut Vec<String>) {
    // Fire once per project: when we have its idToken and either its App Check
    // token or a 3s grace (covers brands without App Check, e.g. AVO).
    let ready: Vec<String> = cap.accts.iter().filter(|(_, a)| {
        !a.id.is_empty() && !a.fetched
            && (a.appcheck.is_some() || a.seen.map(|t| t.elapsed() >= Duration::from_secs(3)).unwrap_or(false))
    }).map(|(p, _)| p.clone()).collect();

    for project in ready {
        let (id, email, appcheck);
        {
            let a = cap.accts.get_mut(&project).unwrap();
            a.fetched = true;
            id = a.id.clone(); email = a.email.clone(); appcheck = a.appcheck.clone();
        }
        eprintln!("[key] querying Firestore REST  project={project}  appcheck={}", appcheck.is_some());
        let body = format!(r#"{{"structuredQuery":{{"from":[{{"collectionId":"installations"}}],"where":{{"fieldFilter":{{"field":{{"fieldPath":"clientOwner.email"}},"op":"EQUAL","value":{{"stringValue":"{email}"}}}}}}}}}}"#);
        let path = format!("/v1/projects/{project}/databases/(default)/documents:runQuery");
        let Some(resp) = https_post("firestore.googleapis.com", &path, &id, appcheck.as_deref(), &body) else {
            eprintln!("[key] {project}: Firestore request failed (network)"); continue;
        };
        let text = String::from_utf8_lossy(&resp);
        let status = text.lines().next().unwrap_or("").to_string();
        eprintln!("[key] {project}: Firestore {status}");
        if text.contains("PERMISSION_DENIED") || text.contains("UNAUTHENTICATED") || text.contains("\"code\": 40") {
            let tail = &text[text.len().saturating_sub(300)..];
            eprintln!("[key] {project}: denied (App Check / rules / expired token): {tail}");
            continue;
        }
        let Some(blob) = find_colon_blob(&text) else {
            eprintln!("[key] {project}: response had no installation/passkey for this account (no colon-blob).");
            continue;
        };
        // Try every quoted string in the doc as the BLE-name mask; the correct one
        // decodes the blob to the 16-char passkey (blob XOR ble_name[-16:]).
        let (mut pk, mut used) = (String::new(), String::new());
        for cand in text.split('"') {
            if cand.len() < 16 { continue; }
            let d = decode_passkey(&blob, cand);
            if d != blob && d.len() == 16 && d.bytes().all(|b| b.is_ascii_graphic()) {
                if d.chars().all(|c| c.is_ascii_digit()) { pk = d; used = cand.to_string(); break; }
                if pk.is_empty() { pk = d; used = cand.to_string(); }
            }
        }
        if pk.is_empty() {
            println!("\n==================  PASSKEY  ==================");
            println!("  project : {project}");
            println!("  blob    : {blob}");
            println!("  (BLE name not found in doc - XOR blob with ble_name[-16:] manually)");
            println!("==============================================\n");
            hits.push(format!("FOUND\t{blob}\t{project}\t(raw blob - decode manually)"));
        } else {
            println!("\n");
            println!("  ╔══════════════════════════════════════════════╗");
            println!("  ║   PASSKEY FOUND                              ║");
            println!("  ╠══════════════════════════════════════════════╣");
            println!("  ║                                              ║");
            println!("  ║     {:<40} ║", pk);
            println!("  ║                                              ║");
            println!("  ╚══════════════════════════════════════════════╝");
            println!("  project: {project}   BLE name: {used}");
            println!("  -> Enter this passkey in ha-kube (coexist / manual passkey mode)");
            println!("  -> Control panel: http://localhost:7337\n");
            let rec = format!("FOUND\t{pk}\t{project}\t{used}");
            if !hits.contains(&rec) { hits.push(rec); }
        }
    }
}

fn pump(sockets: &mut SocketSet, h: SocketHandle, conns: &mut HashMap<SocketHandle, Conn>, hits: &mut Vec<String>, cap: &mut Captured) {
    let conn = conns.get_mut(&h).unwrap();
    let sock = sockets.get_mut::<tcp::Socket>(h);

    // 1) feed the app's TLS bytes into the server side (rustls buffers internally)
    {
        let mut io = SockIo { sock: &mut *sock };
        loop {
            match conn.server.read_tls(&mut io) {
                Ok(0) => break,
                Ok(_) => {}
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
    }
    if let Err(e) = conn.server.process_new_packets() {
        eprintln!("[tls] {} server alert: {:?}", conn.sni.clone().unwrap_or_else(|| "?".into()), e);
    }
    if !conn.hs_logged && !conn.server.is_handshaking() {
        conn.hs_logged = true;
        eprintln!("[tls] {} server handshake DONE (alpn={:?})", conn.sni.clone().unwrap_or_else(|| "?".into()),
            conn.server.alpn_protocol().map(|p| String::from_utf8_lossy(p).to_string()));
    }

    // 2) learn SNI, open the matching upstream
    // 2a) learn SNI as soon as it's available (no blocking here)
    if !conn.done_sni {
        if let Some(name) = conn.server.server_name() {
            conn.sni = Some(name.to_string());
            conn.done_sni = true;
        }
    }
    // 2b) open upstream ONLY after the app<->us handshake is complete, so the
    //     blocking connect() never delays our ServerHello. Impatient gRPC
    //     clients abandon a slow handshake and reconnect (endless retries, no
    //     DONE); Safari tolerates the delay, the app does not.
    if conn.upstream.is_none() && !conn.up_started && !conn.server.is_handshaking() {
        if let Some(sni) = conn.sni.clone() {
            if TARGETS.iter().any(|t| sni.contains(t)) {
                conn.up_started = true;
                let (tx, rx) = std::sync::mpsc::channel::<Option<TcpStream>>();
                conn.up_pending = Some(rx);
                let sni_t = sni.clone();
                // Connect off the event loop so a slow/unreachable upstream never
                // freezes everything (macOS blocks ~75s on a dead SYN otherwise).
                std::thread::spawn(move || {
                    use std::net::ToSocketAddrs;
                    let mut out = None;
                    match (sni_t.as_str(), 443u16).to_socket_addrs() {
                        Ok(addrs) => {
                            let mut all: Vec<_> = addrs.collect();
                            all.sort_by_key(|a| a.is_ipv6()); // IPv4 first (dead v6 route was timing out)
                            for addr in all {
                                match TcpStream::connect_timeout(&addr, Duration::from_secs(5)) {
                                    Ok(s) => { s.set_nonblocking(true).ok();
                                        eprintln!("[tls] {sni_t} upstream via {addr}"); out = Some(s); break; }
                                    Err(e) => eprintln!("[tls] {sni_t} upstream {addr} FAILED: {e}"),
                                }
                            }
                        }
                        Err(e) => eprintln!("[tls] {sni_t} DNS resolve failed: {e}"),
                    }
                    let _ = tx.send(out);
                });
            }
        }
    }
    // 2c) collect a finished background connect
    if conn.upstream.is_none() {
        if let Some(rx) = conn.up_pending.as_ref() {
            match rx.try_recv() {
                Ok(Some(up)) => {
                    conn.up_pending = None;
                    let sni = conn.sni.clone().unwrap_or_default();
                    if let Ok(srv) = ServerName::try_from(sni.clone()) {
                        if let Ok(cc) = rustls::ClientConnection::new(conn.up_cfg.clone(), srv) {
                            eprintln!("[tls] {sni} upstream connected");
                            conn.upstream = Some((up, cc));
                        }
                    }
                }
                Ok(None) => { conn.up_pending = None;
                    eprintln!("[tls] {} upstream connect failed/timeout", conn.sni.clone().unwrap_or_default()); }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
                Err(_) => { conn.up_pending = None; }
            }
        }
    }

    // 3) relay app <-> firestore
    if let Some((up, cc)) = conn.upstream.as_mut() {
        let sni_s = conn.sni.clone().unwrap_or_else(|| "?".into());
        let mut plain = Vec::new();
        let _ = std::io::Read::read_to_end(&mut conn.server.reader(), &mut plain);
        if !plain.is_empty() {
            let _ = cc.writer().write_all(&plain);
            eprintln!("[tls] {} -> {} bytes", sni_s, plain.len());
            dump_rest(&sni_s, ">>> APP->SERVER", &plain);
            scan(&sni_s, &plain, hits);
            capture_jwts(&plain, cap);
            // RTDB (and other WebSocket) client frames are masked -> unmask to reach the
            // auth frame's raw idToken ("cred":"eyJ...").
            if sni_s.contains("firebasedatabase.app") {
                let um = ws_unmask_text(&plain);
                if !um.is_empty() { capture_jwts(&um, cap); dump_rest(&sni_s, ">>> APP->SERVER (unmasked)", &um); }
            }
        }
        while cc.wants_write() { if cc.write_tls(up).is_err() { break; } }
        loop {
            match cc.read_tls(up) {
                Ok(0) => break,
                Ok(_) => { if let Err(e) = cc.process_new_packets() { eprintln!("[tls] {} up alert: {:?}", sni_s, e); break; } }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
        let mut back = Vec::new();
        let _ = std::io::Read::read_to_end(&mut cc.reader(), &mut back);
        if !back.is_empty() {
            eprintln!("[tls] {} <- {} bytes", sni_s, back.len());
            scan(&sni_s, &back, hits);
            capture_token(&sni_s, &back);
            capture_jwts(&back, cap);
            // token responses (securetoken/identitytoolkit) are gzipped -> inflate to reach the id_token
            if sni_s.contains("securetoken") || sni_s.contains("identitytoolkit") || sni_s.contains("googleapis") {
                let gz = gunzip_all(&back);
                if !gz.is_empty() { capture_jwts(&gz, cap); dump_rest(&sni_s, "<<< SERVER->APP (gunzipped)", &gz); }
            }
            dump_rest(&sni_s, "<<< SERVER->APP", &back);
            let _ = conn.server.writer().write_all(&back);
        }
    }

    // 4) flush the server side's TLS out to the app (rustls keeps unsent bytes)
    {
        let mut io = SockIo { sock: &mut *sock };
        loop {
            if !conn.server.wants_write() { break; }
            match conn.server.write_tls(&mut io) {
                Ok(0) => break,
                Ok(_) => {}
                Err(_) => break,
            }
        }
    }

    // 5) once we have the tokens, fetch the passkey via Firestore REST and print it
    try_fetch(cap, hits);
}

fn dns_qname(q: &[u8]) -> String {
    if q.len() < 12 { return "?".into(); }
    let mut p = 12usize; let mut name = String::new();
    while p < q.len() {
        let l = q[p] as usize; p += 1;
        if l == 0 || p + l > q.len() { break; }
        if !name.is_empty() { name.push('.'); }
        name.push_str(&String::from_utf8_lossy(&q[p..p+l]));
        p += l;
    }
    if name.is_empty() { "?".into() } else { name }
}

fn dns_target_answer(q: &[u8]) -> Option<Vec<u8>> {
    if q.len() < 12 { return None; }
    // parse first question name
    let mut p = 12usize; let mut name = String::new();
    while p < q.len() {
        let l = q[p] as usize; p += 1;
        if l == 0 { break; }
        if !name.is_empty() { name.push('.'); }
        name.push_str(&String::from_utf8_lossy(q.get(p..p+l)?));
        p += l;
    }
    let _qtype = q.get(p..p+2)?; p += 2; let _qclass = q.get(p..p+2)?; p += 2;
    let is_target = TARGETS.iter().any(|t| name.contains(t));
    if !is_target { return None; } // non-targets handled by the forwarder thread
    let mut r = Vec::new();
    r.extend_from_slice(&q[0..2]);               // id
    r.extend_from_slice(&[0x81, 0x80]);          // flags: response, recursion avail
    r.extend_from_slice(&[0x00, 0x01]);          // qdcount
    r.extend_from_slice(&[0x00, 0x01]);          // ancount
    r.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    r.extend_from_slice(&q[12..p]);              // original question
    r.extend_from_slice(&[0xc0, 0x0c]);          // name ptr
    r.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // A, IN
    r.extend_from_slice(&[0x00, 0x00, 0x00, 0x1e]); // ttl 30
    r.extend_from_slice(&[0x00, 0x04]);          // rdlen
    r.extend_from_slice(&[10, 13, 13, 1]);       // 10.13.13.1
    Some(r)
}

fn serve_http(sock: &mut tcp::Socket, ca_der: &[u8]) {
    if !sock.can_recv() { return; }
    let mut req = Vec::new();
    let _ = sock.recv(|d| { req.extend_from_slice(d); (d.len(), ()) });
    if req.is_empty() { return; }
    let android = req.windows(7).any(|w| w == b"Android");
    let want_ca = req.windows(3).any(|w| w == b"/ca");
    let resp: Vec<u8> = if want_ca {
        let mut h = format!(
            "HTTP/1.0 200 OK\r\nContent-Type: application/x-x509-ca-cert\r\n\
             Content-Disposition: attachment; filename=\"kube-passkey.cer\"\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n", ca_der.len()).into_bytes();
        h.extend_from_slice(ca_der); h
    } else {
        let body = phone_html(android);
        let body = body.as_bytes();
        let mut h = format!(
            "HTTP/1.0 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
        h.extend_from_slice(body); h
    };
    if sock.can_send() { let _ = sock.send_slice(&resp); }
    sock.close();
}

fn control_html(qr_svg: &str, hits: &[String]) -> String {
    // Collect decoded passkeys pushed by try_fetch ("FOUND\t<pk>\t<project>\t<ble>").
    let found: Vec<(&str, &str, &str)> = hits.iter().filter_map(|h| {
        let mut p = h.split('\t');
        if p.next()? != "FOUND" { return None; }
        Some((p.next()?, p.next().unwrap_or(""), p.next().unwrap_or("")))
    }).collect();
    let key = if found.is_empty() {
        "<div style=\"background:#fff8e1;border:1px solid #f0d060;padding:14px 16px;border-radius:12px;color:#7a5b00\">\
         <b>Waiting for the passkey…</b><br>Turn the tunnel on, then open the KUBE/AVO app \
         (just launching it is usually enough). This page refreshes automatically.</div>".to_string()
    } else {
        let mut cards = String::new();
        for (pk, project, ble) in &found {
            cards.push_str(&format!(
                "<div style=\"background:#0a7;color:#fff;padding:22px;border-radius:14px;margin:14px 0;box-shadow:0 2px 10px rgba(0,0,0,.12)\">\
                 <div style=\"font-size:14px;opacity:.9;letter-spacing:.08em;text-transform:uppercase\">✓ Passkey found</div>\
                 <div style=\"display:flex;align-items:center;gap:12px;margin:10px 0;flex-wrap:wrap\">\
                   <code style=\"font-size:34px;font-weight:700;background:rgba(255,255,255,.18);padding:10px 16px;border-radius:10px;letter-spacing:.04em;user-select:all\">{pk}</code>\
                   <button onclick=\"navigator.clipboard&&navigator.clipboard.writeText('{pk}');this.textContent='copied ✓'\" \
                     style=\"font-size:15px;padding:10px 14px;border:0;border-radius:10px;background:#fff;color:#0a7;font-weight:600;cursor:pointer\">copy</button>\
                 </div>\
                 <div style=\"font-size:14px;opacity:.95\">Project <b>{project}</b> · BLE name <code style=\"background:rgba(255,255,255,.18);padding:1px 6px;border-radius:5px\">{ble}</code></div>\
                 <div style=\"font-size:15px;margin-top:12px;background:rgba(0,0,0,.15);padding:10px 12px;border-radius:9px\">\
                   In <b>ha-kube</b> → Add integration → <b>Coexist / enter existing passkey</b> → paste the value above.</div>\
                 </div>", pk = pk, project = project, ble = ble));
        }
        cards
    };
    format!(r##"<!doctype html><html><head><meta charset=utf-8>
<meta http-equiv=refresh content=3>
<title>kube-passkey</title>
<style>body{{font:16px -apple-system,Segoe UI,sans-serif;max-width:720px;margin:24px auto;padding:0 16px;line-height:1.5;color:#111}}
h1{{font-size:22px}}svg{{background:#fff;padding:8px;border:1px solid #ddd;border-radius:8px}}
code{{background:#eee;padding:1px 5px;border-radius:4px}}ol{{padding-left:20px}}</style></head>
<body><h1>kube-passkey</h1>
{key}
<h2>1 · Connect the phone (WireGuard)</h2>
<p>Install the WireGuard app, then scan this QR (＋ → Create from QR code) and enable the tunnel:</p>
<div>{qr}</div>
<p>iOS: <a href="https://apps.apple.com/app/wireguard/id1441195209">App Store</a> ·
Android: <a href="https://play.google.com/store/apps/details?id=com.wireguard.android">Play Store</a></p>
<h2>2 · Trust the certificate, on the phone</h2>
<p>With the tunnel on, open <code>http://10.13.13.1</code> in the phone's browser and follow the steps there.</p>
<p><b>iOS</b>: works without root. <b>Android 7+</b>: apps ignore user certificates, so the
certificate must be installed as a <i>system</i> cert — that needs a rooted device or emulator.</p>
<h2>3 · Force a sync</h2>
<p>In the KUBE/AVO app, sign out and back in. The passkey appears at the top of this page.</p>
</body></html>"##, key = key, qr = qr_svg)
}

fn phone_html(android: bool) -> String {
    let trust = if android {
        "<li><b>Android:</b> apps ignore user-installed certificates. This only works on a
         <b>rooted</b> phone/emulator where the certificate is a <i>system</i> cert. On a stock
         phone, use the Android-emulator route instead.</li>"
    } else {
        "<li>Open <b>Settings › General › VPN &amp; Device Management</b> → tap <b>kube-passkey</b> → <b>Install</b>.</li>
         <li>Open <b>Settings › General › About › Certificate Trust Settings</b> → turn <b>kube-passkey CA</b> on.</li>"
    };
    format!(r##"<!doctype html><html><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1"><title>kube-passkey</title>
<style>body{{font:17px -apple-system,sans-serif;margin:24px;line-height:1.5}}
a.btn{{display:block;background:#0a7;color:#fff;text-align:center;padding:14px;border-radius:10px;text-decoration:none;margin:16px 0;font-weight:600}}
ol{{padding-left:20px}}</style></head><body>
<h1>kube-passkey</h1>
<a class=btn href="/ca">Download the certificate</a>
<ol>{trust}
<li>Open the KUBE/AVO app and <b>sign out, then back in</b>.</li></ol>
<p>The passkey appears in the control panel on your computer.</p>
</body></html>"##, trust = trust)
}

fn forward_dns(q: &[u8]) -> Option<Vec<u8>> {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    s.set_read_timeout(Some(std::time::Duration::from_millis(800))).ok()?;
    s.send_to(q, "1.1.1.1:53").ok()?;
    let mut buf = [0u8; 4096];
    let (n, _) = s.recv_from(&mut buf).ok()?;
    Some(buf[..n].to_vec())
}
