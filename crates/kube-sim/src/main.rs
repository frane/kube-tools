//! KUBE gate BLE simulator — a software GATT peripheral that imitates a KUBE
//! module so we can (1) instrument the real vendor app (Key Easy / AVO / ...)
//! and (2) exercise kubegate/ha-kube without touching real hardware.
//!
//! Instrumentation-first: every GATT read/write/subscribe is logged verbatim
//! (hex + decode attempt). Two verified layers are modelled — the UNSET-module
//! enrollment (master -> CHAR_MASTERKEY, passkey XOR enckey0 -> CHAR_PASSKEY)
//! and the AES/XOR session handshake (CHAR_TOKEN / CHAR_SEC). The app's RSA
//! command path (nonce-request on CHAR_COMMAND -> nonce push on CHAR_STATUS ->
//! RS256-signed command) is LOGGED, not verified: we don't hold the app's key.
//!
//! NOTE: written against ble-peripheral-rust 0.2 without an on-device compile.
//! The BLE API touch-points (event variants, Service/Characteristic fields,
//! responder types) are all in `run()` / `handle_event()` — if the first
//! `cargo build` flags a name/path, it is localised there.

use std::sync::Arc;

use ble_peripheral_rust::{
    gatt::{
        characteristic::Characteristic,
        peripheral_event::{PeripheralEvent, PeripheralRequest, ReadRequestResponse, RequestResponse, WriteRequestResponse},
        properties::{AttributePermission, CharacteristicProperty},
        service::Service,
    },
    Peripheral, PeripheralImpl,
};
use uuid::Uuid;
use tokio::sync::{mpsc, Mutex};

use kube_proto as kp;

/// Mutable module state shared across GATT callbacks.
struct Sim {
    serial: String,
    model: String,
    ble_name: String,
    /// Preconfigured passkey (module already paired) or learned via enrollment.
    passkey: Option<String>,
    master: Option<[u8; 16]>,
    /// Already-provisioned (SET) module — used to capture a take-over.
    provisioned: bool,
    /// Set after a master re-write on a SET module: models the firmware dropping
    /// passkeyset back to UNSET so the app proceeds to write the new passkey.
    reenroll: bool,
    nonce: [u8; 16],
    authed: bool,
    cmd_buf: Vec<u8>, // reassembles f1110022 command chunks (decrypted)
}

impl Sim {
    fn sec_byte(&self) -> u8 { if self.authed { 1 } else { 0 } }
}

fn u(s: &str) -> Uuid { Uuid::parse_str(s).expect("valid uuid") }

/// Map a characteristic UUID back to a readable name for the log.
fn char_name(id: &Uuid) -> &'static str {
    let s = id.to_string().to_lowercase();
    let m = |c: &str| s.starts_with(&c[..8]);
    if m(kp::CHAR_STATUS) { "STATUS/notify f1110021" }
    else if m(kp::CHAR_COMMAND) { "COMMAND f1110022" }
    else if m(kp::CHAR_MODEL) { "MODEL f1110023" }
    else if m(kp::CHAR_NONCE) { "NONCE f1170002" }
    else if m(kp::CHAR_SERIAL) { "SERIAL f1170003" }
    else if m(kp::CHAR_PASSKEY) { "PASSKEY f1170004" }
    else if m(kp::CHAR_TOKEN) { "TOKEN f1170005" }
    else if m(kp::CHAR_SEC) { "SEC f1170006" }
    else if m(kp::CHAR_MASTERKEY) { "MASTERKEY f1170007" }
    else if s.starts_with("f1170008") { "EXTRA f1170008" }
    else { "unknown" }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect::<Vec<_>>().join(" ")
}

#[tokio::main]
async fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    // --- args: --serial X  --passkey Y  --name Z ---
    let mut serial = "0000SIM000000001".to_string();   // clearly-fake default (never a real gate)
    let mut ble_name = "KUBESIM00000001".to_string();   // clearly-fake default; pass --name for brand tests
    let mut passkey: Option<String> = None;
    let mut adv = "both".to_string(); // none|control|config|both — which service UUIDs to advertise
    let mut provisioned = false;        // --provisioned: imitate a SET module (capture a take-over)
    let args: Vec<String> = std::env::args().collect();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--serial" => { serial = args.get(i + 1).cloned().unwrap_or(serial); i += 2; }
            "--passkey" => { passkey = args.get(i + 1).cloned(); i += 2; }
            "--name" => { ble_name = args.get(i + 1).cloned().unwrap_or(ble_name); i += 2; }
            "--adv" => { adv = args.get(i + 1).cloned().unwrap_or(adv); i += 2; }
            "--provisioned" => { provisioned = true; i += 1; }
            _ => { i += 1; }
        }
    }

    let provisioned = provisioned || passkey.is_some();
    let mode = if provisioned { "PROVISIONED/SET (capture a take-over)" }
               else { "UNSET (tests enrollment/provisioning)" };
    log::info!("kube-sim starting — serial={serial} name=\"{ble_name}\" mode={mode}");

    let sim = Arc::new(Mutex::new(Sim {
        serial: serial.clone(),
        model: "KUBEWF".to_string(),
        ble_name,
        passkey,
        // SET module reports masterset=SET; a placeholder is enough for the state byte.
        master: if provisioned { Some(*b"PROVISIONEDMSTR0") } else { None },
        provisioned,
        reenroll: false,
        nonce: kp::random_nonce(),
        authed: false,
        cmd_buf: Vec::new(),
    }));

    if let Err(e) = run(sim, adv).await {
        log::error!("kube-sim fatal: {e}");
        std::process::exit(1);
    }
}

async fn run(sim: Arc<Mutex<Sim>>, adv: String) -> Result<(), Box<dyn std::error::Error>> {
    let (tx, mut rx) = mpsc::channel::<PeripheralEvent>(256);
    let mut peripheral = Peripheral::new(tx).await?;

    while !peripheral.is_powered().await? {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    log::info!("bluetooth adapter powered on");

    // Build both KUBE services with all characteristics.
    let read = || vec![CharacteristicProperty::Read];
    let readnotify = || vec![CharacteristicProperty::Read, CharacteristicProperty::Notify];
    let write = || vec![CharacteristicProperty::Write, CharacteristicProperty::WriteWithoutResponse];
    let readwrite = || vec![CharacteristicProperty::Read, CharacteristicProperty::Write, CharacteristicProperty::WriteWithoutResponse];
    let perm_r = || vec![AttributePermission::Readable];
    let perm_w = || vec![AttributePermission::Writeable];
    let perm_rw = || vec![AttributePermission::Readable, AttributePermission::Writeable];

    let c = |id: &str, props, perms| Characteristic {
        uuid: u(id), properties: props, permissions: perms, value: None,
        descriptors: vec![], ..Default::default()
    };

    let control = Service {
        uuid: u(kp::SERVICE_CONTROL),
        primary: true,
        characteristics: vec![
            c(kp::CHAR_STATUS, readnotify(), perm_r()),
            c(kp::CHAR_COMMAND, write(), perm_w()),
            c(kp::CHAR_MODEL, read(), perm_r()),
        ],
    };
    let config = Service {
        uuid: u(kp::SERVICE_CONFIG),
        primary: true,
        characteristics: vec![
            c(kp::CHAR_NONCE, read(), perm_r()),
            c(kp::CHAR_SERIAL, read(), perm_r()),
            c(kp::CHAR_PASSKEY, readwrite(), perm_rw()),
            c(kp::CHAR_TOKEN, write(), perm_w()),
            c(kp::CHAR_SEC, read(), perm_r()),
            c(kp::CHAR_MASTERKEY, readwrite(), perm_rw()),
            // KUBELU-only extra characteristic; present so the Easy app finds it
            // and any write is captured verbatim.
            c("f1170008-0190-4567-8fab-4d4158a4eeaf", write(), perm_w()),
        ],
    };
    peripheral.add_service(&control).await?;
    peripheral.add_service(&config).await?;

    let name = { sim.lock().await.ble_name.clone() };
    // The brand apps scan by BLE name prefix (KUBExx), so advertise name-only by
    // default: two 128-bit service UUIDs overflow the 31-byte packet and truncate
    // the name. Services still live in the GATT table and are found on connect.
    let adv_uuids: Vec<Uuid> = match adv.as_str() {
        "control" => vec![u(kp::SERVICE_CONTROL)],
        "config"  => vec![u(kp::SERVICE_CONFIG)],
        "both"    => vec![u(kp::SERVICE_CONTROL), u(kp::SERVICE_CONFIG)],
        _          => vec![], // none / name-only
    };
    peripheral.start_advertising(&name, &adv_uuids).await?;
    log::info!("advertising as \"{name}\" (adv services: {}) — point the vendor app or kubegate at it now",
               if adv_uuids.is_empty() { "none/name-only".into() } else { adv.clone() });

    while let Some(ev) = rx.recv().await {
        if let Some((uuid, payload)) = handle_event(ev, &sim).await {
            log::info!("   NOTIFY f1110021 <- {} bytes [{}]", payload.len(), hex(&payload));
            if let Err(e) = peripheral.update_characteristic(uuid, payload).await {
                log::warn!("notify push failed: {e}");
            }
        }
    }
    Ok(())
}

async fn handle_event(ev: PeripheralEvent, sim: &Arc<Mutex<Sim>>) -> Option<(Uuid, Vec<u8>)> {
    match ev {
        PeripheralEvent::StateUpdate { is_powered } => {
            log::info!("state update: powered={is_powered}");
            None
        }
        PeripheralEvent::CharacteristicSubscriptionUpdate { request, subscribed } => {
            log::info!("subscribe {}: subscribed={subscribed}", char_name(&request_uuid(&request)));
            None
        }
        PeripheralEvent::ReadRequest { request, offset, responder } => {
            let id = request_uuid(&request);
            let name = char_name(&id);
            let value = read_value(&id, sim).await;
            log::info!("READ  {name} (offset {offset}) -> {} ({} bytes) [{}]",
                       String::from_utf8_lossy(&value), value.len(), hex(&value));
            let _ = responder.send(ReadRequestResponse { value, response: RequestResponse::Success });
            None
        }
        PeripheralEvent::WriteRequest { request, offset, value, responder } => {
            let id = request_uuid(&request);
            let name = char_name(&id);
            log::info!("WRITE {name} (offset {offset}) <- {} bytes [{}]", value.len(), hex(&value));
            let notify = write_value(&id, &value, sim).await;
            let _ = responder.send(WriteRequestResponse { response: RequestResponse::Success });
            notify.map(|v| (u(kp::CHAR_STATUS), v))
        }
    }
}

/// The characteristic UUID lives on PeripheralRequest.characteristic.
fn request_uuid(request: &PeripheralRequest) -> Uuid { request.characteristic }

async fn read_value(id: &Uuid, sim: &Arc<Mutex<Sim>>) -> Vec<u8> {
    let mut s = sim.lock().await;
    let idl = id.to_string().to_lowercase();
    let is = |c: &str| idl.starts_with(&c[..8]);
    if is(kp::CHAR_SERIAL) {
        s.serial.as_bytes().to_vec()
    } else if is(kp::CHAR_MODEL) {
        s.model.as_bytes().to_vec()
    } else if is(kp::CHAR_NONCE) {
        s.nonce = kp::random_nonce(); // fresh per read, like the module
        log::info!("   issued nonce [{}]", hex(&s.nonce));
        s.nonce.to_vec()
    } else if is(kp::CHAR_SEC) {
        vec![s.sec_byte()]
    } else if is(kp::CHAR_MASTERKEY) {
        // native app: read f1170007, value[0]==0 => masterset UNSET, else SET
        vec![ if s.master.is_some() { 1 } else { 0 } ]
    } else if is(kp::CHAR_PASSKEY) {
        // native app: read f1170004, value[0]==0 => passkeyset UNSET, else SET.
        // After a master re-write on a SET module we model the firmware dropping
        // passkeyset to UNSET, so the app proceeds to set a new passkey.
        vec![ if s.reenroll { 0 } else if s.provisioned || s.passkey.is_some() { 1 } else { 0 } ]
    } else if is(kp::CHAR_STATUS) {
        vec![0x00] // idle, per RE notes
    } else {
        vec![]
    }
}

async fn write_value(id: &Uuid, value: &[u8], sim: &Arc<Mutex<Sim>>) -> Option<Vec<u8>> {
    let mut s = sim.lock().await;
    let idl = id.to_string().to_lowercase();
    let is = |c: &str| idl.starts_with(&c[..8]);

    if is(kp::CHAR_MASTERKEY) {
        s.master = Some(kp::to16_bytes(value));
        if s.provisioned {
            s.reenroll = true;
            log::info!("   take-over: master re-write on a SET module ({} bytes) — modelling passkeyset -> UNSET", value.len());
        } else {
            log::info!("   enrollment: master key stored (plain, {} bytes)", value.len());
        }
        None
    } else if is(kp::CHAR_PASSKEY) {
        // UNSET module: passkey_write = XOR(passkey, enckey0(master, serial)).
        match s.master {
            Some(mk) => {
                let ek0 = kp::aes_ecb(&mk, &kp::to16_str(&s.serial));
                let plain = kp::xor(value, &ek0);
                match String::from_utf8(plain.clone()) {
                    Ok(pk) => { log::info!("   enrollment: decoded passkey = \"{pk}\""); s.passkey = Some(pk); }
                    Err(_) => log::warn!("   passkey write did not XOR-decode to ASCII [{}]", hex(&plain)),
                }
            }
            None => log::warn!("   PASSKEY written before MASTERKEY — cannot decode"),
        }
        s.reenroll = false;
        None
    } else if is(kp::CHAR_TOKEN) {
        match s.passkey.clone() {
            Some(pk) => {
                let expect = kp::SessionKeys::new(&pk, &s.serial, &s.nonce).token;
                if value == expect { s.authed = true; log::info!("   handshake OK — token matches, SEC now 1"); }
                else { s.authed = false; log::warn!("   handshake MISMATCH — expected [{}] got [{}]", hex(&expect), hex(value)); }
            }
            None => log::warn!("   TOKEN written but no passkey known (module UNSET) — cannot verify"),
        }
        None
    } else if is(kp::CHAR_COMMAND) {
        // Decrypt with the AES session, reassemble @LLLL<body># frames, reply on f1110021.
        let pk = s.passkey.clone()?;
        let keys = kp::SessionKeys::new(&pk, &s.serial, &s.nonce);
        let plain = keys.decrypt(value);
        log::info!("   COMMAND chunk dec -> {} [{}]", String::from_utf8_lossy(&plain), hex(&plain));
        s.cmd_buf.extend_from_slice(&plain);
        let kmod = s.ble_name.split_whitespace().next().unwrap_or("KUBE").to_string();
        let mut out = Vec::new();
        while let Some((body, consumed)) = next_frame(&s.cmd_buf) {
            s.cmd_buf.drain(0..consumed);
            log::info!("   COMMAND frame: {body}");
            match cmd_response(&body, &kmod) {
                Some(resp) => {
                    log::info!("   -> reply {resp}");
                    out.extend_from_slice(&keys.encrypt(&kp::build_frame(&resp)));
                }
                None => log::info!("   -> no canned reply for '{body}'"),
            }
        }
        if out.is_empty() { None } else { Some(out) }
    } else {
        None
    }
}

/// Extract the next complete `@LLLL<body>#` frame from a plaintext buffer.
/// Returns (body, bytes_consumed_from_start).
fn next_frame(buf: &[u8]) -> Option<(String, usize)> {
    let start = buf.iter().position(|&b| b == b'@')?;
    let rest = &buf[start..];
    if rest.len() < 6 { return None; }
    let len = usize::from_str_radix(std::str::from_utf8(&rest[1..5]).ok()?, 16).ok()?;
    let total = 1 + 4 + len + 1;
    if rest.len() < total || rest[total - 1] != b'#' { return None; }
    let body = String::from_utf8_lossy(&rest[5..5 + len]).to_string();
    Some((body, start + total))
}

/// Module responses captured verbatim from a live AVO KUBEWF module, so the
/// app's info phase gets the exact schema it expects. kmod reflects this sim's
/// advertised brand; wifi.status=0 (BLE-only). cinf fields are device
/// descriptors replayed as-is.
fn cmd_response(body: &str, kmod: &str) -> Option<String> {
    let name: String = body.chars().take_while(|c| c.is_ascii_alphabetic()).collect();
    match name.as_str() {
        "kbinf" => Some(format!(
            "kbinf={{\"kmod\":\"{kmod}\",\"kfwv\":\"102.0\",\"khwm\":\"8000102\",\"khwv\":\"1.1\",\
\"krst\":0,\"kcomerr\":0,\"kcomtout\":0,\"wifi\":{{\"status\":0}},\
\"boot\":{{\"status\":0,\"bus_num_dev\":2}}}}")),
        "cinf" => Some(
            "cinf={\"cstate\":17,\"rstate\":17,\"cFFFF\":\"14AE\",\"cFFFD\":\" \",\
\"cFFFC\":\"00019628738069D78C7F\",\"cFFFB\":\"KAB-R14.0\",\"cFFFA\":\"CS0213V06\",\
\"cFFF9\":\"MA24S REV 1.0\",\"cFFF8\":\"00019628738069D78C7F\",\"cFFF6\":\"CEN14AE\",\
\"rFFFF\":\"RXKZ2\",\"rFFFE\":\"Radio receiver\",\"rFFFC\":\"6908AE71\",\"rFFFB\":\"KAB-R13.0\",\
\"rFFFA\":\"CS0207V00\",\"rFFF9\":\"RXKZ2 R1.4\",\"rFFF8\":\"XXXXXXXX\",\"rFFF6\":\"RADRXKZ2\"}".to_string()),
        "cdat" => Some("cdat={}".to_string()),
        "cgrp" => Some("cgrp={}".to_string()),
        "cpar" => Some(match body.split("\"par\":\"").nth(1).and_then(|x| x.split('"').next()) {
            Some(par) => format!("cpar={{\"{par}\":0}}"),
            None => "cpar={}".to_string(),
        }),
        "cact" => Some("cact={\"result\":0}".to_string()),
        _ => None,
    }
}
