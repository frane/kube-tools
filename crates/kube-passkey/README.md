# kube-passkey

Self-contained Rust tool that recovers the KUBE/AVO BLE **passkey** from the
official app — **no emulator, no mitmproxy, no manual WireGuard config**. One
binary: it *is* a WireGuard server (boringtun) + a userspace TCP/IP stack
(smoltcp) + a DNS responder + a TLS MITM (rustls). The phone connects via the
WireGuard app (scan the QR it prints), only the vendor's Firestore/Cloud-Function
hosts are routed through it, their TLS is terminated with a generated CA, and the
decrypted stream is scanned for `blekey`. Everything else stays on the phone's
normal internet. No cert pinning in these apps (checked), so a trusted CA is
enough.

## Use
```
cargo build --release
./target/release/kube-passkey <this-mac-LAN-IP>     # e.g. 192.168.36.54
```
It prints a WireGuard QR and writes `kube-passkey-wg.conf` + `kube-passkey-ca.pem`.
Make sure the firewall lets UDP 51820 in (or turn it off for the test).

On the phone:
1. **WireGuard app** → ＋ → *Create from QR code* → scan → enable the tunnel.
2. Install + **trust** `kube-passkey-ca.pem` (AirDrop it → install profile →
   Settings → General → About → Certificate Trust Settings → turn it on).
3. Open the KUBE/AVO app and **sign out, then back in** (forces a fresh Firestore
   fetch instead of its offline cache).

The tool prints:
```
================ PASSKEY HIT ================
host  : firestore.googleapis.com
field : blekey
value : 0000000000012345
=============================================
```

## How it routes (why the phone stays online)
The WireGuard config sets `AllowedIPs = 10.13.13.1/32` and `DNS = 10.13.13.1`.
So only DNS and traffic to the netstack go through the tunnel. The built-in DNS
answers the target hosts with `10.13.13.1` (everything else is dropped — see
below), so the app's Firestore connection lands on the netstack while the rest
of the phone uses its normal connection.

## Status
- Recovers the passkey end-to-end: run against a real phone, it terminates the
  app's Firestore TLS and prints the live `blekey` hit.
- The DNS responder only answers the target hosts; non-target queries are
  dropped. If the app needs other names resolved during login while the tunnel
  is up, add a forwarder (e.g. `1.1.1.1`).
- Brands: every brand works on a real device — the genuine app passes App Check
  and we only read its own response. Only `firestore.googleapis.com` etc. are
  MITM'd.

## Notes
- `blekey` may be a colon-blob (`114:117:...`) = passkey XOR the module's BLE
  name; decode with `kubegate`'s `decode_passkey(blob, ble_name)`.
