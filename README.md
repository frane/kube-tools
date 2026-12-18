# kube-tools

Rust tools for Key Automation **KUBE** gate modules (sold as AVO / Easy / Key
Automation / Levada). Local BLE only — no cloud, no account.

| Crate | What it is |
|-------|------------|
| [`kube-proto`](crates/kube-proto) | KUBE BLE protocol library: GATT UUIDs, session-key crypto, frames. Shared by the BLE tools. |
| [`kube-passkey`](crates/kube-passkey) | Extracts the existing passkey from the vendor app, for the ha-kube coexist mode. End-user tool (download & run). |
| [`kube-sim`](crates/kube-sim) | Software GATT peripheral that imitates a KUBE module — for instrumenting the vendor app and testing kubegate/ha-kube without hardware. Dev tool. |

## Build

```sh
cargo build --release                 # all crates
cargo build --release -p kube-passkey # just the extractor
cargo run    -p kube-sim -- --help    # the simulator
```

`kube-passkey` runs on macOS, Linux and Windows. `kube-sim` needs a BLE
peripheral stack: macOS (CoreBluetooth) or Linux (BlueZ).
