# kube-tools

Rust tools for Key Automation **KUBE** gate modules (sold as AVO / Easy / Key
Automation / Levada). Local BLE only — no cloud, no account.

| Crate | What it is |
|-------|------------|
| [`kube-proto`](crates/kube-proto) | KUBE BLE protocol library: GATT UUIDs, session-key crypto, frames. Shared by the BLE tools. |
| [`kube-passkey`](crates/kube-passkey) | Extracts the existing passkey from the vendor app, for the ha-kube coexist mode. End-user tool (download & run). |
| [`kube-sim`](crates/kube-sim) | Software GATT peripheral that imitates a KUBE module — for instrumenting the vendor app and testing kubegate/ha-kube without hardware. Dev tool. |

## Download

Prebuilt binaries for every platform are attached to each
[release](https://github.com/frane/kube-tools/releases/latest) — no build toolchain needed.

**One-line install** (downloads the right `kube-passkey` binary and runs it):

```sh
# macOS / Linux
curl -fsSL https://github.com/frane/kube-tools/releases/latest/download/install.sh | sh
```
```powershell
# Windows (PowerShell)
irm https://github.com/frane/kube-tools/releases/latest/download/install.ps1 | iex
```

**Direct downloads** (latest release):

| Platform | kube-passkey | kube-sim |
|----------|--------------|----------|
| macOS (Apple Silicon) | [kube-passkey-macos-arm64](https://github.com/frane/kube-tools/releases/latest/download/kube-passkey-macos-arm64) | [kube-sim-macos-arm64](https://github.com/frane/kube-tools/releases/latest/download/kube-sim-macos-arm64) |
| macOS (Intel) | [kube-passkey-macos-x64](https://github.com/frane/kube-tools/releases/latest/download/kube-passkey-macos-x64) | [kube-sim-macos-x64](https://github.com/frane/kube-tools/releases/latest/download/kube-sim-macos-x64) |
| Linux x64 | [kube-passkey-linux-x64](https://github.com/frane/kube-tools/releases/latest/download/kube-passkey-linux-x64) | [kube-sim-linux-x64](https://github.com/frane/kube-tools/releases/latest/download/kube-sim-linux-x64) |
| Windows x64 | [kube-passkey-windows-x64.exe](https://github.com/frane/kube-tools/releases/latest/download/kube-passkey-windows-x64.exe) | — |

On macOS the binaries are unsigned — if Gatekeeper blocks one, clear the quarantine flag
(`xattr -d com.apple.quarantine <file>`) or allow it under System Settings → Privacy & Security.
`kube-sim` has no Windows build (BLE peripheral mode is macOS/Linux only).

## Build

```sh
cargo build --release                 # all crates
cargo build --release -p kube-passkey # just the extractor
cargo run    -p kube-sim -- --help    # the simulator
```

`kube-passkey` runs on macOS, Linux and Windows. `kube-sim` needs a BLE
peripheral stack: macOS (CoreBluetooth) or Linux (BlueZ).
