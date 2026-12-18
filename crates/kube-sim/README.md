# kube-sim

A software KUBE gate: a BLE GATT peripheral that advertises the KUBE services
and characteristics, so you can point either the **vendor app** or
**kubegate/ha-kube** at it and watch the protocol — without touching real
hardware.

Every GATT read/write/subscribe is logged verbatim (hex + decode attempt).

## Modes

```sh
# UNSET module — exercises enrollment/provisioning (master + passkey writes):
cargo run -p kube-sim

# Pre-provisioned module — exercises the AES/XOR handshake and control:
cargo run -p kube-sim -- --passkey 0000000000096733 --serial 0000D885AC294F0A --name "KUBEAUW 85AC294F0A"
```

## What it models vs logs

- **Modelled (verified crypto):** serial/model/nonce reads, UNSET enrollment
  (`enckey0` unwrap of the passkey write), and the AES/XOR session handshake
  (`CHAR_TOKEN` → `CHAR_SEC`).
- **Logged only:** the app's RSA-signed command path (nonce-request on
  `CHAR_COMMAND` → nonce push on `CHAR_STATUS` → RS256 command). We don't hold
  the app's key, so we record it rather than verify it — capturing exactly that
  exchange is the point.

## Testing against the real app

The app runs on the phone, the simulator on a Mac/Linux box — two separate BLE
devices. Start the simulator, then let the app discover and connect to it.
Platforms: macOS (CoreBluetooth) or Linux (BlueZ).
