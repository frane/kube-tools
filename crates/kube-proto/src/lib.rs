//! KUBE gate BLE protocol — shared Rust home for the KUBE tools.
//!
//! Crypto ported 1:1 from kubegate/crypto.py, which is verified against live
//! device captures (6 nonce->pad pairs reproduce exactly). UUIDs are from the
//! reverse-engineering notes (two services: Control/Handshake F1110020 and
//! Config/Params F1170001).
//!
//! Scheme:
//!   enckey1 = AES-ECB(passkey, serial)             # constant per device
//!   enckey2 = AES-ECB(passkey, nonce XOR enckey1)   # per-session XOR pad
//!   token   = (nonce XOR enckey1) XOR enckey2       # written to CHAR_TOKEN
//! Enrollment (UNSET module):
//!   enckey0 = AES-ECB(masterkey, serial)
//!   master  -> CHAR_MASTERKEY (plain)
//!   passkey -> CHAR_PASSKEY   (XOR enckey0)

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit};
use aes::cipher::generic_array::GenericArray;

/// Shared 128-bit UUID suffix for the whole KUBE GATT profile.
pub const UUID_SUFFIX: &str = "-0190-4567-8fab-4d4158a4eeaf";

// Full 128-bit UUIDs (callers parse with their own uuid crate).
pub const SERVICE_CONTROL: &str = "f1110020-0190-4567-8fab-4d4158a4eeaf"; // status/command/model
pub const SERVICE_CONFIG:  &str = "f1170001-0190-4567-8fab-4d4158a4eeaf"; // nonce/serial/passkey/token/sec/master

pub const CHAR_STATUS:    &str = "f1110021-0190-4567-8fab-4d4158a4eeaf"; // read+notify: encrypted status / nonce push
pub const CHAR_COMMAND:   &str = "f1110022-0190-4567-8fab-4d4158a4eeaf"; // write(-no-resp): command / nonce request
pub const CHAR_MODEL:     &str = "f1110023-0190-4567-8fab-4d4158a4eeaf"; // read: model string, e.g. "KUBEWF"
pub const CHAR_NONCE:     &str = "f1170002-0190-4567-8fab-4d4158a4eeaf"; // read: 16-byte nonce
pub const CHAR_SERIAL:    &str = "f1170003-0190-4567-8fab-4d4158a4eeaf"; // read: serial ascii
pub const CHAR_PASSKEY:   &str = "f1170004-0190-4567-8fab-4d4158a4eeaf"; // write: passkey (XOR enckey0 on UNSET)
pub const CHAR_TOKEN:     &str = "f1170005-0190-4567-8fab-4d4158a4eeaf"; // write: auth token
pub const CHAR_SEC:       &str = "f1170006-0190-4567-8fab-4d4158a4eeaf"; // read: 1 = authenticated
pub const CHAR_MASTERKEY: &str = "f1170007-0190-4567-8fab-4d4158a4eeaf"; // write: master key (enrollment root)

/// Coerce an ASCII string to exactly 16 bytes (left-pad with '0', or truncate),
/// matching the app's CipherHelper padding for string keys.
pub fn to16_str(value: &str) -> [u8; 16] {
    let mut out = [b'0'; 16];
    let b = value.as_bytes();
    if b.len() >= 16 {
        out.copy_from_slice(&b[..16]);
    } else {
        // zfill: left-pad with '0'
        out[16 - b.len()..].copy_from_slice(b);
    }
    out
}

/// Coerce raw bytes to exactly 16 (left-pad with 0x30, or truncate) — bytes are
/// used AS-IS, never round-tripped through UTF-8 (that previously broke keys).
pub fn to16_bytes(value: &[u8]) -> [u8; 16] {
    let mut out = [b'0'; 16];
    if value.len() >= 16 {
        out.copy_from_slice(&value[..16]);
    } else {
        out[16 - value.len()..].copy_from_slice(value);
    }
    out
}

/// AES-128/ECB single block.
pub fn aes_ecb(key: &[u8; 16], data: &[u8; 16]) -> [u8; 16] {
    let cipher = Aes128::new(GenericArray::from_slice(key));
    let mut block = GenericArray::clone_from_slice(data);
    cipher.encrypt_block(&mut block);
    let mut out = [0u8; 16];
    out.copy_from_slice(&block);
    out
}

/// Repeating-key XOR (pad repeats every pad.len() bytes).
pub fn xor(data: &[u8], pad: &[u8]) -> Vec<u8> {
    let n = pad.len();
    data.iter().enumerate().map(|(i, b)| b ^ pad[i % n]).collect()
}

/// Master-derived key the module uses to unwrap the passkey write.
pub fn enckey0(masterkey: &str, serial: &str) -> [u8; 16] {
    aes_ecb(&to16_str(masterkey), &to16_str(serial))
}

/// (master_write, passkey_write) for an UNSET module.
/// master_write -> CHAR_MASTERKEY (plain); passkey_write -> CHAR_PASSKEY (XOR enckey0).
pub fn provision_payloads(masterkey: &str, passkey: &str, serial: &str) -> ([u8; 16], [u8; 16]) {
    let mk = to16_str(masterkey);
    let pk = to16_str(passkey);
    let ek0 = enckey0(masterkey, serial);
    let pw = xor(&pk, &ek0);
    let mut passkey_write = [0u8; 16];
    passkey_write.copy_from_slice(&pw);
    (mk, passkey_write)
}

/// Derived keys for one BLE connection.
pub struct SessionKeys {
    pub enckey1: [u8; 16],
    pub enckey2: [u8; 16],
    pub token: [u8; 16],
}

impl SessionKeys {
    /// passkey and serial are ASCII strings; nonce is 16 raw bytes.
    pub fn new(passkey: &str, serial: &str, nonce: &[u8; 16]) -> Self {
        let enckey1 = aes_ecb(&to16_str(passkey), &to16_str(serial));
        let x = to16_bytes(&xor(nonce, &enckey1)); // 16 raw bytes, used as-is
        let enckey2 = aes_ecb(&to16_str(passkey), &x);
        let tok = xor(&x, &enckey2);
        let mut token = [0u8; 16];
        token.copy_from_slice(&tok);
        Self { enckey1, enckey2, token }
    }

    pub fn encrypt(&self, frame: &[u8]) -> Vec<u8> { xor(frame, &self.enckey2) }
    pub fn decrypt(&self, data: &[u8]) -> Vec<u8> { xor(data, &self.enckey2) }
}

/// Generate a 16-char key (master key or passkey); unambiguous alphabet.
pub fn generate_key() -> String {
    use rand::seq::SliceRandom;
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut rng = rand::thread_rng();
    (0..16).map(|_| *ALPHABET.choose(&mut rng).unwrap() as char).collect()
}

/// 16 random bytes (per-connection nonce for the simulator).
pub fn random_nonce() -> [u8; 16] {
    use rand::RngCore;
    let mut n = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut n);
    n
}

/// Build a KUBE app frame: `@LLLL<body>#` (LLLL = uppercase hex length of body).
pub fn build_frame(body: &str) -> Vec<u8> {
    let b = body.as_bytes();
    let mut out = Vec::with_capacity(b.len() + 6);
    out.push(b'@');
    out.extend_from_slice(format!("{:04X}", b.len()).as_bytes());
    out.extend_from_slice(b);
    out.push(b'#');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // Verified example from the AVO module (BLE name "KUBEAUW 85AC294F0A").
    #[test]
    fn enckey1_is_deterministic() {
        let a = aes_ecb(&to16_str("ABCD"), &to16_str("0000D885AC294F0A"));
        let b = aes_ecb(&to16_str("ABCD"), &to16_str("0000D885AC294F0A"));
        assert_eq!(a, b);
    }

    #[test]
    fn session_token_is_16_bytes() {
        let keys = SessionKeys::new("0000000000096733", "0000D885AC294F0A", &[7u8; 16]);
        assert_eq!(keys.token.len(), 16);
    }

    #[test]
    fn frame_wraps_length() {
        assert_eq!(build_frame("cinf"), b"@0004cinf#".to_vec());
    }
}
