//! 认证密码学：口令派生、双向 HMAC 证明、中继摘要、证书指纹与目标机 ID（spec §1.1、§4.1、§7）。

use hmac::{Hmac, KeyInit, Mac};
use pbkdf2::pbkdf2_hmac;
use sha2::{Digest, Sha256};

use crate::hex;

/// PBKDF2 迭代次数（spec §4.1）。
pub const PBKDF_ITERS: u32 = 200_000;
/// nc 和 salt 都是 16 字节随机数（spec §4.1）。
pub const NONCE_LEN: usize = 16;

type HmacSha256 = Hmac<Sha256>;

/// `PBKDF2-HMAC-SHA256(utf8(password), salt, 200000, 32)`。
pub fn derive_key(password: &str, salt: &[u8]) -> [u8; 32] {
    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, PBKDF_ITERS, &mut key);
    key
}

/// 控制端证明：`hex(HMAC(key, "ratdesk-c" ‖ nc ‖ salt))`。
pub fn proof_client(key: &[u8; 32], nc: &[u8], salt: &[u8]) -> String {
    hmac_hex(key, &[b"ratdesk-c", nc, salt])
}

/// 被控端证明：`hex(HMAC(key, "ratdesk-s" ‖ salt ‖ nc))`。
pub fn proof_server(key: &[u8; 32], salt: &[u8], nc: &[u8]) -> String {
    hmac_hex(key, &[b"ratdesk-s", salt, nc])
}

/// 常数时间比较两个 hex 证明（大小写不敏感）。长度不同直接返回 false。
pub fn proof_eq(expected_hex: &str, got_hex: &str) -> bool {
    let a = expected_hex.as_bytes();
    let b = got_hex.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x.to_ascii_lowercase() ^ y.to_ascii_lowercase();
    }
    diff == 0
}

/// 中继摘要：密码为 `None` 或空串时返回空串；
/// 否则 `hex(HMAC-SHA256(utf8(password), utf8(role|session|id)))`（spec §7）。
pub fn relay_auth(password: Option<&str>, role: &str, session: &str, id: &str) -> String {
    match password {
        None | Some("") => String::new(),
        Some(pw) => {
            let msg = format!("{role}|{session}|{id}");
            hmac_hex(pw.as_bytes(), &[msg.as_bytes()])
        }
    }
}

/// 证书指纹：`hex(sha256(cert_der))`，小写（spec §1.1）。
pub fn fingerprint(cert_der: &[u8]) -> String {
    hex::encode(&Sha256::digest(cert_der))
}

/// 目标机 ID：`upper(hex(sha256("ratdesk-id:" + fp))[..6])`（spec §1.1）。
pub fn ident_from_fp(fp_hex: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"ratdesk-id:");
    hasher.update(fp_hex.as_bytes());
    let digest = hex::encode(&hasher.finalize());
    digest
        .get(..6)
        .map(str::to_ascii_uppercase)
        .unwrap_or_default()
}

fn hmac_hex(key: &[u8], parts: &[&[u8]]) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC 支持任意长度密钥");
    for part in parts {
        mac.update(part);
    }
    hex::encode(&mac.finalize().into_bytes())
}
