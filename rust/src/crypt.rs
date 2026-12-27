//! Byte-for-byte compatible `PYCLONE1` client-side authenticated encryption backend.
//!
//! Layout matching `pyclone/backends/crypt.py`:
//!   - Key derivation: PBKDF2-HMAC-SHA256 (200,000 iterations) -> 96 bytes
//!       enc_key  = material[0..32]
//!       mac_key  = material[32..64]
//!       name_key = material[64..96]
//!   - Cipher: SHA-256 CTR keystream: SHA256(key || nonce || u64_be(counter))
//!   - Integrity: Encrypt-then-MAC using HMAC-SHA256 over (MAGIC || nonce || ciphertext)
//!   - Wire format: [8B "PYCLONE1"] [16B nonce] [NB ciphertext] [32B HMAC-SHA256 tag]

use std::time::{SystemTime, UNIX_EPOCH};

use crate::backend::{normalize_path, Backend, BackendError};
use crate::models::ObjectInfo;
use crate::sha256::{ct_eq, hmac_sha256, pbkdf2_hmac_sha256, sha256};

pub const MAGIC: &[u8; 8] = b"PYCLONE1";
pub const NONCE_LEN: usize = 16;
pub const TAG_LEN: usize = 32;
pub const OVERHEAD: usize = MAGIC.len() + NONCE_LEN + TAG_LEN;
pub const DEFAULT_SALT: &[u8] = b"pyclone-crypt-v1-default-salt";
pub const KDF_ITERATIONS: u32 = 200_000;

#[derive(Clone)]
pub struct CryptKeys {
    pub enc_key: [u8; 32],
    pub mac_key: [u8; 32],
    pub name_key: [u8; 32],
}

pub fn derive_keys(password: &str, salt: &[u8]) -> CryptKeys {
    let mut material = [0u8; 96];
    pbkdf2_hmac_sha256(password.as_bytes(), salt, KDF_ITERATIONS, &mut material);
    let mut enc_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    let mut name_key = [0u8; 32];
    enc_key.copy_from_slice(&material[0..32]);
    mac_key.copy_from_slice(&material[32..64]);
    name_key.copy_from_slice(&material[64..96]);
    CryptKeys {
        enc_key,
        mac_key,
        name_key,
    }
}

/// XOR `data` with SHA-256 CTR keystream: SHA256(key || nonce || u64_be(counter)).
pub fn keystream_xor(key: &[u8; 32], nonce: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; data.len()];
    let mut block_input = [0u8; 32 + 16 + 8];
    block_input[..32].copy_from_slice(key);
    block_input[32..48].copy_from_slice(nonce);

    let mut offset = 0usize;
    let mut counter: u64 = 0;
    while offset < data.len() {
        block_input[48..56].copy_from_slice(&counter.to_be_bytes());
        let block = sha256(&block_input);
        let take = (data.len() - offset).min(32);
        for i in 0..take {
            out[offset + i] = data[offset + i] ^ block[i];
        }
        offset += take;
        counter += 1;
    }
    out
}

pub fn random_nonce() -> [u8; 16] {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id() as u128;
    let mut seed = Vec::with_capacity(32);
    seed.extend_from_slice(&nanos.to_le_bytes());
    seed.extend_from_slice(&pid.to_le_bytes());
    let h = sha256(&seed);
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&h[..16]);
    nonce
}

pub fn encrypt_bytes(
    plaintext: &[u8],
    enc_key: &[u8; 32],
    mac_key: &[u8; 32],
    nonce: Option<[u8; 16]>,
) -> Vec<u8> {
    let iv = nonce.unwrap_or_else(random_nonce);
    let ciphertext = keystream_xor(enc_key, &iv, plaintext);
    let mut payload = Vec::with_capacity(MAGIC.len() + NONCE_LEN + ciphertext.len() + TAG_LEN);
    payload.extend_from_slice(MAGIC);
    payload.extend_from_slice(&iv);
    payload.extend_from_slice(&ciphertext);
    let tag = hmac_sha256(mac_key, &payload);
    payload.extend_from_slice(&tag);
    payload
}

pub fn decrypt_bytes(
    blob: &[u8],
    enc_key: &[u8; 32],
    mac_key: &[u8; 32],
) -> Result<Vec<u8>, BackendError> {
    if blob.len() < OVERHEAD || !blob.starts_with(MAGIC) {
        return Err(BackendError::new(
            "Invalid encrypted object format or corrupted header",
        ));
    }
    let payload_len = blob.len() - TAG_LEN;
    let payload = &blob[..payload_len];
    let tag = &blob[payload_len..];
    let expected = hmac_sha256(mac_key, payload);
    if !ct_eq(tag, &expected) {
        return Err(BackendError::new(
            "Authentication failed: encrypted object was tampered with or wrong password",
        ));
    }
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&payload[MAGIC.len()..MAGIC.len() + NONCE_LEN]);
    let ciphertext = &payload[MAGIC.len() + NONCE_LEN..];
    Ok(keystream_xor(enc_key, &iv, ciphertext))
}

fn b64url_encode_nopad(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((data.len() * 4).div_ceil(3));
    let mut i = 0usize;
    while i < data.len() {
        let b0 = data[i] as u32;
        let b1 = if i + 1 < data.len() { data[i + 1] as u32 } else { 0 };
        let b2 = if i + 2 < data.len() { data[i + 2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if i + 1 < data.len() {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        }
        if i + 2 < data.len() {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        }
        i += 3;
    }
    out
}

fn b64url_decode_nopad(s: &str) -> Result<Vec<u8>, BackendError> {
    let val = |b: u8| -> Result<u32, BackendError> {
        match b {
            b'A'..=b'Z' => Ok((b - b'A') as u32),
            b'a'..=b'z' => Ok((b - b'a' + 26) as u32),
            b'0'..=b'9' => Ok((b - b'0' + 52) as u32),
            b'-' => Ok(62),
            b'_' => Ok(63),
            _ => Err(BackendError::new("Invalid base64url character")),
        }
    };
    let bytes = s.trim_end_matches('=').as_bytes();
    if bytes.len() % 4 == 1 {
        return Err(BackendError::new("Invalid base64url length"));
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut i = 0usize;
    while i < bytes.len() {
        let c0 = val(bytes[i])?;
        let c1 = val(bytes[i + 1])?;
        let c2 = if i + 2 < bytes.len() { val(bytes[i + 2])? } else { 0 };
        let c3 = if i + 3 < bytes.len() { val(bytes[i + 3])? } else { 0 };
        let triple = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
        out.push(((triple >> 16) & 0xff) as u8);
        if i + 2 < bytes.len() {
            out.push(((triple >> 8) & 0xff) as u8);
        }
        if i + 3 < bytes.len() {
            out.push((triple & 0xff) as u8);
        }
        i += 4;
    }
    Ok(out)
}

pub fn encrypt_segment(segment: &str, name_key: &[u8; 32]) -> String {
    let raw = segment.as_bytes();
    let mac = hmac_sha256(name_key, raw);
    let mut siv = [0u8; 16];
    siv.copy_from_slice(&mac[..16]);
    let ct = keystream_xor(name_key, &siv, raw);
    let mut combined = Vec::with_capacity(16 + ct.len());
    combined.extend_from_slice(&siv);
    combined.extend_from_slice(&ct);
    b64url_encode_nopad(&combined)
}

pub fn decrypt_segment(encoded: &str, name_key: &[u8; 32]) -> Result<String, BackendError> {
    let blob = b64url_decode_nopad(encoded)?;
    if blob.len() < 16 {
        return Err(BackendError::new("Truncated encrypted filename segment"));
    }
    let mut siv = [0u8; 16];
    siv.copy_from_slice(&blob[..16]);
    let raw = keystream_xor(name_key, &siv, &blob[16..]);
    let expected = hmac_sha256(name_key, &raw);
    if !ct_eq(&siv, &expected[..16]) {
        return Err(BackendError::new("Filename integrity check failed"));
    }
    String::from_utf8(raw).map_err(|_| BackendError::new("Invalid UTF-8 in decrypted filename"))
}

pub struct CryptBackend<B: Backend> {
    inner: B,
    base_prefix: String,
    keys: CryptKeys,
    pub filename_encryption: bool,
}

impl<B: Backend> CryptBackend<B> {
    pub fn new(
        inner: B,
        base_prefix: &str,
        password: &str,
        salt: Option<&[u8]>,
        filename_encryption: bool,
    ) -> Self {
        let keys = derive_keys(password, salt.unwrap_or(DEFAULT_SALT));
        Self {
            inner,
            base_prefix: normalize_path(base_prefix),
            keys,
            filename_encryption,
        }
    }

    fn encode_rel(&self, rel_path: &str) -> String {
        let norm = normalize_path(rel_path);
        if norm.is_empty() {
            return self.base_prefix.clone();
        }
        let enc = if self.filename_encryption {
            norm.split('/')
                .map(|seg| encrypt_segment(seg, &self.keys.name_key))
                .collect::<Vec<_>>()
                .join("/")
        } else {
            norm
        };
        if self.base_prefix.is_empty() {
            enc
        } else {
            format!("{}/{}", self.base_prefix, enc)
        }
    }

    fn decode_inner_path(&self, inner_path: &str) -> Option<String> {
        let mut norm = normalize_path(inner_path);
        if !self.base_prefix.is_empty() {
            let pref = format!("{}/", self.base_prefix);
            if let Some(stripped) = norm.strip_prefix(&pref) {
                norm = stripped.to_string();
            } else if norm == self.base_prefix {
                return Some(String::new());
            } else {
                return None;
            }
        }
        if norm.is_empty() || !self.filename_encryption {
            return Some(norm);
        }
        let mut parts = Vec::new();
        for seg in norm.split('/') {
            parts.push(decrypt_segment(seg, &self.keys.name_key).ok()?);
        }
        Some(parts.join("/"))
    }
}

impl<B: Backend> Backend for CryptBackend<B> {
    fn list_objects(&self, prefix: &str, recursive: bool) -> Result<Vec<ObjectInfo>, BackendError> {
        let enc_prefix = self.encode_rel(prefix);
        let items = self.inner.list_objects(&enc_prefix, recursive)?;
        let mut out = Vec::new();
        for obj in items {
            let Some(decoded) = self.decode_inner_path(&obj.path) else {
                continue;
            };
            out.push(ObjectInfo {
                path: decoded,
                size: if obj.is_dir {
                    0
                } else {
                    obj.size.saturating_sub(OVERHEAD as u64)
                },
                mtime: obj.mtime,
                etag: String::new(),
                is_dir: obj.is_dir,
                content_type: obj.content_type,
            });
        }
        Ok(out)
    }

    fn stat(&self, path: &str) -> Result<ObjectInfo, BackendError> {
        let enc = self.encode_rel(path);
        let obj = self.inner.stat(&enc)?;
        Ok(ObjectInfo {
            path: normalize_path(path),
            size: if obj.is_dir {
                0
            } else {
                obj.size.saturating_sub(OVERHEAD as u64)
            },
            mtime: obj.mtime,
            etag: String::new(),
            is_dir: obj.is_dir,
            content_type: obj.content_type,
        })
    }

    fn read_bytes(&self, path: &str) -> Result<Vec<u8>, BackendError> {
        let enc = self.encode_rel(path);
        let blob = self.inner.read_bytes(&enc)?;
        decrypt_bytes(&blob, &self.keys.enc_key, &self.keys.mac_key)
    }

    fn write_bytes(&self, path: &str, data: &[u8], mtime: Option<f64>) -> Result<ObjectInfo, BackendError> {
        let encrypted = encrypt_bytes(data, &self.keys.enc_key, &self.keys.mac_key, None);
        let enc = self.encode_rel(path);
        let res = self.inner.write_bytes(&enc, &encrypted, mtime)?;
        Ok(ObjectInfo::file(
            normalize_path(path),
            data.len() as u64,
            res.mtime,
            String::new(),
        ))
    }

    fn delete(&self, path: &str) -> Result<(), BackendError> {
        let enc = self.encode_rel(path);
        self.inner.delete(&enc)
    }

    fn mkdir(&self, path: &str) -> Result<(), BackendError> {
        let enc = self.encode_rel(path);
        self.inner.mkdir(&enc)
    }
}
