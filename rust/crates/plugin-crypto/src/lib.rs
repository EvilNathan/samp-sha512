//! Plugin crypto Rust Fase 8 P6 — clean-room dari `pawn/*.inc`
//! (`samp_bcrypt.inc` SyS, `samp-crypto.inc`, `a_totp.inc`) +
//! spesifikasi publik (FIPS 180-4, RFC 2104/4226/4648/6070/6238/
//! 7693/7914/8018/9106, EksBlowfish Provos–Mazières). Semua
//! algoritma murni Rust std, tanpa crate eksternal.
//!
//! Native terdaftar (nama+signature Pawn persis `.inc`):
//! - SyS/lassir bcrypt async: `bcrypt_hash(playerid, callback[],
//!   input[], cost, args[]="", ...)` -> callback `(playerid,
//!   hashid, ...)`; `bcrypt_verify` (SyS) dan `bcrypt_check`
//!   (lassir) `(playerid, callback[], input[], hash[], args[]="",
//!   ...)` -> callback `(playerid, bool:success, ...)`;
//!   `bcrypt_get_hash(dest[], size)`, `bcrypt_set_thread_limit(n)`,
//!   `bcrypt_is_equal(hash1[], hash2[])`,
//!   `bcrypt_needs_rehash(hash[], cost=12)`,
//!   `bcrypt_find_cost(hash[])`, `bcrypt_debug(toggle)`.
//! - samp-crypto: `scrypt_hash(password[], dest[], size, n=15,
//!   r=8, p=1)`, `scrypt_verify(password[], hashed[])`,
//!   `argon2_hash(password[], salt[], dest[], size, memcost=3000,
//!   timecost=2, lanes=4, hashlength=100)`,
//!   `argon2_verify(password[], salt[], hashed[], memcost,
//!   timecost, lanes, hashlength)`, `random_int(min, max)`.
//! - TOTP: `Totp(secret[], step=30)`, `TotpEx(secret[], time,
//!   step=30)` — secret base32 RFC 4648, hasil kode 6 digit.
//! - SHA512: `SHA512(text[], output[], size=sizeof(output))`
//!   hex huruf kecil 128 char. ASUMSI: plugin arsip SHA512 lazim
//!   berbentuk itu (parameter size ber-default `sizeof`); return
//!   = panjang hex tertulis (128). Bonus bentuk sama: `SHA1`,
//!   `SHA256` (bukan dari `.inc`; registrasi yang gagal karena
//!   nama sudah dipakai hanya dicatat, tidak menggagalkan load).
//!
//! KONFLIK NAMA (juga ada di SA-MP asli, dua plugin tidak bisa
//! dimuat bersama): `bcrypt_hash`/`bcrypt_verify` bentuk sinkron
//! samp-crypto `(password[], dest[], size, cost)` /
//! `(password[], hash[])` bertabrakan dengan bentuk async
//! SyS/lassir. Default yang didaftarkan = async. Bila server.cfg
//! berisi `crypto_bcrypt_sync 1`, yang didaftarkan bentuk sinkron
//! samp-crypto (return persis komentar `.inc`: 1 sukses, 0 gagal,
//! -1 cost di luar 1..30); `bcrypt_check` async tetap tersedia.
//!
//! Format hash: bcrypt `$2y$` standar 60 char (verify menerima
//! `$2a$/$2b$/$2y$`, juga `$2x$/$2$`). scrypt & argon2id memakai
//! string PHC (`$scrypt$ln=..,r=..,p=..$salt$tag`,
//! `$argon2id$v=19$m=..,t=..,p=..$salt$tag`, base64 tanpa
//! padding) — format plugin samp-crypto asli tidak terdokumentasi
//! di `.inc`, jadi hash lama dari plugin asli BELUM tentu bisa
//! diverifikasi di sini (verify argon2 juga menerima tag hex
//! mentah hasil hitung ulang dengan parameter yang diberikan).
//! Whirlpool tidak ada di ketiga `.inc`, jadi tidak dibuat.
//!
//! ASUMSI signature lassir (hanya daftar nama yang diberikan):
//! `bcrypt_check` = async seperti `bcrypt_verify` SyS;
//! `bcrypt_is_equal` = banding dua string hash constant-time;
//! `bcrypt_needs_rehash(hash, cost)` 1 bila cost hash < cost
//! target atau format bukan `$2y$` (atau hash tak valid);
//! `bcrypt_find_cost` = cost dari hash, -1 bila tak valid;
//! `bcrypt_debug(toggle)` menyalakan log job async, return state
//! baru. Return async hash/check/verify = 1 bila job antre,
//! 0 bila argumen tak valid (callback kosong / cost di luar
//! 4..31). `bcrypt_get_hash` menulis hash selesai terakhir,
//! return panjangnya (0 bila belum ada).
//! Format `args[]` callback: `d/i/b` cell, `f` float, `s`
//! string, `a` array (argumen berikut = ukuran); spasi/koma
//! diabaikan.

use samp_plugin_sdk::{ForwardTarget, Host, NativeCall, Plugin, Value};
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// Util: hex, base64, base32, constant-time, random
// ---------------------------------------------------------------------------

pub fn hex_encode(data: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 0xF) as usize] as char);
    }
    s
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.len() % 2 != 0 {
        return None;
    }
    let val = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(b.len() / 2);
    for pair in b.chunks(2) {
        out.push((val(pair[0])? << 4) | val(pair[1])?);
    }
    Some(out)
}

/// Banding constant-time (panjang berbeda tetap false).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = (a.len() ^ b.len()) as u32;
    for i in 0..a.len().max(b.len()) {
        diff |= (a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0)) as u32;
    }
    diff == 0
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Base64 standar tanpa padding (format PHC).
pub fn b64_encode(data: &[u8]) -> String {
    let mut s = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        s.push(B64[(n >> 18) as usize & 63] as char);
        s.push(B64[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            s.push(B64[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            s.push(B64[n as usize & 63] as char);
        }
    }
    s
}

pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let mut vals = Vec::with_capacity(s.len());
    for c in s.bytes() {
        if c == b'=' {
            break;
        }
        vals.push(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        });
    }
    if vals.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::new();
    for chunk in vals.chunks(4) {
        let mut n: u32 = 0;
        for (i, v) in chunk.iter().enumerate() {
            n |= (*v as u32) << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Some(out)
}

/// Decode base32 RFC 4648: case-insensitive, spasi/strip diabaikan,
/// padding `=` opsional.
pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    let mut count = 0usize;
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a',
            b'2'..=b'7' => c - b'2' + 26,
            b'=' | b' ' | b'-' | b'\t' => continue,
            _ => return None,
        };
        count += 1;
        buf = (buf << 5) | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1u32 << bits) - 1;
        }
    }
    if matches!(count % 8, 1 | 3 | 6) {
        return None;
    }
    Some(out)
}

/// Byte acak dari `/dev/urandom`; fallback xorshift64* ber-seed
/// waktu+pid+counter bila urandom tak bisa dibaca.
pub fn random_bytes(n: usize) -> Vec<u8> {
    use std::io::Read;
    use std::sync::atomic::AtomicU64;
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut buf = vec![0u8; n];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        if f.read_exact(&mut buf).is_ok() {
            return buf;
        }
    }
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E3779B97F4A7C15)
        ^ ((std::process::id() as u64) << 32)
        ^ COUNTER.fetch_add(0x9E3779B97F4A7C15, Ordering::Relaxed);
    let mut x = if seed == 0 { 0x2545F4914F6CDD1D } else { seed };
    for b in buf.iter_mut() {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        *b = (x.wrapping_mul(0x2545F4914F6CDD1D) >> 56) as u8;
    }
    buf
}

/// `random_int(min, max)` samp-crypto: inklusif kedua ujung,
/// 1000000 bila min > max (persis komentar `.inc`).
pub fn random_int(min: i32, max: i32) -> i32 {
    if min > max {
        return 1_000_000;
    }
    let span = (max as i64 - min as i64 + 1) as u64;
    let limit = u64::MAX - (u64::MAX % span);
    loop {
        let r = u64::from_le_bytes(random_bytes(8).try_into().unwrap());
        if r < limit {
            return (min as i64 + (r % span) as i64) as i32;
        }
    }
}

// ---------------------------------------------------------------------------
// SHA-1 / SHA-256 / SHA-512 (FIPS 180-4), BLAKE2b (RFC 7693).
// Konstanta SHA-256/512 = pecahan akar kuadrat/kubik prima awal,
// konstanta Blowfish = digit heksadesimal pi; keduanya
// digenerate dari definisi publiknya, bukan disalin dari kode lain.
// ---------------------------------------------------------------------------

const SHA256_H: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];
const SHA256_K: [u32; 64] = [
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
];
const SHA512_H: [u64; 8] = [
    0x6A09E667F3BCC908,
    0xBB67AE8584CAA73B,
    0x3C6EF372FE94F82B,
    0xA54FF53A5F1D36F1,
    0x510E527FADE682D1,
    0x9B05688C2B3E6C1F,
    0x1F83D9ABFB41BD6B,
    0x5BE0CD19137E2179,
];
const SHA512_K: [u64; 80] = [
    0x428A2F98D728AE22,
    0x7137449123EF65CD,
    0xB5C0FBCFEC4D3B2F,
    0xE9B5DBA58189DBBC,
    0x3956C25BF348B538,
    0x59F111F1B605D019,
    0x923F82A4AF194F9B,
    0xAB1C5ED5DA6D8118,
    0xD807AA98A3030242,
    0x12835B0145706FBE,
    0x243185BE4EE4B28C,
    0x550C7DC3D5FFB4E2,
    0x72BE5D74F27B896F,
    0x80DEB1FE3B1696B1,
    0x9BDC06A725C71235,
    0xC19BF174CF692694,
    0xE49B69C19EF14AD2,
    0xEFBE4786384F25E3,
    0x0FC19DC68B8CD5B5,
    0x240CA1CC77AC9C65,
    0x2DE92C6F592B0275,
    0x4A7484AA6EA6E483,
    0x5CB0A9DCBD41FBD4,
    0x76F988DA831153B5,
    0x983E5152EE66DFAB,
    0xA831C66D2DB43210,
    0xB00327C898FB213F,
    0xBF597FC7BEEF0EE4,
    0xC6E00BF33DA88FC2,
    0xD5A79147930AA725,
    0x06CA6351E003826F,
    0x142929670A0E6E70,
    0x27B70A8546D22FFC,
    0x2E1B21385C26C926,
    0x4D2C6DFC5AC42AED,
    0x53380D139D95B3DF,
    0x650A73548BAF63DE,
    0x766A0ABB3C77B2A8,
    0x81C2C92E47EDAEE6,
    0x92722C851482353B,
    0xA2BFE8A14CF10364,
    0xA81A664BBC423001,
    0xC24B8B70D0F89791,
    0xC76C51A30654BE30,
    0xD192E819D6EF5218,
    0xD69906245565A910,
    0xF40E35855771202A,
    0x106AA07032BBD1B8,
    0x19A4C116B8D2D0C8,
    0x1E376C085141AB53,
    0x2748774CDF8EEB99,
    0x34B0BCB5E19B48A8,
    0x391C0CB3C5C95A63,
    0x4ED8AA4AE3418ACB,
    0x5B9CCA4F7763E373,
    0x682E6FF3D6B2B8A3,
    0x748F82EE5DEFB2FC,
    0x78A5636F43172F60,
    0x84C87814A1F0AB72,
    0x8CC702081A6439EC,
    0x90BEFFFA23631E28,
    0xA4506CEBDE82BDE9,
    0xBEF9A3F7B2C67915,
    0xC67178F2E372532B,
    0xCA273ECEEA26619C,
    0xD186B8C721C0C207,
    0xEADA7DD6CDE0EB1E,
    0xF57D4F7FEE6ED178,
    0x06F067AA72176FBA,
    0x0A637DC5A2C898A6,
    0x113F9804BEF90DAE,
    0x1B710B35131C471B,
    0x28DB77F523047D84,
    0x32CAAB7B40C72493,
    0x3C9EBE0A15C9BEBC,
    0x431D67C49C100D4C,
    0x4CC5D4BECB3E42B6,
    0x597F299CFC657E2A,
    0x5FCB6FAB3AD6FAEC,
    0x6C44198C4A475817,
];

fn sha_pad(msg: &[u8], block: usize, len_bytes: usize) -> Vec<u8> {
    let bitlen = (msg.len() as u128) * 8;
    let mut out = msg.to_vec();
    out.push(0x80);
    while (out.len() + len_bytes) % block != 0 {
        out.push(0);
    }
    out.extend_from_slice(&bitlen.to_be_bytes()[16 - len_bytes..]);
    out
}

pub fn sha1(msg: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    for chunk in sha_pad(msg, 64, 8).chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        for (hi, v) in h.iter_mut().zip([a, b, c, d, e]) {
            *hi = hi.wrapping_add(v);
        }
    }
    let mut out = [0u8; 20];
    for (i, v) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

pub fn sha256(msg: &[u8]) -> [u8; 32] {
    let mut h = SHA256_H;
    for chunk in sha_pad(msg, 64, 8).chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (hi, v) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *hi = hi.wrapping_add(v);
        }
    }
    let mut out = [0u8; 32];
    for (i, v) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

pub fn sha512(msg: &[u8]) -> [u8; 64] {
    let mut h = SHA512_H;
    for chunk in sha_pad(msg, 128, 16).chunks(128) {
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes(chunk[i * 8..i * 8 + 8].try_into().unwrap());
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA512_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (hi, v) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *hi = hi.wrapping_add(v);
        }
    }
    let mut out = [0u8; 64];
    for (i, v) in h.iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&v.to_be_bytes());
    }
    out
}

const BLAKE2_SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

fn blake2_g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

/// BLAKE2b dengan panjang output 1..=64, tanpa key (RFC 7693).
/// Panik bila `out_len` di luar 1..=64 (pemanggil internal saja).
pub fn blake2b(out_len: usize, msg: &[u8]) -> Vec<u8> {
    assert!((1..=64).contains(&out_len));
    let mut h = SHA512_H;
    h[0] ^= 0x0101_0000 ^ (out_len as u64); // keylen=0, fanout=1, depth=1
    let mut t: u128 = 0;
    let mut offset = 0usize;
    loop {
        let remaining = msg.len() - offset;
        let last = remaining <= 128;
        let take = if last { remaining } else { 128 };
        let mut block = [0u8; 128];
        block[..take].copy_from_slice(&msg[offset..offset + take]);
        t += take as u128;
        let mut m = [0u64; 16];
        for i in 0..16 {
            m[i] = u64::from_le_bytes(block[i * 8..i * 8 + 8].try_into().unwrap());
        }
        let mut v = [0u64; 16];
        v[..8].copy_from_slice(&h);
        v[8..].copy_from_slice(&SHA512_H);
        v[12] ^= t as u64;
        v[13] ^= (t >> 64) as u64;
        if last {
            v[14] = !v[14];
        }
        for sigma in &BLAKE2_SIGMA {
            blake2_g(&mut v, 0, 4, 8, 12, m[sigma[0]], m[sigma[1]]);
            blake2_g(&mut v, 1, 5, 9, 13, m[sigma[2]], m[sigma[3]]);
            blake2_g(&mut v, 2, 6, 10, 14, m[sigma[4]], m[sigma[5]]);
            blake2_g(&mut v, 3, 7, 11, 15, m[sigma[6]], m[sigma[7]]);
            blake2_g(&mut v, 0, 5, 10, 15, m[sigma[8]], m[sigma[9]]);
            blake2_g(&mut v, 1, 6, 11, 12, m[sigma[10]], m[sigma[11]]);
            blake2_g(&mut v, 2, 7, 8, 13, m[sigma[12]], m[sigma[13]]);
            blake2_g(&mut v, 3, 4, 9, 14, m[sigma[14]], m[sigma[15]]);
        }
        for i in 0..8 {
            h[i] ^= v[i] ^ v[i + 8];
        }
        offset += take;
        if last {
            break;
        }
    }
    let mut out = Vec::with_capacity(64);
    for v in h {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.truncate(out_len);
    out
}

// ---------------------------------------------------------------------------
// HMAC (RFC 2104) + PBKDF2 (RFC 8018)
// ---------------------------------------------------------------------------

fn hmac(key: &[u8], msg: &[u8], block: usize, hash: fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    let mut k = if key.len() > block {
        hash(key)
    } else {
        key.to_vec()
    };
    k.resize(block, 0);
    let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5C).collect();
    let mut inner = ipad;
    inner.extend_from_slice(msg);
    let inner_hash = hash(&inner);
    let mut outer = opad;
    outer.extend_from_slice(&inner_hash);
    hash(&outer)
}

pub fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    hmac(key, msg, 64, |m| sha1(m).to_vec()).try_into().unwrap()
}
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    hmac(key, msg, 64, |m| sha256(m).to_vec())
        .try_into()
        .unwrap()
}
pub fn hmac_sha512(key: &[u8], msg: &[u8]) -> [u8; 64] {
    hmac(key, msg, 128, |m| sha512(m).to_vec())
        .try_into()
        .unwrap()
}

fn pbkdf2(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    dk_len: usize,
    prf: fn(&[u8], &[u8]) -> Vec<u8>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(dk_len);
    let mut block_idx: u32 = 1;
    while out.len() < dk_len {
        let mut msg = salt.to_vec();
        msg.extend_from_slice(&block_idx.to_be_bytes());
        let mut u = prf(password, &msg);
        let mut t = u.clone();
        for _ in 1..iterations.max(1) {
            u = prf(password, &u);
            for (a, b) in t.iter_mut().zip(&u) {
                *a ^= b;
            }
        }
        out.extend_from_slice(&t);
        block_idx += 1;
    }
    out.truncate(dk_len);
    out
}

pub fn pbkdf2_hmac_sha1(password: &[u8], salt: &[u8], iterations: u32, dk_len: usize) -> Vec<u8> {
    pbkdf2(password, salt, iterations, dk_len, |k, m| {
        hmac_sha1(k, m).to_vec()
    })
}
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32, dk_len: usize) -> Vec<u8> {
    pbkdf2(password, salt, iterations, dk_len, |k, m| {
        hmac_sha256(k, m).to_vec()
    })
}
pub fn pbkdf2_hmac_sha512(password: &[u8], salt: &[u8], iterations: u32, dk_len: usize) -> Vec<u8> {
    pbkdf2(password, salt, iterations, dk_len, |k, m| {
        hmac_sha512(k, m).to_vec()
    })
}

const BLOWFISH_P: [u32; 18] = [
    0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344, 0xA4093822, 0x299F31D0, 0x082EFA98, 0xEC4E6C89,
    0x452821E6, 0x38D01377, 0xBE5466CF, 0x34E90C6C, 0xC0AC29B7, 0xC97C50DD, 0x3F84D5B5, 0xB5470917,
    0x9216D5D9, 0x8979FB1B,
];
const BLOWFISH_S: [[u32; 256]; 4] = [
    [
        0xD1310BA6, 0x98DFB5AC, 0x2FFD72DB, 0xD01ADFB7, 0xB8E1AFED, 0x6A267E96, 0xBA7C9045,
        0xF12C7F99, 0x24A19947, 0xB3916CF7, 0x0801F2E2, 0x858EFC16, 0x636920D8, 0x71574E69,
        0xA458FEA3, 0xF4933D7E, 0x0D95748F, 0x728EB658, 0x718BCD58, 0x82154AEE, 0x7B54A41D,
        0xC25A59B5, 0x9C30D539, 0x2AF26013, 0xC5D1B023, 0x286085F0, 0xCA417918, 0xB8DB38EF,
        0x8E79DCB0, 0x603A180E, 0x6C9E0E8B, 0xB01E8A3E, 0xD71577C1, 0xBD314B27, 0x78AF2FDA,
        0x55605C60, 0xE65525F3, 0xAA55AB94, 0x57489862, 0x63E81440, 0x55CA396A, 0x2AAB10B6,
        0xB4CC5C34, 0x1141E8CE, 0xA15486AF, 0x7C72E993, 0xB3EE1411, 0x636FBC2A, 0x2BA9C55D,
        0x741831F6, 0xCE5C3E16, 0x9B87931E, 0xAFD6BA33, 0x6C24CF5C, 0x7A325381, 0x28958677,
        0x3B8F4898, 0x6B4BB9AF, 0xC4BFE81B, 0x66282193, 0x61D809CC, 0xFB21A991, 0x487CAC60,
        0x5DEC8032, 0xEF845D5D, 0xE98575B1, 0xDC262302, 0xEB651B88, 0x23893E81, 0xD396ACC5,
        0x0F6D6FF3, 0x83F44239, 0x2E0B4482, 0xA4842004, 0x69C8F04A, 0x9E1F9B5E, 0x21C66842,
        0xF6E96C9A, 0x670C9C61, 0xABD388F0, 0x6A51A0D2, 0xD8542F68, 0x960FA728, 0xAB5133A3,
        0x6EEF0B6C, 0x137A3BE4, 0xBA3BF050, 0x7EFB2A98, 0xA1F1651D, 0x39AF0176, 0x66CA593E,
        0x82430E88, 0x8CEE8619, 0x456F9FB4, 0x7D84A5C3, 0x3B8B5EBE, 0xE06F75D8, 0x85C12073,
        0x401A449F, 0x56C16AA6, 0x4ED3AA62, 0x363F7706, 0x1BFEDF72, 0x429B023D, 0x37D0D724,
        0xD00A1248, 0xDB0FEAD3, 0x49F1C09B, 0x075372C9, 0x80991B7B, 0x25D479D8, 0xF6E8DEF7,
        0xE3FE501A, 0xB6794C3B, 0x976CE0BD, 0x04C006BA, 0xC1A94FB6, 0x409F60C4, 0x5E5C9EC2,
        0x196A2463, 0x68FB6FAF, 0x3E6C53B5, 0x1339B2EB, 0x3B52EC6F, 0x6DFC511F, 0x9B30952C,
        0xCC814544, 0xAF5EBD09, 0xBEE3D004, 0xDE334AFD, 0x660F2807, 0x192E4BB3, 0xC0CBA857,
        0x45C8740F, 0xD20B5F39, 0xB9D3FBDB, 0x5579C0BD, 0x1A60320A, 0xD6A100C6, 0x402C7279,
        0x679F25FE, 0xFB1FA3CC, 0x8EA5E9F8, 0xDB3222F8, 0x3C7516DF, 0xFD616B15, 0x2F501EC8,
        0xAD0552AB, 0x323DB5FA, 0xFD238760, 0x53317B48, 0x3E00DF82, 0x9E5C57BB, 0xCA6F8CA0,
        0x1A87562E, 0xDF1769DB, 0xD542A8F6, 0x287EFFC3, 0xAC6732C6, 0x8C4F5573, 0x695B27B0,
        0xBBCA58C8, 0xE1FFA35D, 0xB8F011A0, 0x10FA3D98, 0xFD2183B8, 0x4AFCB56C, 0x2DD1D35B,
        0x9A53E479, 0xB6F84565, 0xD28E49BC, 0x4BFB9790, 0xE1DDF2DA, 0xA4CB7E33, 0x62FB1341,
        0xCEE4C6E8, 0xEF20CADA, 0x36774C01, 0xD07E9EFE, 0x2BF11FB4, 0x95DBDA4D, 0xAE909198,
        0xEAAD8E71, 0x6B93D5A0, 0xD08ED1D0, 0xAFC725E0, 0x8E3C5B2F, 0x8E7594B7, 0x8FF6E2FB,
        0xF2122B64, 0x8888B812, 0x900DF01C, 0x4FAD5EA0, 0x688FC31C, 0xD1CFF191, 0xB3A8C1AD,
        0x2F2F2218, 0xBE0E1777, 0xEA752DFE, 0x8B021FA1, 0xE5A0CC0F, 0xB56F74E8, 0x18ACF3D6,
        0xCE89E299, 0xB4A84FE0, 0xFD13E0B7, 0x7CC43B81, 0xD2ADA8D9, 0x165FA266, 0x80957705,
        0x93CC7314, 0x211A1477, 0xE6AD2065, 0x77B5FA86, 0xC75442F5, 0xFB9D35CF, 0xEBCDAF0C,
        0x7B3E89A0, 0xD6411BD3, 0xAE1E7E49, 0x00250E2D, 0x2071B35E, 0x226800BB, 0x57B8E0AF,
        0x2464369B, 0xF009B91E, 0x5563911D, 0x59DFA6AA, 0x78C14389, 0xD95A537F, 0x207D5BA2,
        0x02E5B9C5, 0x83260376, 0x6295CFA9, 0x11C81968, 0x4E734A41, 0xB3472DCA, 0x7B14A94A,
        0x1B510052, 0x9A532915, 0xD60F573F, 0xBC9BC6E4, 0x2B60A476, 0x81E67400, 0x08BA6FB5,
        0x571BE91F, 0xF296EC6B, 0x2A0DD915, 0xB6636521, 0xE7B9F9B6, 0xFF34052E, 0xC5855664,
        0x53B02D5D, 0xA99F8FA1, 0x08BA4799, 0x6E85076A,
    ],
    [
        0x4B7A70E9, 0xB5B32944, 0xDB75092E, 0xC4192623, 0xAD6EA6B0, 0x49A7DF7D, 0x9CEE60B8,
        0x8FEDB266, 0xECAA8C71, 0x699A17FF, 0x5664526C, 0xC2B19EE1, 0x193602A5, 0x75094C29,
        0xA0591340, 0xE4183A3E, 0x3F54989A, 0x5B429D65, 0x6B8FE4D6, 0x99F73FD6, 0xA1D29C07,
        0xEFE830F5, 0x4D2D38E6, 0xF0255DC1, 0x4CDD2086, 0x8470EB26, 0x6382E9C6, 0x021ECC5E,
        0x09686B3F, 0x3EBAEFC9, 0x3C971814, 0x6B6A70A1, 0x687F3584, 0x52A0E286, 0xB79C5305,
        0xAA500737, 0x3E07841C, 0x7FDEAE5C, 0x8E7D44EC, 0x5716F2B8, 0xB03ADA37, 0xF0500C0D,
        0xF01C1F04, 0x0200B3FF, 0xAE0CF51A, 0x3CB574B2, 0x25837A58, 0xDC0921BD, 0xD19113F9,
        0x7CA92FF6, 0x94324773, 0x22F54701, 0x3AE5E581, 0x37C2DADC, 0xC8B57634, 0x9AF3DDA7,
        0xA9446146, 0x0FD0030E, 0xECC8C73E, 0xA4751E41, 0xE238CD99, 0x3BEA0E2F, 0x3280BBA1,
        0x183EB331, 0x4E548B38, 0x4F6DB908, 0x6F420D03, 0xF60A04BF, 0x2CB81290, 0x24977C79,
        0x5679B072, 0xBCAF89AF, 0xDE9A771F, 0xD9930810, 0xB38BAE12, 0xDCCF3F2E, 0x5512721F,
        0x2E6B7124, 0x501ADDE6, 0x9F84CD87, 0x7A584718, 0x7408DA17, 0xBC9F9ABC, 0xE94B7D8C,
        0xEC7AEC3A, 0xDB851DFA, 0x63094366, 0xC464C3D2, 0xEF1C1847, 0x3215D908, 0xDD433B37,
        0x24C2BA16, 0x12A14D43, 0x2A65C451, 0x50940002, 0x133AE4DD, 0x71DFF89E, 0x10314E55,
        0x81AC77D6, 0x5F11199B, 0x043556F1, 0xD7A3C76B, 0x3C11183B, 0x5924A509, 0xF28FE6ED,
        0x97F1FBFA, 0x9EBABF2C, 0x1E153C6E, 0x86E34570, 0xEAE96FB1, 0x860E5E0A, 0x5A3E2AB3,
        0x771FE71C, 0x4E3D06FA, 0x2965DCB9, 0x99E71D0F, 0x803E89D6, 0x5266C825, 0x2E4CC978,
        0x9C10B36A, 0xC6150EBA, 0x94E2EA78, 0xA5FC3C53, 0x1E0A2DF4, 0xF2F74EA7, 0x361D2B3D,
        0x1939260F, 0x19C27960, 0x5223A708, 0xF71312B6, 0xEBADFE6E, 0xEAC31F66, 0xE3BC4595,
        0xA67BC883, 0xB17F37D1, 0x018CFF28, 0xC332DDEF, 0xBE6C5AA5, 0x65582185, 0x68AB9802,
        0xEECEA50F, 0xDB2F953B, 0x2AEF7DAD, 0x5B6E2F84, 0x1521B628, 0x29076170, 0xECDD4775,
        0x619F1510, 0x13CCA830, 0xEB61BD96, 0x0334FE1E, 0xAA0363CF, 0xB5735C90, 0x4C70A239,
        0xD59E9E0B, 0xCBAADE14, 0xEECC86BC, 0x60622CA7, 0x9CAB5CAB, 0xB2F3846E, 0x648B1EAF,
        0x19BDF0CA, 0xA02369B9, 0x655ABB50, 0x40685A32, 0x3C2AB4B3, 0x319EE9D5, 0xC021B8F7,
        0x9B540B19, 0x875FA099, 0x95F7997E, 0x623D7DA8, 0xF837889A, 0x97E32D77, 0x11ED935F,
        0x16681281, 0x0E358829, 0xC7E61FD6, 0x96DEDFA1, 0x7858BA99, 0x57F584A5, 0x1B227263,
        0x9B83C3FF, 0x1AC24696, 0xCDB30AEB, 0x532E3054, 0x8FD948E4, 0x6DBC3128, 0x58EBF2EF,
        0x34C6FFEA, 0xFE28ED61, 0xEE7C3C73, 0x5D4A14D9, 0xE864B7E3, 0x42105D14, 0x203E13E0,
        0x45EEE2B6, 0xA3AAABEA, 0xDB6C4F15, 0xFACB4FD0, 0xC742F442, 0xEF6ABBB5, 0x654F3B1D,
        0x41CD2105, 0xD81E799E, 0x86854DC7, 0xE44B476A, 0x3D816250, 0xCF62A1F2, 0x5B8D2646,
        0xFC8883A0, 0xC1C7B6A3, 0x7F1524C3, 0x69CB7492, 0x47848A0B, 0x5692B285, 0x095BBF00,
        0xAD19489D, 0x1462B174, 0x23820E00, 0x58428D2A, 0x0C55F5EA, 0x1DADF43E, 0x233F7061,
        0x3372F092, 0x8D937E41, 0xD65FECF1, 0x6C223BDB, 0x7CDE3759, 0xCBEE7460, 0x4085F2A7,
        0xCE77326E, 0xA6078084, 0x19F8509E, 0xE8EFD855, 0x61D99735, 0xA969A7AA, 0xC50C06C2,
        0x5A04ABFC, 0x800BCADC, 0x9E447A2E, 0xC3453484, 0xFDD56705, 0x0E1E9EC9, 0xDB73DBD3,
        0x105588CD, 0x675FDA79, 0xE3674340, 0xC5C43465, 0x713E38D8, 0x3D28F89E, 0xF16DFF20,
        0x153E21E7, 0x8FB03D4A, 0xE6E39F2B, 0xDB83ADF7,
    ],
    [
        0xE93D5A68, 0x948140F7, 0xF64C261C, 0x94692934, 0x411520F7, 0x7602D4F7, 0xBCF46B2E,
        0xD4A20068, 0xD4082471, 0x3320F46A, 0x43B7D4B7, 0x500061AF, 0x1E39F62E, 0x97244546,
        0x14214F74, 0xBF8B8840, 0x4D95FC1D, 0x96B591AF, 0x70F4DDD3, 0x66A02F45, 0xBFBC09EC,
        0x03BD9785, 0x7FAC6DD0, 0x31CB8504, 0x96EB27B3, 0x55FD3941, 0xDA2547E6, 0xABCA0A9A,
        0x28507825, 0x530429F4, 0x0A2C86DA, 0xE9B66DFB, 0x68DC1462, 0xD7486900, 0x680EC0A4,
        0x27A18DEE, 0x4F3FFEA2, 0xE887AD8C, 0xB58CE006, 0x7AF4D6B6, 0xAACE1E7C, 0xD3375FEC,
        0xCE78A399, 0x406B2A42, 0x20FE9E35, 0xD9F385B9, 0xEE39D7AB, 0x3B124E8B, 0x1DC9FAF7,
        0x4B6D1856, 0x26A36631, 0xEAE397B2, 0x3A6EFA74, 0xDD5B4332, 0x6841E7F7, 0xCA7820FB,
        0xFB0AF54E, 0xD8FEB397, 0x454056AC, 0xBA489527, 0x55533A3A, 0x20838D87, 0xFE6BA9B7,
        0xD096954B, 0x55A867BC, 0xA1159A58, 0xCCA92963, 0x99E1DB33, 0xA62A4A56, 0x3F3125F9,
        0x5EF47E1C, 0x9029317C, 0xFDF8E802, 0x04272F70, 0x80BB155C, 0x05282CE3, 0x95C11548,
        0xE4C66D22, 0x48C1133F, 0xC70F86DC, 0x07F9C9EE, 0x41041F0F, 0x404779A4, 0x5D886E17,
        0x325F51EB, 0xD59BC0D1, 0xF2BCC18F, 0x41113564, 0x257B7834, 0x602A9C60, 0xDFF8E8A3,
        0x1F636C1B, 0x0E12B4C2, 0x02E1329E, 0xAF664FD1, 0xCAD18115, 0x6B2395E0, 0x333E92E1,
        0x3B240B62, 0xEEBEB922, 0x85B2A20E, 0xE6BA0D99, 0xDE720C8C, 0x2DA2F728, 0xD0127845,
        0x95B794FD, 0x647D0862, 0xE7CCF5F0, 0x5449A36F, 0x877D48FA, 0xC39DFD27, 0xF33E8D1E,
        0x0A476341, 0x992EFF74, 0x3A6F6EAB, 0xF4F8FD37, 0xA812DC60, 0xA1EBDDF8, 0x991BE14C,
        0xDB6E6B0D, 0xC67B5510, 0x6D672C37, 0x2765D43B, 0xDCD0E804, 0xF1290DC7, 0xCC00FFA3,
        0xB5390F92, 0x690FED0B, 0x667B9FFB, 0xCEDB7D9C, 0xA091CF0B, 0xD9155EA3, 0xBB132F88,
        0x515BAD24, 0x7B9479BF, 0x763BD6EB, 0x37392EB3, 0xCC115979, 0x8026E297, 0xF42E312D,
        0x6842ADA7, 0xC66A2B3B, 0x12754CCC, 0x782EF11C, 0x6A124237, 0xB79251E7, 0x06A1BBE6,
        0x4BFB6350, 0x1A6B1018, 0x11CAEDFA, 0x3D25BDD8, 0xE2E1C3C9, 0x44421659, 0x0A121386,
        0xD90CEC6E, 0xD5ABEA2A, 0x64AF674E, 0xDA86A85F, 0xBEBFE988, 0x64E4C3FE, 0x9DBC8057,
        0xF0F7C086, 0x60787BF8, 0x6003604D, 0xD1FD8346, 0xF6381FB0, 0x7745AE04, 0xD736FCCC,
        0x83426B33, 0xF01EAB71, 0xB0804187, 0x3C005E5F, 0x77A057BE, 0xBDE8AE24, 0x55464299,
        0xBF582E61, 0x4E58F48F, 0xF2DDFDA2, 0xF474EF38, 0x8789BDC2, 0x5366F9C3, 0xC8B38E74,
        0xB475F255, 0x46FCD9B9, 0x7AEB2661, 0x8B1DDF84, 0x846A0E79, 0x915F95E2, 0x466E598E,
        0x20B45770, 0x8CD55591, 0xC902DE4C, 0xB90BACE1, 0xBB8205D0, 0x11A86248, 0x7574A99E,
        0xB77F19B6, 0xE0A9DC09, 0x662D09A1, 0xC4324633, 0xE85A1F02, 0x09F0BE8C, 0x4A99A025,
        0x1D6EFE10, 0x1AB93D1D, 0x0BA5A4DF, 0xA186F20F, 0x2868F169, 0xDCB7DA83, 0x573906FE,
        0xA1E2CE9B, 0x4FCD7F52, 0x50115E01, 0xA70683FA, 0xA002B5C4, 0x0DE6D027, 0x9AF88C27,
        0x773F8641, 0xC3604C06, 0x61A806B5, 0xF0177A28, 0xC0F586E0, 0x006058AA, 0x30DC7D62,
        0x11E69ED7, 0x2338EA63, 0x53C2DD94, 0xC2C21634, 0xBBCBEE56, 0x90BCB6DE, 0xEBFC7DA1,
        0xCE591D76, 0x6F05E409, 0x4B7C0188, 0x39720A3D, 0x7C927C24, 0x86E3725F, 0x724D9DB9,
        0x1AC15BB4, 0xD39EB8FC, 0xED545578, 0x08FCA5B5, 0xD83D7CD3, 0x4DAD0FC4, 0x1E50EF5E,
        0xB161E6F8, 0xA28514D9, 0x6C51133C, 0x6FD5C7E7, 0x56E14EC4, 0x362ABFCE, 0xDDC6C837,
        0xD79A3234, 0x92638212, 0x670EFA8E, 0x406000E0,
    ],
    [
        0x3A39CE37, 0xD3FAF5CF, 0xABC27737, 0x5AC52D1B, 0x5CB0679E, 0x4FA33742, 0xD3822740,
        0x99BC9BBE, 0xD5118E9D, 0xBF0F7315, 0xD62D1C7E, 0xC700C47B, 0xB78C1B6B, 0x21A19045,
        0xB26EB1BE, 0x6A366EB4, 0x5748AB2F, 0xBC946E79, 0xC6A376D2, 0x6549C2C8, 0x530FF8EE,
        0x468DDE7D, 0xD5730A1D, 0x4CD04DC6, 0x2939BBDB, 0xA9BA4650, 0xAC9526E8, 0xBE5EE304,
        0xA1FAD5F0, 0x6A2D519A, 0x63EF8CE2, 0x9A86EE22, 0xC089C2B8, 0x43242EF6, 0xA51E03AA,
        0x9CF2D0A4, 0x83C061BA, 0x9BE96A4D, 0x8FE51550, 0xBA645BD6, 0x2826A2F9, 0xA73A3AE1,
        0x4BA99586, 0xEF5562E9, 0xC72FEFD3, 0xF752F7DA, 0x3F046F69, 0x77FA0A59, 0x80E4A915,
        0x87B08601, 0x9B09E6AD, 0x3B3EE593, 0xE990FD5A, 0x9E34D797, 0x2CF0B7D9, 0x022B8B51,
        0x96D5AC3A, 0x017DA67D, 0xD1CF3ED6, 0x7C7D2D28, 0x1F9F25CF, 0xADF2B89B, 0x5AD6B472,
        0x5A88F54C, 0xE029AC71, 0xE019A5E6, 0x47B0ACFD, 0xED93FA9B, 0xE8D3C48D, 0x283B57CC,
        0xF8D56629, 0x79132E28, 0x785F0191, 0xED756055, 0xF7960E44, 0xE3D35E8C, 0x15056DD4,
        0x88F46DBA, 0x03A16125, 0x0564F0BD, 0xC3EB9E15, 0x3C9057A2, 0x97271AEC, 0xA93A072A,
        0x1B3F6D9B, 0x1E6321F5, 0xF59C66FB, 0x26DCF319, 0x7533D928, 0xB155FDF5, 0x03563482,
        0x8ABA3CBB, 0x28517711, 0xC20AD9F8, 0xABCC5167, 0xCCAD925F, 0x4DE81751, 0x3830DC8E,
        0x379D5862, 0x9320F991, 0xEA7A90C2, 0xFB3E7BCE, 0x5121CE64, 0x774FBE32, 0xA8B6E37E,
        0xC3293D46, 0x48DE5369, 0x6413E680, 0xA2AE0810, 0xDD6DB224, 0x69852DFD, 0x09072166,
        0xB39A460A, 0x6445C0DD, 0x586CDECF, 0x1C20C8AE, 0x5BBEF7DD, 0x1B588D40, 0xCCD2017F,
        0x6BB4E3BB, 0xDDA26A7E, 0x3A59FF45, 0x3E350A44, 0xBCB4CDD5, 0x72EACEA8, 0xFA6484BB,
        0x8D6612AE, 0xBF3C6F47, 0xD29BE463, 0x542F5D9E, 0xAEC2771B, 0xF64E6370, 0x740E0D8D,
        0xE75B1357, 0xF8721671, 0xAF537D5D, 0x4040CB08, 0x4EB4E2CC, 0x34D2466A, 0x0115AF84,
        0xE1B00428, 0x95983A1D, 0x06B89FB4, 0xCE6EA048, 0x6F3F3B82, 0x3520AB82, 0x011A1D4B,
        0x277227F8, 0x611560B1, 0xE7933FDC, 0xBB3A792B, 0x344525BD, 0xA08839E1, 0x51CE794B,
        0x2F32C9B7, 0xA01FBAC9, 0xE01CC87E, 0xBCC7D1F6, 0xCF0111C3, 0xA1E8AAC7, 0x1A908749,
        0xD44FBD9A, 0xD0DADECB, 0xD50ADA38, 0x0339C32A, 0xC6913667, 0x8DF9317C, 0xE0B12B4F,
        0xF79E59B7, 0x43F5BB3A, 0xF2D519FF, 0x27D9459C, 0xBF97222C, 0x15E6FC2A, 0x0F91FC71,
        0x9B941525, 0xFAE59361, 0xCEB69CEB, 0xC2A86459, 0x12BAA8D1, 0xB6C1075E, 0xE3056A0C,
        0x10D25065, 0xCB03A442, 0xE0EC6E0E, 0x1698DB3B, 0x4C98A0BE, 0x3278E964, 0x9F1F9532,
        0xE0D392DF, 0xD3A0342B, 0x8971F21E, 0x1B0A7441, 0x4BA3348C, 0xC5BE7120, 0xC37632D8,
        0xDF359F8D, 0x9B992F2E, 0xE60B6F47, 0x0FE3F11D, 0xE54CDA54, 0x1EDAD891, 0xCE6279CF,
        0xCD3E7E6F, 0x1618B166, 0xFD2C1D05, 0x848FD2C5, 0xF6FB2299, 0xF523F357, 0xA6327623,
        0x93A83531, 0x56CCCD02, 0xACF08162, 0x5A75EBB5, 0x6E163697, 0x88D273CC, 0xDE966292,
        0x81B949D0, 0x4C50901B, 0x71C65614, 0xE6C6C7BD, 0x327A140A, 0x45E1D006, 0xC3F27B9A,
        0xC9AA53FD, 0x62A80F00, 0xBB25BFE2, 0x35BDD2F6, 0x71126905, 0xB2040222, 0xB6CBCF7C,
        0xCD769C2B, 0x53113EC0, 0x1640E3D3, 0x38ABBD60, 0x2547ADF0, 0xBA38209C, 0xF746CE76,
        0x77AFA1C5, 0x20756060, 0x85CBFE4E, 0x8AE88DD8, 0x7AAAF9B0, 0x4CF9AA7E, 0x1948C25C,
        0x02FB8A8C, 0x01C36AE4, 0xD6EBE1F9, 0x90D4F869, 0xA65CDEA0, 0x3F09252D, 0xC208E69F,
        0xB74E6132, 0xCE77E25B, 0x578FDFE3, 0x3AC372E6,
    ],
];

// ---------------------------------------------------------------------------
// Blowfish + EksBlowfish + bcrypt ($2a$/$2b$/$2y$)
// ---------------------------------------------------------------------------

struct Blowfish {
    p: [u32; 18],
    s: [[u32; 256]; 4],
}

impl Blowfish {
    fn new() -> Self {
        Blowfish {
            p: BLOWFISH_P,
            s: BLOWFISH_S,
        }
    }
    fn f(&self, x: u32) -> u32 {
        let a = self.s[0][(x >> 24) as usize];
        let b = self.s[1][((x >> 16) & 0xFF) as usize];
        let c = self.s[2][((x >> 8) & 0xFF) as usize];
        let d = self.s[3][(x & 0xFF) as usize];
        (a.wrapping_add(b) ^ c).wrapping_add(d)
    }
    fn encrypt(&self, l: &mut u32, r: &mut u32) {
        let (mut xl, mut xr) = (*l, *r);
        for i in 0..16 {
            xl ^= self.p[i];
            xr ^= self.f(xl);
            std::mem::swap(&mut xl, &mut xr);
        }
        std::mem::swap(&mut xl, &mut xr);
        xr ^= self.p[16];
        xl ^= self.p[17];
        *l = xl;
        *r = xr;
    }
    /// EksBlowfish ExpandKey(state, salt, key): P di-XOR key siklik,
    /// lalu enkripsi berantai dengan salt siklik mengisi P dan S.
    fn expand_key(&mut self, salt: &[u8], key: &[u8]) {
        let mut ki = 0usize;
        for p in self.p.iter_mut() {
            let mut w: u32 = 0;
            for _ in 0..4 {
                w = (w << 8) | key[ki % key.len()] as u32;
                ki += 1;
            }
            *p ^= w;
        }
        let (mut l, mut r) = (0u32, 0u32);
        let mut si = 0usize;
        let next_salt_word = |si: &mut usize| -> u32 {
            let mut w: u32 = 0;
            for _ in 0..4 {
                w = (w << 8) | salt[*si % salt.len()] as u32;
                *si += 1;
            }
            w
        };
        for i in (0..18).step_by(2) {
            l ^= next_salt_word(&mut si);
            r ^= next_salt_word(&mut si);
            self.encrypt(&mut l, &mut r);
            self.p[i] = l;
            self.p[i + 1] = r;
        }
        for b in 0..4 {
            for i in (0..256).step_by(2) {
                l ^= next_salt_word(&mut si);
                r ^= next_salt_word(&mut si);
                self.encrypt(&mut l, &mut r);
                self.s[b][i] = l;
                self.s[b][i + 1] = r;
            }
        }
    }
    /// ExpandKey(state, 0, key) versi tanpa salt (putaran EksBlowfish
    /// berikutnya): sama dengan salt nol semua.
    fn expand_key_zero_salt(&mut self, key: &[u8]) {
        self.expand_key(&[0u8; 16], key);
    }
}

const BCRYPT_B64: &[u8; 64] = b"./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

fn bcrypt_b64_encode(data: &[u8]) -> String {
    let mut s = String::new();
    let mut i = 0;
    while i < data.len() {
        let c1 = data[i] as u32;
        i += 1;
        s.push(BCRYPT_B64[(c1 >> 2) as usize] as char);
        let mut c1 = (c1 & 0x03) << 4;
        if i >= data.len() {
            s.push(BCRYPT_B64[c1 as usize] as char);
            break;
        }
        let c2 = data[i] as u32;
        i += 1;
        c1 |= (c2 >> 4) & 0x0F;
        s.push(BCRYPT_B64[c1 as usize] as char);
        let mut c1 = (c2 & 0x0F) << 2;
        if i >= data.len() {
            s.push(BCRYPT_B64[c1 as usize] as char);
            break;
        }
        let c2 = data[i] as u32;
        i += 1;
        c1 |= (c2 >> 6) & 0x03;
        s.push(BCRYPT_B64[c1 as usize] as char);
        s.push(BCRYPT_B64[(c2 & 0x3F) as usize] as char);
    }
    s
}

fn bcrypt_b64_decode(s: &str, out_len: usize) -> Option<Vec<u8>> {
    let val = |c: u8| BCRYPT_B64.iter().position(|&x| x == c).map(|p| p as u32);
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(out_len);
    let mut i = 0;
    while out.len() < out_len {
        if i + 1 >= b.len() {
            return None;
        }
        let c1 = val(b[i])?;
        let c2 = val(b[i + 1])?;
        i += 2;
        out.push(((c1 << 2) | ((c2 >> 4) & 0x03)) as u8);
        if out.len() >= out_len {
            break;
        }
        if i >= b.len() {
            return None;
        }
        let c3 = val(b[i])?;
        i += 1;
        out.push((((c2 & 0x0F) << 4) | ((c3 >> 2) & 0x0F)) as u8);
        if out.len() >= out_len {
            break;
        }
        if i >= b.len() {
            return None;
        }
        let c4 = val(b[i])?;
        i += 1;
        out.push((((c3 & 0x03) << 6) | c4) as u8);
    }
    Some(out)
}

/// Inti bcrypt: EksBlowfishSetup(cost, salt16, password+NUL),
/// lalu enkripsi "OrpheanBeholderScryDoubt" 64x, ambil 23 byte.
fn bcrypt_ciphertext(password: &[u8], salt: &[u8; 16], cost: u32) -> [u8; 23] {
    let mut key = password.to_vec();
    key.push(0);
    let mut bf = Blowfish::new();
    bf.expand_key(salt, &key);
    for _ in 0..(1u64 << cost) {
        bf.expand_key_zero_salt(&key);
        bf.expand_key_zero_salt(salt);
    }
    let magic: &[u8; 24] = b"OrpheanBeholderScryDoubt";
    let mut cdata = [0u32; 6];
    for i in 0..6 {
        cdata[i] = u32::from_be_bytes(magic[i * 4..i * 4 + 4].try_into().unwrap());
    }
    for _ in 0..64 {
        for i in (0..6).step_by(2) {
            let (mut l, mut r) = (cdata[i], cdata[i + 1]);
            bf.encrypt(&mut l, &mut r);
            cdata[i] = l;
            cdata[i + 1] = r;
        }
    }
    let mut out = [0u8; 24];
    for i in 0..6 {
        out[i * 4..i * 4 + 4].copy_from_slice(&cdata[i].to_be_bytes());
    }
    out[..23].try_into().unwrap()
}

/// Hash bcrypt baru `$2y$<cost>$<salt22><hash31>` (60 char).
/// `cost` harus 1..=31; pemanggil native menegakkan rentang `.inc`.
pub fn bcrypt_hash_with_salt(password: &str, cost: u32, salt: &[u8; 16]) -> String {
    let ct = bcrypt_ciphertext(password.as_bytes(), salt, cost);
    format!(
        "$2y${:02}${}{}",
        cost,
        bcrypt_b64_encode(salt),
        bcrypt_b64_encode(&ct)
    )
}

pub fn bcrypt_hash_new(password: &str, cost: u32) -> String {
    let salt: [u8; 16] = random_bytes(16).try_into().unwrap();
    bcrypt_hash_with_salt(password, cost, &salt)
}

pub struct BcryptParsed {
    pub minor: Option<char>, // 'a' | 'b' | 'x' | 'y' | None untuk $2$
    pub cost: u32,
    pub salt: [u8; 16],
    pub ciphertext: [u8; 23],
}

pub fn bcrypt_parse(hash: &str) -> Option<BcryptParsed> {
    let b = hash.as_bytes();
    if b.len() != 60 || !hash.starts_with("$2") {
        return None;
    }
    let (minor, rest) = if b[2] == b'$' {
        (None, &hash[3..])
    } else if matches!(b[2], b'a' | b'b' | b'x' | b'y') && b[3] == b'$' {
        (Some(b[2] as char), &hash[4..])
    } else {
        return None;
    };
    // rest = "CC$<22 salt><31 hash>" = 56 char untuk minor, 57 tanpa.
    let (cost_str, body) = rest.split_once('$')?;
    if cost_str.len() != 2 || body.len() != 53 {
        return None;
    }
    let cost: u32 = cost_str.parse().ok()?;
    if !(1..=31).contains(&cost) {
        return None;
    }
    let salt: [u8; 16] = bcrypt_b64_decode(&body[..22], 16)?.try_into().ok()?;
    let ciphertext: [u8; 23] = bcrypt_b64_decode(&body[22..], 23)?.try_into().ok()?;
    Some(BcryptParsed {
        minor,
        cost,
        salt,
        ciphertext,
    })
}

/// Verifikasi password terhadap hash bcrypt apa pun
/// ($2a/$2b/$2y/$2x/$2$ diperlakukan algoritma modern yang sama;
/// bug sign-extension $2a$ lama untuk byte >= 0x80 tidak ditiru).
/// Banding ciphertext constant-time, jadi varian char terakhir
/// non-kanonik tetap diterima.
pub fn bcrypt_verify_password(password: &str, hash: &str) -> bool {
    match bcrypt_parse(hash) {
        Some(p) => {
            let ct = bcrypt_ciphertext(password.as_bytes(), &p.salt, p.cost);
            ct_eq(&ct, &p.ciphertext)
        }
        None => false,
    }
}

pub fn bcrypt_find_cost(hash: &str) -> i32 {
    bcrypt_parse(hash).map_or(-1, |p| p.cost as i32)
}

pub fn bcrypt_needs_rehash(hash: &str, target_cost: u32) -> bool {
    match bcrypt_parse(hash) {
        Some(p) => p.minor != Some('y') || p.cost < target_cost,
        None => true,
    }
}

// ---------------------------------------------------------------------------
// scrypt (RFC 7914): Salsa20/8 + BlockMix + ROMix + PBKDF2-HMAC-SHA256
// ---------------------------------------------------------------------------

fn salsa208(b: &mut [u8; 64]) {
    let mut x = [0u32; 16];
    for i in 0..16 {
        x[i] = u32::from_le_bytes(b[i * 4..i * 4 + 4].try_into().unwrap());
    }
    let orig = x;
    macro_rules! qr {
        ($a:expr, $b:expr, $c:expr, $d:expr) => {
            x[$b] ^= (x[$a].wrapping_add(x[$d])).rotate_left(7);
            x[$c] ^= (x[$b].wrapping_add(x[$a])).rotate_left(9);
            x[$d] ^= (x[$c].wrapping_add(x[$b])).rotate_left(13);
            x[$a] ^= (x[$d].wrapping_add(x[$c])).rotate_left(18);
        };
    }
    for _ in 0..4 {
        qr!(0, 4, 8, 12);
        qr!(5, 9, 13, 1);
        qr!(10, 14, 2, 6);
        qr!(15, 3, 7, 11);
        qr!(0, 1, 2, 3);
        qr!(5, 6, 7, 4);
        qr!(10, 11, 8, 9);
        qr!(15, 12, 13, 14);
    }
    for i in 0..16 {
        let v = x[i].wrapping_add(orig[i]);
        b[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
}

fn block_mix(b: &[u8], r: usize) -> Vec<u8> {
    let mut x: [u8; 64] = b[(2 * r - 1) * 64..2 * r * 64].try_into().unwrap();
    let mut y = vec![0u8; 2 * r * 64];
    for i in 0..2 * r {
        for j in 0..64 {
            x[j] ^= b[i * 64 + j];
        }
        salsa208(&mut x);
        y[i * 64..(i + 1) * 64].copy_from_slice(&x);
    }
    let mut out = vec![0u8; 2 * r * 64];
    for i in 0..r {
        out[i * 64..(i + 1) * 64].copy_from_slice(&y[2 * i * 64..(2 * i + 1) * 64]);
        out[(r + i) * 64..(r + i + 1) * 64].copy_from_slice(&y[(2 * i + 1) * 64..(2 * i + 2) * 64]);
    }
    out
}

fn integerify(b: &[u8], r: usize) -> u64 {
    let start = (2 * r - 1) * 64;
    u64::from_le_bytes(b[start..start + 8].try_into().unwrap())
}

fn romix(b: &[u8], v: &mut [u8], n: usize, r: usize) -> Vec<u8> {
    let block = 128 * r;
    let mut x = b.to_vec();
    for i in 0..n {
        v[i * block..(i + 1) * block].copy_from_slice(&x);
        x = block_mix(&x, r);
    }
    for _ in 0..n {
        let j = (integerify(&x, r) & (n as u64 - 1)) as usize;
        for k in 0..block {
            x[k] ^= v[j * block + k];
        }
        x = block_mix(&x, r);
    }
    x
}

/// scrypt mentah. `n` harus pangkat dua > 1. Batas keamanan:
/// memori ROMix <= 512 MiB, r/p <= 32.
pub fn scrypt(
    password: &[u8],
    salt: &[u8],
    n: u64,
    r: u32,
    p: u32,
    dk_len: usize,
) -> Option<Vec<u8>> {
    if n < 2 || !n.is_power_of_two() || r == 0 || r > 32 || p == 0 || p > 32 || dk_len == 0 {
        return None;
    }
    let mem = 128u128 * r as u128 * (n as u128 + p as u128);
    if mem > 512 * 1024 * 1024 {
        return None;
    }
    let (n, r, p) = (n as usize, r as usize, p as usize);
    let mut b = pbkdf2_hmac_sha256(password, salt, 1, p * 128 * r);
    let mut v = vec![0u8; n * 128 * r];
    for i in 0..p {
        let mixed = romix(&b[i * 128 * r..(i + 1) * 128 * r], &mut v, n, r);
        b[i * 128 * r..(i + 1) * 128 * r].copy_from_slice(&mixed);
    }
    Some(pbkdf2_hmac_sha256(password, &b, 1, dk_len))
}

/// `scrypt_hash` samp-crypto: `n` di `.inc` adalah log2(N)
/// (default 15 -> N=32768; N=15 literal mustahil untuk scrypt).
/// Format PHC, salt acak 16 byte, tag 32 byte.
pub fn scrypt_hash_phc(password: &str, ln: i32, r: i32, p: i32) -> Option<String> {
    if !(1..=20).contains(&ln) || r < 1 || p < 1 {
        return None;
    }
    let salt = random_bytes(16);
    let tag = scrypt(
        password.as_bytes(),
        &salt,
        1u64 << ln,
        r as u32,
        p as u32,
        32,
    )?;
    Some(format!(
        "$scrypt$ln={},r={},p={}${}${}",
        ln,
        r,
        p,
        b64_encode(&salt),
        b64_encode(&tag)
    ))
}

pub fn scrypt_verify_phc(password: &str, hashed: &str) -> bool {
    let parts: Vec<&str> = hashed.split('$').collect();
    if parts.len() != 5 || parts[1] != "scrypt" {
        return false;
    }
    let mut ln = None;
    let mut r = None;
    let mut p = None;
    for kv in parts[2].split(',') {
        let (k, v) = match kv.split_once('=') {
            Some(x) => x,
            None => return false,
        };
        let v: i64 = match v.parse() {
            Ok(v) => v,
            Err(_) => return false,
        };
        match k {
            "ln" => ln = Some(v),
            "r" => r = Some(v),
            "p" => p = Some(v),
            _ => return false,
        }
    }
    let (Some(ln), Some(r), Some(p)) = (ln, r, p) else {
        return false;
    };
    if !(1..=20).contains(&ln) || !(1..=32).contains(&r) || !(1..=32).contains(&p) {
        return false;
    }
    let (Some(salt), Some(tag)) = (b64_decode(parts[3]), b64_decode(parts[4])) else {
        return false;
    };
    if tag.is_empty() || tag.len() > 128 {
        return false;
    }
    match scrypt(
        password.as_bytes(),
        &salt,
        1u64 << ln,
        r as u32,
        p as u32,
        tag.len(),
    ) {
        Some(computed) => ct_eq(&computed, &tag),
        None => false,
    }
}

// ---------------------------------------------------------------------------
// Argon2id (RFC 9106) di atas BLAKE2b. Parameter secret/AD hanya
// untuk vektor uji RFC; native samp-crypto tidak memakainya.
// ---------------------------------------------------------------------------

fn blake2b_long(out_len: usize, input: &[u8]) -> Vec<u8> {
    let mut le = Vec::with_capacity(4 + input.len());
    le.extend_from_slice(&(out_len as u32).to_le_bytes());
    le.extend_from_slice(input);
    if out_len <= 64 {
        return blake2b(out_len, &le);
    }
    let r = (out_len + 31) / 32 - 2;
    let mut out = Vec::with_capacity(out_len);
    let mut v = blake2b(64, &le);
    out.extend_from_slice(&v[..32]);
    for _ in 1..r {
        v = blake2b(64, &v);
        out.extend_from_slice(&v[..32]);
    }
    let last_len = out_len - 32 * r;
    out.extend_from_slice(&blake2b(last_len, &v));
    out
}

type ArgonBlock = [u64; 128];

fn argon_g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize) {
    fn f(x: u64, y: u64) -> u64 {
        x.wrapping_add(y)
            .wrapping_add(2u64.wrapping_mul((x as u32 as u64).wrapping_mul(y as u32 as u64)))
    }
    v[a] = f(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = f(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = f(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = f(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

fn argon_round(v: &mut [u64; 16]) {
    argon_g(v, 0, 4, 8, 12);
    argon_g(v, 1, 5, 9, 13);
    argon_g(v, 2, 6, 10, 14);
    argon_g(v, 3, 7, 11, 15);
    argon_g(v, 0, 5, 10, 15);
    argon_g(v, 1, 6, 11, 12);
    argon_g(v, 2, 7, 8, 13);
    argon_g(v, 3, 4, 9, 14);
}

/// Kompresi G(X, Y) Argon2; `old` di-XOR-kan untuk pass > 0 (v1.3).
fn argon_fill_block(prev: &ArgonBlock, refr: &ArgonBlock, old: Option<&ArgonBlock>) -> ArgonBlock {
    let mut r = [0u64; 128];
    for i in 0..128 {
        r[i] = prev[i] ^ refr[i];
    }
    let mut z = r;
    for row in 0..8 {
        let mut v: [u64; 16] = z[row * 16..row * 16 + 16].try_into().unwrap();
        argon_round(&mut v);
        z[row * 16..row * 16 + 16].copy_from_slice(&v);
    }
    for col in 0..8 {
        let mut v = [0u64; 16];
        for i in 0..8 {
            v[2 * i] = z[i * 16 + 2 * col];
            v[2 * i + 1] = z[i * 16 + 2 * col + 1];
        }
        argon_round(&mut v);
        for i in 0..8 {
            z[i * 16 + 2 * col] = v[2 * i];
            z[i * 16 + 2 * col + 1] = v[2 * i + 1];
        }
    }
    let mut out = [0u64; 128];
    for i in 0..128 {
        out[i] = z[i] ^ r[i];
        if let Some(old) = old {
            out[i] ^= old[i];
        }
    }
    out
}

pub struct Argon2Params<'a> {
    pub password: &'a [u8],
    pub salt: &'a [u8],
    pub secret: &'a [u8],
    pub ad: &'a [u8],
    pub time_cost: u32,
    pub mem_kib: u32,
    pub lanes: u32,
    pub tag_len: usize,
}

/// Argon2id v1.3 mentah. `None` bila parameter di luar batas
/// keamanan (memori > 1 GiB, lanes 0/>64, time 0/>100, tag <4).
pub fn argon2id(params: &Argon2Params) -> Option<Vec<u8>> {
    let (t, m, p) = (params.time_cost, params.mem_kib, params.lanes);
    if t == 0 || t > 100 || p == 0 || p > 64 || params.tag_len < 4 || params.tag_len > 1024 {
        return None;
    }
    if m > 1024 * 1024 {
        return None;
    }
    // H_0
    let mut h0_input = Vec::new();
    let push32 = |v: u32, buf: &mut Vec<u8>| buf.extend_from_slice(&v.to_le_bytes());
    push32(p, &mut h0_input);
    push32(params.tag_len as u32, &mut h0_input);
    push32(m, &mut h0_input);
    push32(t, &mut h0_input);
    push32(0x13, &mut h0_input); // version
    push32(2, &mut h0_input); // type Argon2id
    for field in [params.password, params.salt, params.secret, params.ad] {
        push32(field.len() as u32, &mut h0_input);
        h0_input.extend_from_slice(field);
    }
    let h0 = blake2b(64, &h0_input);

    let lanes = p as usize;
    let mut memory_blocks = m as usize;
    if memory_blocks < 2 * 4 * lanes {
        memory_blocks = 2 * 4 * lanes;
    }
    let segment_length = memory_blocks / (lanes * 4);
    memory_blocks = segment_length * lanes * 4;
    let lane_length = segment_length * 4;
    let mut memory: Vec<ArgonBlock> = vec![[0u64; 128]; memory_blocks];

    for lane in 0..lanes {
        for j in 0..2usize {
            let mut input = h0.clone();
            input.extend_from_slice(&(j as u32).to_le_bytes());
            input.extend_from_slice(&(lane as u32).to_le_bytes());
            let bytes = blake2b_long(1024, &input);
            let mut block = [0u64; 128];
            for i in 0..128 {
                block[i] = u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap());
            }
            memory[lane * lane_length + j] = block;
        }
    }

    for pass in 0..t as usize {
        for slice in 0..4usize {
            for lane in 0..lanes {
                let data_independent = pass == 0 && slice < 2;
                let starting_index = if pass == 0 && slice == 0 { 2 } else { 0 };
                let mut input_block = [0u64; 128];
                input_block[0] = pass as u64;
                input_block[1] = lane as u64;
                input_block[2] = slice as u64;
                input_block[3] = memory_blocks as u64;
                input_block[4] = t as u64;
                input_block[5] = 2;
                let zero = [0u64; 128];
                let mut address_block = [0u64; 128];
                if data_independent && starting_index != 0 {
                    input_block[6] += 1;
                    let tmp = argon_fill_block(&zero, &input_block, None);
                    address_block = argon_fill_block(&zero, &tmp, None);
                }
                for i in starting_index..segment_length {
                    let curr_index = slice * segment_length + i;
                    let prev_index = if curr_index % lane_length == 0 {
                        lane_length - 1
                    } else {
                        curr_index - 1
                    };
                    let pseudo_rand = if data_independent {
                        if i % 128 == 0 {
                            input_block[6] += 1;
                            let tmp = argon_fill_block(&zero, &input_block, None);
                            address_block = argon_fill_block(&zero, &tmp, None);
                        }
                        address_block[i % 128]
                    } else {
                        memory[lane * lane_length + prev_index][0]
                    };
                    let ref_lane = if pass == 0 && slice == 0 {
                        lane
                    } else {
                        ((pseudo_rand >> 32) as usize) % lanes
                    };
                    // index_alpha (RFC 9106 §3.2.1)
                    let same_lane = ref_lane == lane;
                    let reference_area_size: i64 = if pass == 0 {
                        if slice == 0 {
                            i as i64 - 1
                        } else if same_lane {
                            (slice * segment_length + i) as i64 - 1
                        } else {
                            (slice * segment_length) as i64 + if i == 0 { -1 } else { 0 }
                        }
                    } else if same_lane {
                        (lane_length - segment_length + i) as i64 - 1
                    } else {
                        (lane_length - segment_length) as i64 + if i == 0 { -1 } else { 0 }
                    };
                    let rel = (pseudo_rand & 0xFFFF_FFFF) as u64;
                    let rel = (rel * rel) >> 32;
                    let rel =
                        reference_area_size - 1 - ((reference_area_size as u64 * rel) >> 32) as i64;
                    let start_position = if pass != 0 {
                        if slice == 3 {
                            0
                        } else {
                            (slice + 1) * segment_length
                        }
                    } else {
                        0
                    };
                    let ref_index =
                        (start_position as i64 + rel).rem_euclid(lane_length as i64) as usize;
                    let prev = memory[lane * lane_length + prev_index];
                    let refr = memory[ref_lane * lane_length + ref_index];
                    let old = if pass == 0 {
                        None
                    } else {
                        Some(memory[lane * lane_length + curr_index])
                    };
                    memory[lane * lane_length + curr_index] =
                        argon_fill_block(&prev, &refr, old.as_ref());
                }
            }
        }
    }

    let mut final_block = memory[lane_length - 1];
    for lane in 1..lanes {
        let b = memory[lane * lane_length + lane_length - 1];
        for i in 0..128 {
            final_block[i] ^= b[i];
        }
    }
    let mut final_bytes = Vec::with_capacity(1024);
    for v in final_block {
        final_bytes.extend_from_slice(&v.to_le_bytes());
    }
    Some(blake2b_long(params.tag_len, &final_bytes))
}

/// Interpretasi `hashlength` samp-crypto (default 100 = ukuran
/// dest `ARGON2_HASH_LEN`, bukan panjang tag): >= 100 -> tag
/// 32 byte agar string PHC muat di dest 100; selain itu tag
/// sepanjang hashlength (dibatasi 4..=64).
fn argon_tag_len(hashlength: i32) -> Option<usize> {
    if hashlength >= 100 {
        Some(32)
    } else if (4..=64).contains(&hashlength) {
        Some(hashlength as usize)
    } else {
        None
    }
}

/// Hasil `argon2_hash`: Ok(string PHC) atau kode error `.inc`
/// (-1 parameter kurang, -2 fatal).
pub fn argon2_hash_phc(
    password: &str,
    salt: &str,
    memcost: i32,
    timecost: i32,
    lanes: i32,
    hashlength: i32,
) -> Result<String, i32> {
    if password.is_empty() || salt.len() < 8 || lanes < 1 {
        return Err(-1);
    }
    if memcost < 1 || timecost < 1 {
        return Err(-2);
    }
    let tag_len = argon_tag_len(hashlength).ok_or(-2)?;
    let tag = argon2id(&Argon2Params {
        password: password.as_bytes(),
        salt: salt.as_bytes(),
        secret: &[],
        ad: &[],
        time_cost: timecost as u32,
        mem_kib: memcost as u32,
        lanes: lanes as u32,
        tag_len,
    })
    .ok_or(-2)?;
    Ok(format!(
        "$argon2id$v=19$m={},t={},p={}${}${}",
        memcost,
        timecost,
        lanes,
        b64_encode(salt.as_bytes()),
        b64_encode(&tag)
    ))
}

/// Hasil `argon2_verify`: 1 cocok, 0 tidak, -1 parameter kurang,
/// -2 fatal. String PHC: parameter+salt dari string (salt harus
/// sama dengan argumen salt). Selain PHC: tag hex mentah dihitung
/// ulang dengan parameter argumen.
pub fn argon2_verify_phc(
    password: &str,
    salt: &str,
    hashed: &str,
    memcost: i32,
    timecost: i32,
    lanes: i32,
    hashlength: i32,
) -> i32 {
    if password.is_empty() || salt.len() < 8 || lanes < 1 {
        return -1;
    }
    if hashed.starts_with("$argon2id$") {
        let parts: Vec<&str> = hashed.split('$').collect();
        if parts.len() != 6 || parts[2] != "v=19" {
            return 0;
        }
        let (mut m, mut t, mut p) = (None, None, None);
        for kv in parts[3].split(',') {
            let Some((k, v)) = kv.split_once('=') else {
                return 0;
            };
            let Ok(v) = v.parse::<i64>() else { return 0 };
            match k {
                "m" => m = Some(v),
                "t" => t = Some(v),
                "p" => p = Some(v),
                _ => return 0,
            }
        }
        let (Some(m), Some(t), Some(p)) = (m, t, p) else {
            return 0;
        };
        let (Some(salt_bytes), Some(tag)) = (b64_decode(parts[4]), b64_decode(parts[5])) else {
            return 0;
        };
        if salt_bytes != salt.as_bytes() {
            return 0;
        }
        if !(1..=1024 * 1024).contains(&m) || !(1..=100).contains(&t) || !(1..=64).contains(&p) {
            return -2;
        }
        return match argon2id(&Argon2Params {
            password: password.as_bytes(),
            salt: &salt_bytes,
            secret: &[],
            ad: &[],
            time_cost: t as u32,
            mem_kib: m as u32,
            lanes: p as u32,
            tag_len: tag.len(),
        }) {
            Some(computed) => ct_eq(&computed, &tag) as i32,
            None => -2,
        };
    }
    // Tag hex mentah.
    if memcost < 1 || timecost < 1 {
        return -2;
    }
    let Some(tag) = hex_decode(hashed) else {
        return 0;
    };
    if tag.len() < 4 {
        return 0;
    }
    let _ = hashlength;
    match argon2id(&Argon2Params {
        password: password.as_bytes(),
        salt: salt.as_bytes(),
        secret: &[],
        ad: &[],
        time_cost: timecost as u32,
        mem_kib: memcost as u32,
        lanes: lanes as u32,
        tag_len: tag.len(),
    }) {
        Some(computed) => ct_eq(&computed, &tag) as i32,
        None => -2,
    }
}

// ---------------------------------------------------------------------------
// TOTP (RFC 6238 di atas HOTP RFC 4226, HMAC-SHA1, 6 digit)
// ---------------------------------------------------------------------------

pub fn hotp(secret: &[u8], counter: u64, digits: u32) -> u32 {
    let mac = hmac_sha1(secret, &counter.to_be_bytes());
    let offset = (mac[19] & 0x0F) as usize;
    let code = ((mac[offset] as u32 & 0x7F) << 24)
        | ((mac[offset + 1] as u32) << 16)
        | ((mac[offset + 2] as u32) << 8)
        | mac[offset + 3] as u32;
    code % 10u32.pow(digits)
}

/// Secret base32; bila decode gagal/kosong, byte mentah secret
/// dipakai apa adanya (kompatibilitas secret plain-text lama).
pub fn totp_code(secret: &str, time: i64, step: i32) -> i32 {
    if step <= 0 || time < 0 {
        return 0;
    }
    let key = match base32_decode(secret) {
        Some(k) if !k.is_empty() => k,
        _ => secret.as_bytes().to_vec(),
    };
    if key.is_empty() {
        return 0;
    }
    hotp(&key, (time / step as i64) as u64, 6) as i32
}

// ---------------------------------------------------------------------------
// State bersama + job async bcrypt (SyS/lassir)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Inner {
    last_hash: Option<String>,
    hashes: HashMap<i32, String>,
    next_id: i32,
    debug: bool,
}

pub struct Shared {
    inner: Mutex<Inner>,
    /// (job berjalan, limit) untuk `bcrypt_set_thread_limit`.
    threads: Mutex<(usize, usize)>,
    threads_cv: Condvar,
}

impl Default for Shared {
    fn default() -> Self {
        Shared {
            inner: Mutex::new(Inner {
                next_id: 1,
                ..Inner::default()
            }),
            threads: Mutex::new((0, 4)),
            threads_cv: Condvar::new(),
        }
    }
}

impl Shared {
    fn acquire_thread(&self) {
        let mut t = self.threads.lock().unwrap();
        while t.0 >= t.1 {
            t = self.threads_cv.wait(t).unwrap();
        }
        t.0 += 1;
    }
    fn release_thread(&self) {
        let mut t = self.threads.lock().unwrap();
        t.0 = t.0.saturating_sub(1);
        self.threads_cv.notify_one();
    }
    pub fn set_thread_limit(&self, value: i32) -> bool {
        if value < 1 {
            return false;
        }
        let mut t = self.threads.lock().unwrap();
        t.1 = value as usize;
        self.threads_cv.notify_all();
        true
    }
    fn debug(&self) -> bool {
        self.inner.lock().unwrap().debug
    }
    /// Simpan hasil hash, kembalikan hashid untuk callback.
    fn store_hash(&self, hash: String) -> i32 {
        let mut inner = self.inner.lock().unwrap();
        let id = inner.next_id;
        inner.next_id += 1;
        inner.last_hash = Some(hash.clone());
        inner.hashes.insert(id, hash);
        id
    }
    pub fn last_hash(&self) -> Option<String> {
        self.inner.lock().unwrap().last_hash.clone()
    }
}

/// Argumen mentah variadic untuk format `args[]` callback.
#[derive(Debug, Clone, Default)]
pub struct RawArg {
    pub cell: i32,
    pub string: String,
    pub array: Vec<i32>,
}

/// Format args callback bcrypt: `d/i/b` cell, `f` float, `s`
/// string, `a` array (argumen berikut = ukuran).
pub fn callback_values(format: &str, raw: &[RawArg]) -> Vec<Value> {
    let mut values = Vec::new();
    let mut idx = 0usize;
    for c in format.chars() {
        if c == ' ' || c == ',' {
            continue;
        }
        let arg = raw.get(idx).cloned().unwrap_or_default();
        idx += 1;
        match c {
            'f' => values.push(Value::Float(f32::from_bits(arg.cell as u32))),
            's' => values.push(Value::Str(arg.string)),
            'a' => {
                let size = raw.get(idx).map(|a| a.cell).unwrap_or(0);
                idx += 1;
                let mut arr = arg.array;
                if size >= 0 {
                    arr.truncate(size as usize);
                }
                values.push(Value::Array(arr));
            }
            _ => values.push(Value::Cell(arg.cell)),
        }
    }
    values
}

fn values_sig(values: &[Value]) -> String {
    values
        .iter()
        .map(|v| match v {
            Value::Cell(_) => 'i',
            Value::Float(_) => 'f',
            Value::Str(_) => 's',
            Value::Array(_) => 'a',
        })
        .collect()
}

fn variadic_raw(call: &NativeCall, first: usize, format: &str) -> Vec<RawArg> {
    let count = call.arg_count().saturating_sub(first);
    (0..count)
        .map(|n| {
            let idx = first + n;
            RawArg {
                cell: call.cell(idx),
                string: if format.contains('s') {
                    call.string(idx)
                } else {
                    String::new()
                },
                array: if format.contains('a') {
                    call.array(idx)
                } else {
                    Vec::new()
                },
            }
        })
        .collect()
}

/// `bcrypt_hash` async: antre job, callback `(playerid, hashid,
/// ...extra)` di main thread. Return 1 antre / 0 argumen invalid.
fn async_hash(call: &mut NativeCall, shared: &Arc<Shared>) -> i32 {
    let playerid = call.cell(0);
    let callback = call.string(1);
    let input = call.string(2);
    let cost = call.cell(3);
    let format = call.string(4);
    if callback.is_empty() || !(4..=31).contains(&cost) {
        return 0;
    }
    let extras = callback_values(&format, &variadic_raw(call, 5, &format));
    let host = call.host();
    let shared = Arc::clone(shared);
    host.spawn_async(move || {
        shared.acquire_thread();
        let hash = bcrypt_hash_new(&input, cost as u32);
        let hashid = shared.store_hash(hash);
        if shared.debug() {
            host.log_info(&format!(
                "[bcrypt] hash selesai playerid={playerid} hashid={hashid} cost={cost}"
            ));
        }
        shared.release_thread();
        let sig = format!("ii{}", values_sig(&extras));
        host.post_main_thread(move || {
            let mut args = vec![Value::Cell(playerid), Value::Cell(hashid)];
            args.extend(extras);
            let _ = host.call_forward(ForwardTarget::All, &callback, &sig, &args);
        });
    });
    1
}

/// `bcrypt_verify`/`bcrypt_check` async: callback `(playerid,
/// bool:success, ...extra)`.
fn async_verify(call: &mut NativeCall, shared: &Arc<Shared>) -> i32 {
    let playerid = call.cell(0);
    let callback = call.string(1);
    let input = call.string(2);
    let hash = call.string(3);
    let format = call.string(4);
    if callback.is_empty() {
        return 0;
    }
    let extras = callback_values(&format, &variadic_raw(call, 5, &format));
    let host = call.host();
    let shared = Arc::clone(shared);
    host.spawn_async(move || {
        shared.acquire_thread();
        let success = bcrypt_verify_password(&input, &hash);
        if shared.debug() {
            host.log_info(&format!(
                "[bcrypt] verify selesai playerid={playerid} success={success}"
            ));
        }
        shared.release_thread();
        let sig = format!("ii{}", values_sig(&extras));
        host.post_main_thread(move || {
            let mut args = vec![Value::Cell(playerid), Value::Cell(success as i32)];
            args.extend(extras);
            let _ = host.call_forward(ForwardTarget::All, &callback, &sig, &args);
        });
    });
    1
}

// ---------------------------------------------------------------------------
// Registrasi native
// ---------------------------------------------------------------------------

/// Daftar nama native yang didaftarkan (19 nama; bentuk
/// `bcrypt_hash`/`bcrypt_verify` tergantung mode sinkron).
pub fn native_names() -> Vec<&'static str> {
    vec![
        "bcrypt_hash",
        "bcrypt_verify",
        "bcrypt_check",
        "bcrypt_get_hash",
        "bcrypt_set_thread_limit",
        "bcrypt_is_equal",
        "bcrypt_needs_rehash",
        "bcrypt_find_cost",
        "bcrypt_debug",
        "scrypt_hash",
        "scrypt_verify",
        "argon2_hash",
        "argon2_verify",
        "random_int",
        "Totp",
        "TotpEx",
        "SHA512",
        "SHA1",
        "SHA256",
    ]
}

#[derive(Default)]
pub struct CryptoPlugin {
    shared: Arc<Shared>,
}

impl Plugin for CryptoPlugin {
    fn name(&self) -> &'static str {
        "plugin-crypto"
    }
    fn version(&self) -> &'static str {
        "0.1.0"
    }
    fn capabilities(&self) -> u64 {
        samp_plugin_sdk::abi::CAP_ASYNC | samp_plugin_sdk::abi::CAP_FORWARD
    }

    fn on_load(&mut self, host: &Host) -> Result<(), String> {
        let sync_mode = matches!(
            host.config_get("crypto_bcrypt_sync").as_deref(),
            Some("1") | Some("true")
        );
        let shared = Arc::clone(&self.shared);
        let mut registered = 0usize;
        let mut register =
            |name: &str, sig: &str, f: Box<dyn Fn(&mut NativeCall) -> i32 + Send + Sync>| {
                match host.register_native(name, sig, move |call| f(call)) {
                Ok(()) => registered += 1,
                Err(e) => host.log_error(&format!(
                    "[crypto] native {name} gagal daftar ({e}); nama mungkin sudah dipakai plugin lain, lanjut"
                )),
            }
            };

        if sync_mode {
            // samp-crypto: bcrypt_hash(password[], dest[], size, cost)
            register(
                "bcrypt_hash",
                "sSi",
                Box::new(|call| {
                    let password = call.string(0);
                    let cost = call.cell(2);
                    if !(1..=30).contains(&cost) {
                        return -1;
                    }
                    if password.is_empty() {
                        return 0;
                    }
                    let hash = bcrypt_hash_new(&password, cost as u32);
                    call.write_string(1, &hash);
                    1
                }),
            );
            // samp-crypto: bcrypt_verify(password[], hash[])
            register(
                "bcrypt_verify",
                "ss",
                Box::new(|call| bcrypt_verify_password(&call.string(0), &call.string(1)) as i32),
            );
        } else {
            // SyS: bcrypt_hash(playerid, callback[], input[], cost, args[]="", ...)
            let sh = Arc::clone(&shared);
            register(
                "bcrypt_hash",
                "issisv",
                Box::new(move |call| async_hash(call, &sh)),
            );
            // SyS: bcrypt_verify(playerid, callback[], input[], hash[], args[]="", ...)
            let sh = Arc::clone(&shared);
            register(
                "bcrypt_verify",
                "issssv",
                Box::new(move |call| async_verify(call, &sh)),
            );
        }
        // lassir: bcrypt_check = bentuk async yang sama.
        let sh = Arc::clone(&shared);
        register(
            "bcrypt_check",
            "issssv",
            Box::new(move |call| async_verify(call, &sh)),
        );
        let sh = Arc::clone(&shared);
        register(
            "bcrypt_get_hash",
            "S",
            Box::new(move |call| match sh.last_hash() {
                Some(hash) => {
                    let len = hash.len() as i32;
                    call.write_string(0, &hash);
                    len
                }
                None => 0,
            }),
        );
        let sh = Arc::clone(&shared);
        register(
            "bcrypt_set_thread_limit",
            "i",
            Box::new(move |call| sh.set_thread_limit(call.cell(0)) as i32),
        );
        register(
            "bcrypt_is_equal",
            "ss",
            Box::new(|call| ct_eq(call.string(0).as_bytes(), call.string(1).as_bytes()) as i32),
        );
        register(
            "bcrypt_needs_rehash",
            "si",
            Box::new(|call| {
                let target = call.cell(1);
                let target = if target <= 0 { 12 } else { target as u32 };
                bcrypt_needs_rehash(&call.string(0), target) as i32
            }),
        );
        register(
            "bcrypt_find_cost",
            "s",
            Box::new(|call| bcrypt_find_cost(&call.string(0))),
        );
        let sh = Arc::clone(&shared);
        register(
            "bcrypt_debug",
            "i",
            Box::new(move |call| {
                let on = call.cell(0) != 0;
                sh.inner.lock().unwrap().debug = on;
                call.host()
                    .log_info(&format!("[bcrypt] debug {}", if on { "on" } else { "off" }));
                on as i32
            }),
        );
        register(
            "scrypt_hash",
            "sSiii",
            Box::new(|call| {
                let password = call.string(0);
                let (n, r, p) = (call.cell(2), call.cell(3), call.cell(4));
                if n < 1 || r < 1 || p < 1 {
                    return -1;
                }
                if password.is_empty() {
                    return 0;
                }
                match scrypt_hash_phc(&password, n, r, p) {
                    Some(hash) => {
                        call.write_string(1, &hash);
                        1
                    }
                    None => -1,
                }
            }),
        );
        register(
            "scrypt_verify",
            "ss",
            Box::new(|call| scrypt_verify_phc(&call.string(0), &call.string(1)) as i32),
        );
        register(
            "argon2_hash",
            "ssSiiii",
            Box::new(|call| {
                let password = call.string(0);
                let salt = call.string(1);
                match argon2_hash_phc(
                    &password,
                    &salt,
                    call.cell(3),
                    call.cell(4),
                    call.cell(5),
                    call.cell(6),
                ) {
                    Ok(hash) => {
                        call.write_string(2, &hash);
                        1
                    }
                    Err(code) => code,
                }
            }),
        );
        register(
            "argon2_verify",
            "sssiiii",
            Box::new(|call| {
                argon2_verify_phc(
                    &call.string(0),
                    &call.string(1),
                    &call.string(2),
                    call.cell(3),
                    call.cell(4),
                    call.cell(5),
                    call.cell(6),
                )
            }),
        );
        register(
            "random_int",
            "ii",
            Box::new(|call| random_int(call.cell(0), call.cell(1))),
        );
        register(
            "Totp",
            "si",
            Box::new(|call| {
                let step = call.cell(1);
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                totp_code(&call.string(0), now, if step == 0 { 30 } else { step })
            }),
        );
        register(
            "TotpEx",
            "sii",
            Box::new(|call| {
                let step = call.cell(2);
                totp_code(
                    &call.string(0),
                    call.cell(1) as i64,
                    if step == 0 { 30 } else { step },
                )
            }),
        );
        register(
            "SHA512",
            "sS",
            Box::new(|call| {
                let hex = hex_encode(&sha512(call.string(0).as_bytes()));
                let len = hex.len() as i32;
                call.write_string(1, &hex);
                len
            }),
        );
        register(
            "SHA1",
            "sS",
            Box::new(|call| {
                let hex = hex_encode(&sha1(call.string(0).as_bytes()));
                let len = hex.len() as i32;
                call.write_string(1, &hex);
                len
            }),
        );
        register(
            "SHA256",
            "sS",
            Box::new(|call| {
                let hex = hex_encode(&sha256(call.string(0).as_bytes()));
                let len = hex.len() as i32;
                call.write_string(1, &hex);
                len
            }),
        );

        if registered == 0 {
            return Err("tidak ada native crypto yang berhasil didaftarkan".to_string());
        }
        host.log_info(&format!(
            "[crypto] {registered}/{} native terdaftar (bcrypt {})",
            native_names().len(),
            if sync_mode {
                "sinkron samp-crypto"
            } else {
                "async SyS/lassir"
            }
        ));
        Ok(())
    }
}

#[cfg(feature = "export")]
samp_plugin_sdk::export_plugin!(CryptoPlugin);

// ---------------------------------------------------------------------------
// Test vektor standar
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha_vectors_fips() {
        assert_eq!(
            hex_encode(&sha1(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            hex_encode(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex_encode(&sha1(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
        assert_eq!(
            hex_encode(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_encode(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex_encode(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(
            hex_encode(&sha512(b"")),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
        assert_eq!(
            hex_encode(&sha512(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(
            hex_encode(&sha512(&vec![b'a'; 1_000_000])),
            "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973ebde0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b"
        );
    }

    #[test]
    fn blake2b_vectors() {
        assert_eq!(
            hex_encode(&blake2b(64, b"abc")),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
        assert_eq!(
            hex_encode(&blake2b(64, &vec![b'a'; 1024])),
            "fca04b08e59142748e6a2953fe162804496c24a0143157874d6f8d655ac033789d9a8c9ca0740c7f6b996c9be55de4cff7bd04eb00998e2a580e3a26ad44496d"
        );
        assert_eq!(
            hex_encode(&blake2b(32, b"abc")),
            "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"
        );
    }

    #[test]
    fn hmac_pbkdf2_vectors() {
        assert_eq!(
            hex_encode(&hmac_sha1(&[0x0B; 20], b"Hi There")),
            "b617318655057264e28bc0b6fb378c8ef146be00"
        );
        assert_eq!(
            hex_encode(&hmac_sha256(&[0x0B; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hex_encode(&hmac_sha512(&[0x0B; 20], b"Hi There")),
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"
        );
        // RFC 6070 / RFC 7914 PBKDF2
        assert_eq!(
            hex_encode(&pbkdf2_hmac_sha1(b"password", b"salt", 1, 20)),
            "0c60c80f961f0e71f3a9b524af6012062fe037a6"
        );
        assert_eq!(
            hex_encode(&pbkdf2_hmac_sha1(b"password", b"salt", 4096, 20)),
            "4b007901b765489abead49d926f721d065a429c1"
        );
        assert_eq!(
            hex_encode(&pbkdf2_hmac_sha256(b"password", b"salt", 1, 32)),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        assert_eq!(
            hex_encode(&pbkdf2_hmac_sha256(b"password", b"salt", 4096, 32)),
            "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
        );
    }

    #[test]
    fn bcrypt_known_vectors() {
        // Vektor dikenal (salt tetap), diverifikasi silang dengan
        // implementasi sistem saat pengembangan.
        let cases = [
            (
                "",
                "$2a$06$If6bvum7DFjUnE9p2uDeDu1/XpgfvI8PbV8YFdl.4.xEjHbPYIm/u",
            ),
            (
                "abc",
                "$2y$05$abcdefghijklmnopqrstuuRWUgMyyCUnsDr8evYotXg5ZXVF/HhzS",
            ),
            (
                "abcdefghijklmnopqrstuvwxyz",
                "$2a$06$.rCVZVOThsIa97pEDOxvGuRRgzG64bvtJ0938xuqzv18d3ZpQhstC",
            ),
        ];
        for (password, hash) in cases {
            assert!(bcrypt_verify_password(password, hash), "verify {hash}");
            assert!(!bcrypt_verify_password("salah", hash));
            let parsed = bcrypt_parse(hash).unwrap();
            let recomputed = bcrypt_hash_with_salt(password, parsed.cost, &parsed.salt);
            assert_eq!(&recomputed[7..], &hash[7..], "salt+hash sama untuk {hash}");
        }
        // Cost 12 (default .inc) + password > 72 byte terpotong alami.
        assert!(bcrypt_verify_password(
            "password",
            "$2b$12$abcdefghijklmnopqrstuutwZ1IOTtu3SsEBT5lI/LFncP31tIybm"
        ));
        assert!(bcrypt_verify_password(
            &"x".repeat(100),
            "$2b$04$abcdefghijklmnopqrstuubzadhGtS2zEF.gu0yd0opP6cVzb.e0i"
        ));
    }

    #[test]
    fn bcrypt_roundtrip_and_helpers() {
        let hash = bcrypt_hash_new("rahasia123", 4);
        assert_eq!(hash.len(), 60);
        assert!(hash.starts_with("$2y$04$"));
        assert!(bcrypt_verify_password("rahasia123", &hash));
        assert!(!bcrypt_verify_password("rahasia124", &hash));
        assert_eq!(bcrypt_find_cost(&hash), 4);
        assert_eq!(bcrypt_find_cost("bukan hash"), -1);
        assert!(bcrypt_needs_rehash(&hash, 12));
        assert!(!bcrypt_needs_rehash(&hash, 4));
        assert!(bcrypt_needs_rehash(
            "$2a$12$abcdefghijklmnopqrstuutwZ1IOTtu3SsEBT5lI/LFncP31tIybm",
            12
        ));
        assert!(bcrypt_needs_rehash("sampah", 12));
        assert!(!bcrypt_verify_password("x", "sampah"));
        assert!(!bcrypt_verify_password(
            "x",
            "$2y$99$abcdefghijklmnopqrstuuRWUgMyyCUnsDr8evYotXg5ZXVF/HhzS"
        ));
    }

    #[test]
    fn scrypt_rfc7914_vectors() {
        assert_eq!(
            hex_encode(&scrypt(b"", b"", 16, 1, 1, 64).unwrap()),
            "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906"
        );
        assert_eq!(
            hex_encode(&scrypt(b"password", b"NaCl", 1024, 8, 16, 64).unwrap()),
            "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640"
        );
        assert_eq!(
            hex_encode(&scrypt(b"pleaseletmein", b"SodiumChloride", 16384, 8, 1, 64).unwrap()),
            "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887"
        );
        assert!(scrypt(b"x", b"y", 15, 8, 1, 32).is_none()); // N bukan pangkat dua
        assert!(scrypt(b"x", b"y", 1 << 21, 8, 1, 32).is_none()); // memori > batas
    }

    #[test]
    fn scrypt_phc_roundtrip() {
        let hash = scrypt_hash_phc("password123", 10, 8, 1).unwrap();
        assert!(hash.starts_with("$scrypt$ln=10,r=8,p=1$"));
        assert!(hash.len() < 100, "muat SCRYPT_HASH_LEN: {hash}");
        assert!(scrypt_verify_phc("password123", &hash));
        assert!(!scrypt_verify_phc("password124", &hash));
        assert!(!scrypt_verify_phc("password123", "sampah"));
        assert!(scrypt_hash_phc("x", 0, 8, 1).is_none());
    }

    #[test]
    fn argon2id_known_vector() {
        // Contoh PHC publik: password "password", salt "somesalt",
        // m=65536 KiB, t=3, p=4, tag 32 byte.
        let tag = argon2id(&Argon2Params {
            password: b"password",
            salt: b"somesalt",
            secret: &[],
            ad: &[],
            time_cost: 3,
            mem_kib: 65536,
            lanes: 4,
            tag_len: 32,
        })
        .unwrap();
        assert_eq!(
            b64_encode(&tag),
            "Zh/vvW8pvLyPRkarwyqdekZFu1wFlTf4pVh/Ma2+zM0"
        );
    }

    #[test]
    fn argon2id_rfc9106_vector() {
        // RFC 9106 Argon2id: password 32x0x01, salt 16x0x02,
        // secret 8x0x03, AD 12x0x04, m=32 KiB, t=3, p=4, tag 32.
        let tag = argon2id(&Argon2Params {
            password: &[0x01; 32],
            salt: &[0x02; 16],
            secret: &[0x03; 8],
            ad: &[0x04; 12],
            time_cost: 3,
            mem_kib: 32,
            lanes: 4,
            tag_len: 32,
        })
        .unwrap();
        assert_eq!(
            hex_encode(&tag),
            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
        );
    }

    #[test]
    fn argon2_phc_roundtrip_and_codes() {
        let hash = argon2_hash_phc("password123", "saltsalt", 256, 2, 2, 100).unwrap();
        assert!(hash.starts_with("$argon2id$v=19$m=256,t=2,p=2$"));
        assert_eq!(
            argon2_verify_phc("password123", "saltsalt", &hash, 3000, 2, 4, 100),
            1
        );
        assert_eq!(
            argon2_verify_phc("salah", "saltsalt", &hash, 3000, 2, 4, 100),
            0
        );
        assert_eq!(
            argon2_verify_phc("password123", "saltlain", &hash, 3000, 2, 4, 100),
            0
        );
        assert_eq!(argon2_hash_phc("", "saltsalt", 256, 2, 2, 100), Err(-1));
        assert_eq!(argon2_hash_phc("x", "pendek", 256, 2, 2, 100), Err(-1));
        assert_eq!(argon2_hash_phc("x", "saltsalt", 256, 2, 0, 100), Err(-1));
        assert_eq!(argon2_hash_phc("x", "saltsalt", 0, 2, 2, 100), Err(-2));
        assert_eq!(argon2_verify_phc("", "saltsalt", &hash, 256, 2, 2, 100), -1);
        // Tag hex mentah dengan parameter argumen.
        let tag = argon2id(&Argon2Params {
            password: b"password123",
            salt: b"saltsalt",
            secret: &[],
            ad: &[],
            time_cost: 2,
            mem_kib: 256,
            lanes: 2,
            tag_len: 32,
        })
        .unwrap();
        assert_eq!(
            argon2_verify_phc("password123", "saltsalt", &hex_encode(&tag), 256, 2, 2, 100),
            1
        );
    }

    #[test]
    fn totp_rfc6238_vectors() {
        // Secret ASCII "12345678901234567890" dalam base32.
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        assert_eq!(base32_decode(secret).unwrap(), b"12345678901234567890");
        // Nilai 8 digit RFC 6238 -> 6 digit native.
        assert_eq!(totp_code(secret, 59, 30), 287082);
        assert_eq!(totp_code(secret, 1111111109, 30), 81804);
        assert_eq!(totp_code(secret, 1111111111, 30), 50471);
        assert_eq!(totp_code(secret, 1234567890, 30), 5924);
        assert_eq!(totp_code(secret, 2000000000, 30), 279037);
        assert_eq!(totp_code(secret, 20000000000, 30), 353130);
        // Case-insensitive + spasi; step invalid -> 0.
        assert_eq!(
            totp_code("gezdgnbv gy3tqojq gezdgnbv gy3tqojq", 59, 30),
            287082
        );
        assert_eq!(totp_code(secret, 59, 0), 0);
        assert_eq!(totp_code(secret, -1, 30), 0);
    }

    #[test]
    fn encoding_and_random_helpers() {
        assert_eq!(b64_encode(b"somesalt"), "c29tZXNhbHQ");
        assert_eq!(b64_decode("c29tZXNhbHQ").unwrap(), b"somesalt");
        assert_eq!(b64_decode("c29tZXNhbHQ=").unwrap(), b"somesalt");
        assert!(b64_decode("!!!").is_none());
        assert_eq!(hex_decode("00ff10").unwrap(), vec![0, 255, 16]);
        assert!(hex_decode("0").is_none());
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"abcd"));
        assert_eq!(random_int(10, 1), 1_000_000);
        assert_eq!(random_int(5, 5), 5);
        for _ in 0..200 {
            let v = random_int(1, 10);
            assert!((1..=10).contains(&v));
            let w = random_int(-5, -1);
            assert!((-5..=-1).contains(&w));
        }
        let _ = random_int(i32::MIN, i32::MAX);
    }

    #[test]
    fn callback_args_format() {
        let raw = vec![
            RawArg {
                cell: 42,
                ..Default::default()
            },
            RawArg {
                string: "halo".to_string(),
                ..Default::default()
            },
            RawArg {
                cell: 1.5f32.to_bits() as i32,
                ..Default::default()
            },
            RawArg {
                array: vec![1, 2, 3, 4],
                ..Default::default()
            },
            RawArg {
                cell: 2,
                ..Default::default()
            },
        ];
        let values = callback_values("d, s f a", &raw);
        assert_eq!(
            values,
            vec![
                Value::Cell(42),
                Value::Str("halo".to_string()),
                Value::Float(1.5),
                Value::Array(vec![1, 2]),
            ]
        );
        assert_eq!(values_sig(&values), "isfa");
    }

    #[test]
    fn shared_state_and_native_list() {
        let shared = Shared::default();
        assert!(shared.last_hash().is_none());
        let id = shared.store_hash("$2y$04$contoh".to_string());
        assert_eq!(id, 1);
        assert_eq!(shared.last_hash().as_deref(), Some("$2y$04$contoh"));
        assert!(shared.set_thread_limit(2));
        assert!(!shared.set_thread_limit(0));
        let names = native_names();
        assert_eq!(names.len(), 19);
        for expected in [
            "bcrypt_hash",
            "bcrypt_check",
            "bcrypt_get_hash",
            "bcrypt_is_equal",
            "bcrypt_needs_rehash",
            "bcrypt_find_cost",
            "bcrypt_set_thread_limit",
            "bcrypt_debug",
            "scrypt_hash",
            "argon2_hash",
            "random_int",
            "Totp",
            "TotpEx",
            "SHA512",
        ] {
            assert!(names.contains(&expected), "{expected} terdaftar");
        }
    }
}
