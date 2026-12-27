# QA Ledger — plugin-crypto Rust (Fase 8 P6)

Clean-room dari `pawn/samp_bcrypt.inc` (SyS), `pawn/samp-crypto.inc`,
`pawn/a_totp.inc` + spesifikasi publik (FIPS 180-4, RFC
2104/4226/4648/6070/6238/7693/7914/8018/9106, EksBlowfish).
Semua algoritma murni Rust std di `src/lib.rs` (2.4k baris),
tanpa crate eksternal. Konstanta SHA-256/512 digenerate dari
pecahan akar prima, konstanta Blowfish dari digit heksadesimal
pi — bukan disalin dari kode plugin lain.

## Native (19 nama terdaftar)

| Sumber | Native |
|---|---|
| SyS samp_bcrypt (4) | `bcrypt_hash` async, `bcrypt_verify` async, `bcrypt_get_hash`, `bcrypt_set_thread_limit` |
| lassir bcrypt (8 nama, 4 baru) | `bcrypt_hash`, `bcrypt_check` async, `bcrypt_get_hash`, `bcrypt_is_equal`, `bcrypt_needs_rehash`, `bcrypt_find_cost`, `bcrypt_set_thread_limit`, `bcrypt_debug` |
| samp-crypto (7) | `scrypt_hash`, `scrypt_verify`, `bcrypt_hash` sinkron*, `bcrypt_verify` sinkron*, `argon2_hash`, `argon2_verify`, `random_int` |
| a_totp (2) | `Totp`, `TotpEx` |
| SHA512 arsip (1) + bonus (2) | `SHA512`, `SHA1`, `SHA256` |

\* Konflik nama nyata (juga di SA-MP asli): bentuk sinkron
samp-crypto `bcrypt_hash(password[], dest[], size, cost)` /
`bcrypt_verify(password[], hash[])` bertabrakan dengan bentuk
async SyS/lassir. Default terdaftar = async (callback
`(playerid, hashid, ...)` / `(playerid, bool:success, ...)`,
job di `spawn_async`, callback via `post_main_thread`,
`bcrypt_set_thread_limit` membatasi job bersamaan, default 4).
`crypto_bcrypt_sync 1` di server.cfg mendaftarkan bentuk
sinkron samp-crypto sebagai gantinya (return 1/0/-1 persis
komentar `.inc`); `bcrypt_check` async tetap ada di kedua mode.
Registrasi nama yang sudah dipakai plugin lain hanya dicatat ke
log, tidak menggagalkan load (load gagal hanya bila 0 native
terdaftar).

## Algoritma

SHA-1/256/512, BLAKE2b (variabel 1–64 + H′ Argon2), HMAC
(SHA1/256/512), PBKDF2 (SHA1/256/512), Blowfish + EksBlowfish
bcrypt `$2y$` hasil baru, verify `$2a$/$2b$/$2y$/$2x$/$2$`
banding ciphertext constant-time, scrypt (Salsa20/8+ROMix),
Argon2id v1.3 penuh (termasuk secret/AD untuk vektor RFC;
native tidak memakainya), TOTP HMAC-SHA1 6 digit secret base32,
base64/base32/hex, random `/dev/urandom` + rejection sampling.
Whirlpool TIDAK dibuat: tidak ada di ketiga `.inc`.

Format string hash: bcrypt standar 60 char; scrypt
`$scrypt$ln=15,r=8,p=1$salt$tag` (PHC, salt acak 16 B, tag
32 B, muat `SCRYPT_HASH_LEN 100`); argon2id
`$argon2id$v=19$m=3000,t=2,p=4$salt$tag` (PHC). Verify argon2
juga menerima tag hex mentah (hitung ulang parameter argumen).

## Bukti test (28 Des 2026)

`cargo test -p plugin-crypto --offline`: **14 passed, 0 failed**
(~6 dtk, termasuk bcrypt cost 12 dan Argon2 m=64 MiB).

| Area | Bukti |
|---|---|
| SHA-1/256/512 | vektor FIPS kosong/`abc`/56-byte + SHA-512 1.000.000×`a` |
| BLAKE2b | `abc` 64/32-byte + 1024×`a` multi-block |
| HMAC/PBKDF2 | RFC 2202/4231 case 1; RFC 6070 + PBKDF2-HMAC-SHA256 c=1/4096 |
| bcrypt | vektor salt tetap $2a$06/$2y$05/$2a$06, verify $2b$12 + password 100 byte, roundtrip, find_cost/needs_rehash |
| scrypt | 3 vektor RFC 7914 (termasuk N=16384) + PHC roundtrip + tolak N bukan pangkat dua/memori >512 MiB |
| Argon2id | vektor RFC 9106 (secret+AD, m=32,t=3,p=4) + `password`/`somesalt` m=65536,t=3,p=4 terverifikasi silang libargon2 sistem saat pengembangan + PHC roundtrip/kode error |
| TOTP | 6 vektor RFC 6238 (secret base32) + case-insensitive |
| Lain | base64/base32/hex/ct_eq, random_int batas+1000000, format args callback `d s f a`, state hashid/thread-limit, daftar 19 native |

## Asumsi (tidak ada di `.inc` yang diberikan)

- SHA512: `SHA512(text[], output[], size=sizeof(output))`, hex
  huruf kecil, return panjang hex (128). `SHA1`/`SHA256` bonus
  bentuk sama.
- Signature lassir dari daftar nama saja: `bcrypt_check` async
  seperti `bcrypt_verify` SyS; `bcrypt_is_equal(hash1, hash2)`
  banding constant-time; `bcrypt_needs_rehash(hash, cost=12)`;
  `bcrypt_find_cost` -1 bila invalid; `bcrypt_debug(toggle)`
  log job async. Return async 1=antre/0=argumen invalid;
  `bcrypt_get_hash` return panjang hash terakhir (0 bila belum
  ada); `bcrypt_set_thread_limit` return 1/0.
- scrypt `n` = log2(N) (default 15 → N=32768; N=15 literal
  mustahil). Argon2 `hashlength` ≥100 (default = ukuran dest)
  → tag 32 B agar PHC muat dest 100; 4–64 → tag sepanjang itu.
- TOTP secret yang gagal decode base32 dipakai sebagai byte
  mentah (kompatibilitas secret plain-text).
- Format `args[]` callback: `d/i/b` cell, `f` float, `s`
  string, `a` array+ukuran.

## BELUM TERBUKTI / batas

- Belum diuji live di server dengan gamemode Pawn asli: jalur
  async callback (spawn_async → post_main_thread →
  call_forward), `bcrypt_get_hash` di dalam callback, dan mode
  `crypto_bcrypt_sync` baru terbukti di level unit/registrasi.
- Hash scrypt/argon2 lama dari plugin samp-crypto asli belum
  tentu terverifikasi: format aslinya tidak terdokumentasi di
  `.inc`; format PHC di sini self-consistent untuk hash baru
  (argon2 hex mentah juga diterima). Hash bcrypt lama standar
  terverifikasi.
- Ukuran dest tidak terlihat SDK (token `S` mengonsumsi size di
  host): dest terlalu kecil terpotong host diam-diam; ikuti
  konstanta `.inc` (bcrypt 61, scrypt/argon2 100, SHA512 129).
- Bug sign-extension `$2a$` lama (byte password ≥0x80) tidak
  ditiru; verify semua minor memakai algoritma modern.
- Batas keamanan parameter: scrypt ln≤20 + memori ≤512 MiB,
  argon2 memori ≤1 GiB/lanes ≤64/time ≤100; di luar itu error
  (-1/-2), bukan alokasi tak terbatas. bcrypt cost async
  4–31, sinkron 1–30 sesuai `.inc` (cost 1–3 menghasilkan
  `$2y$0X$` non-standar yang tetap terverifikasi di sini).
- `bcrypt_set_thread_limit` memblokir worker async bersama
  saat limit penuh (semantik limit itu sendiri); limit sangat
  kecil + banyak job bisa menahan runtime async host.
- Random fallback xorshift bila `/dev/urandom` tak terbaca
  (platform non-Unix) — bukan CSPRNG; jalur utama urandom.
- Perbandingan hash constant-time, tapi tidak ada klaim
  ketahanan side-channel menyeluruh (cache/timing EksBlowfish
  dsb. di luar cakupan).
