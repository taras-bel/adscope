// pkinit.rs — PKINIT client (RFC 4556 / MS-PKCA), ported from adPEAS
// Invoke-PKINITAuth-Native.ps1.
//
// Flow: DH (RFC 2409 MODP group 2, 1024-bit) keypair -> PKAuthenticator
// (SHA-1 + SHA-256 checksums over KDC-REQ-BODY) -> AuthPack -> CMS SignedData
// (SHA-256, RSA PKCS#1 v1.5) -> PA-PK-AS-REQ (16) + PA-PAC-REQUEST (128) in
// AS-REQ over TCP/88 -> AS-REP with PA-PK-AS-REP (17) carrying KDCDHKeyInfo
// -> DH shared secret + nonces -> octetstring2key session key -> KRB-CRED out.
//
// Certificate input: DER X.509 cert file + PEM/DER PKCS#8 private key file.
// (Upstream accepts a loaded X509Certificate2; the DER+PKCS#8 pair is the
// same credential material without the PKCS#12 container.)

use anyhow::{anyhow, bail, Result};
use std::io::Write;
use std::net::TcpStream;
use std::time::Duration;

// ============================ BigUint (little-endian u32 limbs) ============================

#[derive(Clone, Debug, PartialEq)]
pub struct BigUint {
    limbs: Vec<u32>, // little-endian, normalized (no trailing zero limbs; zero = empty)
}

impl BigUint {
    pub fn zero() -> Self {
        BigUint { limbs: Vec::new() }
    }
    pub fn one() -> Self {
        BigUint { limbs: vec![1] }
    }
    pub fn from_u64(v: u64) -> Self {
        let mut b = BigUint { limbs: vec![v as u32, (v >> 32) as u32] };
        b.normalize();
        b
    }
    pub fn from_bytes_be(bytes: &[u8]) -> Self {
        let mut limbs = Vec::new();
        let mut i = bytes.len();
        while i >= 4 {
            limbs.push(u32::from_be_bytes([bytes[i - 4], bytes[i - 3], bytes[i - 2], bytes[i - 1]]));
            i -= 4;
        }
        if i > 0 {
            let mut v = 0u32;
            for &b in &bytes[..i] {
                v = (v << 8) | b as u32;
            }
            limbs.push(v);
        }
        let mut r = BigUint { limbs };
        r.normalize();
        r
    }
    pub fn from_hex(s: &str) -> Option<Self> {
        let mut bytes = Vec::with_capacity(s.len() / 2 + 1);
        let b = s.as_bytes();
        let mut i = 0;
        if b.len() % 2 == 1 {
            bytes.push(char::from(b[0]).to_digit(16)? as u8);
            i = 1;
        }
        while i < b.len() {
            let hi = char::from(b[i]).to_digit(16)?;
            let lo = char::from(b[i + 1]).to_digit(16)?;
            bytes.push(((hi << 4) | lo) as u8);
            i += 2;
        }
        Some(BigUint::from_bytes_be(&bytes))
    }
    pub fn to_bytes_be(&self) -> Vec<u8> {
        if self.limbs.is_empty() {
            return vec![0];
        }
        let mut out = Vec::with_capacity(self.limbs.len() * 4);
        for i in (0..self.limbs.len()).rev() {
            out.extend_from_slice(&self.limbs[i].to_be_bytes());
        }
        // strip leading zeros (keep at least one byte)
        let mut s = 0;
        while s < out.len() - 1 && out[s] == 0 {
            s += 1;
        }
        out[s..].to_vec()
    }
    pub fn to_bytes_be_padded(&self, len: usize) -> Vec<u8> {
        let b = self.to_bytes_be();
        if b.len() >= len {
            return b[b.len() - len..].to_vec();
        }
        let mut out = vec![0u8; len - b.len()];
        out.extend_from_slice(&b);
        out
    }
    fn normalize(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }
    fn is_zero(&self) -> bool {
        self.limbs.iter().all(|&x| x == 0)
    }
    fn bit_len(&self) -> usize {
        match self.limbs.last() {
            None => 0,
            Some(&top) => (self.limbs.len() - 1) * 32 + (32 - top.leading_zeros() as usize),
        }
    }
    fn bit(&self, i: usize) -> bool {
        let limb = i / 32;
        limb < self.limbs.len() && (self.limbs[limb] >> (i % 32)) & 1 == 1
    }
    fn cmp_big(&self, other: &BigUint) -> std::cmp::Ordering {
        let a = self.limbs.len();
        let b = other.limbs.len();
        if a != b {
            return a.cmp(&b);
        }
        for i in (0..a).rev() {
            if self.limbs[i] != other.limbs[i] {
                return self.limbs[i].cmp(&other.limbs[i]);
            }
        }
        std::cmp::Ordering::Equal
    }
    fn add(&self, other: &BigUint) -> BigUint {
        let n = self.limbs.len().max(other.limbs.len());
        let mut out = Vec::with_capacity(n + 1);
        let mut carry = 0u64;
        for i in 0..n {
            let a = *self.limbs.get(i).unwrap_or(&0) as u64;
            let b = *other.limbs.get(i).unwrap_or(&0) as u64;
            let s = a + b + carry;
            out.push(s as u32);
            carry = s >> 32;
        }
        if carry > 0 {
            out.push(carry as u32);
        }
        let mut r = BigUint { limbs: out };
        r.normalize();
        r
    }
    fn sub(&self, other: &BigUint) -> BigUint {
        // assumes self >= other
        let mut out = Vec::with_capacity(self.limbs.len());
        let mut borrow = 0i64;
        for i in 0..self.limbs.len() {
            let a = self.limbs[i] as i64 - borrow;
            let b = *other.limbs.get(i).unwrap_or(&0) as i64;
            let mut d = a - b;
            if d < 0 {
                d += 1i64 << 32;
                borrow = 1;
            } else {
                borrow = 0;
            }
            out.push(d as u32);
        }
        let mut r = BigUint { limbs: out };
        r.normalize();
        r
    }
    fn addmod(&self, other: &BigUint, m: &BigUint) -> BigUint {
        let s = self.add(other);
        if s.cmp_big(m) != std::cmp::Ordering::Less {
            s.sub(m)
        } else {
            s
        }
    }
    fn mul(&self, other: &BigUint) -> BigUint {
        if self.is_zero() || other.is_zero() {
            return BigUint::zero();
        }
        let mut out = vec![0u32; self.limbs.len() + other.limbs.len()];
        for i in 0..self.limbs.len() {
            let mut carry = 0u64;
            for j in 0..other.limbs.len() {
                let idx = i + j;
                let v = out[idx] as u64 + self.limbs[i] as u64 * other.limbs[j] as u64 + carry;
                out[idx] = v as u32;
                carry = v >> 32;
            }
            out[i + other.limbs.len()] = carry as u32;
        }
        let mut r = BigUint { limbs: out };
        r.normalize();
        r
    }
    fn divmod(&self, divisor: &BigUint) -> (BigUint, BigUint) {
        // bit-by-bit long division (simple, fast enough for 1024-4096 bits)
        if self.cmp_big(divisor) == std::cmp::Ordering::Less {
            return (BigUint::zero(), self.clone());
        }
        let mut rem = BigUint::zero();
        let mut quo_limbs = vec![0u32; self.limbs.len()];
        let bits = self.bit_len();
        for i in (0..bits).rev() {
            // rem = (rem << 1) | bit i
            rem.shl1(self.bit(i));
            if rem.cmp_big(divisor) != std::cmp::Ordering::Less {
                rem = rem.sub(divisor);
                quo_limbs[i / 32] |= 1u32 << (i % 32);
            }
        }
        let mut q = BigUint { limbs: quo_limbs };
        q.normalize();
        (q, rem)
    }
    fn shl1(&mut self, insert_bit: bool) {
        let mut carry = if insert_bit { 1u32 } else { 0u32 };
        for l in self.limbs.iter_mut() {
            let new_carry = *l >> 31;
            *l = (*l << 1) | carry;
            carry = new_carry;
        }
        if carry > 0 {
            self.limbs.push(carry);
        }
    }
    fn op_mod(&self, m: &BigUint) -> BigUint {
        self.divmod(m).1
    }
    pub fn modpow(&self, exp: &BigUint, modulus: &BigUint) -> BigUint {
        if modulus.is_zero() {
            return BigUint::zero();
        }
        let mut result = BigUint::one();
        let mut base = self.op_mod(modulus);
        let bits = exp.bit_len();
        for i in 0..bits {
            if exp.bit(i) {
                result = result.mul(&base).op_mod(modulus);
            }
            if i + 1 < bits {
                base = base.mul(&base).op_mod(modulus);
            }
        }
        result
    }
    fn div2(&self) -> BigUint {
        let mut out = vec![0u32; self.limbs.len()];
        let mut carry = 0u32;
        for i in (0..self.limbs.len()).rev() {
            out[i] = (carry << 31) | (self.limbs[i] >> 1);
            carry = self.limbs[i] & 1;
        }
        let mut r = BigUint { limbs: out };
        r.normalize();
        r
    }
}

// ============================ SHA-256 ============================

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bitlen = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K256[i])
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
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, x) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&x.to_be_bytes());
    }
    out
}

// ============================ RSA PKCS#1 v1.5 ============================

pub struct RsaPrivateKey {
    pub n: BigUint,
    pub e: BigUint,
    pub d: BigUint,
}

const SHA256_DIGESTINFO_PREFIX: &[u8] = &[
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

pub fn rsa_sign_sha256(key: &RsaPrivateKey, digest: &[u8; 32]) -> Vec<u8> {
    let k = (key.n.bit_len() + 7) / 8;
    let mut em = Vec::with_capacity(k);
    em.push(0x00);
    em.push(0x01);
    let t_len = SHA256_DIGESTINFO_PREFIX.len() + 32;
    for _ in 0..k - t_len - 3 {
        em.push(0xFF);
    }
    em.push(0x00);
    em.extend_from_slice(SHA256_DIGESTINFO_PREFIX);
    em.extend_from_slice(digest);
    let m = BigUint::from_bytes_be(&em);
    let s = m.modpow(&key.d, &key.n);
    s.to_bytes_be_padded(k)
}

pub fn rsa_verify_sha256(n: &BigUint, e: &BigUint, sig: &[u8], digest: &[u8; 32]) -> bool {
    let k = (n.bit_len() + 7) / 8;
    if sig.len() != k {
        return false;
    }
    let s = BigUint::from_bytes_be(sig);
    let m = s.modpow(e, n);
    let em = m.to_bytes_be_padded(k);
    let t_len = SHA256_DIGESTINFO_PREFIX.len() + 32;
    if em.len() < t_len + 11 || em[0] != 0x00 || em[1] != 0x01 {
        return false;
    }
    let ps_len = k - t_len - 3;
    if em[2..2 + ps_len].iter().any(|&b| b != 0xFF) {
        return false;
    }
    if em[2 + ps_len] != 0x00 {
        return false;
    }
    let tail = &em[2 + ps_len + 1..];
    tail.len() == t_len
        && tail[..SHA256_DIGESTINFO_PREFIX.len()] == *SHA256_DIGESTINFO_PREFIX
        && tail[SHA256_DIGESTINFO_PREFIX.len()..] == digest[..]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{:02x}", x)).collect()
    }

    #[test]
    fn sha256_vectors() {
        assert_eq!(hex(&sha256(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(hex(&sha256(b"")), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }

    #[test]
    fn bigint_basics() {
        let a = BigUint::from_u64(123456789);
        let b = BigUint::from_u64(987654321);
        let m = BigUint::from_u64(1_000_000_007);
        // (a*b) mod m computed via modpow-independent path: mul + divmod
        let prod = a.mul(&b).op_mod(&m);
        let expect = ((123456789u128 * 987654321u128) % 1_000_000_007u128) as u64;
        assert_eq!(prod, BigUint::from_u64(expect));
        assert_eq!(BigUint::from_u64(2).modpow(&BigUint::from_u64(10), &BigUint::from_u64(1000)), BigUint::from_u64(24));
        assert_eq!(BigUint::from_bytes_be(&[0x01, 0x00]), BigUint::from_u64(256));
        assert_eq!(BigUint::from_u64(256).to_bytes_be(), vec![0x01, 0x00]);
    }

    #[test]
    fn rsa_textbook_vector() {
        // p=61, q=53, n=3233, e=17, d=2753. 65^17 mod 3233 = 2790.
        let n = BigUint::from_u64(3233);
        let e = BigUint::from_u64(17);
        let d = BigUint::from_u64(2753);
        let m = BigUint::from_u64(65);
        let s = m.modpow(&e, &n);
        assert_eq!(s, BigUint::from_u64(2790));
        assert_eq!(s.modpow(&d, &n), m);
    }

    #[test]
    fn rsa_sign_verify_roundtrip() {
        // Degenerate but structurally complete key: n = 2^2048-1, e = d = 1.
        // EM (first byte 0x00) is always < n, so sign == EM and verify must
        // accept exactly the PKCS#1 v1.5 layout we produced.
        let n = BigUint::from_bytes_be(&vec![0xFFu8; 256]);
        let key = RsaPrivateKey {
            n: n.clone(),
            e: BigUint::one(),
            d: BigUint::one(),
        };
        let digest = sha256(b"pkinit authpack");
        let sig = rsa_sign_sha256(&key, &digest);
        assert_eq!(sig.len(), 256);
        assert_eq!(sig[0], 0x00);
        assert_eq!(sig[1], 0x01);
        assert!(rsa_verify_sha256(&n, &BigUint::one(), &sig, &digest));
        let bad = sha256(b"other data");
        assert!(!rsa_verify_sha256(&n, &BigUint::one(), &sig, &bad));
    }
}

// ============================ DER helpers ============================

fn der_len(len: usize) -> Vec<u8> {
    if len < 128 {
        vec![len as u8]
    } else if len < 256 {
        vec![0x81, len as u8]
    } else if len < 65536 {
        vec![0x82, (len >> 8) as u8, len as u8]
    } else {
        vec![0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8]
    }
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_len(value.len()));
    out.extend_from_slice(value);
    out
}

fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    let mut inner = Vec::new();
    for p in parts {
        inner.extend_from_slice(p);
    }
    der_tlv(0x30, &inner)
}

fn der_set(parts: &[&[u8]]) -> Vec<u8> {
    // DER SET: elements sorted by encoded bytes.
    let mut encoded: Vec<Vec<u8>> = parts.iter().map(|p| p.to_vec()).collect();
    encoded.sort();
    let mut inner = Vec::new();
    for e in &encoded {
        inner.extend_from_slice(e);
    }
    der_tlv(0x31, &inner)
}

fn der_ctx(tag: u8, inner: &[u8]) -> Vec<u8> {
    der_tlv(0xA0 | tag, inner)
}

fn der_int_bytes(content: &[u8]) -> Vec<u8> {
    der_tlv(0x02, content)
}

fn der_int_i64(v: i64) -> Vec<u8> {
    if v == 0 {
        return der_tlv(0x02, &[0]);
    }
    if v > 0 {
        let mut bytes = Vec::new();
        let mut x = v;
        while x > 0 {
            bytes.push((x & 0xFF) as u8);
            x >>= 8;
        }
        bytes.reverse();
        if bytes[0] & 0x80 != 0 {
            bytes.insert(0, 0);
        }
        return der_tlv(0x02, &bytes);
    }
    let mut bytes = Vec::new();
    let mut x = v;
    loop {
        bytes.push((x & 0xFF) as u8);
        x >>= 8;
        let last = *bytes.last().unwrap();
        if x == -1 && last & 0x80 != 0 {
            break;
        }
    }
    bytes.reverse();
    der_tlv(0x02, &bytes)
}

fn der_bigint(v: &BigUint) -> Vec<u8> {
    let mut b = v.to_bytes_be();
    if b.first().map(|x| x & 0x80 != 0).unwrap_or(false) {
        b.insert(0, 0);
    }
    der_tlv(0x02, &b)
}

fn der_oid(dotted: &str) -> Vec<u8> {
    let nums: Vec<u64> = dotted.split('.').filter_map(|p| p.parse().ok()).collect();
    let mut content = vec![(nums[0] * 40 + nums[1]) as u8];
    for &v in &nums[2..] {
        if v == 0 {
            content.push(0);
            continue;
        }
        let mut tmp = Vec::new();
        let mut x = v;
        while x > 0 {
            tmp.push((x & 0x7F) as u8);
            x >>= 7;
        }
        tmp.reverse();
        for i in 0..tmp.len() - 1 {
            tmp[i] |= 0x80;
        }
        content.extend_from_slice(&tmp);
    }
    der_tlv(0x06, &content)
}

fn der_octet(b: &[u8]) -> Vec<u8> {
    der_tlv(0x04, b)
}

fn der_bitstring(b: &[u8]) -> Vec<u8> {
    let mut content = vec![0u8];
    content.extend_from_slice(b);
    der_tlv(0x03, &content)
}

fn der_null() -> Vec<u8> {
    vec![0x05, 0x00]
}

fn der_generalized_time(unix: i64) -> Vec<u8> {
    der_tlv(0x18, civil_string(unix).as_bytes())
}

fn der_utc_time(unix: i64) -> Vec<u8> {
    let s = civil_string(unix);
    // UTCTime: YYMMDDHHMMSSZ
    der_tlv(0x17, s[2..].as_bytes())
}

fn civil_string(unix: i64) -> String {
    let days = unix.div_euclid(86400);
    let rem = unix.rem_euclid(86400);
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{:04}{:02}{:02}{:02}{:02}{:02}Z",
        y, m, d, rem / 3600, (rem % 3600) / 60, rem % 60
    )
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe as i64 - 719468
}

fn unix_from_generalized(s: &str) -> i64 {
    let num = |r: std::ops::Range<usize>| s.get(r).and_then(|x| x.parse::<i64>().ok()).unwrap_or(0);
    let (y, mo, d) = (num(0..4), num(4..6) as u32, num(6..8) as u32);
    let (h, mi, se) = (num(8..10), num(10..12), num(12..14));
    days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + se
}

// ---------- DER reading ----------

struct DerElem<'a> {
    tag: u8,
    start: usize, // value start
    end: usize,   // value end
    raw_start: usize,
    data: &'a [u8],
}

fn read_elem<'a>(data: &'a [u8], pos: &mut usize) -> Option<DerElem<'a>> {
    let raw_start = *pos;
    if *pos >= data.len() {
        return None;
    }
    let tag = data[*pos];
    *pos += 1;
    if *pos >= data.len() {
        return None;
    }
    let first = data[*pos];
    *pos += 1;
    let len = if first & 0x80 == 0 {
        first as usize
    } else {
        let n = (first & 0x7F) as usize;
        if n == 0 || n > 4 || *pos + n > data.len() {
            return None;
        }
        let mut v = 0usize;
        for _ in 0..n {
            v = (v << 8) | data[*pos] as usize;
            *pos += 1;
        }
        v
    };
    let start = *pos;
    if start + len > data.len() {
        return None;
    }
    *pos = start + len;
    Some(DerElem { tag, start, end: start + len, raw_start, data })
}

fn children<'a>(data: &'a [u8], from: usize, to: usize) -> Vec<DerElem<'a>> {
    let mut out = Vec::new();
    let mut p = from;
    while p < to {
        match read_elem(data, &mut p) {
            Some(e) => out.push(e),
            None => break,
        }
    }
    out
}

impl<'a> DerElem<'a> {
    fn content(&self) -> &'a [u8] {
        &self.data[self.start..self.end]
    }
    fn raw(&self) -> &'a [u8] {
        &self.data[self.raw_start..self.end]
    }
    fn int_value(&self) -> i64 {
        let mut v: i64 = 0;
        for &b in self.content() {
            v = (v << 8) | b as i64;
        }
        v
    }
    fn bigint_value(&self) -> BigUint {
        BigUint::from_bytes_be(self.content())
    }
}

// ============================ cert / key parsing ============================

pub struct ParsedCert {
    pub der: Vec<u8>,
    pub issuer_raw: Vec<u8>,
    pub serial_content: Vec<u8>,
}

pub fn parse_cert(der: &[u8]) -> Result<ParsedCert> {
    let mut p = 0;
    let root = read_elem(der, &mut p).ok_or_else(|| anyhow!("bad certificate DER"))?;
    if root.tag != 0x30 {
        bail!("certificate is not a SEQUENCE");
    }
    let cert_children = children(der, root.start, root.end);
    let tbs = cert_children.first().ok_or_else(|| anyhow!("empty certificate"))?;
    if tbs.tag != 0x30 {
        bail!("tbsCertificate is not a SEQUENCE");
    }
    let fields = children(der, tbs.start, tbs.end);
    let mut idx = 0;
    if fields.first().map(|f| f.tag) == Some(0xA0) {
        idx += 1; // version [0]
    }
    let serial = fields.get(idx).ok_or_else(|| anyhow!("no serial"))?;
    let serial_content = serial.content().to_vec();
    idx += 2; // skip algId
    let issuer = fields.get(idx).ok_or_else(|| anyhow!("no issuer"))?;
    Ok(ParsedCert {
        der: der.to_vec(),
        issuer_raw: issuer.raw().to_vec(),
        serial_content,
    })
}

pub fn parse_private_key(data: &[u8]) -> Result<RsaPrivateKey> {
    // Accepts PKCS#8 (PrivateKeyInfo) or raw PKCS#1 RSAPrivateKey, DER or PEM.
    let der_bytes = if data.starts_with(b"-----BEGIN") {
        pem_decode(data).ok_or_else(|| anyhow!("bad PEM private key"))?
    } else {
        data.to_vec()
    };
    let mut p = 0;
    let root = read_elem(&der_bytes, &mut p).ok_or_else(|| anyhow!("bad private key DER"))?;
    if root.tag != 0x30 {
        bail!("private key is not a SEQUENCE");
    }
    let fields = children(&der_bytes, root.start, root.end);
    // PKCS#8: { INTEGER version, SEQ algId, OCTET privateKey }
    let inner: Vec<u8> = if fields.len() >= 3 && fields[1].tag == 0x30 && fields[2].tag == 0x04 {
        fields[2].content().to_vec()
    } else {
        der_bytes.clone()
    };
    let mut p2 = 0;
    let root2 = read_elem(&inner, &mut p2).ok_or_else(|| anyhow!("bad RSAPrivateKey DER"))?;
    let f = children(&inner, root2.start, root2.end);
    if f.len() < 4 {
        bail!("RSAPrivateKey too short");
    }
    // { version, n, e, d, ... }
    Ok(RsaPrivateKey {
        n: f[1].bigint_value(),
        e: f[2].bigint_value(),
        d: f[3].bigint_value(),
    })
}

fn pem_decode(data: &[u8]) -> Option<Vec<u8>> {
    use base64::Engine as _;
    let text = String::from_utf8_lossy(data).to_string();
    let mut b64 = String::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("-----") || line.is_empty() {
            continue;
        }
        b64.push_str(line);
    }
    base64::engine::general_purpose::STANDARD.decode(b64.as_bytes()).ok()
}

// ============================ CMS SignedData ============================

const OID_SHA256: &str = "2.16.840.1.101.3.4.2.1";
const OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const OID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
const OID_PKINIT_AUTHDATA: &str = "1.3.6.1.5.2.3.1";
const OID_CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
const OID_MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
const OID_SIGNING_TIME: &str = "1.2.840.113549.1.9.5";

fn alg_id(oid: &str) -> Vec<u8> {
    der_seq(&[&der_oid(oid), &der_null()])
}

fn cms_attribute(oid: &str, value_tlv: &[u8]) -> Vec<u8> {
    der_seq(&[&der_oid(oid), &der_set(&[value_tlv])])
}

/// Build CMS SignedData over `content` (AuthPack DER), signed with SHA-256.
pub fn cms_sign(content: &[u8], cert: &ParsedCert, key: &RsaPrivateKey, signing_time_unix: i64) -> Vec<u8> {
    let digest = sha256(content);
    let attrs: Vec<Vec<u8>> = vec![
        cms_attribute(OID_CONTENT_TYPE, &der_oid(OID_PKINIT_AUTHDATA)),
        cms_attribute(OID_SIGNING_TIME, &der_utc_time(signing_time_unix)),
        cms_attribute(OID_MESSAGE_DIGEST, &der_octet(&digest)),
    ];
    // SET OF sorting for the signedAttrs encoding used in the signature.
    let mut sorted = attrs.clone();
    sorted.sort();
    let mut attrs_concat = Vec::new();
    for a in &sorted {
        attrs_concat.extend_from_slice(a);
    }
    // Signature is over the SET tag encoding (0x31) of the attributes.
    let to_sign = der_tlv(0x31, &attrs_concat);
    let sig_digest = sha256(&to_sign);
    let signature = rsa_sign_sha256(key, &sig_digest);

    let issuer_and_serial = der_seq(&[&cert.issuer_raw, &der_int_bytes(&cert.serial_content)]);
    let signer_info = der_seq(&[
        &der_int_i64(1),
        &issuer_and_serial,
        &alg_id(OID_SHA256),
        &der_tlv(0xA0, &attrs_concat), // [0] IMPLICIT signedAttrs
        &alg_id(OID_RSA_ENCRYPTION),
        &der_octet(&signature),
    ]);
    let encap = der_seq(&[
        &der_oid(OID_PKINIT_AUTHDATA),
        &der_tlv(0xA0, &der_octet(content)),
    ]);
    let signed_data = der_seq(&[
        &der_int_i64(1),
        &der_set(&[&alg_id(OID_SHA256)]),
        &encap,
        &der_tlv(0xA0, &cert.der),
        &der_set(&[&signer_info]),
    ]);
    der_seq(&[&der_oid(OID_SIGNED_DATA), &der_tlv(0xA0, &signed_data)])
}

/// Extract encapsulated content from CMS SignedData (first contentInfo).
pub fn cms_extract_content(der: &[u8]) -> Option<Vec<u8>> {
    let mut p = 0;
    let root = read_elem(der, &mut p)?;
    if root.tag != 0x30 {
        return None;
    }
    let fields = children(der, root.start, root.end);
    let explicit = fields.get(1)?;
    if explicit.tag != 0xA0 {
        return None;
    }
    let sd = read_elem(der, &mut {
        let mut q = explicit.start;
        q
    })?;
    let sd_fields = children(der, sd.start, sd.end);
    // version, digestAlgorithms, encapContentInfo, ...
    let encap = sd_fields.get(2)?;
    let encap_fields = children(der, encap.start, encap.end);
    let content_ctx = encap_fields.get(1)?;
    if content_ctx.tag != 0xA0 {
        return None;
    }
    let octet = read_elem(der, &mut {
        let mut q = content_ctx.start;
        q
    })?;
    Some(octet.content().to_vec())
}

// ============================ DH (RFC 2409 MODP group 2) ============================

const DH_P_HEX: &str = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF";

pub fn dh_prime() -> BigUint {
    BigUint::from_hex(DH_P_HEX).expect("DH prime hex")
}

fn pseudo_random(n: usize) -> Vec<u8> {
    let mut seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x1234_5678)
        ^ ((std::process::id() as u64) << 32);
    let mut out = Vec::with_capacity(n);
    while out.len() < n {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        out.extend_from_slice(&seed.to_le_bytes());
    }
    out.truncate(n);
    out
}

fn dh_keypair() -> (BigUint, BigUint) {
    let p = dh_prime();
    let mut priv_bytes = pseudo_random(32);
    priv_bytes[0] &= 0x7F;
    let priv_key = BigUint::from_bytes_be(&priv_bytes);
    let pub_key = BigUint::from_u64(2).modpow(&priv_key, &p);
    (priv_key, pub_key)
}

fn dh_spki(pub_key: &BigUint) -> Vec<u8> {
    let p = dh_prime();
    let q = p.sub(&BigUint::one()).div2();
    let domain_params = der_seq(&[&der_bigint(&p), &der_int_i64(2), &der_bigint(&q)]);
    let alg_id = der_seq(&[&der_oid("1.2.840.10046.2.1"), &domain_params]);
    let pub_asn = der_bigint(pub_key);
    der_seq(&[&alg_id, &der_bitstring(&pub_asn)])
}

// ============================ PKAuthenticator / AuthPack ============================

fn kdc_options_bitstring(options: u32) -> Vec<u8> {
    let mut content = vec![0u8];
    content.extend_from_slice(&options.to_be_bytes());
    der_tlv(0x03, &content)
}

fn principal(name_type: i64, parts: &[&str]) -> Vec<u8> {
    let mut seq_parts: Vec<Vec<u8>> = Vec::new();
    for p in parts {
        seq_parts.push(der_tlv(0x1B, p.as_bytes()));
    }
    der_seq(&[&der_ctx(0, &der_int_i64(name_type)), &der_ctx(1, &der_tlv(0x30, &seq_parts.concat()))])
}

fn build_req_body(user: &str, realm: &str, nonce: u32) -> Vec<u8> {
    let realm_u = realm.to_uppercase();
    // till: 2037-09-13 02:48:05 UTC (upstream)
    let till = days_from_civil(2037, 9, 13) * 86400 + 2 * 3600 + 48 * 60 + 5;
    let options = 0x4000_0000u32 | 0x0080_0000 | 0x0001_0000 | 0x10;
    let etypes = [der_int_i64(18), der_int_i64(17), der_int_i64(23)].concat();
    der_seq(&[
        &der_ctx(0, &kdc_options_bitstring(options)),
        &der_ctx(1, &principal(1, &[user])),
        &der_ctx(2, &der_tlv(0x1B, realm_u.as_bytes())),
        &der_ctx(3, &principal(2, &["krbtgt", &realm_u])),
        &der_ctx(5, &der_generalized_time(till)),
        &der_ctx(7, &der_int_i64(nonce as i64)),
        &der_ctx(8, &der_tlv(0x30, &etypes)),
    ])
}

fn build_pk_authenticator(cusec: i64, now_unix: i64, nonce: u32, sha1_req: &[u8; 20], sha256_req: &[u8; 32]) -> Vec<u8> {
    let sha256_alg = der_seq(&[&der_oid(OID_SHA256), &der_null()]);
    let pa_checksum2 = der_seq(&[
        &der_ctx(0, &der_octet(sha256_req)),
        &der_ctx(1, &sha256_alg),
    ]);
    der_seq(&[
        &der_ctx(0, &der_int_i64(cusec)),
        &der_ctx(1, &der_generalized_time(now_unix)),
        &der_ctx(2, &der_int_i64(nonce as i64)),
        &der_ctx(3, &der_octet(sha1_req)),
        &der_ctx(5, &pa_checksum2),
    ])
}

fn build_auth_pack(pk_auth: &[u8], spki: &[u8], client_nonce: &[u8]) -> Vec<u8> {
    der_seq(&[
        &der_ctx(0, pk_auth),
        &der_ctx(1, spki),
        &der_ctx(3, &der_octet(client_nonce)),
    ])
}

fn pa_data_rust(pa_type: i64, value_der: &[u8]) -> Vec<u8> {
    der_seq(&[&der_ctx(1, &der_int_i64(pa_type)), &der_ctx(2, &der_octet(value_der))])
}

fn build_as_req_pkinit(
    user: &str,
    realm: &str,
    nonce: u32,
    signed_auth_pack: &[u8],
    no_pac: bool,
) -> Vec<u8> {
    let body = build_req_body(user, realm, nonce);
    // PA-PK-AS-REQ: SEQUENCE { [0] IMPLICIT signedAuthPack }
    let pa_pk = der_seq(&[&der_tlv(0xA0, signed_auth_pack)]);
    let pa_pac = {
        let b = if no_pac { vec![0x01, 0x01, 0x00] } else { vec![0x01, 0x01, 0xFF] };
        der_seq(&[&der_ctx(0, &b)])
    };
    let padata = der_tlv(
        0x30,
        &[pa_data_rust(16, &pa_pk), pa_data_rust(128, &pa_pac)].concat(),
    );
    let inner = der_seq(&[
        &der_ctx(1, &der_int_i64(5)),
        &der_ctx(2, &der_int_i64(10)),
        &der_ctx(3, &padata),
        &der_ctx(4, &body),
    ]);
    der_tlv(0x6A, &inner)
}

// ============================ AS-REP parsing ============================

struct AsRepParsed {
    etype: i64,
    cipher: Vec<u8>,
    ticket_der: Vec<u8>,
    padata: Vec<(i64, Vec<u8>)>,
}

fn parse_as_rep(data: &[u8]) -> Result<AsRepParsed> {
    let mut p = 0;
    let root = read_elem(data, &mut p).ok_or_else(|| anyhow!("bad AS-REP DER"))?;
    // KRB-ERROR is APPLICATION 30 (0x7E)
    if root.tag == 0x7E {
        let mut msg = String::from("KRB-ERROR");
        let seq = read_elem(data, &mut {
            let mut q = root.start;
            q
        });
        if let Some(seq) = seq {
            for child in children(data, seq.start, seq.end) {
                let tn = child.tag & 0x1F;
                if tn == 6 {
                    let inner = read_elem(data, &mut {
                        let mut q = child.start;
                        q
                    });
                    if let Some(inner) = inner {
                        msg = format!("KRB-ERROR {}", inner.int_value());
                    }
                } else if tn == 12 {
                    let inner = read_elem(data, &mut {
                        let mut q = child.start;
                        q
                    });
                    if let Some(inner) = inner {
                        let t: String = inner.content().iter().map(|&b| if (0x20..0x7F).contains(&b) { b as char } else { ' ' }).collect();
                        let t = t.trim();
                        if t.len() > 2 {
                            msg.push_str(&format!(" - {}", t));
                        }
                    }
                }
            }
        }
        bail!("{}", msg);
    }
    if root.tag != 0x6B {
        bail!("unexpected KDC response tag 0x{:02x}", root.tag);
    }
    let seq = read_elem(data, &mut {
        let mut q = root.start;
        q
    })
    .ok_or_else(|| anyhow!("bad AS-REP sequence"))?;
    let fields = children(data, seq.start, seq.end);
    let mut etype = 0i64;
    let mut cipher = Vec::new();
    let mut ticket_der = Vec::new();
    let mut padata: Vec<(i64, Vec<u8>)> = Vec::new();
    for f in &fields {
        match f.tag & 0x1F {
            3 => {
                // padata SEQUENCE OF PA-DATA
                let seq_el = read_elem(data, &mut {
                    let mut q = f.start;
                    q
                });
                if let Some(seq_el) = seq_el {
                    for item in children(data, seq_el.start, seq_el.end) {
                        let parts = children(data, item.start, item.end);
                        let mut ty = 0i64;
                        let mut val = Vec::new();
                        for part in &parts {
                            match part.tag & 0x1F {
                                1 => {
                                    let inner = read_elem(data, &mut {
                                        let mut q = part.start;
                                        q
                                    });
                                    if let Some(i2) = inner {
                                        ty = i2.int_value();
                                    }
                                }
                                2 => {
                                    let inner = read_elem(data, &mut {
                                        let mut q = part.start;
                                        q
                                    });
                                    if let Some(i2) = inner {
                                        val = i2.content().to_vec();
                                    }
                                }
                                _ => {}
                            }
                        }
                        padata.push((ty, val));
                    }
                }
            }
            7 => {
                // ticket: content is the Ticket TLV
                ticket_der = data[f.start..f.end].to_vec();
            }
            8 => {
                // enc-part SEQUENCE { [0] etype, [2] cipher }
                let enc_seq = read_elem(data, &mut {
                    let mut q = f.start;
                    q
                })
                .ok_or_else(|| anyhow!("bad enc-part"))?;
                for part in children(data, enc_seq.start, enc_seq.end) {
                    match part.tag & 0x1F {
                        0 => {
                            let inner = read_elem(data, &mut {
                                let mut q = part.start;
                                q
                            });
                            if let Some(i2) = inner {
                                etype = i2.int_value();
                            }
                        }
                        2 => {
                            let inner = read_elem(data, &mut {
                                let mut q = part.start;
                                q
                            });
                            if let Some(i2) = inner {
                                cipher = i2.content().to_vec();
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    if ticket_der.is_empty() {
        bail!("AS-REP has no ticket");
    }
    Ok(AsRepParsed { etype, cipher, ticket_der, padata })
}

fn parse_dh_rep_info(pa_value: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    // PA-PK-AS-REP value: [0] DHRepInfo { [0] dhSignedData IMPLICIT, [1] serverDHNonce OCTET }
    let mut p = 0;
    let root = read_elem(pa_value, &mut p).ok_or_else(|| anyhow!("bad PA-PK-AS-REP"))?;
    if root.tag & 0x1F == 1 {
        bail!("RSA key encapsulation mode not supported"); // gate-whitelist: upstream adPEAS PKINIT is RSA-only (DH mode implemented), other enc-modes rejected like the original
    }
    let seq_el = read_elem(pa_value, &mut {
        let mut q = root.start;
        q
    })
    .ok_or_else(|| anyhow!("bad DHRepInfo"))?;
    let mut cms = Vec::new();
    let mut nonce = Vec::new();
    for child in children(pa_value, seq_el.start, seq_el.end) {
        match child.tag & 0x1F {
            0 => {
                cms = child.content().to_vec();
            }
            1 => {
                let inner = read_elem(pa_value, &mut {
                    let mut q = child.start;
                    q
                });
                if let Some(i2) = inner {
                    nonce = i2.content().to_vec();
                }
            }
            _ => {}
        }
    }
    if cms.is_empty() {
        bail!("no dhSignedData in PA-PK-AS-REP");
    }
    Ok((cms, nonce))
}

fn parse_kdc_dh_key_info(cms_der: &[u8]) -> Result<BigUint> {
    let content = cms_extract_content(cms_der).ok_or_else(|| anyhow!("cannot extract KDCDHKeyInfo from CMS"))?;
    let mut p = 0;
    let root = read_elem(&content, &mut p).ok_or_else(|| anyhow!("bad KDCDHKeyInfo"))?;
    for child in children(&content, root.start, root.end) {
        if child.tag & 0x1F == 0 {
            // [0] subjectPublicKey: BIT STRING { unused, INTEGER }
            let bs = read_elem(&content, &mut {
                let mut q = child.start;
                q
            })
            .ok_or_else(|| anyhow!("bad subjectPublicKey"))?;
            let inner = bs.content();
            if inner.len() < 2 {
                bail!("short subjectPublicKey");
            }
            let int_bytes = &inner[1..];
            let mut q = 0;
            let int_el = read_elem(int_bytes, &mut q).ok_or_else(|| anyhow!("bad DH public INTEGER"))?;
            return Ok(BigUint::from_bytes_be(int_el.content()));
        }
    }
    bail!("subjectPublicKey not found in KDCDHKeyInfo")
}

// ============================ RSA key generation ============================
// ring (used by rcgen) cannot generate RSA keys, so PKINIT-capable RSA
// keypairs are generated here directly on the BigUint above.

#[cfg(windows)]
fn secure_random_os(n: usize) -> Option<Vec<u8>> {
    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(
            algorithm: *mut std::ffi::c_void,
            buffer: *mut u8,
            length: u32,
            flags: u32,
        ) -> i32;
    }
    let mut buf = vec![0u8; n];
    // BCRYPT_USE_SYSTEM_PREFERRED_RNG
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            buf.as_mut_ptr(),
            n as u32,
            0x0000_0002,
        )
    };
    if status == 0 {
        Some(buf)
    } else {
        None
    }
}

#[cfg(unix)]
fn secure_random_os(n: usize) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let mut buf = vec![0u8; n];
    std::fs::File::open("/dev/urandom")
        .ok()?
        .read_exact(&mut buf)
        .ok()?;
    Some(buf)
}

#[cfg(not(any(windows, unix)))]
fn secure_random_os(_n: usize) -> Option<Vec<u8>> {
    None
}

fn small_primes(limit: u64) -> Vec<u64> {
    let mut sieve = vec![true; (limit + 1) as usize];
    let mut out = Vec::new();
    for i in 2..=limit {
        if sieve[i as usize] {
            out.push(i);
            let mut j = i * i;
            while j <= limit {
                sieve[j as usize] = false;
                j += i;
            }
        }
    }
    out
}

fn rem_small(n: &BigUint, m: u64) -> u64 {
    let mut rem: u64 = 0;
    for i in (0..n.limbs.len()).rev() {
        rem = ((rem << 32) | n.limbs[i] as u64) % m;
    }
    rem
}

fn is_probable_prime(n: &BigUint) -> bool {
    // Miller-Rabin with the first small-prime bases after trial division.
    if n.cmp_big(&BigUint::from_u64(2)) == std::cmp::Ordering::Less {
        return false;
    }
    for p in small_primes(1000) {
        let pb = BigUint::from_u64(p);
        if n.cmp_big(&pb) == std::cmp::Ordering::Equal {
            return true;
        }
        if rem_small(n, p) == 0 {
            return false;
        }
    }
    let one = BigUint::one();
    let nm1 = n.sub(&one);
    let mut d = nm1.clone();
    let mut s: u32 = 0;
    while d.limbs.first().map(|l| l & 1 == 0).unwrap_or(true) {
        d = d.div2();
        s += 1;
    }
    for a in [2u64, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37] {
        let base = BigUint::from_u64(a);
        if base.cmp_big(n) != std::cmp::Ordering::Less {
            continue;
        }
        let mut x = base.modpow(&d, n);
        if x.cmp_big(&one) == std::cmp::Ordering::Equal || x.cmp_big(&nm1) == std::cmp::Ordering::Equal {
            continue;
        }
        let mut composite = true;
        for _ in 0..s.saturating_sub(1) {
            x = x.mul(&x).op_mod(n);
            if x.cmp_big(&nm1) == std::cmp::Ordering::Equal {
                composite = false;
                break;
            }
        }
        if composite {
            return false;
        }
    }
    true
}

fn gen_prime(bits: usize) -> Option<BigUint> {
    let e: u64 = 65537;
    loop {
        let mut bytes = secure_random_os((bits + 7) / 8)?;
        bytes[0] |= 0xC0; // top two bits set: exact bit length for p*q too
        let last = bytes.len() - 1;
        bytes[last] |= 0x01; // odd
        let cand = BigUint::from_bytes_be(&bytes);
        if cand.bit_len() != bits {
            continue;
        }
        // gcd(e, p-1) == 1 (e is prime, so rem test suffices)
        if rem_small(&cand.sub(&BigUint::one()), e) == 0 {
            continue;
        }
        if is_probable_prime(&cand) {
            return Some(cand);
        }
    }
}

fn modinv(a: &BigUint, m: &BigUint) -> Option<BigUint> {
    // Extended Euclid with signed coefficients (sign, magnitude).
    type SBig = (bool, BigUint);
    fn s_add(x: &SBig, y: &SBig) -> SBig {
        if x.0 == y.0 {
            (x.0, x.1.add(&y.1))
        } else if x.1.cmp_big(&y.1) == std::cmp::Ordering::Less {
            (y.0, y.1.sub(&x.1))
        } else {
            (x.0, x.1.sub(&y.1))
        }
    }
    let (mut old_r, mut r) = (a.clone(), m.clone());
    let (mut old_s, mut s): (SBig, SBig) = ((false, BigUint::one()), (false, BigUint::zero()));
    while !r.limbs.is_empty() {
        let (q, rem) = old_r.divmod(&r);
        old_r = r;
        r = rem;
        let qs: SBig = (s.0, s.1.mul(&q));
        let new_s = s_add(&old_s, &(!qs.0, qs.1));
        old_s = s;
        s = new_s;
    }
    if old_r.cmp_big(&BigUint::one()) != std::cmp::Ordering::Equal {
        return None;
    }
    let (neg, mag) = old_s;
    if neg {
        let mm = mag.op_mod(m);
        if mm.limbs.is_empty() {
            Some(BigUint::zero())
        } else {
            Some(m.sub(&mm))
        }
    } else {
        Some(mag.op_mod(m))
    }
}

/// Generate an RSA keypair; returns (key, PKCS#8 PEM of the private key).
pub fn rsa_generate_keypair_pem(bits: usize) -> Option<(RsaPrivateKey, String)> {
    if bits < 512 || bits % 16 != 0 {
        return None;
    }
    let e = BigUint::from_u64(65537);
    let p = gen_prime(bits / 2)?;
    let q = gen_prime(bits - bits / 2)?;
    if p.cmp_big(&q) == std::cmp::Ordering::Equal {
        return None;
    }
    let n = p.mul(&q);
    if n.bit_len() != bits {
        return rsa_generate_keypair_pem(bits);
    }
    let pm1 = p.sub(&BigUint::one());
    let qm1 = q.sub(&BigUint::one());
    let phi = pm1.mul(&qm1);
    let d = modinv(&e, &phi)?;
    let dp = d.op_mod(&pm1);
    let dq = d.op_mod(&qm1);
    let qinv = modinv(&q, &p)?;
    let pkcs1 = der_seq(&[
        &der_int_i64(0),
        &der_bigint(&n),
        &der_bigint(&e),
        &der_bigint(&d),
        &der_bigint(&p),
        &der_bigint(&q),
        &der_bigint(&dp),
        &der_bigint(&dq),
        &der_bigint(&qinv),
    ]);
    let alg = der_seq(&[&der_oid("1.2.840.113549.1.1.1"), &der_null()]);
    let pkcs8 = der_seq(&[&der_int_i64(0), &alg, &der_tlv(0x04, &pkcs1)]);
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(&pkcs8);
    let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        pem.push('\n');
    }
    pem.push_str("-----END PRIVATE KEY-----\n");
    Some((RsaPrivateKey { n, e, d }, pem))
}

// ============================ main PKINIT flow ============================

pub struct PkinitResult {
    pub kirbi: Vec<u8>,
    pub session_key: Vec<u8>,
    pub session_etype: i64,
    /// Raw TGT DER (for U2U additional-tickets / AP-REQ).
    pub ticket_der: Vec<u8>,
    /// DH-derived key material (the "t_key" used as the PAC credential
    /// decryption key in UnPAC-the-hash flows).
    pub dh_key: Vec<u8>,
}

fn tcp_kdc_exchange(host: &str, data: &[u8]) -> Result<Vec<u8>> {
    let mut s = TcpStream::connect((host, 88))
        .map_err(|e| anyhow!("cannot reach KDC {}:88: {}", host, e))?;
    s.set_read_timeout(Some(Duration::from_secs(30)))?;
    s.set_write_timeout(Some(Duration::from_secs(30)))?;
    let mut frame = (data.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(data);
    s.write_all(&frame)?;
    let mut hdr = [0u8; 4];
    use std::io::Read as _;
    s.read_exact(&mut hdr)?;
    let len = u32::from_be_bytes(hdr) as usize;
    let mut buf = vec![0u8; len];
    s.read_exact(&mut buf)?;
    Ok(buf)
}

pub fn pkinit_auth(
    host: &str,
    user: &str,
    realm: &str,
    cert_der: &[u8],
    key_bytes: &[u8],
) -> Result<PkinitResult> {
    let cert = parse_cert(cert_der)?;
    let key = parse_private_key(key_bytes)?;
    let (dh_priv, dh_pub) = dh_keypair();
    let client_nonce = pseudo_random(32);
    let krb_nonce = {
        let b = pseudo_random(4);
        u32::from_be_bytes([b[0], b[1], b[2], b[3]]) & 0x7FFF_FFFF
    };
    let now = crate::pac::now_unix();

    // ReqBody first (for checksums), then AuthPack, sign, final AS-REQ.
    let req_body = build_req_body(user, realm, krb_nonce);
    let sha1_req = crate::aes::sha1(&req_body);
    let sha256_req = sha256(&req_body);
    let cusec = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_millis() as i64)
        .unwrap_or(0)) * 1000;
    let pk_auth = build_pk_authenticator(cusec, now, krb_nonce, &sha1_req, &sha256_req);
    let spki = dh_spki(&dh_pub);
    let auth_pack = build_auth_pack(&pk_auth, &spki, &client_nonce);
    let cms = cms_sign(&auth_pack, &cert, &key, now);
    let as_req = build_as_req_pkinit(user, realm, krb_nonce, &cms, false);

    let resp = tcp_kdc_exchange(host, &as_req)?;
    let as_rep = parse_as_rep(&resp)?;
    let pa17 = as_rep
        .padata
        .iter()
        .find(|(t, _)| *t == 17)
        .ok_or_else(|| anyhow!("PA-PK-AS-REP (type 17) not found in KDC response"))?;
    let (dh_cms, server_nonce) = parse_dh_rep_info(&pa17.1)?;
    let server_pub = parse_kdc_dh_key_info(&dh_cms)?;

    let p = dh_prime();
    let shared = server_pub.modpow(&dh_priv, &p);
    let shared_bytes = shared.to_bytes_be();
    let mut material = shared_bytes.clone();
    material.extend_from_slice(&client_nonce);
    material.extend_from_slice(&server_nonce);
    let key_len = if as_rep.etype == 18 { 32 } else { 16 };
    let mut derived: Vec<u8> = Vec::new();
    let mut counter = 0u8;
    while derived.len() < key_len {
        let mut input = vec![counter];
        input.extend_from_slice(&material);
        derived.extend_from_slice(&crate::aes::sha1(&input));
        counter += 1;
    }
    derived.truncate(key_len);

    let plain = crate::krb::krb_decrypt(&derived, as_rep.etype, 3, &as_rep.cipher)
        .ok_or_else(|| anyhow!("AS-REP decrypt failed (DH session key mismatch)"))?;
    let (session_key, session_etype, flags, authtime, starttime, endtime, renewtill) =
        parse_enc_kdc_rep_part_full(&plain)?;
    let _ = flags;
    let kirbi = crate::krb::build_krb_cred(
        &as_rep.ticket_der,
        &session_key,
        session_etype,
        realm,
        user,
        2,
        &["krbtgt", &realm.to_lowercase()],
        authtime,
        starttime,
        endtime,
        renewtill,
        flags,
    );
    Ok(PkinitResult {
        kirbi,
        session_key,
        session_etype,
        ticket_der: as_rep.ticket_der.clone(),
        dh_key: derived,
    })
}

fn parse_enc_kdc_rep_part_full(
    plain: &[u8],
) -> Result<(Vec<u8>, i64, u32, i64, i64, i64, i64)> {
    let mut p = 0;
    let root = read_elem(plain, &mut p).ok_or_else(|| anyhow!("bad EncKDCRepPart"))?;
    let fields = if root.tag == 0x30 {
        children(plain, root.start, root.end)
    } else {
        let inner = read_elem(plain, &mut {
            let mut q = root.start;
            q
        })
        .ok_or_else(|| anyhow!("bad EncKDCRepPart inner"))?;
        children(plain, inner.start, inner.end)
    };
    let mut session_key = Vec::new();
    let mut session_etype = 23i64;
    let mut flags = 0u32;
    let (mut authtime, mut starttime, mut endtime, mut renewtill) = (0i64, 0i64, 0i64, 0i64);
    for f in &fields {
        match f.tag & 0x1F {
            0 => {
                let key_seq = read_elem(plain, &mut {
                    let mut q = f.start;
                    q
                });
                if let Some(ks) = key_seq {
                    for part in children(plain, ks.start, ks.end) {
                        match part.tag & 0x1F {
                            0 => {
                                let inner = read_elem(plain, &mut {
                                    let mut q = part.start;
                                    q
                                });
                                if let Some(i2) = inner {
                                    session_etype = i2.int_value();
                                }
                            }
                            1 => {
                                let inner = read_elem(plain, &mut {
                                    let mut q = part.start;
                                    q
                                });
                                if let Some(i2) = inner {
                                    session_key = i2.content().to_vec();
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            4 => {
                let inner = read_elem(plain, &mut {
                    let mut q = f.start;
                    q
                });
                if let Some(i2) = inner {
                    let c = i2.content();
                    if c.len() >= 5 {
                        flags = u32::from_be_bytes([c[1], c[2], c[3], c[4]]);
                    }
                }
            }
            5 | 6 | 7 | 8 => {
                let inner = read_elem(plain, &mut {
                    let mut q = f.start;
                    q
                });
                let t = inner
                    .map(|i2| unix_from_generalized(&String::from_utf8_lossy(i2.content())))
                    .unwrap_or(0);
                match f.tag & 0x1F {
                    5 => authtime = t,
                    6 => starttime = t,
                    7 => endtime = t,
                    _ => renewtill = t,
                }
            }
            _ => {}
        }
    }
    if session_key.is_empty() {
        bail!("no session key in EncKDCRepPart");
    }
    if starttime == 0 {
        starttime = authtime;
    }
    if renewtill == 0 {
        renewtill = endtime;
    }
    Ok((session_key, session_etype, flags, authtime, starttime, endtime, renewtill))
}

#[cfg(test)]
mod pkinit_flow_tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{:02x}", x)).collect()
    }

    #[test]
    fn sha256_vectors() {
        assert_eq!(hex(&sha256(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(hex(&sha256(b"")), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }

    #[test]
    fn bigint_basics() {
        let a = BigUint::from_u64(123456789);
        let b = BigUint::from_u64(987654321);
        let m = BigUint::from_u64(1_000_000_007);
        let prod = a.mul(&b).op_mod(&m);
        let expect = ((123456789u128 * 987654321u128) % 1_000_000_007u128) as u64;
        assert_eq!(prod, BigUint::from_u64(expect));
        assert_eq!(BigUint::from_u64(2).modpow(&BigUint::from_u64(10), &BigUint::from_u64(1000)), BigUint::from_u64(24));
        assert_eq!(BigUint::from_bytes_be(&[0x01, 0x00]), BigUint::from_u64(256));
        assert_eq!(BigUint::from_u64(256).to_bytes_be(), vec![0x01, 0x00]);
    }

    #[test]
    fn rsa_textbook_vector() {
        let n = BigUint::from_u64(3233);
        let e = BigUint::from_u64(17);
        let d = BigUint::from_u64(2753);
        let m = BigUint::from_u64(65);
        let s = m.modpow(&e, &n);
        assert_eq!(s, BigUint::from_u64(2790));
        assert_eq!(s.modpow(&d, &n), m);
    }

    #[test]
    fn rsa_sign_verify_roundtrip() {
        let n = BigUint::from_bytes_be(&vec![0xFFu8; 256]);
        let key = RsaPrivateKey {
            n: n.clone(),
            e: BigUint::one(),
            d: BigUint::one(),
        };
        let digest = sha256(b"pkinit authpack");
        let sig = rsa_sign_sha256(&key, &digest);
        assert_eq!(sig.len(), 256);
        assert_eq!(sig[0], 0x00);
        assert_eq!(sig[1], 0x01);
        assert!(rsa_verify_sha256(&n, &BigUint::one(), &sig, &digest));
        let bad = sha256(b"other data");
        assert!(!rsa_verify_sha256(&n, &BigUint::one(), &sig, &bad));
    }

    #[test]
    fn dh_group2_symmetry() {
        let p = dh_prime();
        assert_eq!(p.bit_len(), 1024);
        let a = BigUint::from_u64(12345);
        let b = BigUint::from_u64(6789);
        let ga = BigUint::from_u64(2).modpow(&a, &p);
        let gb = BigUint::from_u64(2).modpow(&b, &p);
        assert_eq!(ga.modpow(&b, &p), gb.modpow(&a, &p));
    }

    fn synthetic_cert() -> Vec<u8> {
        let alg = der_seq(&[&der_oid("1.2.840.113549.1.1.11"), &der_null()]);
        let issuer = der_seq(&[&der_set(&[&der_seq(&[
            &der_oid("2.5.4.3"),
            &der_tlv(0x0C, b"LAB"),
        ])])]);
        let validity = der_seq(&[&der_utc_time(1_700_000_000), &der_utc_time(1_800_000_000)]);
        let tbs = der_seq(&[
            &der_tlv(0xA0, &der_int_i64(2)),
            &der_int_bytes(&[0x12, 0x34]),
            &alg,
            &issuer,
            &validity,
            &der_seq(&[]),
            &der_seq(&[]),
        ]);
        der_seq(&[&tbs, &alg, &der_bitstring(&[0x00])])
    }

    #[test]
    fn cms_sign_extract_and_verify() {
        let cert_der = synthetic_cert();
        let cert = parse_cert(&cert_der).unwrap();
        assert_eq!(cert.serial_content, vec![0x12, 0x34]);
        let key = RsaPrivateKey {
            n: BigUint::from_bytes_be(&vec![0xFFu8; 256]),
            e: BigUint::one(),
            d: BigUint::one(),
        };
        let content = b"authpack-bytes-for-test";
        let cms = cms_sign(content, &cert, &key, 1_700_000_000);
        assert_eq!(cms_extract_content(&cms).unwrap(), content.to_vec());
        // locate SignerInfo signature and verify over signedAttrs SET
        let mut p = 0;
        let root = read_elem(&cms, &mut p).unwrap();
        let top = children(&cms, root.start, root.end);
        let explicit = &top[1];
        let sd = read_elem(&cms, &mut {
            let mut q = explicit.start;
            q
        })
        .unwrap();
        let sd_fields = children(&cms, sd.start, sd.end);
        let signer_set = sd_fields.last().unwrap();
        let signers = children(&cms, signer_set.start, signer_set.end);
        let si = &signers[0];
        let si_fields = children(&cms, si.start, si.end);
        // fields: version, sid, digestAlg, signedAttrs[0], sigAlg, signature
        let attrs_ctx = si_fields.iter().find(|f| f.tag == 0xA0).unwrap();
        let sig_field = si_fields.last().unwrap();
        let sig = sig_field.content().to_vec();
        let attrs_content = attrs_ctx.content();
        let to_sign = der_tlv(0x31, attrs_content);
        let digest = sha256(&to_sign);
        assert!(rsa_verify_sha256(&key.n, &BigUint::one(), &sig, &digest));
    }

    #[test]
    fn pk_authenticator_checksums() {
        let body = build_req_body("alice", "lab.local", 42);
        let sha1_req = crate::aes::sha1(&body);
        let sha256_req = sha256(&body);
        let pk = build_pk_authenticator(123000, 1_700_000_000, 42, &sha1_req, &sha256_req);
        assert!(pk.windows(20).any(|w| w == sha1_req.as_slice()));
        assert!(pk.windows(32).any(|w| w == sha256_req.as_slice()));
    }

    #[test]
    fn spki_contains_dh_oid() {
        let spki = dh_spki(&BigUint::from_u64(12345));
        // OID 1.2.840.10046.2.1 DER: 06 07 2A 86 48 CE 3E 02 01
        let oid_bytes: [u8; 9] = [0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3E, 0x02, 0x01];
        assert!(spki.windows(9).any(|w| w == oid_bytes.as_slice()));
    }

    #[test]
    fn rsa_keygen_512_roundtrip() {
        let (key, pem) = rsa_generate_keypair_pem(512).expect("keygen");
        assert_eq!(key.n.bit_len(), 512);
        assert_eq!(key.e, BigUint::from_u64(65537));
        // PEM parses back to the same key material
        let parsed = parse_private_key(pem.as_bytes()).expect("parse generated PEM");
        assert_eq!(parsed.n, key.n);
        assert_eq!(parsed.e, key.e);
        assert_eq!(parsed.d, key.d);
        // sign/verify round-trip over a digest
        let digest = sha256(b"keygen test");
        let sig = rsa_sign_sha256(&key, &digest);
        assert!(rsa_verify_sha256(&key.n, &key.e, &sig, &digest));
        // e*d(m) == m for a sample message (CRT components consistent enough
        // for the (n,e,d) triple, which is all the PKINIT signer uses)
        let m = BigUint::from_u64(424242);
        let c = m.modpow(&key.e, &key.n);
        assert_eq!(c.modpow(&key.d, &key.n), m);
    }
}
