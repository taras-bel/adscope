// aes.rs — AES-128/256 + Kerberos AES-CTS-HMAC-SHA1 (RFC 3961/3962),
// ported from adPEAS Kerberos-Crypto.ps1 (Invoke-NFold, Get-AESDerivedKey,
// Invoke-AESCBC-CTS, Encrypt/Decrypt-AESCTS, Get-AESKeyFromPassword).

// ============================ SHA-1 / HMAC-SHA1 ============================

pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bitlen = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for i in 0..80 {
            let (f, k) = match i / 20 {
                0 => ((b & c) | (!b & d), 0x5A827999u32),
                1 => (b ^ c ^ d, 0x6ED9EBA1),
                2 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(w[i]);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, w) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
    }
    out
}

pub fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut k = vec![0u8; 64];
    if key.len() > 64 {
        let h = sha1(key);
        k[..20].copy_from_slice(&h);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    inner.extend_from_slice(data);
    let ih = sha1(&inner);
    let mut outer: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    outer.extend_from_slice(&ih);
    sha1(&outer)
}

pub fn pbkdf2_hmac_sha1(password: &[u8], salt: &[u8], iterations: u32, out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut block = 1u32;
    while out.len() < out_len {
        let mut msg = salt.to_vec();
        msg.extend_from_slice(&block.to_be_bytes());
        let mut u = hmac_sha1(password, &msg);
        let mut t = u;
        for _ in 1..iterations {
            u = hmac_sha1(password, &u);
            for i in 0..20 {
                t[i] ^= u[i];
            }
        }
        out.extend_from_slice(&t);
        block += 1;
    }
    out.truncate(out_len);
    out
}

// ============================ AES block cipher ============================

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            p ^= a;
        }
        a = (a << 1) ^ if a & 0x80 != 0 { 0x1b } else { 0 };
        b >>= 1;
    }
    p
}

fn gf_inv(x: u8) -> u8 {
    if x == 0 {
        return 0;
    }
    for y in 1..=255u8 {
        if gf_mul(x, y) == 1 {
            return y;
        }
    }
    0
}

fn sbox_byte(x: u8) -> u8 {
    let inv = gf_inv(x);
    inv ^ inv.rotate_left(1) ^ inv.rotate_left(2) ^ inv.rotate_left(3) ^ inv.rotate_left(4) ^ 0x63
}

fn inv_sbox_byte(x: u8) -> u8 {
    for y in 0..=255u8 {
        if sbox_byte(y) == x {
            return y;
        }
    }
    0
}

pub struct Aes {
    rk: Vec<[u8; 16]>, // round keys, Nr+1 of them
    nr: usize,
}

impl Aes {
    pub fn new(key: &[u8]) -> Self {
        let nk = key.len() / 4;
        let nr = nk + 6;
        // key expansion words
        let mut w: Vec<[u8; 4]> = Vec::with_capacity(4 * (nr + 1));
        for i in 0..nk {
            w.push([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
        }
        let mut rcon = 1u8;
        for i in nk..4 * (nr + 1) {
            let mut temp = w[i - 1];
            if i % nk == 0 {
                temp = [
                    sbox_byte(temp[1]) ^ rcon,
                    sbox_byte(temp[2]),
                    sbox_byte(temp[3]),
                    sbox_byte(temp[0]),
                ];
                rcon = gf_mul(rcon, 2);
            } else if nk > 6 && i % nk == 4 {
                temp = [sbox_byte(temp[0]), sbox_byte(temp[1]), sbox_byte(temp[2]), sbox_byte(temp[3])];
            }
            let prev = w[i - nk];
            w.push([prev[0] ^ temp[0], prev[1] ^ temp[1], prev[2] ^ temp[2], prev[3] ^ temp[3]]);
        }
        let mut rk = Vec::with_capacity(nr + 1);
        for r in 0..=nr {
            let mut k = [0u8; 16];
            for c in 0..4 {
                k[4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
            }
            rk.push(k);
        }
        Aes { rk, nr }
    }

    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        let mut s = *block;
        add_rk(&mut s, &self.rk[0]);
        for r in 1..self.nr {
            sub_bytes(&mut s, false);
            shift_rows(&mut s);
            mix_columns(&mut s);
            add_rk(&mut s, &self.rk[r]);
        }
        sub_bytes(&mut s, false);
        shift_rows(&mut s);
        add_rk(&mut s, &self.rk[self.nr]);
        *block = s;
    }

    pub fn decrypt_block(&self, block: &mut [u8; 16]) {
        let mut s = *block;
        add_rk(&mut s, &self.rk[self.nr]);
        for r in (1..self.nr).rev() {
            inv_shift_rows(&mut s);
            sub_bytes(&mut s, true);
            add_rk(&mut s, &self.rk[r]);
            inv_mix_columns(&mut s);
        }
        inv_shift_rows(&mut s);
        sub_bytes(&mut s, true);
        add_rk(&mut s, &self.rk[0]);
        *block = s;
    }
}

fn add_rk(s: &mut [u8; 16], rk: &[u8; 16]) {
    for i in 0..16 {
        s[i] ^= rk[i];
    }
}

fn sub_bytes(s: &mut [u8; 16], inverse: bool) {
    for b in s.iter_mut() {
        *b = if inverse { inv_sbox_byte(*b) } else { sbox_byte(*b) };
    }
}

fn shift_rows(s: &mut [u8; 16]) {
    let t = *s;
    for c in 0..4 {
        for r in 0..4 {
            s[r + 4 * c] = t[r + 4 * ((c + r) % 4)];
        }
    }
}

fn inv_shift_rows(s: &mut [u8; 16]) {
    let t = *s;
    for c in 0..4 {
        for r in 0..4 {
            s[r + 4 * c] = t[r + 4 * ((c + 4 - r) % 4)];
        }
    }
}

fn mix_columns(s: &mut [u8; 16]) {
    for c in 0..4 {
        let col = [s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]];
        s[4 * c] = gf_mul(col[0], 2) ^ gf_mul(col[1], 3) ^ col[2] ^ col[3];
        s[4 * c + 1] = col[0] ^ gf_mul(col[1], 2) ^ gf_mul(col[2], 3) ^ col[3];
        s[4 * c + 2] = col[0] ^ col[1] ^ gf_mul(col[2], 2) ^ gf_mul(col[3], 3);
        s[4 * c + 3] = gf_mul(col[0], 3) ^ col[1] ^ col[2] ^ gf_mul(col[3], 2);
    }
}

fn inv_mix_columns(s: &mut [u8; 16]) {
    for c in 0..4 {
        let col = [s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]];
        s[4 * c] = gf_mul(col[0], 14) ^ gf_mul(col[1], 11) ^ gf_mul(col[2], 13) ^ gf_mul(col[3], 9);
        s[4 * c + 1] = gf_mul(col[0], 9) ^ gf_mul(col[1], 14) ^ gf_mul(col[2], 11) ^ gf_mul(col[3], 13);
        s[4 * c + 2] = gf_mul(col[0], 13) ^ gf_mul(col[1], 9) ^ gf_mul(col[2], 14) ^ gf_mul(col[3], 11);
        s[4 * c + 3] = gf_mul(col[0], 11) ^ gf_mul(col[1], 13) ^ gf_mul(col[2], 9) ^ gf_mul(col[3], 14);
    }
}

// ============================ n-fold (RFC 3961) ============================

pub fn nfold(input: &[u8], out_bytes: usize) -> Vec<u8> {
    let inbits = input.len() as i64;
    let outbits = out_bytes as i64;
    let gcd = |mut a: i64, mut b: i64| {
        while b != 0 {
            let c = b;
            b = a % b;
            a = c;
        }
        a
    };
    let g = gcd(outbits, inbits);
    let lcm = outbits * inbits / g;
    let mut out = vec![0u8; out_bytes];
    let mut byte: i64 = 0;
    let inbits_bits = inbits * 8;
    let mut i = lcm - 1;
    while i >= 0 {
        let msbit = ((inbits_bits - 1)
            + ((inbits_bits + 13) * (i / inbits))
            + ((inbits - (i % inbits)) * 8))
            % inbits_bits;
        let msbit_byte = msbit / 8;
        let msbit_bit = msbit & 7;
        let idx1 = ((inbits - 1 - msbit_byte) % inbits + inbits) % inbits;
        let idx2 = ((inbits - msbit_byte) % inbits + inbits) % inbits;
        let combined = ((input[idx1 as usize] as i64) << 8) | input[idx2 as usize] as i64;
        let shifted = (combined >> (msbit_bit + 1)) & 0xFF;
        byte += shifted;
        let out_idx = (i % outbits) as usize;
        byte += out[out_idx] as i64;
        out[out_idx] = (byte & 0xFF) as u8;
        byte >>= 8;
        i -= 1;
    }
    if byte > 0 {
        let mut j = outbits - 1;
        while j >= 0 {
            byte += out[j as usize] as i64;
            out[j as usize] = (byte & 0xFF) as u8;
            byte >>= 8;
            j -= 1;
        }
    }
    out
}

/// DK derivation: iterate AES-ECB encrypt over the n-folded constant.
pub fn aes_derive_key(base_key: &[u8], constant: &[u8], key_len: usize) -> Vec<u8> {
    let aes = Aes::new(base_key);
    let mut cur = nfold(constant, 16);
    let mut out = Vec::new();
    while out.len() < key_len {
        let mut block: [u8; 16] = cur[..16].try_into().unwrap();
        aes.encrypt_block(&mut block);
        out.extend_from_slice(&block);
        cur = block.to_vec();
    }
    out.truncate(key_len);
    out
}

fn usage_constant(usage: u32, suffix: u8) -> [u8; 5] {
    let mut c = [0u8; 5];
    c[..4].copy_from_slice(&usage.to_be_bytes());
    c[4] = suffix;
    c
}

// ============================ CBC-CTS (CS3, upstream logic) ============================

const BS: usize = 16;

fn cbc_encrypt_padded(aes: &Aes, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut prev = [0u8; 16];
    for chunk in data.chunks(16) {
        let mut block = [0u8; 16];
        block[..chunk.len()].copy_from_slice(chunk);
        for i in 0..16 {
            block[i] ^= prev[i];
        }
        aes.encrypt_block(&mut block);
        out.extend_from_slice(&block);
        prev = block;
    }
    out
}

fn cbc_decrypt_padded(aes: &Aes, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut prev = [0u8; 16];
    for chunk in data.chunks(16) {
        let mut block = [0u8; 16];
        block[..chunk.len()].copy_from_slice(chunk);
        let cipher = block;
        aes.decrypt_block(&mut block);
        for i in 0..16 {
            block[i] ^= prev[i];
        }
        out.extend_from_slice(&block);
        prev = cipher;
    }
    out
}

pub fn aes_cts_encrypt(key: &[u8], data: &[u8]) -> Vec<u8> {
    let aes = Aes::new(key);
    let pad_len = (BS - (data.len() % BS)) % BS;
    let mut padded = data.to_vec();
    padded.extend_from_slice(&vec![0u8; pad_len]);
    let ctext = cbc_encrypt_padded(&aes, &padded);
    if data.len() > BS {
        let last_len = if data.len() % BS == 0 { BS } else { data.len() % BS };
        let before = ctext.len() - 32;
        let mut result = Vec::with_capacity(data.len());
        result.extend_from_slice(&ctext[..before]);
        result.extend_from_slice(&ctext[ctext.len() - BS..]);
        result.extend_from_slice(&ctext[ctext.len() - 2 * BS..ctext.len() - 2 * BS + last_len]);
        result
    } else {
        ctext[..data.len()].to_vec()
    }
}

pub fn aes_cts_decrypt(key: &[u8], data: &[u8]) -> Vec<u8> {
    let aes = Aes::new(key);
    if data.len() <= BS {
        let mut padded = data.to_vec();
        padded.extend_from_slice(&vec![0u8; BS - data.len()]);
        let pt = cbc_decrypt_padded(&aes, &padded);
        return pt[..data.len()].to_vec();
    }
    let last_len = if data.len() % BS == 0 { BS } else { data.len() % BS };
    let cn_off = data.len() - BS - last_len;
    let cn = &data[cn_off..cn_off + BS];
    let cn_partial = &data[cn_off + BS..];
    // intermediate = ECB-decrypt(Cn)
    let mut intermediate: [u8; 16] = cn.try_into().unwrap();
    aes.decrypt_block(&mut intermediate);
    // Cn-1 full = partial || intermediate tail
    let mut cnm1_full = [0u8; 16];
    cnm1_full[..last_len].copy_from_slice(cn_partial);
    cnm1_full[last_len..].copy_from_slice(&intermediate[last_len..]);
    // Pn = intermediate[..lastLen] XOR CnMinus1Partial
    let mut pn = vec![0u8; last_len];
    for i in 0..last_len {
        pn[i] = intermediate[i] ^ cn_partial[i];
    }
    // IV for Cn-1
    let iv = if data.len() > 2 * BS {
        let s = data.len() - BS - last_len - BS;
        let mut v = [0u8; 16];
        v.copy_from_slice(&data[s..s + BS]);
        v
    } else {
        [0u8; 16]
    };
    let mut pnm1_int = cnm1_full;
    aes.decrypt_block(&mut pnm1_int);
    let mut pnm1 = [0u8; 16];
    for i in 0..16 {
        pnm1[i] = pnm1_int[i] ^ iv[i];
    }
    let mut result = Vec::with_capacity(data.len());
    if data.len() > 2 * BS {
        let before_len = data.len() - BS - last_len;
        let before = cbc_decrypt_padded(&aes, &data[..before_len]);
        result.extend_from_slice(&before);
    }
    result.extend_from_slice(&pnm1);
    result.extend_from_slice(&pn);
    result
}

// ============================ Kerberos AES (RFC 3962) ============================

const KE_SUFFIX: u8 = 0xAA;
const KI_SUFFIX: u8 = 0x55;
const KC_SUFFIX: u8 = 0x99;

pub fn kerberos_aes_encrypt(key: &[u8], usage: u32, data: &[u8], confounder: &[u8; 16]) -> Vec<u8> {
    let ke = aes_derive_key(key, &usage_constant(usage, KE_SUFFIX), key.len());
    let ki = aes_derive_key(key, &usage_constant(usage, KI_SUFFIX), key.len());
    let mut plain = confounder.to_vec();
    plain.extend_from_slice(data);
    let encrypted = aes_cts_encrypt(&ke, &plain);
    let mac = hmac_sha1(&ki, &plain);
    let mut out = encrypted;
    out.extend_from_slice(&mac[..12]);
    out
}

pub fn kerberos_aes_decrypt(key: &[u8], usage: u32, cipher: &[u8]) -> Option<Vec<u8>> {
    if cipher.len() < 16 + 12 {
        return None;
    }
    let (encrypted, checksum) = cipher.split_at(cipher.len() - 12);
    let ke = aes_derive_key(key, &usage_constant(usage, KE_SUFFIX), key.len());
    let ki = aes_derive_key(key, &usage_constant(usage, KI_SUFFIX), key.len());
    let plain = aes_cts_decrypt(&ke, encrypted);
    let mac = hmac_sha1(&ki, &plain);
    if mac[..12] != checksum[..] {
        return None;
    }
    Some(plain[16..].to_vec())
}

/// Standalone Kerberos checksum for AES (usage | 0x99 -> Kc, HMAC-SHA1-96).
pub fn kerberos_aes_checksum(key: &[u8], usage: u32, data: &[u8]) -> Vec<u8> {
    let kc = aes_derive_key(key, &usage_constant(usage, KC_SUFFIX), key.len());
    hmac_sha1(&kc, data)[..12].to_vec()
}

/// RFC 3962 password key: DK(PBKDF2(pw, REALM+user, 4096), "kerberos").
pub fn aes_key_from_password(password: &str, realm: &str, user: &str, key_len: usize) -> Vec<u8> {
    let salt = format!("{}{}", realm.to_uppercase(), user);
    let base = pbkdf2_hmac_sha1(password.as_bytes(), salt.as_bytes(), 4096, key_len);
    aes_derive_key(&base, b"kerberos", key_len)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{:02x}", x)).collect()
    }

    #[test]
    fn sha1_vector() {
        assert_eq!(hex(&sha1(b"abc")), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(hex(&sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    }

    #[test]
    fn aes128_fips197() {
        let key: Vec<u8> = (0u8..16).collect();
        let aes = Aes::new(&key);
        let mut block: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
            0xff,
        ];
        aes.encrypt_block(&mut block);
        assert_eq!(hex(&block), "69c4e0d86a7b0430d8cdb78070b4c55a");
        aes.decrypt_block(&mut block);
        assert_eq!(hex(&block), "00112233445566778899aabbccddeeff");
    }

    #[test]
    fn aes256_fips197() {
        let key: Vec<u8> = (0u8..32).collect();
        let aes = Aes::new(&key);
        let mut block: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
            0xff,
        ];
        aes.encrypt_block(&mut block);
        assert_eq!(hex(&block), "8ea2b7ca516745bfeafc49904b496089");
        aes.decrypt_block(&mut block);
        assert_eq!(hex(&block), "00112233445566778899aabbccddeeff");
    }

    #[test]
    fn cts_roundtrip_lengths() {
        // Kerberos AES plaintexts are always >= 17 bytes (16-byte confounder + data);
        // a lone partial block (<16 bytes) is not CTS-invertible (same as upstream).
        let key = vec![0x42u8; 16];
        for len in [16usize, 17, 31, 32, 33, 47, 48, 64, 100] {
            let data: Vec<u8> = (0..len).map(|i| (i * 7 % 256) as u8).collect();
            let ct = aes_cts_encrypt(&key, &data);
            assert_eq!(ct.len(), len, "len {}", len);
            let pt = aes_cts_decrypt(&key, &ct);
            assert_eq!(pt, data, "len {}", len);
        }
    }

    #[test]
    fn kerberos_aes_roundtrip() {
        let key = vec![0x11u8; 32];
        let conf = [0xABu8; 16];
        let ct = kerberos_aes_encrypt(&key, 2, b"ticket plaintext here", &conf);
        let pt = kerberos_aes_decrypt(&key, 2, &ct).unwrap();
        assert_eq!(pt, b"ticket plaintext here");
        assert!(kerberos_aes_decrypt(&key, 3, &ct).is_none());
        let mut bad = ct.clone();
        bad[3] ^= 0xFF;
        assert!(kerberos_aes_decrypt(&key, 2, &bad).is_none());
    }

    #[test]
    fn dk_shape() {
        let a = aes_derive_key(&[0x22u8; 16], &[0u8, 0, 0, 2, 0xAA], 16);
        let b = aes_derive_key(&[0x22u8; 16], &[0u8, 0, 0, 2, 0xAA], 16);
        assert_eq!(a, b);
        assert_eq!(a.len(), 16);
        let c = aes_derive_key(&[0x22u8; 32], &[0u8, 0, 0, 2, 0xAA], 32);
        assert_eq!(c.len(), 32);
    }

    #[test]
    fn pbkdf2_rfc6070() {
        // RFC 6070: P="password", S="salt", c=1, dkLen=20
        assert_eq!(
            hex(&pbkdf2_hmac_sha1(b"password", b"salt", 1, 20)),
            "0c60c80f961f0e71f3a9b524af6012062fe037a6"
        );
    }
}
