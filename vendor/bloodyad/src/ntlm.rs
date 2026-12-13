// ntlm.rs — NTLMSSP (NTLMv2) messages and the crypto behind them:
// MD4 NT-hash, HMAC-MD5, RC4.

use md4::{Digest, Md4};

pub fn md5(data: &[u8]) -> [u8; 16] {
    let d = md5::compute(data);
    let mut r = [0u8; 16];
    r.copy_from_slice(d.as_ref());
    r
}

pub fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..16].copy_from_slice(&md5(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = ipad.to_vec();
    inner.extend_from_slice(data);
    let ih = md5(&inner);
    let mut outer = opad.to_vec();
    outer.extend_from_slice(&ih);
    md5(&outer)
}

/// NT password hash = MD4(UTF-16LE(password)).
pub fn nt_hash(password: &str) -> [u8; 16] {
    let utf16: Vec<u8> = password.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let mut h = Md4::new();
    h.update(&utf16);
    let out = h.finalize();
    let mut r = [0u8; 16];
    r.copy_from_slice(&out);
    r
}

pub fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut s: [u8; 256] = [0; 256];
    for (i, v) in s.iter_mut().enumerate() {
        *v = i as u8;
    }
    let mut j = 0usize;
    for i in 0..256 {
        j = (j + s[i] as usize + key[i % key.len()] as usize) & 0xFF;
        s.swap(i, j);
    }
    let mut out = Vec::with_capacity(data.len());
    let (mut i, mut j) = (0usize, 0usize);
    for &b in data {
        i = (i + 1) & 0xFF;
        j = (j + s[i] as usize) & 0xFF;
        s.swap(i, j);
        out.push(b ^ s[(s[i] as usize + s[j] as usize) & 0xFF]);
    }
    out
}

pub fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

pub fn parse_hex(s: &str) -> Option<Vec<u8>> {
    let clean: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if clean.len() % 2 != 0 { return None; }
    (0..clean.len() / 2)
        .map(|i| u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16).ok())
        .collect()
}

// ---------------------------------------------------------------------------
// NTLMSSP messages
// ---------------------------------------------------------------------------

pub fn type1_message() -> Vec<u8> {
    let mut m = b"NTLMSSP\0".to_vec();
    m.extend_from_slice(&1u32.to_le_bytes());
    let flags: u32 = 0x0000_8207; // OEM|UNICODE|REQUEST_TARGET|NTLM|ALWAYS_SIGN
    m.extend_from_slice(&flags.to_le_bytes());
    m.extend_from_slice(&[0u8; 8]); // domain fields
    m.extend_from_slice(&[0u8; 8]); // workstation fields
    m
}

/// Returns (server challenge, target info) from a Type2 message.
pub fn parse_type2(msg: &[u8]) -> Option<([u8; 8], Vec<u8>)> {
    if msg.len() < 32 || &msg[0..8] != b"NTLMSSP\0" { return None; }
    if u32::from_le_bytes([msg[8], msg[9], msg[10], msg[11]]) != 2 { return None; }
    let mut chal = [0u8; 8];
    chal.copy_from_slice(&msg[24..32]);
    let mut ti = Vec::new();
    if msg.len() >= 48 {
        let ti_len = u16::from_le_bytes([msg[40], msg[41]]) as usize;
        let ti_off = u32::from_le_bytes([msg[44], msg[45], msg[46], msg[47]]) as usize;
        if ti_len > 0 && ti_off + ti_len <= msg.len() {
            ti = msg[ti_off..ti_off + ti_len].to_vec();
        }
    }
    Some((chal, ti))
}

pub struct NtlmV2 {
    pub response: Vec<u8>,
    pub nt_proof: [u8; 16],
    pub session_key: [u8; 16],
}

/// Compute the NTLMv2 response (MS-NLMP 3.3.2).
pub fn ntlmv2_response(
    nt: &[u8; 16], user: &str, domain: &str,
    server_challenge: &[u8; 8], target_info: &[u8],
    timestamp: u64, client_challenge: [u8; 8],
) -> NtlmV2 {
    // NTLMv2 hash = HMAC-MD5(NT hash, UPPER(user) || domain) in UTF-16LE
    let mut vin = Vec::new();
    for u in user.to_uppercase().encode_utf16() { vin.extend_from_slice(&u.to_le_bytes()); }
    for u in domain.encode_utf16() { vin.extend_from_slice(&u.to_le_bytes()); }
    let v2hash = hmac_md5(nt, &vin);

    let mut blob = Vec::new();
    blob.extend_from_slice(&[0x01, 0x01, 0x00, 0x00]); // blob header
    blob.extend_from_slice(&[0u8; 4]);
    blob.extend_from_slice(&timestamp.to_le_bytes());
    blob.extend_from_slice(&client_challenge);
    blob.extend_from_slice(&[0u8; 4]);
    blob.extend_from_slice(target_info);
    blob.extend_from_slice(&[0u8; 4]);

    let mut proof_input = server_challenge.to_vec();
    proof_input.extend_from_slice(&blob);
    let nt_proof = hmac_md5(&v2hash, &proof_input);

    let mut response = nt_proof.to_vec();
    response.extend_from_slice(&blob);
    let session_key = hmac_md5(&v2hash, &nt_proof);
    NtlmV2 { response, nt_proof, session_key }
}

pub fn type3_message(user: &str, domain: &str, workstation: &str, nt_response: &[u8]) -> Vec<u8> {
    let lm = vec![0u8; 24];
    let dom: Vec<u8> = domain.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
    let usr: Vec<u8> = user.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
    let ws: Vec<u8> = workstation.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();

    let mut header = b"NTLMSSP\0".to_vec();
    header.extend_from_slice(&3u32.to_le_bytes());
    let base = 64usize;
    let mut payload: Vec<u8> = Vec::new();
    {
        let push_field = |header: &mut Vec<u8>, data: &[u8], payload: &mut Vec<u8>| {
            header.extend_from_slice(&(data.len() as u16).to_le_bytes());
            header.extend_from_slice(&(data.len() as u16).to_le_bytes());
            header.extend_from_slice(&((base + payload.len()) as u32).to_le_bytes());
            payload.extend_from_slice(data);
        };
        push_field(&mut header, &lm, &mut payload);
        push_field(&mut header, nt_response, &mut payload);
        push_field(&mut header, &dom, &mut payload);
        push_field(&mut header, &usr, &mut payload);
        push_field(&mut header, &ws, &mut payload);
    }
    header.extend_from_slice(&[0u8; 8]); // session key fields (empty)
    header.extend_from_slice(&0x0000_8201u32.to_le_bytes()); // flags
    header.extend_from_slice(&payload);
    header
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nt_hash_known_vector() {
        // NT hash of "password"
        assert_eq!(hex(&nt_hash("password")), "8846f7eaee8fb117ad06bdd830b7586c");
    }

    #[test]
    fn md5_and_hmac_md5_vectors() {
        assert_eq!(hex(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        // RFC 2202 HMAC-MD5 test case 1
        let key = [0x0bu8; 16];
        assert_eq!(hex(&hmac_md5(&key, b"Hi There")), "9294727a3638bb1c13f48ef8158bfc9d");
    }

    #[test]
    fn rc4_vector() {
        // Classic RC4 test: key "Key", plaintext "Plaintext"
        assert_eq!(hex(&rc4(b"Key", b"Plaintext")), "bbf316e8d940af0ad3");
    }

    #[test]
    fn ntlmv2_shape() {
        let nt = nt_hash("Passw0rd");
        let target_info = [2u8, 0, 4, 0, b'T', b'E', b'S', b'T', 0, 0, 0, 0];
        let v = ntlmv2_response(&nt, "alice", "TEST", &[1,2,3,4,5,6,7,8], &target_info, 0x01d0000000000000, [9u8; 8]);
        assert_eq!(v.response.len(), 16 + 28 + target_info.len() + 4);
        assert_eq!(&v.response[..16], &v.nt_proof);
        assert_eq!(&v.response[16..20], &[0x01, 0x01, 0x00, 0x00]);
    }

    #[test]
    fn type2_parsing() {
        // minimal Type2: sig, type, target fields, flags, challenge, reserved, target info fields
        let mut m = b"NTLMSSP\0".to_vec();
        m.extend_from_slice(&2u32.to_le_bytes());
        m.extend_from_slice(&[0u8; 8]);
        m.extend_from_slice(&0x8201u32.to_le_bytes());
        m.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11]);
        m.extend_from_slice(&[0u8; 8]);
        let ti = [2u8, 0, 2, 0, b'T', b'L', 0, 0, 0, 0];
        m.extend_from_slice(&(ti.len() as u16).to_le_bytes());
        m.extend_from_slice(&(ti.len() as u16).to_le_bytes());
        m.extend_from_slice(&48u32.to_le_bytes());
        m.extend_from_slice(&ti);
        let (chal, parsed_ti) = parse_type2(&m).unwrap();
        assert_eq!(chal, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11]);
        assert_eq!(parsed_ti, ti);
    }
}
