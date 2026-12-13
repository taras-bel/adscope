// gpp.rs — Group Policy Preferences cpassword extraction and decryption.
//
// GPPcpassword values are AES-256-CBC encrypted (zero IV, PKCS#7 padding,
// UTF-16LE plaintext) with the published Microsoft GPP key below
// (MS14-025). Parsing is a small tolerant attribute scanner (Groups.xml
// is machine-generated; no full XML parser needed).

use anyhow::{bail, Result};
use base64::Engine as _;

const GPP_KEY: [u8; 32] = [
    0x4e, 0x99, 0x06, 0xe8, 0xfc, 0xb6, 0x6c, 0xc9, 0xba, 0x50, 0xe4, 0x85, 0x3c, 0x13, 0xd1, 0xc7,
    0x4a, 0xb4, 0x6b, 0x3c, 0x44, 0x64, 0xd3, 0x3a, 0x2c, 0xf3, 0x75, 0x25, 0x4c, 0x90, 0x64, 0x65,
];

/// Decrypt one cpassword attribute value to the plaintext password.
pub fn decrypt_cpassword(cpassword: &str) -> Result<String> {
    let ct = base64::engine::general_purpose::STANDARD
        .decode(cpassword.trim())
        .map_err(|e| anyhow::anyhow!("cpassword base64 decode failed: {}", e))?;
    if ct.is_empty() || ct.len() % 16 != 0 {
        bail!("cpassword ciphertext length {} is not a multiple of 16", ct.len());
    }
    let aes = adpeas::aes::Aes::new(&GPP_KEY);
    let mut prev = [0u8; 16];
    let mut out = Vec::with_capacity(ct.len());
    for chunk in ct.chunks_exact(16) {
        let mut block: [u8; 16] = chunk.try_into().unwrap();
        aes.decrypt_block(&mut block);
        for i in 0..16 {
            block[i] ^= prev[i];
        }
        prev = chunk.try_into().unwrap();
        out.extend_from_slice(&block);
    }
    // PKCS#7 unpad
    let pad = *out.last().unwrap() as usize;
    if pad == 0 || pad > 16 || pad > out.len() || out[out.len() - pad..].iter().any(|&b| b as usize != pad) {
        bail!("cpassword padding invalid (wrong key?)");
    }
    out.truncate(out.len() - pad);
    if out.len() % 2 != 0 {
        bail!("cpassword plaintext has odd UTF-16 length");
    }
    let units: Vec<u16> = out.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let text = String::from_utf16_lossy(&units);
    Ok(text.trim_end_matches('\0').to_string())
}

fn xml_unescape(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// Extract (name, cpassword) pairs from a GPP Groups.xml document.
/// The name lives on the enclosing <User> element while cpassword sits
/// on its <Properties> child, so the scanner tracks the current user.
pub fn parse_groups_xml(xml: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let bytes = xml.as_bytes();
    let mut i = 0usize;
    let mut current_user: Option<String> = None;
    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        // find tag end (respect quoted attribute values)
        let mut j = i + 1;
        let mut quote: Option<u8> = None;
        while j < bytes.len() {
            let c = bytes[j];
            match quote {
                Some(q) => {
                    if c == q {
                        quote = None;
                    }
                }
                None => {
                    if c == b'"' || c == b'\'' {
                        quote = Some(c);
                    } else if c == b'>' {
                        break;
                    }
                }
            }
            j += 1;
        }
        if j >= bytes.len() {
            break;
        }
        let tag = &xml[i + 1..j];
        let tag_name = tag
            .trim_start_matches('/')
            .split(|c: char| c.is_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        if tag_name.eq_ignore_ascii_case("User") && !tag.starts_with('/') {
            if let Some(n) = attr_value(tag, "name") {
                current_user = Some(xml_unescape(&n));
            }
        }
        if let Some(cp) = attr_value(tag, "cpassword") {
            if !cp.is_empty() {
                let name = attr_value(tag, "name")
                    .map(|n| xml_unescape(&n))
                    .or_else(|| current_user.clone())
                    .unwrap_or_default();
                out.push((name, xml_unescape(&cp)));
            }
        }
        if tag_name.eq_ignore_ascii_case("User") && tag.starts_with('/') {
            current_user = None;
        }
        i = j + 1;
    }
    out
}

fn attr_value(tag: &str, attr: &str) -> Option<String> {
    // search for attr="..." or attr='...' as a whole word inside the tag
    let bytes = tag.as_bytes();
    let mut i = 0usize;
    while i + attr.len() < tag.len() {
        if tag[i..].starts_with(attr)
            && (i == 0 || bytes[i - 1] == b' ' || bytes[i - 1] == b'\t')
        {
            let mut j = i + attr.len();
            while j < tag.len() && (bytes[j] == b' ' || bytes[j] == b'\t') {
                j += 1;
            }
            if bytes.get(j) == Some(&b'=') {
                j += 1;
                while j < tag.len() && (bytes[j] == b' ' || bytes[j] == b'\t' || bytes[j] == b'\n' || bytes[j] == b'\r') {
                    j += 1;
                }
                if let Some(&q) = bytes.get(j) {
                    if q == b'"' || q == b'\'' {
                        let start = j + 1;
                        if let Some(end) = tag[start..].find(q as char) {
                            return Some(tag[start..start + end].to_string());
                        }
                    }
                }
            }
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpassword_decrypts_known_value() {
        // AES-256-CBC(GPP key, IV=0, PKCS7(UTF16LE("S3cretGPP!")))
        let pw = decrypt_cpassword("RZ1CaUYuE6SbmUCy/lghmlijC6Ps4TH24BK5t0ZLT9E=").unwrap();
        assert_eq!(pw, "S3cretGPP!");
    }

    #[test]
    fn groups_xml_extraction() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EB16-4b4c-9934-544a374828d2}">
  <User clsid="{DF5F1855-51E5-4d24-8B1A-D9BDE9221D4B}" name="local_admin" image="2" changed="2024-01-01 00:00:00" uid="{11111111-2222-3333-4444-555555555555}">
    <Properties action="U" newName="" fullName="" description="" cpassword="RZ1CaUYuE6SbmUCy/lghmlijC6Ps4TH24BK5t0ZLT9E=" changeLogonScript="0" noChange="0" neverExpires="0" accountDisabled="0"/>
  </User>
  <User clsid="{DF5F1855-51E5-4d24-8B1A-D9BDE9221D4B}" name="nopass" image="2">
    <Properties action="U"/>
  </User>
</Groups>"#;
        let pairs = parse_groups_xml(xml);
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].0, "local_admin");
        assert_eq!(decrypt_cpassword(&pairs[0].1).unwrap(), "S3cretGPP!");
    }
}
