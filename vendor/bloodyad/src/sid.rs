// sid.rs — Windows SID <-> binary conversion.

pub fn sid_to_string(b: &[u8]) -> String {
    if b.len() < 8 { return String::new(); }
    let rev = b[0];
    let count = b[1] as usize;
    let mut auth: u64 = 0;
    for i in 0..6 {
        auth = (auth << 8) | b[2 + i] as u64;
    }
    let mut parts = vec![format!("S-{}", rev), format!("{}", auth)];
    for i in 0..count {
        let o = 8 + i * 4;
        if o + 4 > b.len() { break; }
        parts.push(u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]).to_string());
    }
    parts.join("-")
}

pub fn sid_from_string(s: &str) -> Vec<u8> {
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() < 3 || parts[0] != "S" { return Vec::new(); }
    let rev: u8 = parts[1].parse().unwrap_or(1);
    let auth: u64 = parts[2].parse().unwrap_or(0);
    let subs: Vec<u32> = parts[3..].iter().filter_map(|p| p.parse().ok()).collect();
    let mut out = vec![rev, subs.len() as u8];
    for i in (0..6).rev() {
        out.push(((auth >> (i * 8)) & 0xFF) as u8);
    }
    for sub in subs {
        out.extend_from_slice(&sub.to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let s = "S-1-5-21-111-222-333-512";
        assert_eq!(sid_to_string(&sid_from_string(s)), s);
    }
}
