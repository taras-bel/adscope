// sd.rs — self-relative Windows security descriptor: DACL ACE extraction.

#[derive(Debug, Clone, PartialEq)]
pub struct Ace {
    pub ace_type: u8,
    pub mask: u32,
    pub sid: String,
}

pub fn sid_to_string(b: &[u8]) -> String {
    if b.len() < 8 { return String::new(); }
    let rev = b[0];
    let count = b[1] as usize;
    let mut auth: u64 = 0;
    for i in 0..6 { auth = (auth << 8) | b[2 + i] as u64; }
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
    for i in (0..6).rev() { out.push(((auth >> (i * 8)) & 0xFF) as u8); }
    for sub in subs { out.extend_from_slice(&sub.to_le_bytes()); }
    out
}

/// Parse the DACL ACEs of a self-relative security descriptor.
pub fn parse_aces(sd: &[u8]) -> Vec<Ace> {
    if sd.len() < 20 { return vec![]; }
    let control = u16::from_le_bytes([sd[2], sd[3]]);
    if control & 0x8000 == 0 { return vec![]; } // not self-relative
    let dacl_off = u32::from_le_bytes([sd[16], sd[17], sd[18], sd[19]]) as usize;
    if dacl_off == 0 || dacl_off + 8 > sd.len() { return vec![]; }
    let ace_count = u16::from_le_bytes([sd[dacl_off + 4], sd[dacl_off + 5]]) as usize;
    let mut p = dacl_off + 8;
    let mut out = Vec::new();
    for _ in 0..ace_count {
        if p + 4 > sd.len() { break; }
        let ace_type = sd[p];
        let ace_size = u16::from_le_bytes([sd[p + 2], sd[p + 3]]) as usize;
        if ace_size < 8 || p + ace_size > sd.len() { break; }
        let mask = u32::from_le_bytes([sd[p + 4], sd[p + 5], sd[p + 6], sd[p + 7]]);
        let sid = sid_to_string(&sd[p + 8..p + ace_size]);
        out.push(Ace { ace_type, mask, sid });
        p += ace_size;
    }
    out
}

/// Principals treated as "low privilege" for ESC evaluation.
pub fn is_low_priv(sid: &str) -> bool {
    if sid.is_empty() { return false; }
    let last: u32 = sid.rsplit('-').next().and_then(|x| x.parse().ok()).unwrap_or(0);
    matches!(sid, "S-1-5-11" | "S-1-1-0" | "S-1-5-7")
        || matches!(last, 513 | 515 | 545) // Domain Users / Computers / Builtin Users
}

pub fn has_enroll_right(mask: u32) -> bool {
    mask & 0x100 != 0 || mask & 0xF01FF == 0xF01FF
}

pub fn has_write_right(mask: u32) -> bool {
    mask & 0x0004_0000 != 0 || mask & 0x1000_0000 != 0 || mask & 0x20 != 0 || mask & 0x40 != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sid_roundtrip() {
        let s = "S-1-5-21-111-222-333-513";
        assert_eq!(sid_to_string(&sid_from_string(s)), s);
        assert!(is_low_priv("S-1-5-11"));
        assert!(is_low_priv("S-1-5-21-1-2-3-513"));
        assert!(!is_low_priv("S-1-5-21-1-2-3-512"));
    }

    #[test]
    fn rights() {
        assert!(has_enroll_right(0x100));
        assert!(has_enroll_right(0xF01FF));
        assert!(!has_enroll_right(0x1));
        assert!(has_write_right(0x40000));
        assert!(has_write_right(0x20));
        assert!(!has_write_right(0x100));
    }
}
