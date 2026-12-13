// sd.rs — security descriptor parsing (owner + DACL ACEs).
//
// Binary self-relative SD: SEQUENCE header, owner offset, DACL offset.
// Each ACE: type, flags, mask, object-type GUID (for ACE objects), SID.

#[derive(Debug, Clone)]
pub struct Ace {
    pub typ: u8,      // 0x00 allow, 0x01 deny, 0x05 object-allow, 0x06 object-deny
    pub mask: u32,
    pub sid: String,
    pub object_type: Option<String>,
    pub inherited: bool,
}

#[derive(Debug, Clone)]
pub struct Sd {
    pub owner: String,
    pub aces: Vec<Ace>,
}

pub fn sid_to_string(b: &[u8]) -> String {
    if b.len() < 8 {
        return String::new();
    }
    let rev = b[0];
    let count = b[1] as usize;
    let mut auth: u64 = 0;
    for &x in &b[2..8] {
        auth = (auth << 8) | x as u64;
    }
    let mut s = format!("S-{}-{}", rev, auth);
    for i in 0..count {
        let o = 8 + i * 4;
        if o + 4 > b.len() {
            break;
        }
        s.push_str(&format!(
            "-{}",
            u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
        ));
    }
    s
}

pub fn guid_le(b: &[u8]) -> String {
    if b.len() < 16 {
        return String::new();
    }
    let d1 = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let d2 = u16::from_le_bytes([b[4], b[5]]);
    let d3 = u16::from_le_bytes([b[6], b[7]]);
    let mut tail = String::new();
    for (i, x) in b[8..16].iter().enumerate() {
        if i == 2 {
            tail.push('-');
        }
        tail.push_str(&format!("{:02x}", x));
    }
    format!("{:08x}-{:04x}-{:04x}-{}", d1, d2, d3, tail)
}

fn u16le(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn u32le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

pub fn parse_sd(sd: &[u8]) -> Option<Sd> {
    if sd.len() < 20 {
        return None;
    }
    let owner_off = u32le(sd, 4) as usize;
    let dacl_off = u32le(sd, 16) as usize;
    let owner = if owner_off + 8 <= sd.len() {
        let n = 8 + sd[owner_off + 1] as usize * 4;
        sid_to_string(&sd[owner_off..(owner_off + n).min(sd.len())])
    } else {
        String::new()
    };
    let mut aces = Vec::new();
    if dacl_off + 8 <= sd.len() {
        let count = u16le(sd, dacl_off + 4) as usize;
        let mut p = dacl_off + 8;
        for _ in 0..count {
            if p + 8 > sd.len() {
                break;
            }
            let typ = sd[p];
            let flags = sd[p + 1];
            let size = u16le(sd, p + 2) as usize;
            if size < 8 || p + size > sd.len() {
                break;
            }
            let mask = u32le(sd, p + 4);
            let body = &sd[p + 8..p + size];
            let (object_type, sid_bytes) = match typ {
                0x05 | 0x06 => {
                    // object ACE: two GUIDs then SID
                    let ot = if body.len() >= 16 {
                        let g = guid_le(&body[..16]);
                        if g == "00000000-0000-0000-0000-000000000000" { None } else { Some(g) }
                    } else {
                        None
                    };
                    (ot, body.get(32..).unwrap_or(&[]))
                }
                _ => (None, body),
            };
            aces.push(Ace {
                typ,
                mask,
                sid: sid_to_string(sid_bytes),
                object_type,
                inherited: flags & 0x10 != 0,
            });
            p += size;
        }
    }
    Some(Sd { owner, aces })
}

// ===================== rights =====================

pub const GENERIC_ALL: u32 = 0x000F_01FF;
pub const GENERIC_WRITE: u32 = 0x0004_0000;
pub const GENERIC_READ: u32 = 0x0008_0000;
pub const WRITE_DAC: u32 = 0x0004_0000;
pub const WRITE_OWNER: u32 = 0x0008_0000;
pub const DELETE: u32 = 0x0001_0000;
pub const READ_CONTROL: u32 = 0x0002_0000;

pub const ADS_RIGHT_DS_CREATE_CHILD: u32 = 0x0000_0001;
pub const ADS_RIGHT_DS_DELETE_CHILD: u32 = 0x0000_0002;
pub const ADS_RIGHT_DS_LIST_CONTENTS: u32 = 0x0000_0004;
pub const ADS_RIGHT_DS_SELF: u32 = 0x0000_0008;
pub const ADS_RIGHT_DS_READ_PROP: u32 = 0x0000_0010;
pub const ADS_RIGHT_DS_WRITE_PROP: u32 = 0x0000_0020;
pub const ADS_RIGHT_DS_DELETE_TREE: u32 = 0x0000_0040;
pub const ADS_RIGHT_DS_LIST_OBJECT: u32 = 0x0000_0080;
pub const ADS_RIGHT_DS_CONTROL_ACCESS: u32 = 0x0000_0100;
pub const ADS_RIGHT_EXTENDED_RIGHT: u32 = 0x0000_0200;

pub const DS_REPL_GET_CHANGES_ALL: &str = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2";
pub const DS_REPL_GET_CHANGES: &str = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2";
pub const USER_FORCE_CHANGE_PASSWORD: &str = "00299570-246d-11d0-a768-00aa006e0529";
pub const CERT_ENROLLMENT: &str = "0e10c968-78fb-11d2-90d4-00c04f79dc55";
pub const KEY_CREDENTIAL_LINK: &str = "5b47d60e-6090-40b8-a36d-908cd4f49e8d";
pub const MEMBER_PROP: &str = "bf9679c0-0de6-11d0-a285-00aa003049e2";
pub const SPN_PROP: &str = "f3a62700-268b-11d1-80b4-00c04fd30c48";
pub const ALLOWED_TO_ACT: &str = "3f96757e-4819-48b1-8a92-68524fc87093";
pub const DNS_HOST_PROP: &str = "72e39580-7c13-11d1-9a0c-0305e82c330d";
pub const MS_DS_MACHINE_ACCOUNT_QUOTA: &str = "not-a-guid";

pub fn allow(ace: &Ace) -> bool {
    ace.typ == 0x00 || ace.typ == 0x05
}

pub fn has_write(ace: &Ace) -> bool {
    allow(ace)
        && (ace.mask & GENERIC_ALL == GENERIC_ALL
            || ace.mask & GENERIC_WRITE != 0
            || ace.mask & ADS_RIGHT_DS_WRITE_PROP != 0
            || ace.mask & WRITE_DAC != 0
            || ace.mask & WRITE_OWNER != 0)
}

pub fn mask_names(mask: u32) -> String {
    let mut n = Vec::new();
    if mask & GENERIC_ALL == GENERIC_ALL {
        n.push("GenericAll");
    }
    if mask & GENERIC_WRITE != 0 {
        n.push("GenericWrite");
    }
    if mask & WRITE_DAC != 0 && mask & 0x0004_0000 != 0 && mask & GENERIC_WRITE == 0 {
        n.push("WriteDacl");
    }
    if mask & WRITE_OWNER != 0 && mask & GENERIC_WRITE == 0 {
        n.push("WriteOwner");
    }
    if mask & ADS_RIGHT_DS_WRITE_PROP != 0 {
        n.push("WriteProp");
    }
    if mask & ADS_RIGHT_EXTENDED_RIGHT != 0 {
        n.push("ExtendedRight");
    }
    if mask & DELETE != 0 {
        n.push("Delete");
    }
    n.join("|")
}

/// Privileged / expected SIDs excluded from dangerous-acl findings.
pub fn is_tier0(sid: &str) -> bool {
    const T0: &[&str] = &[
        "S-1-5-32-544", // Administrators
        "S-1-5-32-551", // Backup Operators
        "S-1-5-32-552", // Replicators
        "S-1-5-32-548", // Account Operators
    ];
    if T0.contains(&sid) {
        return true;
    }
    // domain admin-ish RIDs
    for rid in [512u32, 518, 519, 520, 521, 522, 525, 526, 527] {
        if sid.ends_with(&format!("-{}", rid)) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn parses_sd_aces() {
        // Real Domain Admins-style SD: owner=...-500, one GenericAll ACE for S-1-5-21-...-512
        let owner = unhex("01050000000000051500000000000000");
        let _ = owner;
        // Build a tiny SD by hand.
        let mut sd = Vec::new();
        sd.extend_from_slice(&[0x01, 0x00, 0x14, 0x80]); // rev, sbz, control
        sd.extend_from_slice(&20u32.to_le_bytes()); // owner offset
        sd.extend_from_slice(&0u32.to_le_bytes()); // group
        sd.extend_from_slice(&0u32.to_le_bytes()); // sacl
        sd.extend_from_slice(&32u32.to_le_bytes()); // dacl
        // owner SID S-1-5-18 (12 bytes)
        sd.extend_from_slice(&[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]);
        // DACL header (8) + one ACE
        sd.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 24, 0]);
        // ACE: allow, flags 0, size 24, mask GenericAll, SID S-1-5-32-544 (16 bytes)
        sd.extend_from_slice(&[0x00, 0x00, 24, 0]);
        sd.extend_from_slice(&0x000F_01FFu32.to_le_bytes());
        sd.extend_from_slice(&[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 0x02, 0, 0]);
        let parsed = parse_sd(&sd).unwrap();
        assert_eq!(parsed.owner, "S-1-5-18");
        assert_eq!(parsed.aces.len(), 1);
        let a = &parsed.aces[0];
        assert!(allow(a));
        assert!(has_write(a));
        assert_eq!(a.sid, "S-1-5-32-544");
        assert!(mask_names(a.mask).contains("GenericAll"));
    }

    #[test]
    fn tier0_detection() {
        assert!(is_tier0("S-1-5-21-1-2-3-512"));
        assert!(is_tier0("S-1-5-32-548"));
        assert!(!is_tier0("S-1-5-21-1-2-3-1113"));
    }
}
