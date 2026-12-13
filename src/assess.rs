// assess.rs — pure heuristics for the AD assessment checks.

use serde::Serialize;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Finding {
    pub severity: &'static str,
    pub check: &'static str,
    pub target: String,
    pub detail: String,
}

impl Finding {
    pub fn new(severity: &'static str, check: &'static str, target: impl Into<String>, detail: impl Into<String>) -> Self {
        Self { severity, check, target: target.into(), detail: detail.into() }
    }
    pub fn is_high(&self) -> bool {
        self.severity == "HIGH"
    }
}

pub fn uac(uac: u32) -> UacInfo {
    UacInfo {
        disabled: uac & 0x0002 != 0,
        lockout: uac & 0x0010 != 0,
        passwd_notreqd: uac & 0x0020 != 0,
        passwd_cant_change: uac & 0x0040 != 0,
        normal_account: uac & 0x0200 != 0,
        workstation_trust: uac & 0x1000 != 0,
        server_trust: uac & 0x2000 != 0,
        dont_expire_password: uac & 0x1_0000 != 0,
        smartcard_required: uac & 0x4_0000 != 0,
        trusted_for_delegation: uac & 0x8_0000 != 0,
        not_delegated: uac & 0x10_0000 != 0,
        use_des_key_only: uac & 0x20_0000 != 0,
        dont_req_preauth: uac & 0x40_0000 != 0,
        password_expired: uac & 0x80_0000 != 0,
        trusted_to_auth_for_delegation: uac & 0x100_0000 != 0,
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct UacInfo {
    pub disabled: bool,
    pub lockout: bool,
    pub passwd_notreqd: bool,
    pub passwd_cant_change: bool,
    pub normal_account: bool,
    pub workstation_trust: bool,
    pub server_trust: bool,
    pub dont_expire_password: bool,
    pub smartcard_required: bool,
    pub trusted_for_delegation: bool,
    pub not_delegated: bool,
    pub use_des_key_only: bool,
    pub dont_req_preauth: bool,
    pub password_expired: bool,
    pub trusted_to_auth_for_delegation: bool,
}

/// An account is stale when its last logon is known and older than `days`.
/// Unknown logon data is not treated as stale (avoids false positives).
pub fn is_stale(last_logon_unix: Option<i64>, now_unix: i64, days: i64) -> bool {
    match last_logon_unix {
        Some(t) => now_unix - t > days * 86_400,
        None => false,
    }
}

/// A password policy is weak when it is short or has no lockout.
pub fn weak_password_policy(min_len: u32, lockout_threshold: u32, history: u32) -> Option<String> {
    let mut issues = Vec::new();
    if min_len < 12 {
        issues.push(format!("minPwdLength={}", min_len));
    }
    if lockout_threshold == 0 {
        issues.push("lockoutThreshold=0 (unlimited attempts)".to_string());
    }
    if history < 5 {
        issues.push(format!("pwdHistoryLength={}", history));
    }
    if issues.is_empty() {
        None
    } else {
        Some(issues.join(", "))
    }
}

/// Dangerous ACE rights (GenericAll, WriteDacl, WriteOwner, AllExtendedRights,
/// ForceChangePassword, DCSync's control access).
pub fn dangerous_mask(mask: u32) -> Option<&'static str> {
    if mask & 0x1000_0000 != 0 {
        Some("GenericAll")
    } else if mask & 0x0004_0000 != 0 {
        Some("WriteDacl")
    } else if mask & 0x0008_0000 != 0 {
        Some("WriteOwner")
    } else if mask & 0x0000_0100 != 0 {
        Some("ControlAccess(ForceChangePassword/DCSync)")
    } else if mask & 0x0000_0020 != 0 {
        Some("WriteProperty")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uac_bits() {
        let i = uac(0x410200); // NORMAL + DONT_REQ_PREAUTH
        assert!(i.normal_account);
        assert!(i.dont_req_preauth);
        assert!(!i.trusted_for_delegation);

        let i = uac(0x80000 | 0x2000); // unconstrained delegation on a server
        assert!(i.trusted_for_delegation);
        assert!(i.server_trust);

        assert!(uac(0x2).disabled);
        assert!(uac(0x10000).dont_expire_password);
        assert!(uac(0x1000000).trusted_to_auth_for_delegation);
    }

    #[test]
    fn staleness() {
        let now = 1_800_000_000;
        assert!(!is_stale(None, now, 180)); // unknown is not stale
        assert!(is_stale(Some(now - 200 * 86_400), now, 180));
        assert!(!is_stale(Some(now - 10 * 86_400), now, 180));
    }

    #[test]
    fn policy() {
        assert!(weak_password_policy(7, 0, 0).is_some());
        let msg = weak_password_policy(7, 0, 0).unwrap();
        assert!(msg.contains("minPwdLength=7"));
        assert!(msg.contains("lockoutThreshold=0"));
        assert!(weak_password_policy(14, 5, 24).is_none());
    }

    #[test]
    fn acl_masks() {
        assert_eq!(dangerous_mask(0x10000000), Some("GenericAll"));
        assert_eq!(dangerous_mask(0x40000), Some("WriteDacl"));
        assert_eq!(dangerous_mask(0x80000), Some("WriteOwner"));
        assert_eq!(dangerous_mask(0x100), Some("ControlAccess(ForceChangePassword/DCSync)"));
        assert_eq!(dangerous_mask(0x20), Some("WriteProperty"));
        assert_eq!(dangerous_mask(0x1), None);
    }

    #[test]
    fn finding_serialization() {
        let f = Finding::new("HIGH", "kerberoastable", "alice", "SPN present");
        assert!(f.is_high());
        let j = serde_json::to_string(&f).unwrap();
        assert!(j.contains("\"check\":\"kerberoastable\""));
    }
}
