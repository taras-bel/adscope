// adcs.rs — certificate template model and ESC1–ESC4 evaluation.

use crate::sd;
use serde::Serialize;

pub const EKU_CLIENT_AUTH: &str = "1.3.6.1.5.5.7.3.2";
pub const EKU_ANY: &str = "2.5.29.37.0";
pub const EKU_AGENT: &str = "1.3.6.1.4.1.311.20.2.1";

#[derive(Debug, Clone, Default)]
pub struct Template {
    pub name: String,
    pub dn: String,
    pub name_flag: u32,
    pub enrollment_flag: u32,
    pub ekus: Vec<String>,
    pub authorize_signatures: u32,
    pub enroll_sids: Vec<String>,
    pub write_sids: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EscFinding {
    pub template: String,
    pub esc: String,
    pub severity: String,
    pub detail: String,
}

fn finding(t: &Template, esc: &str, sev: &str, detail: &str) -> EscFinding {
    EscFinding {
        template: t.name.clone(),
        esc: esc.to_string(),
        severity: sev.to_string(),
        detail: detail.to_string(),
    }
}

/// Certificate-Name-Flag: CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT
pub const CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT: u32 = 0x0000_0001;
/// Enrollment-Flag: CT_FLAG_PEND_ALL_REQUESTS (manager approval)
pub const CT_FLAG_PEND_ALL_REQUESTS: u32 = 0x0000_0002;
/// Enrollment-Flag: CT_FLAG_ADD_TEMPLATE_NAME etc. are ignored here.

pub fn evaluate(t: &Template) -> Vec<EscFinding> {
    let mut out = Vec::new();
    let client_auth = t.ekus.iter().any(|e| e == EKU_CLIENT_AUTH);
    let any_eku = t.ekus.is_empty() || t.ekus.iter().any(|e| e == EKU_ANY);
    let supplies_subject = t.name_flag & CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT != 0;
    let low_priv_enroll = !t.enroll_sids.is_empty();
    let manager_approval = t.enrollment_flag & CT_FLAG_PEND_ALL_REQUESTS != 0;
    let no_approval = !manager_approval && t.authorize_signatures == 0;

    if supplies_subject && (client_auth || any_eku) && low_priv_enroll && no_approval {
        out.push(finding(t, "ESC1", "high",
            "enrollee supplies the subject, low-privileged users can enroll and no approval is required"));
    }
    if any_eku && low_priv_enroll && no_approval && !supplies_subject {
        out.push(finding(t, "ESC2", "high",
            "any-purpose/no EKU with low-privileged enrollment (usable for any auth)"));
    }
    if t.ekus.iter().any(|e| e == EKU_AGENT) && low_priv_enroll {
        out.push(finding(t, "ESC3", "high",
            "certificate request agent template enrollable by low-privileged users"));
    }
    if !t.write_sids.is_empty() {
        out.push(finding(t, "ESC4", "high",
            "template ACL lets a low-privileged principal modify it (write/own rights)"));
    }
    out
}

/// Split a template DACL into (enroll_sids, write_sids) for low-priv principals.
pub fn analyze_template_sd(sd_bytes: &[u8]) -> (Vec<String>, Vec<String>) {
    let mut enroll = Vec::new();
    let mut write = Vec::new();
    for ace in sd::parse_aces(sd_bytes) {
        if ace.ace_type != 0x00 {
            continue; // ACCESS_ALLOWED only
        }
        if !sd::is_low_priv(&ace.sid) {
            continue;
        }
        if sd::has_enroll_right(ace.mask) && !enroll.contains(&ace.sid) {
            enroll.push(ace.sid.clone());
        }
        if sd::has_write_right(ace.mask) && !write.contains(&ace.sid) {
            write.push(ace.sid.clone());
        }
    }
    (enroll, write)
}

pub fn parse_ekus(values: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for v in values {
        for part in v.split(|c| c == ',' || c == ';') {
            let p = part.trim();
            if !p.is_empty() && !out.contains(&p.to_string()) {
                out.push(p.to_string());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Template {
        Template {
            name: "T".into(),
            dn: "CN=T".into(),
            name_flag: 0,
            enrollment_flag: 0,
            ekus: vec![EKU_CLIENT_AUTH.to_string()],
            authorize_signatures: 0,
            enroll_sids: vec!["S-1-5-11".into()],
            write_sids: vec![],
        }
    }

    #[test]
    fn esc1_detected() {
        let mut t = base();
        t.name_flag = CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT;
        let f = evaluate(&t);
        assert!(f.iter().any(|x| x.esc == "ESC1"));
    }

    #[test]
    fn esc1_suppressed_by_approval() {
        let mut t = base();
        t.name_flag = CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT;
        t.enrollment_flag = CT_FLAG_PEND_ALL_REQUESTS;
        let f = evaluate(&t);
        assert!(!f.iter().any(|x| x.esc == "ESC1"));
    }

    #[test]
    fn esc2_any_eku() {
        let mut t = base();
        t.ekus = vec![EKU_ANY.to_string()];
        assert!(evaluate(&t).iter().any(|x| x.esc == "ESC2"));
        t.ekus = vec![];
        assert!(evaluate(&t).iter().any(|x| x.esc == "ESC2"));
    }

    #[test]
    fn esc3_agent() {
        let mut t = base();
        t.ekus = vec![EKU_AGENT.to_string()];
        assert!(evaluate(&t).iter().any(|x| x.esc == "ESC3"));
    }

    #[test]
    fn esc4_write() {
        let mut t = base();
        t.write_sids = vec!["S-1-5-11".into()];
        assert!(evaluate(&t).iter().any(|x| x.esc == "ESC4"));
    }

    #[test]
    fn parse_eku_lists() {
        assert_eq!(parse_ekus(&["a, b".into(), "b;c".into()]), vec!["a", "b", "c"]);
    }
}
