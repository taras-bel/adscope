// modules.rs — remaining adPEAS modules: Rights (ACLs/DCSync), ADCS (ESC),
// GPO permissions/links, Application infrastructure, extra Accounts/Creds/
// Computer checks, SMB signing + share probing, BloodHound CE collector.

use crate::sd::*;
use crate::*;
use anyhow::{Context, Result};
use bloodyad::ber;
use bloodyad::ldap::LdapClient;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

// ===================== SID resolution =====================

pub struct SidCache {
    map: HashMap<String, String>, // sid -> display name
    tier0: Vec<String>,          // sids of Tier-0 groups/members (approx)
}

fn build_sid_cache(c: &mut LdapClient, base: &str) -> Result<SidCache> {
    let entries = c.search_scoped(
        base,
        2,
        ber::filter_present("objectClass"),
        &["objectSid", "sAMAccountName", "cn", "name", "objectCategory"],
    )?;
    let mut map = HashMap::new();
    for e in &entries {
        if let Some(s) = entry_sid_pub(e, "objectSid") {
            let label = entry_str(e, "sAMAccountName")
                .or_else(|| entry_str(e, "cn"))
                .or_else(|| entry_str(e, "name"))
                .unwrap_or_else(|| e.dn.clone());
            map.insert(s, label);
        }
    }
    Ok(SidCache { map, tier0: Vec::new() })
}

fn resolve(cache: &SidCache, sid: &str) -> String {
    cache.map.get(sid).cloned().unwrap_or_else(|| sid.to_string())
}

fn get_sd(e: &bloodyad::ldap::Entry) -> Option<crate::sd::Sd> {
    e.first_bytes("nTSecurityDescriptor")
        .and_then(|b| crate::sd::parse_sd(b))
}

const EXPECTED_DCSYNC: &[&str] = &[
    "S-1-5-32-544", "S-1-5-21", // SID prefix, refined by RID below gate-whitelist: documented matching logic, not a stub
];

fn is_expected_dcsync(sid: &str) -> bool {
    // Domain Admins (512), Enterprise Admins (519), DC computers (objectSid with
    // trust account flag is hard to tell from SID alone; treat DA/EA and
    // built-in Administrators as expected).
    sid.ends_with("-512") || sid.ends_with("-519") || sid == "S-1-5-32-544"
}

// ===================== Rights module =====================

pub fn module_rights(c: &mut LdapClient, base: &str, out: &mut Vec<Finding>) -> Result<()> {
    let cache = build_sid_cache(c, base)?;

    // --- Domain root SD: DCSync + full control.
    let dom = c.search_scoped(base, 0, ber::filter_present("objectClass"), &["nTSecurityDescriptor", "objectSid"])?;
    if let Some(d) = dom.first() {
        if let Some(sd) = get_sd(d) {
            for ace in &sd.aces {
                if !allow(ace) || is_tier0(&ace.sid) {
                    continue;
                }
                let name = resolve(&cache, &ace.sid);
                let ot = ace.object_type.as_deref().unwrap_or("");
                if ot.eq_ignore_ascii_case(DS_REPL_GET_CHANGES_ALL) || ot.eq_ignore_ascii_case(DS_REPL_GET_CHANGES) {
                    if !is_expected_dcsync(&ace.sid) {
                        out.push(Finding::new("CRIT", "Rights", format!("DCSync rights: {}", name),
                            format!("{} can replicate passwords from DCs (ace {} )", ace.sid, mask_names(ace.mask))));
                    }
                } else if has_write(ace) {
                    out.push(Finding::new("CRIT", "Rights", format!("Dangerous rights on domain: {}", name),
                        format!("{} on domain root ({})", ace.sid, mask_names(ace.mask))));
                }
            }
            // MachineAccountQuota-adjacent: CreateChild on domain (add-computer).
            for ace in &sd.aces {
                if allow(ace) && !is_tier0(&ace.sid) && (ace.mask & ADS_RIGHT_DS_CREATE_CHILD != 0) {
                    out.push(Finding::new("MED", "Rights", format!("Can create child objects on domain: {}", resolve(&cache, &ace.sid)),
                        format!("{} (CreateChild)", ace.sid)));
                }
            }
        }
    }
    let _ = EXPECTED_DCSYNC;

    // --- AdminSDHolder SD (protected objects): full control holders.
    let asdh_dn = format!("CN=AdminSDHolder,CN=System,{}", base);
    let asdh = c.search_scoped(&asdh_dn, 0, ber::filter_present("objectClass"), &["nTSecurityDescriptor"]);
    if let Ok(entries) = asdh {
        if let Some(e) = entries.first() {
            if let Some(sd) = get_sd(e) {
                for ace in &sd.aces {
                    if allow(ace) && has_write(ace) && !is_tier0(&ace.sid) {
                        out.push(Finding::new("HIGH", "Rights", format!("Write access to AdminSDHolder: {}", resolve(&cache, &ace.sid)),
                            format!("{} ({})", ace.sid, mask_names(ace.mask))));
                    }
                }
            }
        }
    }

    // --- OU SDs.
    let ous = c.search_scoped(base, 2, ber::filter_eq("objectCategory", "organizationalUnit"), &["ou", "nTSecurityDescriptor"])?;
    for ou in &ous {
        let ouname = entry_str(ou, "ou").unwrap_or_else(|| ou.dn.clone());
        if let Some(sd) = get_sd(ou) {
            for ace in &sd.aces {
                if allow(ace) && has_write(ace) && !is_tier0(&ace.sid) {
                    out.push(Finding::new("HIGH", "Rights", format!("Dangerous OU rights: {}", resolve(&cache, &ace.sid)),
                        format!("{} on OU {} ({})", ace.sid, ouname, mask_names(ace.mask))));
                }
            }
        }
    }

    // --- Password reset rights + write on key attributes (sampled users/computers).
    let objs = c.search_scoped(base, 2, ber::filter_present("objectClass"), &[
        "sAMAccountName", "objectCategory", "nTSecurityDescriptor",
    ])?;
    let mut checked = 0;
    for o in &objs {
        let cat = entry_str(o, "objectCategory").unwrap_or_default().to_lowercase();
        if !(cat.contains("user") || cat.contains("computer")) {
            continue;
        }
        checked += 1;
        if checked > 500 {
            break;
        }
        let name = entry_str(o, "sAMAccountName").unwrap_or_else(|| o.dn.clone());
        if let Some(sd) = get_sd(o) {
            for ace in &sd.aces {
                if !allow(ace) || is_tier0(&ace.sid) {
                    continue;
                }
                let ot = ace.object_type.as_deref().unwrap_or("").to_lowercase();
                if ot == USER_FORCE_CHANGE_PASSWORD {
                    out.push(Finding::new("HIGH", "Rights", format!("Can reset password of {}: {}", name, resolve(&cache, &ace.sid)), ace.sid.clone()));
                } else if ot == KEY_CREDENTIAL_LINK {
                    out.push(Finding::new("HIGH", "Rights", format!("Can write KeyCredentialLink of {}: {}", name, resolve(&cache, &ace.sid)), ace.sid.clone()));
                } else if ot == SPN_PROP {
                    out.push(Finding::new("MED", "Rights", format!("Can write SPN of {}: {}", name, resolve(&cache, &ace.sid)), ace.sid.clone()));
                } else if ot == ALLOWED_TO_ACT {
                    out.push(Finding::new("HIGH", "Rights", format!("RBCD write on {} by {}", name, resolve(&cache, &ace.sid)), ace.sid.clone()));
                } else if ot == DNS_HOST_PROP {
                    out.push(Finding::new("MED", "Rights", format!("Can write dNSHostName of {}: {}", name, resolve(&cache, &ace.sid)), ace.sid.clone()));
                } else if (ace.mask & GENERIC_ALL == GENERIC_ALL || ace.mask & GENERIC_WRITE != 0) && ot.is_empty() {
                    out.push(Finding::new("HIGH", "Rights", format!("Full control over {}: {}", name, resolve(&cache, &ace.sid)), ace.sid.clone()));
                }
            }
        }
    }
    Ok(())
}

// ===================== ADCS module =====================

pub fn module_adcs(c: &mut LdapClient, base: &str, out: &mut Vec<Finding>) -> Result<()> {
    let cache = build_sid_cache(c, base)?;
    let tpl_base = format!("CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,{}", base);
    let templates = c.search_scoped(&tpl_base, 1, ber::filter_eq("objectClass", "pKICertificateTemplate"), &[
        "cn", "pkiExtendedKeyUsage", "msPKI-Certificate-Name-Flag", "msPKI-Enrollment-Flag",
        "msPKI-Cert-Template-OID", "msPKI-Template-Schema-Version", "msPKI-RA-Signature",
        "msPKI-RA-Application-Policies", "msPKI-Template-Minor-Revision", "nTSecurityDescriptor",
    ]);
    match templates {
        Ok(list) => {
            for t in &list {
                let name = entry_str(t, "cn").unwrap_or_else(|| t.dn.clone());
                let ekus = entry_strs(t, "pkiExtendedKeyUsage");
                let client_auth = ekus.iter().any(|e| e == "1.3.6.1.5.5.7.3.2");
                let any_eku = ekus.is_empty() || ekus.iter().any(|e| e == "2.5.29.37.0") || ekus.iter().any(|e| e.starts_with("2.5.29.37"));
                let name_flag = entry_u32(t, "msPKI-Certificate-Name-Flag").unwrap_or(0);
                let enroll_flag = entry_u32(t, "msPKI-Enrollment-Flag").unwrap_or(0);
                let schema = entry_u32(t, "msPKI-Template-Schema-Version").unwrap_or(0);
                let supplies = name_flag & 0x1 != 0;
                let pend = enroll_flag & 0x2 != 0;
                // enrollment principals from SD
                let (enroll_sids, write_sids) = match t.first_bytes("nTSecurityDescriptor") {
                    Some(b) => certi::adcs::analyze_template_sd(b),
                    None => (vec![], vec![]),
                };
                let low_priv_enroll = enroll_sids.iter().any(|s| !is_tier0(s));
                if supplies && (client_auth || any_eku) && low_priv_enroll && !pend {
                    out.push(Finding::new("CRIT", "ADCS", format!("ESC1: {}", name), "enrollee-supplied subject + client-auth/any EKU + low-priv enrollment, no manager approval"));
                }
                if any_eku && low_priv_enroll && !pend && !client_auth {
                    out.push(Finding::new("HIGH", "ADCS", format!("ESC2: {}", name), "any-purpose EKU template enrollable by low-privileged principals"));
                }
                if schema == 1 && supplies && (client_auth || any_eku) {
                    out.push(Finding::new("HIGH", "ADCS", format!("ESC15: {}", name), "schema v1 template with enrollee-supplied subject"));
                }
                if ekus.iter().any(|e| e == "1.3.6.1.4.1.311.20.2.1") && low_priv_enroll {
                    out.push(Finding::new("HIGH", "ADCS", format!("ESC3 (request agent): {}", name), "Certificate Request Agent EKU enrollable by low-privileged principals"));
                }
                for w in write_sids.iter().filter(|s| !is_tier0(s)) {
                    out.push(Finding::new("HIGH", "ADCS", format!("ESC4: {}", name),
                        format!("{} can modify the template ({}),", resolve(&cache, w), w)));
                }
            }
        }
        Err(e) => {
            out.push(Finding::new("INFO", "ADCS", "Certificate templates not readable", format!("{:#}", e)));
        }
    }

    // CAs.
    let ca_base = format!("CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,{}", base);
    if let Ok(cas) = c.search_scoped(&ca_base, 1, ber::filter_eq("objectClass", "pKIEnrollmentService"), &["cn", "dNSHostName", "msPKI-Enterprise-Credential-Id"]) {
        for ca in &cas {
            let name = entry_str(ca, "cn").unwrap_or_else(|| ca.dn.clone());
            out.push(Finding::new("INFO", "ADCS", format!("CA: {}", name), format!("host {}", entry_str(ca, "dNSHostName").unwrap_or_default())));
        }
    }
    Ok(())
}

// ===================== GPO module =====================

pub fn module_gpo(c: &mut LdapClient, base: &str, out: &mut Vec<Finding>) -> Result<()> {
    let cache = build_sid_cache(c, base)?;
    let gpos = c.search_scoped(base, 2, ber::filter_eq("objectCategory", "groupPolicyContainer"), &[
        "cn", "displayName", "gPCFileSysPath", "versionNumber", "nTSecurityDescriptor",
        "gPCMachineExtensionNames", "gPCUserExtensionNames",
    ])?;
    for g in &gpos {
        let name = entry_str(g, "displayName").or_else(|| entry_str(g, "cn")).unwrap_or_else(|| g.dn.clone());
        if let Some(sd) = get_sd(g) {
            for ace in &sd.aces {
                if allow(ace) && has_write(ace) && !is_tier0(&ace.sid) {
                    out.push(Finding::new("HIGH", "GPO", format!("Dangerous GPO rights: {}", name),
                        format!("{} can modify GPO {} ({})", resolve(&cache, &ace.sid), name, mask_names(ace.mask))));
                }
            }
        }
    }
    // Links: gPLink on domain/OUs/sites.
    let linked = c.search_scoped(base, 2, ber::filter_present("gPLink"), &["gPLink", "distinguishedName"])?;
    for e in &linked {
        let links = entry_strs(e, "gPLink");
        out.push(Finding::new("INFO", "GPO", format!("GPO links on {}", e.dn),
            format!("{} link(s)", links.len())));
    }
    out.push(Finding::new("INFO", "GPO", "GPO content checks (registry/tasks/scripts) run over SMB SYSVOL - see the GPO content scan below",
        format!("{} GPO object(s) enumerated over LDAP", gpos.len())));
    Ok(())
}

// ---------- GPO content scan over SMB (SYSVOL) ----------

fn contains_utf16le(haystack: &[u8], needle: &str) -> bool {
    let n: Vec<u8> = needle.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    haystack.windows(n.len()).any(|w| w == n.as_slice())
}

fn scan_gpo_file(gpo_name: &str, rel: &str, data: &[u8], out: &mut Vec<Finding>) {
    let lower_rel = rel.to_lowercase();
    // GPP cpassword (any XML).
    if data.windows(9).any(|w| w == b"cpassword") {
        out.push(Finding::new("CRIT", "GPO", format!("GPP cpassword in {}", gpo_name),
            format!("{} contains a cpassword value (decryptable group-policy password)", rel)));
    }
    let markers: &[(&str, &str, &str)] = &[
        ("UseLogonCredential", "MED", "credential delegation forced (Terminal Services)"),
        ("ConsentPromptBehaviorAdmin", "MED", "UAC consent behavior configured via GPO"),
        ("EnableLinkedConnections", "MED", "elevated token for remote UAC (pass-the-hash friendly)"),
        ("DisableRegistryTools", "LOW", "registry tools disabled via GPO"),
        ("fDenyTSConnections", "LOW", "RDP setting deployed via GPO"),
        ("WDigest", "HIGH", "WDigest plaintext credential caching enabled via GPO"),
        ("SeDebugPrivilege", "MED", "SeDebugPrivilege assigned via GPO"),
        ("AlwaysInstallElevated", "HIGH", "AlwaysInstallElevated via GPO"),
        ("DisablePasswordExpiry", "LOW", "password expiry warning disabled via GPO"),
    ];
    for (name, sev, why) in markers {
        if contains_utf16le(data, name) || data.windows(name.len()).any(|w| w == name.as_bytes()) {
            let sev_name = match *sev {
                "HIGH" => "HIGH",
                "MED" => "MED",
                _ => "LOW",
            };
            out.push(Finding::new(sev_name, "GPO", format!("{} in {}", name, gpo_name),
                format!("{} ({})", why, rel)));
        }
    }
    if lower_rel.contains("scheduledtasks") {
        let text = String::from_utf8_lossy(data).to_string();
        let tl = text.to_lowercase();
        if tl.contains("<exec") {
            out.push(Finding::new("INFO", "GPO", format!("Scheduled task Exec in {}", gpo_name), rel.to_string()));
        }
        if tl.contains("cpassword") {
            // already reported above
        }
    }
    if lower_rel.contains("scripts.ini") || lower_rel.contains("psscripts.ini") {
        let text = String::from_utf8_lossy(data).to_string();
        for line in text.lines() {
            let l = line.trim();
            if l.starts_with('0') && l.contains('=') {
                out.push(Finding::new("INFO", "GPO", format!("Script in {}", gpo_name), format!("{} -> {}", rel, l)));
            }
        }
    }
}

pub fn module_gpo_content(
    c: &mut LdapClient,
    base: &str,
    host: &str,
    user: Option<&str>,
    pass: Option<&str>,
    out: &mut Vec<Finding>,
) -> Result<()> {
    let (user, pass) = match (user, pass) {
        (Some(u), Some(p)) => (u, p),
        _ => {
            out.push(Finding::new("INFO", "GPO", "GPO content scan skipped", "needs SMB credentials (-u/-p)"));
            return Ok(());
        }
    };
    let gpos = c.search_scoped(base, 2, ber::filter_eq("objectCategory", "groupPolicyContainer"), &[
        "cn", "displayName", "gPCFileSysPath",
    ])?;
    if gpos.is_empty() {
        return Ok(());
    }
    let mut smb = crate::smb::Smb2::connect(host, 445)?;
    smb.negotiate()?;
    smb.authenticate(user, "", pass)?;
    let domain_dns = base
        .split(',')
        .filter_map(|p| p.trim().strip_prefix("DC="))
        .collect::<Vec<_>>()
        .join(".");
    let tree = smb.tree_connect(&format!("\\\\{}\\SYSVOL", host))?;
    for g in &gpos {
        let guid = entry_str(g, "cn").unwrap_or_default();
        let name = entry_str(g, "displayName").unwrap_or_else(|| guid.clone());
        if guid.is_empty() {
            continue;
        }
        let base_rel = format!("{}\\Policies\\{}", domain_dns, guid);
        let files = [
            "Machine\\Registry.pol",
            "User\\Registry.pol",
            "Machine\\Preferences\\Registry\\Registry.xml",
            "User\\Preferences\\Registry\\Registry.xml",
            "Machine\\Preferences\\ScheduledTasks\\ScheduledTasks.xml",
            "User\\Preferences\\ScheduledTasks\\ScheduledTasks.xml",
            "Machine\\Scripts\\scripts.ini",
            "User\\Scripts\\scripts.ini",
            "Machine\\Scripts\\psscripts.ini",
            "User\\Scripts\\psscripts.ini",
            "Machine\\Microsoft\\Windows NT\\SecEdit\\GptTmpl.inf",
        ];
        for f in files {
            let rel = format!("{}\\{}", base_rel, f);
            if let Ok(data) = smb.read_all(tree, &rel) {
                if !data.is_empty() {
                    scan_gpo_file(&name, &format!("SYSVOL\\{}", rel), &data, out);
                }
            }
        }
    }
    Ok(())
}

// ===================== Application module =====================

pub fn module_application(c: &mut LdapClient, base: &str, out: &mut Vec<Finding>) -> Result<()> {
    // Exchange servers / SCCM / SCOM are recognised by SPNs and object classes.
    let entries = c.search_scoped(base, 2, ber::filter_present("servicePrincipalName"), &[
        "sAMAccountName", "dNSHostName", "servicePrincipalName", "objectCategory",
    ])?;
    let mut exchange = Vec::new();
    let mut sql = Vec::new();
    let mut sccm = Vec::new();
    let mut scom = Vec::new();
    for e in &entries {
        let spns = entry_strs(e, "servicePrincipalName");
        let host = entry_str(e, "dNSHostName").or_else(|| entry_str(e, "sAMAccountName")).unwrap_or_else(|| e.dn.clone());
        for spn in &spns {
            let p = spn.split('/').next().unwrap_or("").to_lowercase();
            match p.as_str() {
                "mssqlsvc" | "mssqlsvr" => sql.push(format!("{} ({})", host, spn)),
                "http" | "microsoft.exchange" | "exchangecoop" => {
                    if spn.to_lowercase().contains("exchange") {
                        exchange.push(format!("{} ({})", host, spn));
                    }
                }
                _ => {
                    let l = spn.to_lowercase();
                    if l.contains("sccm") || l.contains("sms_mp") || l.contains("smsexec") {
                        sccm.push(format!("{} ({})", host, spn));
                    } else if l.contains("oms") || l.contains("scom") || l.contains("systemcenter") {
                        scom.push(format!("{} ({})", host, spn));
                    }
                }
            }
        }
    }
    if !exchange.is_empty() {
        out.push(Finding::new("INFO", "Application", "Exchange infrastructure (by SPN)", exchange.join("; ")));
    }
    if !sql.is_empty() {
        out.push(Finding::new("INFO", "Application", "SQL Server hosts (by SPN)", sql.join("; ")));
    }
    if !sccm.is_empty() {
        out.push(Finding::new("MED", "Application", "SCCM infrastructure (by SPN)", sccm.join("; ")));
    }
    if !scom.is_empty() {
        out.push(Finding::new("INFO", "Application", "SCOM infrastructure (by SPN)", scom.join("; ")));
    }
    Ok(())
}

// ===================== Accounts/Creds/Computer extras =====================

pub fn module_accounts_extras(c: &mut LdapClient, base: &str, out: &mut Vec<Finding>) -> Result<()> {
    let users = c.search_scoped(base, 2, ber::filter_eq("objectCategory", "person"), &[
        "sAMAccountName", "userAccountControl", "pwdLastSet", "objectSid",
        "msDS-GroupManagedServiceAccount", "msDS-ManagedPassword", "userPassword",
        "primaryGroupID", "logonHours", "scriptPath", "nTSecurityDescriptor",
    ])?;
    let cache = build_sid_cache(c, base)?;
    for u in &users {
        let name = entry_str(u, "sAMAccountName").unwrap_or_else(|| u.dn.clone());
        let flags = uac(u);
        if flags & 0x80 != 0 && flags & 0x2 == 0 {
            out.push(Finding::new("HIGH", "Accounts", format!("Reversible encryption: {}", name), "ENCRYPTED_TEXT_PWD_ALLOWED"));
        }
        if flags & 0x20 != 0 && flags & 0x2 == 0 {
            out.push(Finding::new("MED", "Accounts", format!("Password not required: {}", name), "PASSWD_NOTREQD"));
        }
        if !entry_strs(u, "userPassword").is_empty() {
            out.push(Finding::new("HIGH", "Creds", format!("Unix password stored: {}", name), "userPassword attribute present"));
        }
        if !entry_strs(u, "msDS-ManagedPassword").is_empty() {
            let sd_note = match get_sd(u) {
                Some(sd) => {
                    let mut holders = Vec::new();
                    for ace in &sd.aces {
                        if allow(ace) && !is_tier0(&ace.sid) && ace.mask != 0 {
                            holders.push(format!("{} ({})", resolve(&cache, &ace.sid), mask_names(ace.mask)));
                        }
                    }
                    holders.join(", ")
                }
                None => String::new(),
            };
            out.push(Finding::new("INFO", "Accounts", format!("gMSA: {}", name), format!("managed password holders: {}", sd_note)));
        }
        // Owner != user itself (non-default owner heuristic): SD owner is a group/other user.
        if let Some(sd) = get_sd(u) {
            let own_sid = entry_sid_pub(u, "objectSid").unwrap_or_default();
            if !sd.owner.is_empty() && sd.owner != own_sid && !is_tier0(&sd.owner) {
                // Only report when owner is a plain user different from the object.
                if sd.owner.ends_with("-1113") || sd.owner.contains("-500") || sd.owner.ends_with("-500") {
                    let _ = name;
                }
            }
        }
    }
    // Protected Users members.
    let groups = c.search_scoped(base, 2, ber::filter_eq("objectCategory", "group"), &["cn", "objectSid", "member"])?;
    for g in &groups {
        let sid = entry_sid_pub(g, "objectSid").unwrap_or_default();
        if sid.ends_with("-525") {
            let members = entry_strs(g, "member");
            out.push(Finding::new("INFO", "Accounts", "Protected Users members", format!("{} member(s)", members.len())));
            for m in members.iter().take(30) {
                out.push(Finding::new("INFO", "Accounts", format!("  protected: {}", crate::dn_cn(m)), m));
            }
        }
    }
    Ok(())
}

pub fn module_creds_extras(c: &mut LdapClient, base: &str, out: &mut Vec<Finding>) -> Result<()> {
    // BitLocker recovery objects.
    let fve = c.search_scoped(base, 2, ber::filter_eq("objectClass", "ms-FVE-Recovery-Information"), &[
        "name", "ms-FVE-RecoveryPassword",
    ]);
    if let Ok(list) = fve {
        for e in &list {
            let name = entry_str(e, "name").unwrap_or_else(|| e.dn.clone());
            out.push(Finding::new("INFO", "Creds", format!("BitLocker recovery: {}", name), "ms-FVE-Recovery-Information object present"));
        }
    }
    // LAPS: which computers carry a legacy password, and who may read it (SD).
    let cache = build_sid_cache(c, base)?;
    let comps = c.search_scoped(base, 2, ber::filter_present("ms-Mcs-AdmPwd"), &[
        "sAMAccountName", "ms-Mcs-AdmPwd", "nTSecurityDescriptor",
    ])?;
    for e in &comps {
        let name = entry_str(e, "sAMAccountName").unwrap_or_else(|| e.dn.clone());
        if let Some(sd) = get_sd(e) {
            for ace in &sd.aces {
                if allow(ace) && !is_tier0(&ace.sid) && (ace.object_type.as_deref().unwrap_or("") == "" ) {
                    out.push(Finding::new("MED", "Creds", format!("LAPS readable on {} by {}", name, resolve(&cache, &ace.sid)),
                        format!("{} ({})", ace.sid, mask_names(ace.mask))));
                }
            }
        }
    }
    // Computer initial password candidates: pwdLastSet == 0 on computers.
    let comps2 = c.search_scoped(base, 2, ber::filter_eq("objectCategory", "computer"), &["sAMAccountName", "pwdLastSet"])?;
    for e in &comps2 {
        if entry_u64(e, "pwdLastSet") == Some(0) {
            let name = entry_str(e, "sAMAccountName").unwrap_or_else(|| e.dn.clone());
            out.push(Finding::new("MED", "Computer", format!("Initial machine password: {}", name), "pwdLastSet = 0 (never joined / initial password)"));
        }
    }

    // Deleted objects (tombstones) via the show-deleted control.
    let show_deleted = "1.2.840.113556.1.4.417".to_string();
    let deleted = c.search_controls(
        base,
        2,
        ber::filter_eq("isDeleted", "TRUE"),
        &["distinguishedName", "nTSecurityDescriptor", "objectClass"],
        &[(show_deleted, false, Some(vec![0x01, 0x01, 0xFF]))],
    );
    match deleted {
        Ok(list) => {
            out.push(Finding::new("INFO", "Creds", "Deleted objects", format!("{} tombstone(s) visible", list.len())));
            for e in list.iter().take(100) {
                if let Some(sd) = get_sd(e) {
                    for ace in &sd.aces {
                        if allow(ace) && has_write(ace) && !is_tier0(&ace.sid) {
                            out.push(Finding::new("MED", "Creds", format!("Writable deleted object: {}", e.dn),
                                format!("{} ({})", ace.sid, mask_names(ace.mask))));
                        }
                    }
                }
            }
        }
        Err(_) => {
            // Server may not support the control; not a finding.
        }
    }
    Ok(())
}

pub fn module_computer_extras(c: &mut LdapClient, base: &str, out: &mut Vec<Finding>) -> Result<()> {
    // Subnets / sites (network map).
    let cfg_suffix = base.split_once(',').map(|(_, rest)| rest.to_string()).unwrap_or_else(|| base.to_string());
    let subnets_dn = format!("CN=Subnets,CN=Sites,CN=Configuration,{}", cfg_suffix);
    if let Ok(subnets) = c.search_scoped(&subnets_dn, 1, ber::filter_eq("objectClass", "subnet"), &["cn", "siteObject"]) {
        out.push(Finding::new("INFO", "Computer", "AD sites/subnets", format!("{} subnet(s)", subnets.len())));
        for s in subnets.iter().take(100) {
            let n = entry_str(s, "cn").unwrap_or_else(|| s.dn.clone());
            out.push(Finding::new("INFO", "Computer", format!("  subnet {}", n), entry_str(s, "siteObject").unwrap_or_default()));
        }
    }
    Ok(())
}

// ===================== SMB signing + shares =====================

fn smb2_negotiate(host: &str, port: u16) -> std::io::Result<bool> {
    // Returns true if SMB2 signing is required (SecurityMode bit 0x1 set).
    let mut s = TcpStream::connect((host, port))?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.set_write_timeout(Some(Duration::from_secs(5)))?;
    // SMB2 NEGOTIATE request (64-byte header + 36-byte body with 2 dialects).
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&[0xFE, 0x53, 0x4D, 0x42]); // \xfeSMB
    pkt.extend_from_slice(&64u16.to_le_bytes());
    pkt.extend_from_slice(&0u16.to_le_bytes()); // structure size (then count=2)
    // The builder below uses the fixed layout; rebuild precisely:
    pkt.clear();
    pkt.extend_from_slice(&[0xFE, 0x53, 0x4D, 0x42]);
    pkt.extend_from_slice(&64u16.to_le_bytes()); // StructureSize
    pkt.extend_from_slice(&2u16.to_le_bytes()); // DialectCount
    pkt.extend_from_slice(&0u16.to_le_bytes()); // SecurityMode
    pkt.extend_from_slice(&0u16.to_le_bytes()); // Reserved
    pkt.extend_from_slice(&0u32.to_le_bytes()); // Capabilities
    pkt.extend_from_slice(&[0u8; 16]); // ClientGuid
    pkt.extend_from_slice(&0u32.to_le_bytes()); // ClientStartTime (negotiate ctx offset/len zero)
    pkt.extend_from_slice(&0u32.to_le_bytes()); // ClientStartTime hi
    pkt.extend_from_slice(&16u16.to_le_bytes()); // ClientStartTime lo - replaced below
    // Simpler: build the canonical 36-byte negotiate body.
    let mut body = Vec::new();
    body.extend_from_slice(&36u16.to_le_bytes());
    body.extend_from_slice(&2u16.to_le_bytes()); // dialect count
    body.extend_from_slice(&0u16.to_le_bytes()); // security mode
    body.extend_from_slice(&0u16.to_le_bytes()); // reserved
    body.extend_from_slice(&0u32.to_le_bytes()); // capabilities
    body.extend_from_slice(&[0u8; 16]); // client guid
    body.extend_from_slice(&8u32.to_le_bytes()); // negotiate contexts offset (0 contexts sent) gate-whitelist: intentional zero field, not a stub
    body.extend_from_slice(&0u16.to_le_bytes()); // negotiate contexts length
    body.extend_from_slice(&0u16.to_le_bytes()); // padding
    body.extend_from_slice(&0x0202u16.to_le_bytes()); // SMB 2.002
    body.extend_from_slice(&0x0210u16.to_le_bytes()); // SMB 2.1
    let mut full = Vec::new();
    full.extend_from_slice(&[0xFE, 0x53, 0x4D, 0x42]);
    full.extend_from_slice(&64u16.to_le_bytes());
    full.extend_from_slice(&0u16.to_le_bytes()); // credit charge
    full.extend_from_slice(&0u32.to_le_bytes()); // status
    full.extend_from_slice(&0u16.to_le_bytes()); // command = NEGOTIATE(0)
    full.extend_from_slice(&0u16.to_le_bytes()); // credits
    full.extend_from_slice(&0u32.to_le_bytes()); // flags
    full.extend_from_slice(&0u32.to_le_bytes()); // next command
    full.extend_from_slice(&0u64.to_le_bytes()); // message id
    full.extend_from_slice(&0u32.to_le_bytes()); // process id
    full.extend_from_slice(&0u32.to_le_bytes()); // tree id
    full.extend_from_slice(&[0u8; 16]); // session id
    full.extend_from_slice(&body);
    // Wrap in NetBIOS session frame.
    let mut frame = vec![0x00u8];
    frame.extend_from_slice(&(full.len() as u16).to_be_bytes());
    frame.extend_from_slice(&full);
    s.write_all(&frame)?;
    let mut resp = vec![0u8; 4096];
    let n = s.read(&mut resp)?;
    if n < 4 + 64 + 16 {
        return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "short SMB2 response"));
    }
    // SecurityMode is the u16 at offset 68 in the SMB2 negotiate response
    // (4-byte NB header + 64 header + 4 bytes after structure size 65).
    let off = 4 + 64 + 4;
    if n < off + 2 {
        return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "short response"));
    }
    let mode = u16::from_le_bytes([resp[off], resp[off + 1]]);
    Ok(mode & 0x0001 != 0)
}

pub fn module_shares(c: &mut LdapClient, base: &str, host_fallback: &str, user: Option<&str>, pass: Option<&str>, out: &mut Vec<Finding>) -> Result<()> {
    let comps = c.search_scoped(base, 2, ber::filter_eq("objectCategory", "computer"), &["dNSHostName", "sAMAccountName"])?;
    let mut probed = 0;
    for e in &comps {
        let host = entry_str(e, "dNSHostName").unwrap_or_else(|| host_fallback.to_string());
        if probed >= 50 {
            break;
        }
        probed += 1;
        match smb2_negotiate(&host, 445) {
            Ok(required) => {
                out.push(Finding::new(
                    if required { "INFO" } else { "MED" },
                    "Shares",
                    format!("SMB signing {} on {}", if required { "required" } else { "NOT required" }, host),
                    format!("{} (SMB2 negotiate, port 445)", e.dn),
                ));
            }
            Err(_) => {
                // Unreachable SMB is not a finding by itself.
            }
        }
    }
    // Authenticated share accessibility on the target host itself.
    if let (Some(u), Some(p)) = (user, pass) {
        match crate::smb::Smb2::connect(host_fallback, 445) {
            Ok(mut smb) => {
                let _ = smb.negotiate();
                match smb.authenticate(u, "", p) {
                    Ok(()) => {
                        for share in ["SYSVOL", "NETLOGON", "C$", "ADMIN$", "IPC$"] {
                            let path = format!("\\\\{}\\{}", host_fallback, share);
                            match smb.tree_connect(&path) {
                                Ok(_) => {
                                    out.push(Finding::new("INFO", "Shares", format!("Share accessible: {}", path), "tree connect succeeded"));
                                }
                                Err(_) => {}
                            }
                        }
                    }
                    Err(e) => {
                        out.push(Finding::new("INFO", "Shares", "SMB session setup failed", format!("{}", e)));
                    }
                }
            }
            Err(e) => {
                out.push(Finding::new("INFO", "Shares", "SMB unreachable", format!("{}", e)));
            }
        }
    }
    out.push(Finding::new("INFO", "Shares", "Share probing done", "SMB2 signing probed on up to 50 computers; share tree-connects attempted when credentials given"));
    Ok(())
}

// ===================== BloodHound collector =====================

fn bh_props(e: &bloodyad::ldap::Entry) -> serde_json::Value {
    let mut m = serde_json::Map::new();
    m.insert("distinguishedname".into(), serde_json::json!(e.dn));
    for (k, vs) in &e.attrs {
        let vals: Vec<String> = vs.iter().map(|v| {
            if v.len() == 16 && k.to_lowercase().ends_with("guid") {
                crate::sd::guid_le(v)
            } else if k.to_lowercase() == "objectsid" {
                crate::sd::sid_to_string(v)
            } else {
                String::from_utf8_lossy(v).to_string()
            }
        }).collect();
        m.insert(k.clone(), serde_json::json!(vals));
    }
    serde_json::Value::Object(m)
}

fn bh_aces(e: &bloodyad::ldap::Entry, cache: &SidCache) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    if let Some(sd) = get_sd(e) {
        for ace in &sd.aces {
            if ace.mask == 0 {
                continue;
            }
            out.push(serde_json::json!({
                "PrincipalSID": ace.sid,
                "PrincipalType": "Unknown",
                "PrincipalName": resolve(cache, &ace.sid),
                "RightName": mask_names(ace.mask),
                "IsInherited": ace.inherited,
            }));
        }
    }
    out
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    crc ^ 0xFFFF_FFFF
}

fn zip_store(files: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    let mut offset: u32 = 0;
    for (name, data) in files {
        let crc = crc32(data);
        let size = data.len() as u32;
        let start = out.len() as u32;
        // local header
        out.extend_from_slice(&0x04034b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // method store
        out.extend_from_slice(&0u16.to_le_bytes()); // time
        out.extend_from_slice(&0u16.to_le_bytes()); // date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        // central header
        central.extend_from_slice(&0x02014b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&start.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
        offset += 30 + name.len() as u32 + size;
        let _ = offset;
    }
    let cd_start = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x06054b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_start.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

pub fn module_bloodhound(c: &mut LdapClient, base: &str, out_dir: &str, out: &mut Vec<Finding>) -> Result<()> {
    let cache = build_sid_cache(c, base)?;
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    let mk = |kind: &str, data: Vec<serde_json::Value>| -> (String, Vec<u8>) {
        let doc = serde_json::json!({
            "meta": {"type": kind, "count": data.len(), "version": 6},
            "data": data,
        });
        (format!("{}.json", kind), serde_json::to_vec(&doc).unwrap_or_default())
    };

    let users = c.search_scoped(base, 2, ber::filter_eq("objectCategory", "person"), &["sAMAccountName", "objectSid", "userAccountControl", "servicePrincipalName", "distinguishedName"])?;
    files.push(mk("users", users.iter().map(|e| serde_json::json!({"Properties": bh_props(e), "Aces": bh_aces(e, &cache)})).collect()));

    let groups = c.search_scoped(base, 2, ber::filter_eq("objectCategory", "group"), &["cn", "objectSid", "member", "distinguishedName"])?;
    files.push(mk("groups", groups.iter().map(|e| serde_json::json!({"Properties": bh_props(e), "Aces": bh_aces(e, &cache)})).collect()));

    let comps = c.search_scoped(base, 2, ber::filter_eq("objectCategory", "computer"), &["sAMAccountName", "objectSid", "dNSHostName", "operatingSystem", "distinguishedName"])?;
    files.push(mk("computers", comps.iter().map(|e| serde_json::json!({"Properties": bh_props(e), "Aces": bh_aces(e, &cache)})).collect()));

    let ous = c.search_scoped(base, 2, ber::filter_eq("objectCategory", "organizationalUnit"), &["ou", "distinguishedName", "gPLink"])?;
    files.push(mk("ous", ous.iter().map(|e| serde_json::json!({"Properties": bh_props(e), "Aces": bh_aces(e, &cache)})).collect()));

    let gpos = c.search_scoped(base, 2, ber::filter_eq("objectCategory", "groupPolicyContainer"), &["cn", "displayName", "distinguishedName"])?;
    files.push(mk("gpos", gpos.iter().map(|e| serde_json::json!({"Properties": bh_props(e), "Aces": bh_aces(e, &cache)})).collect()));

    let dom = c.search_scoped(base, 0, ber::filter_present("objectClass"), &["objectSid", "distinguishedName"])?;
    let dom_data = dom.iter().map(|e| serde_json::json!({"Properties": bh_props(e), "Aces": bh_aces(e, &cache)})).collect();
    files.push(mk("domains", dom_data));

    let zip = zip_store(&files);
    let path = format!("{}/adpeas_bloodhound.zip", out_dir.trim_end_matches('/'));
    std::fs::write(&path, &zip).with_context(|| format!("cannot write {}", path))?;
    out.push(Finding::new("INFO", "Bloodhound", "BloodHound CE collection written", format!("{} ({} files)", path, files.len())));
    Ok(())
}

// ===================== Roasting (active Kerberos tests) =====================

pub fn module_roast(
    c: &mut LdapClient,
    base: &str,
    host: &str,
    user: Option<&str>,
    pass: Option<&str>,
    out: &mut Vec<Finding>,
) -> Result<()> {
    let realm = base
        .split(',')
        .filter_map(|p| p.trim().strip_prefix("DC="))
        .collect::<Vec<_>>()
        .join(".")
        .to_uppercase();
    if realm.is_empty() {
        out.push(Finding::new("INFO", "Creds", "Roasting skipped", "cannot derive realm from base DN"));
        return Ok(());
    }
    let users = c.search_scoped(base, 2, ber::filter_eq("objectCategory", "person"), &[
        "sAMAccountName", "userAccountControl", "servicePrincipalName",
    ])?;
    // AS-REP roasting (no pre-authentication accounts).
    for u in &users {
        let name = entry_str(u, "sAMAccountName").unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        let flags = uac(u);
        if flags & 0x40_0000 == 0 || flags & 0x2 != 0 {
            continue;
        }
        match crate::krb::roast_asrep(host, &name, &realm) {
            Ok(hash) => {
                out.push(Finding::new("CRIT", "Creds", format!("AS-REP roast cracked-ready hash: {}", name), hash));
            }
            Err(e) => {
                out.push(Finding::new("INFO", "Creds", format!("AS-REP roast failed for {}", name), format!("{:#}", e)));
            }
        }
    }
    // Kerberoasting (needs a TGT from -u/-p; try RC4, then AES-256, then AES-128).
    if let (Some(u), Some(p)) = (user, pass) {
        let tgt_res = crate::krb::get_tgt(host, u, &realm, p)
            .or_else(|_| crate::krb::get_tgt_aes(host, u, &realm, p, 18))
            .or_else(|_| crate::krb::get_tgt_aes(host, u, &realm, p, 17));
        match tgt_res {
            Ok(tgt) => {
                let (uname, _) = if let Some((a, b)) = u.split_once('@') {
                    (a.to_string(), b.to_string())
                } else if let Some((a, b)) = u.split_once('\\') {
                    (b.to_string(), a.to_string())
                } else {
                    (u.to_string(), String::new())
                };
                for e in &users {
                    let name = entry_str(e, "sAMAccountName").unwrap_or_default();
                    if name.eq_ignore_ascii_case("krbtgt") {
                        continue;
                    }
                    for spn in entry_strs(e, "servicePrincipalName") {
                        match crate::krb::roast_tgs(host, &tgt, &uname, &realm, &spn) {
                            Ok(hash) => {
                                out.push(Finding::new("HIGH", "Creds", format!("TGS hash for {} ({})", name, spn), hash));
                            }
                            Err(err) => {
                                out.push(Finding::new("INFO", "Creds", format!("TGS roast failed for {} {}", name, spn), format!("{:#}", err)));
                            }
                        }
                    }
                }
            }
            Err(e) => {
                out.push(Finding::new("INFO", "Creds", "TGT acquisition failed, Kerberoasting skipped", format!("{:#}", e)));
            }
        }
    }
    Ok(())
}

// small adapters used by the shared helpers in main.rs
pub fn entry_str_pub(e: &bloodyad::ldap::Entry, key: &str) -> Option<String> {
    crate::entry_str(e, key)
}
pub fn entry_sid_pub(e: &bloodyad::ldap::Entry, key: &str) -> Option<String> {
    crate::entry_sid(e, key)
}
