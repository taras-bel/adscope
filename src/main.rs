// AdScope - Active Directory assessment and privilege-escalation checks.
// FOR AUTHORIZED TESTING ONLY.
//
// Usage:
//   adscope -H <host> -d DOMAIN -u USER -p PASS [--port 389] [--hash NT]
//           [--bind-dn DN] [--base-dn DN] [--checks kerberoast,asrep,...]
//           [--stale-days 180] [--shares] [--search password,secret] [--json out.json]
//
// This port runs the assessment checks over LDAP:
//   kerberoast, asrep, unconstrained, constrained, rbcd, admincount,
//   policy, maq, stale, neverexpires, acl, trusts

use adscope::assess::{self, Finding};
use anyhow::{Context, Result};
use bloodyad::ber;
use bloodyad::ldap::{Entry, LdapClient};
use clap::Parser;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(name = "adscope", version = "43.0.0",
          about = "Active Directory assessment and privilege-escalation checks (authorized testing only)")]
struct Args {
    #[arg(short = 'H', long)]
    host: String,
    #[arg(long)]
    port: Option<u16>,
    /// Implicit TLS (LDAPS; default port 636)
    #[arg(long)]
    ssl: bool,
    /// StartTLS upgrade on the plain port (default 389)
    #[arg(long)]
    starttls: bool,
    /// Accept invalid TLS certificates/hostnames
    #[arg(long)]
    insecure: bool,
    #[arg(short = 'd', long)]
    domain: String,
    #[arg(short = 'u', long)]
    username: String,
    #[arg(short = 'p', long, default_value = "")]
    password: String,
    #[arg(long = "hash")]
    nt_hash: Option<String>,
    #[arg(long = "bind-dn")]
    bind_dn: Option<String>,
    #[arg(long = "base-dn")]
    base_dn: Option<String>,
    /// Only these checks (comma separated)
    #[arg(long)]
    checks: Option<String>,
    /// Days without logon before an account is stale
    #[arg(long = "stale-days", default_value_t = 180)]
    stale_days: i64,
    /// Enumerate SMB shares on discovered computers
    #[arg(long)]
    shares: bool,
    /// Search readable shares for these terms (comma separated, e.g. password,secret)
    #[arg(long, value_delimiter = ',')]
    search: Vec<String>,
    /// Maximum directory depth for --search
    #[arg(long = "search-depth", default_value_t = 2)]
    search_depth: u32,
    #[arg(long)]
    json: Option<PathBuf>,
}

fn domain_to_dn(d: &str) -> String {
    d.split('.').map(|p| format!("DC={}", p)).collect::<Vec<_>>().join(",")
}

fn attr_string(e: &Entry, key: &str) -> String {
    e.str_vals(key).into_iter().next().unwrap_or_default()
}

fn split_multi(v: &[String]) -> Vec<String> {
    v.iter().flat_map(|s| s.split(',')).map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()
}

fn filetime_to_unix(ft: i64) -> Option<i64> {
    if ft <= 0 { return None; }
    let unix = ft / 10_000_000 - 11_644_473_600;
    if unix <= 0 { None } else { Some(unix) }
}

fn check_acl(findings: &mut Vec<Finding>, kind: &str, dn: &str, sd_bytes: &[u8]) {
    for ace in certi::sd::parse_aces(sd_bytes) {
        if ace.ace_type != 0x00 {
            continue;
        }
        if !certi::sd::is_low_priv(&ace.sid) {
            continue;
        }
        if let Some(right) = assess::dangerous_mask(ace.mask) {
            findings.push(Finding::new(
                "HIGH",
                "acl",
                format!("{} {}", kind, dn),
                format!("{} grants {} (mask 0x{:08x})", ace.sid, right, ace.mask),
            ));
        }
    }
}

fn wanted(args: &Args, name: &str) -> bool {
    match &args.checks {
        None => true,
        Some(f) => f.split(',').any(|w| w.trim().eq_ignore_ascii_case(name)),
    }
}

fn smb_auth_user(args: &Args) -> (String, String) {
    if let Some((d, u)) = args.username.split_once('\\') {
        (u.to_string(), d.to_string())
    } else if let Some((u, d)) = args.username.split_once('@') {
        (u.to_string(), d.to_string())
    } else {
        (args.username.clone(), args.domain.clone())
    }
}

fn smb_connect(args: &Args, host: &str) -> Result<adpeas::smb::Smb2> {
    let mut smb = adpeas::smb::Smb2::connect(host, 445)
        .with_context(|| format!("SMB connect to {}:445", host))?;
    smb.negotiate().context("SMB negotiate")?;
    let (user, domain) = smb_auth_user(args);
    if let Some(h) = &args.nt_hash {
        let raw = bloodyad::ntlm::parse_hex(h).context("invalid --hash (hex)")?;
        if raw.len() != 16 {
            anyhow::bail!("--hash must be 16 bytes (32 hex chars)");
        }
        let mut nt = [0u8; 16];
        nt.copy_from_slice(&raw);
        smb.authenticate_nt_hash(&user, &domain, &nt)
    } else {
        smb.authenticate(&user, &domain, &args.password)
    }
    .with_context(|| format!("SMB authentication to {}", host))?;
    Ok(smb)
}

/// Relative SYSVOL path (e.g. `Policies\{GUID}`) from a gPCFileSysPath UNC.
fn sysvol_rel(gpc_path: &str) -> Option<String> {
    let parts: Vec<&str> = gpc_path.trim_matches('\\').split('\\').collect();
    // [\\host, SysVol, domain, Policies, {GUID}, ...]
    let sysvol_idx = parts.iter().position(|p| p.eq_ignore_ascii_case("sysvol"))?;
    let rest = &parts[sysvol_idx + 2..]; // skip sysvol + domain components
    if rest.is_empty() {
        None
    } else {
        Some(rest.join("\\"))
    }
}

fn computer_host(c: &Entry) -> String {
    let dns = attr_string(c, "dnshostname");
    if !dns.is_empty() {
        return dns;
    }
    attr_string(c, "samaccountname").trim_end_matches('$').to_string()
}

/// Classify an OS string as end-of-life, returning a short family tag.
fn obsolete_os(os: &str) -> Option<&'static str> {
    let s = os.to_lowercase();
    if s.is_empty() {
        return None;
    }
    if s.contains("windows xp") {
        return Some("XP");
    }
    if s.contains("server 2003") {
        return Some("2003");
    }
    if s.contains("vista") {
        return Some("Vista");
    }
    if s.contains("server 2008") {
        return Some("2008");
    }
    if s.contains("windows 7") {
        return Some("7");
    }
    if s.contains("server 2012") {
        return Some("2012");
    }
    if s.contains("windows 8") {
        return Some("8");
    }
    None
}

const TEXT_EXTS: &[&str] = &[
    "txt", "xml", "ini", "config", "cfg", "ps1", "bat", "cmd", "csv", "json",
    "yml", "yaml", "log", "md", "sql", "vbs", "kdbx", "unattend", "inf", "reg",
];

fn is_text_file(name: &str) -> bool {
    name.rsplit_once('.')
        .map(|(_, ext)| TEXT_EXTS.iter().any(|e| e.eq_ignore_ascii_case(ext)))
        .unwrap_or(false)
}

#[allow(clippy::too_many_arguments)]
fn search_dir(
    smb: &mut adpeas::smb::Smb2,
    tree: u32,
    host: &str,
    share: &str,
    dir: &str,
    depth: u32,
    max_depth: u32,
    terms: &[String],
    findings: &mut Vec<Finding>,
) {
    if depth > max_depth || findings.len() > 500 {
        return;
    }
    let entries = match smb.list_dir(tree, dir) {
        Ok(e) => e,
        Err(_) => return,
    };
    for e in entries {
        let path = if dir.is_empty() {
            e.name.clone()
        } else {
            format!("{}\\{}", dir, e.name)
        };
        if e.is_dir {
            search_dir(smb, tree, host, share, &path, depth + 1, max_depth, terms, findings);
            continue;
        }
        if e.size > 1_048_576 || !is_text_file(&e.name) {
            continue;
        }
        let Ok(bytes) = smb.read_all(tree, &path) else {
            continue;
        };
        let Ok(text) = String::from_utf8(bytes) else {
            continue;
        };
        let low = text.to_lowercase();
        if let Some(term) = terms.iter().find(|t| low.contains(&t.to_lowercase())) {
            findings.push(Finding::new(
                "MED",
                "filecontent",
                format!("{}\\{}\\{}", host, share, path),
                format!("contains '{}'", term),
            ));
        }
    }
}

fn gpp_check(client: &mut LdapClient, args: &Args, base: &str) -> Result<Vec<Finding>> {
    let gpos = client.search(base, ber::filter_eq("objectClass", "groupPolicyContainer"), &[
        "cn", "gPCFileSysPath",
    ])?;
    if gpos.is_empty() {
        return Ok(Vec::new());
    }
    let mut smb = smb_connect(args, &args.host)?;
    let tree = smb
        .tree_connect(&format!("\\\\{}\\SYSVOL", args.host))
        .context("SYSVOL tree connect")?;
    let mut findings = Vec::new();
    for gpo in &gpos {
        let Some(rel) = sysvol_rel(&attr_string(gpo, "gpcfilesyspath")) else {
            continue;
        };
        for sub in [
            "Machine\\Preferences\\Groups\\Groups.xml",
            "User\\Preferences\\Groups\\Groups.xml",
        ] {
            let path = format!("{}\\{}", rel, sub);
            let Ok(bytes) = smb.read_all(tree, &path) else {
                continue;
            };
            let Ok(xml) = String::from_utf8(bytes) else {
                continue;
            };
            for (name, cp) in adscope::gpp::parse_groups_xml(&xml) {
                match adscope::gpp::decrypt_cpassword(&cp) {
                    Ok(pw) => findings.push(Finding::new(
                        "HIGH",
                        "gpp",
                        name.clone(),
                        format!("GPP cpassword decrypts to '{}' in {}", pw, path),
                    )),
                    Err(e) => eprintln!("[!] {}: cpassword decrypt failed: {}", name, e),
                }
            }
        }
    }
    Ok(findings)
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn main() -> Result<()> {
    let args = Args::parse();
    if args.ssl && args.starttls {
        anyhow::bail!("--ssl and --starttls are mutually exclusive");
    }
    let port = args.port.unwrap_or(if args.ssl { 636 } else { 389 });
    let base = args.base_dn.clone().unwrap_or_else(|| domain_to_dn(&args.domain));
    let mut client = if args.ssl {
        LdapClient::connect_tls(&args.host, port, args.insecure)
    } else if args.starttls {
        LdapClient::connect_starttls(&args.host, port, args.insecure)
    } else {
        LdapClient::connect(&args.host, port)
    }
    .with_context(|| format!("cannot connect to {}:{}", args.host, port))?;

    match &args.nt_hash {
        Some(h) => {
            let raw = bloodyad::ntlm::parse_hex(h).context("invalid --hash")?;
            if raw.len() != 16 {
                anyhow::bail!("--hash must be 32 hex chars");
            }
            let mut nt = [0u8; 16];
            nt.copy_from_slice(&raw);
            client.bind_ntlm(&args.username, &args.domain, &nt)?;
            eprintln!("[+] NTLM bind as {}\\{}", args.domain, args.username);
        }
        None => {
            let dn = match &args.bind_dn {
                Some(d) => d.clone(),
                None if args.username.contains('@') => args.username.clone(),
                None => format!("{}@{}", args.username, args.domain.to_lowercase()),
            };
            client.bind_simple(&dn, &args.password)?;
            eprintln!("[+] simple bind as {}", dn);
        }
    }
    eprintln!("[+] base DN: {}", base);

    let now = now_unix();
    let mut findings: Vec<Finding> = Vec::new();

    // ---- domain: policy, machine account quota, ACL ----
    let domains = client.search(&base, ber::filter_eq("objectClass", "domain"), &[
        "name", "objectSid", "minPwdLength", "lockoutThreshold", "pwdHistoryLength",
        "ms-DS-MachineAccountQuota", "nTSecurityDescriptor", "distinguishedName",
    ])?;
    if let Some(d) = domains.first() {
        println!("[domain] {}", attr_string(d, "name"));
        let min: u32 = attr_string(d, "minpwdlength").parse().unwrap_or(0);
        let lock: u32 = attr_string(d, "lockoutthreshold").parse().unwrap_or(0);
        let hist: u32 = attr_string(d, "pwdhistorylength").parse().unwrap_or(0);
        if let Some(msg) = assess::weak_password_policy(min, lock, hist) {
            findings.push(Finding::new("HIGH", "policy", attr_string(d, "name"), msg));
        }
        let maq: u32 = attr_string(d, "ms-ds-machineaccountquota").parse().unwrap_or(10);
        if maq > 0 {
            findings.push(Finding::new("MED", "maq", attr_string(d, "name"),
                                       format!("ms-DS-MachineAccountQuota={} (any user can join computers)", maq)));
        }
        if let Some(sd) = d.first_bytes("ntsecuritydescriptor") {
            check_acl(&mut findings, "domain", &d.dn, sd);
        }
    }

    // ---- users ----
    let users = client.search(&base, ber::filter_eq("objectClass", "user"), &[
        "samAccountName", "distinguishedName", "userAccountControl", "servicePrincipalName",
        "msDS-AllowedToDelegateTo", "adminCount", "lastLogonTimestamp", "pwdLastSet",
        "nTSecurityDescriptor", "description",
    ])?;
    for u in &users {
        if u.str_vals("objectclass").iter().any(|x| x.eq_ignore_ascii_case("computer")) {
            continue;
        }
        let name = attr_string(u, "samaccountname");
        let uac: u32 = attr_string(u, "useraccountcontrol").parse().unwrap_or(0);
        let info = assess::uac(uac);
        let spn = split_multi(&u.str_vals("serviceprincipalname"));

        let desc = attr_string(u, "description");
        if !desc.is_empty() {
            let low = desc.to_lowercase();
            if ["password", "passwd", "pwd", "cred", "secret"]
                .iter()
                .any(|k| low.contains(k))
            {
                findings.push(Finding::new(
                    "HIGH",
                    "descpassword",
                    name.clone(),
                    format!("description may leak credentials: {}", desc),
                ));
            }
        }

        if name.eq_ignore_ascii_case("krbtgt") {
            let pwd = attr_string(u, "pwdlastset")
                .parse::<i64>()
                .ok()
                .and_then(filetime_to_unix);
            if let Some(t) = pwd {
                if now - t > 180 * 86_400 {
                    findings.push(Finding::new(
                        "MED",
                        "krbtgt",
                        name.clone(),
                        format!("krbtgt password is older than 180 days ({} days)", (now - t) / 86_400),
                    ));
                }
            }
        }

        if !spn.is_empty() && !info.disabled && !info.workstation_trust && !info.server_trust {
            findings.push(Finding::new("HIGH", "kerberoast", name.clone(), format!("SPN: {}", spn.join(", "))));
        }
        if info.dont_req_preauth && !info.disabled {
            findings.push(Finding::new("HIGH", "asrep", name.clone(), "DONT_REQ_PREAUTH (AS-REP roastable)"));
        }
        if info.trusted_for_delegation && !info.disabled && !info.server_trust {
            findings.push(Finding::new("HIGH", "unconstrained", name.clone(), "TRUSTED_FOR_DELEGATION"));
        }
        let cdt = split_multi(&u.str_vals("msds-allowedtodelegateto"));
        if !cdt.is_empty() {
            findings.push(Finding::new("MED", "constrained", name.clone(), format!("allowed to delegate to: {}", cdt.join(", "))));
        }
        let ac = attr_string(u, "admincount");
        if !ac.is_empty() && ac != "0" {
            findings.push(Finding::new("MED", "admincount", name.clone(), format!("adminCount={}", ac)));
        }
        if info.dont_expire_password {
            findings.push(Finding::new("LOW", "neverexpires", name.clone(), "DONT_EXPIRE_PASSWORD"));
        }
        let ll = attr_string(u, "lastlogontimestamp")
            .parse::<i64>().ok().and_then(filetime_to_unix);
        if !info.disabled && assess::is_stale(ll, now, args.stale_days) {
            findings.push(Finding::new("LOW", "stale", name.clone(),
                                       format!("no logon for > {} days", args.stale_days)));
        }
        if let Some(sd) = u.first_bytes("ntsecuritydescriptor") {
            check_acl(&mut findings, "user", &u.dn, sd);
        }
    }

    // ---- computers ----
    let computers = client.search(&base, ber::filter_eq("objectClass", "computer"), &[
        "samAccountName", "distinguishedName", "userAccountControl", "dNSHostName",
        "msDS-AllowedToDelegateTo", "msDS-AllowedToActOnBehalfOfOtherIdentity",
        "nTSecurityDescriptor", "operatingSystem",
    ])?;
    for c in &computers {
        let name = attr_string(c, "samaccountname");
        let uac: u32 = attr_string(c, "useraccountcontrol").parse().unwrap_or(0);
        let info = assess::uac(uac);
        let os = attr_string(c, "operatingsystem");
        if let Some(kind) = obsolete_os(&os) {
            let sev = if kind == "XP" || kind == "2003" { "HIGH" } else { "MED" };
            findings.push(Finding::new(sev, "os", name.clone(), format!("{} is end-of-life ({})", os, kind)));
        }
        if info.trusted_for_delegation && !info.disabled {
            findings.push(Finding::new("HIGH", "unconstrained", name.clone(), "TRUSTED_FOR_DELEGATION (computer)"));
        }
        let cdt = split_multi(&c.str_vals("msds-allowedtodelegateto"));
        if !cdt.is_empty() {
            findings.push(Finding::new("MED", "constrained", name.clone(), format!("allowed to delegate to: {}", cdt.join(", "))));
        }
        if c.first_bytes("msds-allowedtoactonbehalfofotheridentity").is_some() {
            findings.push(Finding::new("MED", "rbcd", name.clone(), "RBCD configured (msDS-AllowedToActOnBehalfOfOtherIdentity)"));
        }
        if let Some(sd) = c.first_bytes("ntsecuritydescriptor") {
            check_acl(&mut findings, "computer", &c.dn, sd);
        }
    }

    // ---- group ACLs ----
    let groups = client.search(&base, ber::filter_eq("objectClass", "group"), &[
        "samAccountName", "distinguishedName", "nTSecurityDescriptor",
    ])?;
    for g in &groups {
        if let Some(sd) = g.first_bytes("ntsecuritydescriptor") {
            check_acl(&mut findings, "group", &g.dn, sd);
        }
    }

    // ---- trusts ----
    let trusts = client.search(&base, ber::filter_eq("objectClass", "trustedDomain"), &[
        "trustPartner", "trustDirection", "trustAttributes",
    ])?;
    for t in &trusts {
        findings.push(Finding::new("LOW", "trusts", attr_string(t, "trustpartner"),
                                   format!("trustDirection={} trustAttributes={}",
                                           attr_string(t, "trustdirection"), attr_string(t, "trustattributes"))));
    }

    // ---- GPP passwords (SYSVOL over SMB2) ----
    if wanted(&args, "gpp") {
        match gpp_check(&mut client, &args, &base) {
            Ok(gpp_findings) => findings.extend(gpp_findings),
            Err(e) => eprintln!("[!] GPP SYSVOL check skipped: {}", e),
        }
    }

    // ---- local groups + sessions (SAMR/SRVS over SMB pipes) ----
    if wanted(&args, "localgroups") || wanted(&args, "sessions") {
        for c in &computers {
            let host = computer_host(c);
            if host.is_empty() {
                continue;
            }
            if wanted(&args, "localgroups") {
                match smb_connect(&args, &host).and_then(|smb| adpeas::samr::local_aliases(smb, &host)) {
                    Ok(aliases) => {
                        if let Some((_, rid)) = aliases.iter().find(|(n, _)| n.eq_ignore_ascii_case("Administrators")) {
                            let rid = *rid;
                            match smb_connect(&args, &host)
                                .and_then(|smb| adpeas::samr::alias_members(smb, &host, rid))
                            {
                                Ok(members) if !members.is_empty() => {
                                    findings.push(Finding::new(
                                        "MED",
                                        "localgroups",
                                        host.clone(),
                                        format!("local Administrators members: {}", members.join(", ")),
                                    ));
                                }
                                Ok(_) => {}
                                Err(e) => eprintln!("[!] {}: Administrators members skipped: {}", host, e),
                            }
                        }
                    }
                    Err(e) => eprintln!("[!] {}: local groups enumeration skipped: {}", host, e),
                }
            }
            if wanted(&args, "sessions") {
                match smb_connect(&args, &host).and_then(|smb| adpeas::srvsvc::sessions(smb, &host)) {
                    Ok(sessions) if !sessions.is_empty() => {
                        let detail = sessions
                            .iter()
                            .map(|s| format!("{}@{} ({})", s.user, s.client, s.transport))
                            .collect::<Vec<_>>()
                            .join(", ");
                        findings.push(Finding::new("LOW", "sessions", host.clone(), detail));
                    }
                    Ok(_) => {}
                    Err(e) => eprintln!("[!] {}: sessions enumeration skipped: {}", host, e),
                }
            }
        }
    }

    // ---- SMB shares + sensitive file search ----
    if args.shares || !args.search.is_empty() {
        for c in &computers {
            let host = computer_host(c);
            if host.is_empty() {
                continue;
            }
            let shares = match smb_connect(&args, &host)
                .and_then(|smb| adpeas::srvsvc::shares(smb, &host))
            {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("[!] {}: share enumeration skipped: {}", host, e);
                    continue;
                }
            };
            if args.shares {
                let names = shares.iter().map(|s| s.name.clone()).collect::<Vec<_>>().join(", ");
                findings.push(Finding::new(
                    "LOW",
                    "shares",
                    host.clone(),
                    format!("{} share(s): {}", shares.len(), names),
                ));
            }
            if args.search.is_empty() {
                continue;
            }
            println!("[search] {}: {} share(s)", host, shares.len());
            for sh in &shares {
                // Hidden/admin shares are noisy; explicit shares only.
                if sh.name.ends_with('$') {
                    continue;
                }
                let mut smb = match smb_connect(&args, &host) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("[!] {}: search skipped: {}", host, e);
                        break;
                    }
                };
                let tree = match smb.tree_connect(&sh.name) {
                    Ok(t) => t,
                    Err(e) => {
                        eprintln!("[!] {}\\{}: cannot open share: {}", host, sh.name, e);
                        continue;
                    }
                };
                search_dir(
                    &mut smb,
                    tree,
                    &host,
                    &sh.name,
                    "",
                    0,
                    args.search_depth,
                    &args.search,
                    &mut findings,
                );
            }
        }
    }

    // ---- filter ----
    if let Some(filter) = &args.checks {
        let wanted: Vec<String> = filter.split(',').map(|s| s.trim().to_lowercase()).collect();
        findings.retain(|f| {
            wanted.iter().any(|w| f.check.to_lowercase() == *w)
                || (f.check == "shares" && args.shares)
                || (f.check == "filecontent" && !args.search.is_empty())
        });
    }

    // ---- report ----
    findings.sort_by(|a, b| {
        let rank = |s: &str| match s { "HIGH" => 0, "MED" => 1, "LOW" => 2, _ => 3 };
        rank(a.severity).cmp(&rank(b.severity))
            .then(a.check.cmp(b.check))
            .then(a.target.cmp(&b.target))
    });

    println!("\n[findings] {}", findings.len());
    for f in &findings {
        println!("[{:<4}] {:<16} {:<34} {}", f.severity, f.check, f.target, f.detail);
    }

    if let Some(p) = &args.json {
        std::fs::write(p, serde_json::to_string_pretty(&findings)?)?;
        println!("[+] JSON written to {}", p.display());
    }
    Ok(())
}
