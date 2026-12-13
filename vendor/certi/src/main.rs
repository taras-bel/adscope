// certi (Rust port) — AD CS abuse toolkit (Certify-like enumeration).
// FOR AUTHORIZED TESTING ONLY.
//
// Usage:
//   certi -u USER -p PASS -d DOMAIN --host DC_IP [--port 389] [--base-dn DN]
//         [--json] [find]
//
// Enumerates Certificate Authorities and certificate templates over LDAP and
// reports ESC1–ESC4 misconfigurations. With --json only the JSON findings are
// printed (machine-readable); otherwise a human-readable report.
//
// Python original: zer1t0/certi (impacket-based).

use anyhow::Result;
use certi::adcs::{self, EscFinding};
use certi::{ber, ldap};
use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(name = "certi", version = "6.6.0",
          about = "AD CS abuse toolkit (Rust port, authorized testing only)")]
struct Args {
    /// Username
    #[arg(short = 'u', long)]
    username: String,
    /// Password
    #[arg(short = 'p', long)]
    password: String,
    /// AD domain (TEST.LOCAL)
    #[arg(short = 'd', long)]
    domain: String,
    /// Domain controller / LDAP host
    #[arg(long)]
    host: String,
    /// LDAP port
    #[arg(long, default_value_t = 389)]
    port: u16,
    /// Override the base DN
    #[arg(long)]
    base_dn: Option<String>,
    /// JSON output of the findings
    #[arg(long)]
    json: bool,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Enumerate CAs and templates, report ESC findings
    Find,
}

fn domain_to_dn(d: &str) -> String {
    d.split('.').map(|p| format!("DC={}", p)).collect::<Vec<_>>().join(",")
}

fn main() -> Result<()> {
    let args = Args::parse();
    let base_dn = args.base_dn.clone().unwrap_or_else(|| domain_to_dn(&args.domain));

    let mut client = ldap::LdapClient::connect(&args.host, args.port)?;
    let bind_dn = if args.username.contains('@') {
        args.username.clone()
    } else {
        format!("{}@{}", args.username, args.domain.to_lowercase())
    };
    client.bind_simple(&bind_dn, &args.password)?;

    let mut human: Vec<String> = Vec::new();
    human.push(format!("[+] bound as {}", bind_dn));
    human.push(format!("[+] base DN: {}", base_dn));

    // --- Certificate Authorities ---
    let cas = client.search(
        &base_dn,
        ber::filter_eq("objectClass", "pKIEnrollmentService"),
        &["name", "dNSHostName", "distinguishedName"],
    )?;
    human.push(format!("\n[+] {} certificate authority(ies)", cas.len()));
    for ca in &cas {
        human.push(format!("    CA {:<16} host {}", ca.first_str("name"), ca.first_str("dnshostname")));
    }

    // --- Certificate templates ---
    let entries = client.search(
        &base_dn,
        ber::filter_eq("objectClass", "pKICertificateTemplate"),
        &[
            "name", "distinguishedName",
            "msPKI-Certificate-Name-Flag", "msPKI-Enrollment-Flag",
            "pKIExtendedKeyUsage", "msPKI-Certificate-Application-Policy",
            "msPKI-RA-Signature", "nTSecurityDescriptor",
        ],
    )?;
    human.push(format!("\n[+] {} certificate template(s)", entries.len()));

    let mut findings: Vec<EscFinding> = Vec::new();
    for e in &entries {
        let mut t = adcs::Template {
            name: e.first_str("name"),
            dn: e.dn.clone(),
            name_flag: e.first_str("mspki-certificate-name-flag").parse().unwrap_or(0),
            enrollment_flag: e.first_str("mspki-enrollment-flag").parse().unwrap_or(0),
            authorize_signatures: e.first_str("mspki-ra-signature").parse().unwrap_or(0),
            ..Default::default()
        };
        let mut ekus = e.str_vals("pkiextendedkeyusage");
        ekus.extend(e.str_vals("mspki-certificate-application-policy"));
        t.ekus = adcs::parse_ekus(&ekus);
        if let Some(sd_bytes) = e.first_bytes("ntsecuritydescriptor") {
            let (enroll, write) = adcs::analyze_template_sd(sd_bytes);
            t.enroll_sids = enroll;
            t.write_sids = write;
        }
        human.push(format!("    {:<24} EKU=[{}] enroll=[{}] write=[{}]",
                            t.name, t.ekus.join(","), t.enroll_sids.join(","), t.write_sids.join(",")));
        findings.extend(adcs::evaluate(&t));
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&findings)?);
        return Ok(());
    }

    human.push(format!("\n[+] {} finding(s)", findings.len()));
    for f in &findings {
        human.push(format!("  [{:<6}] {:<6} {:<24} {}", f.severity, f.esc, f.template, f.detail));
    }
    for line in human {
        println!("{}", line);
    }
    Ok(())
}
