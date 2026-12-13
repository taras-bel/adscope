# AdScope

Active Directory assessment in Rust: LDAP misconfiguration checks, SMB share
and content review, GPP password recovery, and local privilege data — with
severity-rated findings and JSON output.

> **Authorized testing only.** Use it only against directories you own or are
> contracted to assess.

## Checks

| Check | What it reports |
|---|---|
| `kerberoast` | enabled users with SPNs (crackable service tickets) |
| `asrep` | accounts with `DONT_REQ_PREAUTH` (AS-REP roastable) |
| `unconstrained` | accounts/computers trusted for unconstrained delegation |
| `constrained` | `msDS-AllowedToDelegateTo` targets |
| `rbcd` | computers with `msDS-AllowedToActOnBehalfOfOtherIdentity` |
| `admincount` | accounts with `adminCount=1` (protected groups) |
| `policy` | weak password/lockout policy |
| `maq` | `ms-DS-MachineAccountQuota > 0` |
| `stale` | enabled accounts without logon for `--stale-days` |
| `neverexpires` | accounts with `DONT_EXPIRE_PASSWORD` |
| `acl` | dangerous ACEs granted to low-privileged principals |
| `trusts` | domain trust direction and attributes |
| `gpp` | `cpassword` in SYSVOL GPP files, AES-decrypted (MS14-025) |
| `localgroups` | local Administrators members via SAMR |
| `sessions` | active SMB sessions via SRVSVC |
| `os` | end-of-life operating systems (XP/2003/2008/7/2012/8) |
| `descpassword` | credentials hinted in the `description` field |
| `krbtgt` | `krbtgt` password older than 180 days |

Plus two SMB review modes:

- `--shares` — enumerate shares on every discovered computer;
- `--search password,secret` — walk readable shares (depth-limited), read text
  files up to 1 MiB, and flag files containing the given terms.

## Features

- **Transports**: plain LDAP, implicit LDAPS, StartTLS, `--insecure` for lab
  certificates.
- **Authentication**: simple bind, NTLM, pass-the-hash (`--hash`), explicit
  bind DN (`--bind-dn`).
- **Severity model**: `HIGH` / `MED` / `LOW` for every finding, sorted and
  filterable with `--checks`.
- **Output**: console table (one line per finding) and JSON (`--json`).
- **SMB/RPC**: shares, local groups and sessions over the adpeas SMB2/RPC
  stack; unreachable hosts are reported and skipped, never fatal.
- **Bounded search**: depth limit, 1 MiB per file, text extensions only, and a
  global finding cap so a large share cannot flood the report.
- **Raw filter**? No — this tool is assessment-only; use DirectoryHive for
  arbitrary LDAP queries.

## Usage

```
adscope -H <host> -d <domain> -u <user> -p <pass> [options]

  -H, --host <host>           LDAP host
      --port <port>           LDAP port (389; 636 with --ssl)
      --ssl | --starttls      transport security
      --insecure              accept invalid certificates
  -d, --domain <domain>       AD domain
  -u, --username <user>       account
  -p, --password <pass>       password
      --hash <NT_HASH>        pass-the-hash (NTLM)
      --bind-dn <DN>          explicit bind DN
      --base-dn <DN>          search base (derived from the domain otherwise)
      --checks <list>         only these checks (comma separated)
      --stale-days <n>        staleness threshold (180)
      --shares                enumerate SMB shares
      --search <terms>        search readable shares for these terms
      --search-depth <n>      directory depth for --search (2)
      --json <file>           JSON findings
```

Examples:

```powershell
# Full assessment
.\adscope.exe -H dc01.corp.local -d corp.local -u alice -p 'Passw0rd!' --json findings.json

# Focused review + share content search
.\adscope.exe -H dc01.corp.local -d corp.local -u alice -p 'Passw0rd!' `
  --checks kerberoast,asrep,acl,gpp --shares --search password,secret --search-depth 3

# Pass-the-hash over LDAPS with a lab certificate
.\adscope.exe -H 10.0.0.10 -d corp.local -u alice --hash <32-hex> --ssl --insecure
```

## Build

```powershell
.\build.ps1              # Windows (MSVC)
cargo build --release    # Linux / macOS
```

## Tests

```powershell
.\verify.ps1
```

Starts a stateful mock AD server and verifies every check (including the new
`os`, `descpassword` and `krbtgt` ones), JSON output, pass-the-hash, GPP skip
paths, share/search skip paths, and implicit/StartTLS transports through a
local terminator, plus a live run against `ldap.forumsys.com`. Unit tests cover
the assessment helpers, GPP decryption, and the SMB2 directory-listing parser
(run in `vendor/adpeas`).

## Limitations

- SMB categories need TCP 445 and valid credentials; unreachable hosts are
  skipped rather than retried.
- Share content search reads only text-like files (extension list) up to 1 MiB
  and does not follow DFS referrals.
- Roasting findings are based on account flags; the tool does not request
  AS-REP/TGS hashes (use DirectoryHive for that).
- No local Windows privilege checks (PowerUp equivalents) and no LLMNR/NBT-NS
  spoofing from the original wrapper; those need a Windows host or raw network
  position.

## License

GPL-3.0-or-later.
