// ldap.rs — LDAPv3 client: simple bind, NTLM (GSS-SPNEGO) bind, search, modify.
// Transports: plain TCP, implicit TLS (LDAPS), and StartTLS upgrade.

use crate::ber::{self, Node};
use crate::ntlm;
use anyhow::{bail, Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, RootCertStore, SignatureScheme, StreamOwned};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

/// LDAP transport stream: plain TCP or TLS-wrapped TCP.
enum Conn {
    Plain(TcpStream),
    Tls(StreamOwned<ClientConnection, TcpStream>),
}

/// Accept any certificate and hostname. Only for --insecure style testing.
#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[allow(deprecated)] // ring's provider is not deprecated for our use, only flagged for PQ defaults
fn default_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

fn tls_config(insecure: bool) -> Result<ClientConfig> {
    let provider = Arc::new(default_provider());
    if insecure {
        let config = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
            .with_no_client_auth();
        return Ok(config);
    }
    let mut roots = RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    if roots.is_empty() {
        bail!("no system CA certificates available for TLS");
    }
    Ok(ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

fn tls_wrap(tcp: TcpStream, host: &str, insecure: bool) -> Result<Conn> {
    let config = Arc::new(tls_config(insecure)?);
    let name = ServerName::try_from(host.to_string())
        .map_err(|_| anyhow::anyhow!("invalid TLS server name '{}'", host))?;
    let conn = ClientConnection::new(config, name).context("TLS client setup")?;
    Ok(Conn::Tls(StreamOwned::new(conn, tcp)))
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Conn::Plain(s) => s.read(buf),
            Conn::Tls(s) => s.read(buf),
        }
    }
}

impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Conn::Plain(s) => s.write(buf),
            Conn::Tls(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Conn::Plain(s) => s.flush(),
            Conn::Tls(s) => s.flush(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub dn: String,
    pub attrs: BTreeMap<String, Vec<Vec<u8>>>,
}

impl Entry {
    pub fn str_vals(&self, key: &str) -> Vec<String> {
        self.attrs
            .get(&key.to_lowercase())
            .map(|v| v.iter().map(|b| String::from_utf8_lossy(b).to_string()).collect())
            .unwrap_or_default()
    }
    pub fn first_bytes(&self, key: &str) -> Option<&Vec<u8>> {
        self.attrs.get(&key.to_lowercase()).and_then(|v| v.first())
    }
}

pub struct LdapClient {
    stream: Option<Conn>,
    msg_id: u32,
}

impl LdapClient {
    fn plain_stream(host: &str, port: u16) -> Result<TcpStream> {
        let stream = TcpStream::connect((host, port))?;
        stream.set_read_timeout(Some(Duration::from_secs(15)))?;
        stream.set_write_timeout(Some(Duration::from_secs(15)))?;
        Ok(stream)
    }

    pub fn connect(host: &str, port: u16) -> Result<Self> {
        Ok(Self {
            stream: Some(Conn::Plain(Self::plain_stream(host, port)?)),
            msg_id: 1,
        })
    }

    /// Implicit TLS (LDAPS, typically port 636).
    pub fn connect_tls(host: &str, port: u16, insecure: bool) -> Result<Self> {
        let tcp = Self::plain_stream(host, port)?;
        let conn = tls_wrap(tcp, host, insecure)
            .with_context(|| format!("TLS handshake with {}:{} failed", host, port))?;
        Ok(Self {
            stream: Some(conn),
            msg_id: 1,
        })
    }

    /// Plain connect followed by a StartTLS (RFC 4511 §4.14) upgrade.
    pub fn connect_starttls(host: &str, port: u16, insecure: bool) -> Result<Self> {
        let mut client = Self::connect(host, port)?;
        client.start_tls(host, insecure)?;
        Ok(client)
    }

    fn start_tls(&mut self, host: &str, insecure: bool) -> Result<()> {
        // ExtendedRequest ::= [APPLICATION 23] SEQ { requestName [0] OID }
        let op = ber::tlv(0x77, &ber::tlv(0x80, b"1.3.6.1.4.1.1466.20037"));
        let resp = self.exchange(op)?;
        let rc = resp
            .children
            .first()
            .map(|c| c.value.first().copied().unwrap_or(255))
            .unwrap_or(255);
        if rc != 0 {
            bail!("StartTLS refused by server (result code {})", rc);
        }
        let conn = self.stream.take().expect("stream present");
        let tcp = match conn {
            Conn::Plain(s) => s,
            Conn::Tls(_) => bail!("StartTLS on an already-TLS connection"),
        };
        self.stream = Some(
            tls_wrap(tcp, host, insecure)
                .with_context(|| format!("TLS handshake (StartTLS) with {} failed", host))?,
        );
        Ok(())
    }

    fn stream(&mut self) -> &mut Conn {
        self.stream.as_mut().expect("LDAP stream present")
    }

    fn next_id(&mut self) -> u32 {
        let id = self.msg_id;
        self.msg_id += 1;
        id
    }

    fn read_message(&mut self) -> Result<Vec<u8>> {
        let mut hdr = [0u8; 2];
        self.stream().read_exact(&mut hdr)?;
        let mut msg = hdr.to_vec();
        let len = if hdr[1] & 0x80 != 0 {
            let n = (hdr[1] & 0x7F) as usize;
            let mut lb = vec![0u8; n];
            self.stream().read_exact(&mut lb)?;
            msg.extend_from_slice(&lb);
            let mut l = 0usize;
            for b in lb { l = (l << 8) | b as usize; }
            l
        } else {
            hdr[1] as usize
        };
        let mut body = vec![0u8; len];
        self.stream().read_exact(&mut body)?;
        msg.extend_from_slice(&body);
        Ok(msg)
    }

    fn exchange(&mut self, op: Vec<u8>) -> Result<Node> {
        let id = self.next_id();
        let msg = ber::seq(&[ber::int(id as i64), op]);
        self.stream().write_all(&msg)?;
        let raw = self.read_message()?;
        let node = ber::parse(&raw).ok_or_else(|| anyhow::anyhow!("bad LDAP response"))?.0;
        node.children.get(1).cloned().ok_or_else(|| anyhow::anyhow!("missing LDAP protocol op"))
    }

    /// Simple bind with a DN or UPN.
    pub fn bind_simple(&mut self, dn: &str, password: &str) -> Result<()> {
        let mut body = ber::int(3);
        body.extend(ber::octet(dn.as_bytes()));
        body.extend(ber::tlv(0x80, password.as_bytes()));
        let op = self.exchange(ber::tlv(0x60, &body))?;
        let rc = op.children.first().map(|c| c.value.first().copied().unwrap_or(255)).unwrap_or(255);
        if rc != 0 {
            bail!("bind failed with LDAP result code {}", rc);
        }
        Ok(())
    }

    /// One SASL bind step; returns (result code, server SASL credentials).
    fn sasl_step(&mut self, token: &[u8]) -> Result<(u8, Option<Vec<u8>>)> {
        self.bind_sasl("GSS-SPNEGO", token)
    }

    /// One SASL bind step with an explicit mechanism name.
    pub fn bind_sasl(&mut self, mech: &str, token: &[u8]) -> Result<(u8, Option<Vec<u8>>)> {
        let mut body = ber::int(3);
        body.extend(ber::octet(b""));
        let sasl = [ber::octet(mech.as_bytes()), ber::octet(token)].concat();
        body.extend(ber::tlv(0xA3, &sasl));
        let op = self.exchange(ber::tlv(0x60, &body))?;
        let rc = op.children.first().map(|c| c.value.first().copied().unwrap_or(255)).unwrap_or(255);
        let server = op.children.iter().find(|c| c.tag == 0x87).map(|c| c.value.clone());
        Ok((rc, server))
    }

    /// NTLMv2 bind (works with an NT hash: pass-the-hash).
    pub fn bind_ntlm(&mut self, user: &str, domain: &str, nt_hash: &[u8; 16]) -> Result<()> {
        let (rc, server) = self.sasl_step(&ntlm::type1_message())?;
        if rc != 0 {
            bail!("NTLM bind step 1 failed with LDAP result code {}", rc);
        }
        let server = server.ok_or_else(|| anyhow::anyhow!("server sent no NTLM challenge"))?;
        let (challenge, target_info) =
            ntlm::parse_type2(&server).ok_or_else(|| anyhow::anyhow!("invalid NTLM Type2 message"))?;

        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64 / 100)
            .unwrap_or(0);
        let client_challenge = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let v2 = ntlm::ntlmv2_response(nt_hash, user, domain, &challenge, &target_info,
                                       timestamp, client_challenge);
        let t3 = ntlm::type3_message(user, domain, "WORKSTATION", &v2.response);
        let (rc, _) = self.sasl_step(&t3)?;
        if rc != 0 {
            bail!("NTLM bind failed with LDAP result code {}", rc);
        }
        Ok(())
    }

    /// Kerberos (GSS-KRB5) bind via SPNEGO NegTokenInit carrying a
    /// pre-built GSS KRB5 InitialContextToken (AP-REQ). The server's
    /// NegTokenResp/AP-REP is not verified (mutual auth ignored); success
    /// is the LDAP result code.
    pub fn bind_kerberos(&mut self, gss_token: &[u8]) -> Result<()> {
        // OID 1.2.840.113554.1.2.2 (krb5), OID 1.3.6.1.5.5.2 (spnego)
        let krb5_oid: &[u8] = &[0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02];
        let spnego_oid: &[u8] = &[0x06, 0x06, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x02];
        let mech_types = ber::seq(&[ber::tlv(0xA0, &ber::seq(&[krb5_oid.to_vec(), spnego_oid.to_vec()]))]);
        let mech_token = ber::tlv(0xA2, &ber::octet(gss_token));
        let neg_init = ber::seq(&[mech_types, mech_token]);
        let token = ber::tlv(0x60, &[spnego_oid.to_vec(), neg_init].concat());
        let (rc, _) = self.sasl_step(&token)?;
        if rc != 0 {
            bail!("Kerberos bind failed with LDAP result code {}", rc);
        }
        Ok(())
    }

    pub fn search(&mut self, base: &str, filter: Vec<u8>, attrs: &[&str]) -> Result<Vec<Entry>> {
        self.search_scoped(base, 2, filter, attrs)
    }

    /// Search with LDAP controls attached (e.g. show-deleted 1.2.840.113556.1.4.417).
    /// controls: (oid, critical flag, optional DER value bytes).
    pub fn search_controls(
        &mut self,
        base: &str,
        scope: u8,
        filter: Vec<u8>,
        attrs: &[&str],
        controls: &[(String, bool, Option<Vec<u8>>)],
    ) -> Result<Vec<Entry>> {
        let mut body = ber::octet(base.as_bytes());
        body.extend(ber::enumerated(scope));
        body.extend(ber::enumerated(0));
        body.extend(ber::int(0));
        body.extend(ber::int(30));
        body.extend(ber::boolean(false));
        body.extend(filter);
        let mut alist = Vec::new();
        for a in attrs {
            alist.extend(ber::octet(a.as_bytes()));
        }
        body.extend(ber::tlv(0x30, &alist));

        let id = self.next_id();
        let mut parts: Vec<Vec<u8>> = vec![ber::int(id as i64), ber::tlv(0x63, &body)];
        if !controls.is_empty() {
            let mut cs = Vec::new();
            for (oid, critical, value) in controls {
                let mut c = ber::octet(oid.as_bytes());
                if *critical {
                    c.extend(ber::boolean(true));
                }
                if let Some(v) = value {
                    c.extend(ber::octet(v));
                }
                cs.extend(ber::seq(&[c]));
            }
            parts.push(ber::tlv(0xA0, &cs));
        }
        let msg = ber::seq(&parts);
        self.stream().write_all(&msg)?;

        let mut entries = Vec::new();
        loop {
            let raw = self.read_message()?;
            let node = ber::parse(&raw).ok_or_else(|| anyhow::anyhow!("bad LDAP message"))?.0;
            let op = match node.children.get(1) {
                Some(o) => o,
                None => continue,
            };
            match op.tag {
                0x64 => {
                    let dn = op
                        .children
                        .first()
                        .map(|c| String::from_utf8_lossy(&c.value).to_string())
                        .unwrap_or_default();
                    let mut attrs: BTreeMap<String, Vec<Vec<u8>>> = BTreeMap::new();
                    if let Some(attr_seq) = op.children.get(1) {
                        for pa in &attr_seq.children {
                            if pa.children.len() < 2 {
                                continue;
                            }
                            let name = String::from_utf8_lossy(&pa.children[0].value).to_lowercase();
                            let vals: Vec<Vec<u8>> =
                                pa.children[1].children.iter().map(|v| v.value.clone()).collect();
                            attrs.insert(name, vals);
                        }
                    }
                    entries.push(Entry { dn, attrs });
                }
                0x65 => {
                    let rc = op
                        .children
                        .first()
                        .map(|c| c.value.first().copied().unwrap_or(255))
                        .unwrap_or(255);
                    if rc != 0 {
                        bail!("LDAP search result code {}", rc);
                    }
                    break;
                }
                _ => {}
            }
        }
        Ok(entries)
    }

    /// scope: 0 = base, 1 = one level, 2 = subtree
    pub fn search_scoped(&mut self, base: &str, scope: u8, filter: Vec<u8>, attrs: &[&str]) -> Result<Vec<Entry>> {
        let mut body = ber::octet(base.as_bytes());
        body.extend(ber::enumerated(scope));
        body.extend(ber::enumerated(0));
        body.extend(ber::int(0));
        body.extend(ber::int(30));
        body.extend(ber::boolean(false));
        body.extend(filter);
        let mut alist = Vec::new();
        for a in attrs { alist.extend(ber::octet(a.as_bytes())); }
        body.extend(ber::tlv(0x30, &alist));

        let id = self.next_id();
        let msg = ber::seq(&[ber::int(id as i64), ber::tlv(0x63, &body)]);
        self.stream().write_all(&msg)?;

        let mut entries = Vec::new();
        loop {
            let raw = self.read_message()?;
            let node = ber::parse(&raw).ok_or_else(|| anyhow::anyhow!("bad LDAP message"))?.0;
            let op = match node.children.get(1) { Some(o) => o, None => continue };
            match op.tag {
                0x64 => {
                    let dn = op.children.first()
                        .map(|c| String::from_utf8_lossy(&c.value).to_string())
                        .unwrap_or_default();
                    let mut attrs: BTreeMap<String, Vec<Vec<u8>>> = BTreeMap::new();
                    if let Some(attr_seq) = op.children.get(1) {
                        for pa in &attr_seq.children {
                            if pa.children.len() < 2 { continue; }
                            let name = String::from_utf8_lossy(&pa.children[0].value).to_lowercase();
                            let vals: Vec<Vec<u8>> =
                                pa.children[1].children.iter().map(|v| v.value.clone()).collect();
                            attrs.insert(name, vals);
                        }
                    }
                    entries.push(Entry { dn, attrs });
                }
                0x65 => {
                    let rc = op.children.first().map(|c| c.value.first().copied().unwrap_or(255)).unwrap_or(255);
                    if rc != 0 {
                        bail!("search failed with LDAP result code {}", rc);
                    }
                    break;
                }
                _ => {}
            }
        }
        Ok(entries)
    }

    /// Modify an entry. op: 0 = add, 1 = delete, 2 = replace.
    /// Returns the LDAP result code.
    pub fn modify(&mut self, dn: &str, op: u8, attr: &str, values: &[Vec<u8>]) -> Result<u8> {
        let mut set = Vec::new();
        for v in values { set.extend(ber::octet(v)); }
        let partial = ber::seq(&[ber::octet(attr.as_bytes()), ber::tlv(0x31, &set)]);
        let change = ber::seq(&[ber::enumerated(op), partial]);
        let mut body = ber::octet(dn.as_bytes());
        body.extend(ber::tlv(0x30, &change));

        let op_node = self.exchange(ber::tlv(0x66, &body))?;
        if op_node.tag != 0x67 {
            bail!("unexpected modify response tag 0x{:02x}", op_node.tag);
        }
        let rc = op_node.children.first().map(|c| c.value.first().copied().unwrap_or(255)).unwrap_or(255);
        if rc != 0 {
            let diag = op_node.children.get(2).map(|c| String::from_utf8_lossy(&c.value).to_string()).unwrap_or_default();
            eprintln!("[!] LDAP modify result code {} {}", rc, diag);
        }
        Ok(rc)
    }
}
