// ldap.rs — minimal LDAPv3 client (simple bind + search).

use crate::ber::{self, Node};
use anyhow::{bail, Result};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct Entry {
    pub dn: String,
    pub attrs: BTreeMap<String, Vec<Vec<u8>>>,
}

impl Entry {
    pub fn str_vals(&self, key: &str) -> Vec<String> {
        self.attrs.get(&key.to_lowercase())
            .map(|v| v.iter().map(|b| String::from_utf8_lossy(b).to_string()).collect())
            .unwrap_or_default()
    }
    pub fn first_str(&self, key: &str) -> String {
        self.str_vals(key).into_iter().next().unwrap_or_default()
    }
    pub fn first_bytes(&self, key: &str) -> Option<&Vec<u8>> {
        self.attrs.get(&key.to_lowercase()).and_then(|v| v.first())
    }
}

pub struct LdapClient {
    stream: TcpStream,
    msg_id: u32,
}

impl LdapClient {
    pub fn connect(host: &str, port: u16) -> Result<Self> {
        let stream = TcpStream::connect((host, port))?;
        stream.set_read_timeout(Some(Duration::from_secs(15)))?;
        stream.set_write_timeout(Some(Duration::from_secs(15)))?;
        Ok(Self { stream, msg_id: 1 })
    }

    fn next_id(&mut self) -> u32 {
        let id = self.msg_id;
        self.msg_id += 1;
        id
    }

    fn read_message(&mut self) -> Result<Vec<u8>> {
        let mut hdr = [0u8; 2];
        self.stream.read_exact(&mut hdr)?;
        let mut msg = hdr.to_vec();
        let len = if hdr[1] & 0x80 != 0 {
            let n = (hdr[1] & 0x7F) as usize;
            let mut lb = vec![0u8; n];
            self.stream.read_exact(&mut lb)?;
            msg.extend_from_slice(&lb);
            let mut l = 0usize;
            for b in lb { l = (l << 8) | b as usize; }
            l
        } else {
            hdr[1] as usize
        };
        let mut body = vec![0u8; len];
        self.stream.read_exact(&mut body)?;
        msg.extend_from_slice(&body);
        Ok(msg)
    }

    pub fn bind_simple(&mut self, dn: &str, password: &str) -> Result<()> {
        let id = self.next_id();
        let mut body = ber::int(3);
        body.extend(ber::octet(dn.as_bytes()));
        body.extend(ber::tlv(0x80, password.as_bytes()));
        let msg = ber::seq(&[ber::int(id as i64), ber::tlv(0x60, &body)]);
        self.stream.write_all(&msg)?;

        let raw = self.read_message()?;
        let node = ber::parse(&raw).ok_or_else(|| anyhow::anyhow!("bad bind response"))?.0;
        let op = node.children.get(1).ok_or_else(|| anyhow::anyhow!("missing bind response"))?;
        let rc = op.children.first().map(|c| c.value.first().copied().unwrap_or(255)).unwrap_or(255);
        if rc != 0 {
            bail!("bind failed with LDAP result code {}", rc);
        }
        Ok(())
    }

    pub fn search(&mut self, base: &str, filter: Vec<u8>, attrs: &[&str]) -> Result<Vec<Entry>> {
        let id = self.next_id();
        let mut body = ber::octet(base.as_bytes());
        body.extend(ber::enumerated(2)); // subtree
        body.extend(ber::enumerated(0));
        body.extend(ber::int(0));
        body.extend(ber::int(30));
        body.extend(ber::boolean(false));
        body.extend(filter);
        let mut alist = Vec::new();
        for a in attrs { alist.extend(ber::octet(a.as_bytes())); }
        body.extend(ber::tlv(0x30, &alist));
        let msg = ber::seq(&[ber::int(id as i64), ber::tlv(0x63, &body)]);
        self.stream.write_all(&msg)?;

        let mut entries = Vec::new();
        loop {
            let raw = self.read_message()?;
            let node = ber::parse(&raw).ok_or_else(|| anyhow::anyhow!("bad LDAP message"))?.0;
            let op: &Node = match node.children.get(1) { Some(o) => o, None => continue };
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
                    if rc != 0 { bail!("search failed with LDAP result code {}", rc); }
                    break;
                }
                _ => {}
            }
        }
        Ok(entries)
    }
}
