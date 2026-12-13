// samr.rs — MS-SAMR client over SMB named pipe (\pipe\samr) for local
// group enumeration (Builtin domain aliases + memberships), built on the
// generic RpcPipe/Ndr plumbing from scmr.rs.

use anyhow::{bail, Context, Result};

use crate::scmr::{win32_name, Ndr, NdrReader, RpcPipe};

pub const SAMR_UUID: &str = "12345778-1234-abcd-ef00-0123456789ac";
const SAMR_PIPE: &str = "\\samr";
const STATUS_MORE_ENTRIES: u32 = 0x0000_03E6;

fn check(resp: &[u8], at: usize, op: &str) -> Result<u32> {
    if resp.len() < at + 4 {
        bail!("short SAMR response for {}", op);
    }
    let code = u32::from_le_bytes([resp[at], resp[at + 1], resp[at + 2], resp[at + 3]]);
    if code != 0 && code != STATUS_MORE_ENTRIES {
        bail!("{} failed: {}", op, win32_name(code));
    }
    Ok(code)
}

fn parse_sid_at(r: &mut NdrReader) -> String {
    let start = r.pos;
    let _rev = r.u8();
    let count = r.u8() as usize;
    let mut auth: u64 = 0;
    for _ in 0..6 {
        auth = (auth << 8) | r.u8() as u64;
    }
    let mut parts = vec![format!("S-1-{}", auth)];
    for _ in 0..count {
        parts.push(r.u32().to_string());
    }
    let _ = start;
    parts.join("-")
}

/// Enumerate aliases (local groups) of the Builtin domain on `host`:
/// returns (alias name, RID) pairs.
pub fn local_aliases(smb: crate::smb::Smb2, host: &str) -> Result<Vec<(String, u32)>> {
    let mut rpc = RpcPipe::bind(smb, host, SAMR_PIPE, SAMR_UUID, 1, 0)
        .context("SAMR bind over \\pipe\\samr")?;

    // SamrConnect (op 0)
    let mut n = Ndr::new();
    n.lpwstr(Some(&format!("\\\\{}", host)));
    n.u32(0x0000_0007); // SAM_SERVER_CONNECT | ENUMERATE_DOMAINS | LOOKUP_DOMAIN
    let resp = rpc.call(0, &n.finish())?;
    check(&resp, 20, "SamrConnect")?;
    let server_handle = resp[..20].to_vec();

    // SamrLookupDomainInSamServer (op 5) for "Builtin"
    let mut n = Ndr::new();
    n.handle(&server_handle);
    n.rpc_unicode_string(Some("Builtin"));
    let resp = rpc.call(5, &n.finish())?;
    let code = check(&resp, 4, "SamrLookupDomainInSamServer")?;
    let _ = code;
    let mut r = NdrReader::new(&resp);
    let _domain_ref = r.u32();
    let _err = r.u32();
    r.align(4);
    let domain_sid = parse_sid_bytes(&mut r)?;

    // SamrOpenDomain (op 7)
    let mut n = Ndr::new();
    n.handle(&server_handle);
    n.u32(0x0000_0800); // DOMAIN_LOOKUP
    n.sid_inline(&domain_sid);
    let resp = rpc.call(7, &n.finish())?;
    check(&resp, 20, "SamrOpenDomain")?;
    let domain_handle = resp[..20].to_vec();

    // SamrEnumerateAliasesInDomain (op 15), resume loop
    let mut out: Vec<(String, u32)> = Vec::new();
    let mut ctx: u32 = 0;
    loop {
        let mut n = Ndr::new();
        n.handle(&domain_handle);
        n.u32(ctx);
        n.u32(0xFFFF_FFFF);
        let resp = rpc.call(15, &n.finish())?;
        let code = check(&resp, 12, "SamrEnumerateAliasesInDomain")?;
        let mut r = NdrReader::new(&resp);
        let next_ctx = r.u32();
        let _buf_ref = r.u32();
        let _count_ret = r.u32();
        let _err = r.u32();
        let page = parse_rid_enumeration(&mut r);
        let got = page.len();
        out.extend(page);
        ctx = next_ctx;
        if code == 0 || got == 0 {
            break;
        }
    }
    Ok(out)
}

fn parse_sid_bytes(r: &mut NdrReader) -> Result<Vec<u8>> {
    let start = r.pos;
    let _rev = r.u8();
    let count = r.u8() as usize;
    for _ in 0..6 {
        r.u8();
    }
    for _ in 0..count {
        r.u32();
    }
    Ok(r.data[start..r.pos].to_vec())
}

fn parse_rid_enumeration(r: &mut NdrReader) -> Vec<(String, u32)> {
    let mut out = Vec::new();
    r.align(4);
    let _entries_read = r.u32();
    let _buf_ref = r.u32();
    r.align(4);
    let _max = r.u32();
    let _off = r.u32();
    let actual = r.u32() as usize;
    let mut elems: Vec<(u32, usize, u32)> = Vec::new(); // (rid, name byte len, referent)
    for _ in 0..actual {
        r.align(4);
        let rid = r.u32();
        let (len, referent) = r.rpc_unicode_string_header();
        elems.push((rid, len, referent));
    }
    for (_rid, _len, referent) in &elems {
        if *referent != 0 {
            let s = r.deferred_string();
            out.push((s, *_rid));
        }
    }
    out
}

/// Members (SID strings) of one local alias by RID.
pub fn alias_members(smb: crate::smb::Smb2, host: &str, alias_rid: u32) -> Result<Vec<String>> {
    let mut rpc = RpcPipe::bind(smb, host, SAMR_PIPE, SAMR_UUID, 1, 0)
        .context("SAMR bind over \\pipe\\samr")?;

    let mut n = Ndr::new();
    n.lpwstr(Some(&format!("\\\\{}", host)));
    n.u32(0x0000_0007);
    let resp = rpc.call(0, &n.finish())?;
    check(&resp, 20, "SamrConnect")?;
    let server_handle = resp[..20].to_vec();

    let mut n = Ndr::new();
    n.handle(&server_handle);
    n.rpc_unicode_string(Some("Builtin"));
    let resp = rpc.call(5, &n.finish())?;
    check(&resp, 4, "SamrLookupDomainInSamServer")?;
    let mut r = NdrReader::new(&resp);
    let _dref = r.u32();
    let _err = r.u32();
    r.align(4);
    let domain_sid = parse_sid_bytes(&mut r)?;

    let mut n = Ndr::new();
    n.handle(&server_handle);
    n.u32(0x0000_0800);
    n.sid_inline(&domain_sid);
    let resp = rpc.call(7, &n.finish())?;
    check(&resp, 20, "SamrOpenDomain")?;
    let domain_handle = resp[..20].to_vec();

    // SamrOpenAlias (op 27)
    let mut n = Ndr::new();
    n.handle(&domain_handle);
    n.u32(0x0000_0003); // ALIAS_GET_MEMBERS | ALIAS_READ_INFORMATION
    n.u32(alias_rid);
    let resp = rpc.call(27, &n.finish())?;
    check(&resp, 20, "SamrOpenAlias")?;
    let alias_handle = resp[..20].to_vec();

    // SamrGetMembersInAlias (op 33)
    let mut n = Ndr::new();
    n.handle(&alias_handle);
    let resp = rpc.call(33, &n.finish())?;
    check(&resp, 4, "SamrGetMembersInAlias")?;
    let mut r = NdrReader::new(&resp);
    let _mref = r.u32();
    let _err = r.u32();
    Ok(parse_sid_array(&mut r))
}

fn parse_sid_array(r: &mut NdrReader) -> Vec<String> {
    let mut out = Vec::new();
    r.align(4);
    let _count = r.u32();
    let _sids_ref = r.u32();
    r.align(4);
    let _max = r.u32();
    let _off = r.u32();
    let actual = r.u32() as usize;
    let mut refs = Vec::new();
    for _ in 0..actual {
        refs.push(r.u32());
    }
    for referent in &refs {
        if *referent != 0 {
            out.push(parse_sid_at(r));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scmr::Ndr;

    #[test]
    fn connect_stub_shape() {
        let mut n = Ndr::new();
        n.lpwstr(Some("\\\\HOST"));
        n.u32(0x7);
        let stub = n.finish();
        // top-level: referent(4) + access(4); deferred string body at end
        assert_eq!(&stub[4..8], &7u32.to_le_bytes());
        assert!(stub.len() > 8);
    }

    #[test]
    fn sid_array_parse_roundtrip() {
        // Build a GetMembersInAlias-style deferred payload by hand:
        // [Count=2][SidsRef][max=2][off=0][actual=2][ref][ref] SID1 SID2
        let mut buf = Vec::new();
        let push32 = |b: &mut Vec<u8>, v: u32| b.extend_from_slice(&v.to_le_bytes());
        push32(&mut buf, 2);
        push32(&mut buf, 0x2000);
        push32(&mut buf, 2);
        push32(&mut buf, 0);
        push32(&mut buf, 2);
        push32(&mut buf, 0x3000);
        push32(&mut buf, 0x3001);
        let sid1 = crate::pac::sid_from_string("S-1-5-32-544").unwrap();
        let sid2 = crate::pac::sid_from_string("S-1-5-21-1-2-3-1105").unwrap();
        buf.extend_from_slice(&sid1);
        buf.extend_from_slice(&sid2);
        let mut r = NdrReader::new(&buf);
        let got = parse_sid_array(&mut r);
        assert_eq!(got, vec!["S-1-5-32-544".to_string(), "S-1-5-21-1-2-3-1105".to_string()]);
    }
}
