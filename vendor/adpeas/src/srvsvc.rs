// srvsvc.rs — MS-SRVS NetrSessionEnum (level 502) over SMB named pipe
// (\pipe\srvsvc), built on the generic RpcPipe plumbing from scmr.rs.

use anyhow::{bail, Context, Result};

use crate::scmr::{win32_name, Ndr, NdrReader, RpcPipe};

pub const SRVS_UUID: &str = "4b324fc8-1670-01d3-1278-5a47bf6ee188";
const SRVS_PIPE: &str = "\\srvsvc";

#[derive(Debug, Clone, PartialEq)]
pub struct SessionInfo {
    pub client: String,
    pub user: String,
    pub num_open: u32,
    pub time: u32,
    pub idle_time: u32,
    pub user_flags: u32,
    pub client_type: String,
    pub transport: String,
}

fn align4(v: usize) -> usize {
    (v + 3) & !3
}

/// Parse a NetrSessionEnum level-502 response stub.
pub fn parse_session_enum_response(resp: &[u8]) -> Result<Vec<SessionInfo>> {
    // top-level: level(4), ctr502 referent(4), resume referent(4)
    let mut r = NdrReader::new(resp);
    let level = r.u32();
    if level != 502 {
        bail!("unexpected session info level {}", level);
    }
    let _ctr_ref = r.u32();
    let _resume_ref = r.u32();
    // deferred: NetSessCtr502 { count, array referent }
    r.align(4);
    let count = r.u32() as usize;
    let _arr_ref = r.u32();
    // conformant array header
    r.align(4);
    let _max = r.u32();
    let _off = r.u32();
    let actual = r.u32() as usize;
    let n = count.min(actual);
    // elements: SESSION_INFO_502 { clientRef, userRef, num_open, time,
    // idle_time, user_flags, client_typeRef, transportRef } (8 x u32)
    struct Elem {
        client_ref: u32,
        user_ref: u32,
        num_open: u32,
        time: u32,
        idle_time: u32,
        user_flags: u32,
        client_type_ref: u32,
        transport_ref: u32,
    }
    let mut elems = Vec::new();
    for _ in 0..n {
        r.align(4);
        elems.push(Elem {
            client_ref: r.u32(),
            user_ref: r.u32(),
            num_open: r.u32(),
            time: r.u32(),
            idle_time: r.u32(),
            user_flags: r.u32(),
            client_type_ref: r.u32(),
            transport_ref: r.u32(),
        });
    }
    // deferred strings in encounter order (client, user, client_type,
    // transport per element)
    let mut out = Vec::new();
    for e in &elems {
        let client = if e.client_ref != 0 { r.deferred_string() } else { String::new() };
        let user = if e.user_ref != 0 { r.deferred_string() } else { String::new() };
        let client_type = if e.client_type_ref != 0 { r.deferred_string() } else { String::new() };
        let transport = if e.transport_ref != 0 { r.deferred_string() } else { String::new() };
        out.push(SessionInfo {
            client,
            user,
            num_open: e.num_open,
            time: e.time,
            idle_time: e.idle_time,
            user_flags: e.user_flags,
            client_type,
            transport,
        });
    }
    let _ = align4;
    Ok(out)
}

/// Enumerate SMB sessions (level 502) on `host`.
pub fn sessions(smb: crate::smb::Smb2, host: &str) -> Result<Vec<SessionInfo>> {
    let mut rpc = RpcPipe::bind(smb, host, SRVS_PIPE, SRVS_UUID, 3, 0)
        .context("SRVS bind over \\pipe\\srvsvc")?;

    let mut all: Vec<SessionInfo> = Vec::new();
    let mut resume: u32 = 0;
    loop {
        // NetrSessionEnum (op 12) request stub:
        //   server_unc unique null, client unique null, user unique null,
        //   info_ctr { level=502, ctr502 ref }, max_buffer,
        //   totalentries (ref, deferred out), resume_handle unique ptr
        let mut n = Ndr::new();
        n.u32(0); // server_unc null referent
        n.u32(0); // client null referent
        n.u32(0); // user null referent
        n.u32(502); // level
        n.u32(0x1000); // ctr502 referent (deferred struct below)
        n.u32(0xFFFF_FFFF); // max_buffer
        if resume == 0 {
            n.u32(0); // resume_handle null
        } else {
            n.u32(0x1001); // resume_handle referent
        }
        // deferred: NetSessCtr502 { count=0, array referent=0 }
        //           totalentries is out-only (no bytes needed from the
        //           client beyond the deferred slot the server fills;
        //           NDR clients send nothing for [out,ref] scalars), and
        //           resume_handle value when non-null.
        // Deferred chunks are appended by finish() in encounter order:
        // we queue them manually via a second Ndr layer is not possible,
        // so append raw deferred bytes after finish by rebuilding:
        let mut stub = n.finish();
        // ctr502 deferred struct (encountered first)
        stub.extend_from_slice(&0u32.to_le_bytes()); // count = 0
        stub.extend_from_slice(&0u32.to_le_bytes()); // array referent = 0
        if resume != 0 {
            stub.extend_from_slice(&resume.to_le_bytes());
        }

        let resp = rpc.call(12, &stub)?;
        // return code is the last u32 of the stub
        if resp.len() < 4 {
            bail!("short NetrSessionEnum response");
        }
        let rc = u32::from_le_bytes(resp[resp.len() - 4..].try_into().unwrap());
        let mut page = parse_session_enum_response(&resp)?;
        let got = page.len();
        all.append(&mut page);
        if rc == 0 || got == 0 {
            break;
        }
        if rc != 234 && rc != 0x8000_03E6u32.wrapping_sub(0) {
            // ERROR_MORE_DATA (234) continues; anything else is fatal
            if rc != 234 {
                bail!("NetrSessionEnum failed: {}", win32_name(rc));
            }
        }
        // resume_handle value sits after the ctr array strings in deferred
        // area; extract best-effort from the tail before the return code.
        resume = extract_resume_handle(&resp).unwrap_or(0);
        if resume == 0 {
            break;
        }
    }
    Ok(all)
}

#[derive(Debug, Clone, PartialEq)]
pub struct ShareInfo {
    pub name: String,
    pub share_type: u32,
    pub comment: String,
}

/// Parse a NetShareEnumAll level-1 response stub.
pub fn parse_share_enum_response(resp: &[u8]) -> Result<Vec<ShareInfo>> {
    let mut r = NdrReader::new(resp);
    let level = r.u32();
    if level != 1 {
        bail!("unexpected share info level {}", level);
    }
    let _ctr_ref = r.u32();
    let _resume_ref = r.u32();
    r.align(4);
    let count = r.u32() as usize;
    let _arr_ref = r.u32();
    r.align(4);
    let _max = r.u32();
    let _off = r.u32();
    let actual = r.u32() as usize;
    let n = count.min(actual);
    struct Elem {
        name_ref: u32,
        share_type: u32,
        comment_ref: u32,
    }
    let mut elems = Vec::new();
    for _ in 0..n {
        r.align(4);
        elems.push(Elem {
            name_ref: r.u32(),
            share_type: r.u32(),
            comment_ref: r.u32(),
        });
    }
    let mut out = Vec::new();
    for e in &elems {
        let name = if e.name_ref != 0 { r.deferred_string() } else { String::new() };
        let comment = if e.comment_ref != 0 { r.deferred_string() } else { String::new() };
        out.push(ShareInfo {
            name,
            share_type: e.share_type,
            comment,
        });
    }
    Ok(out)
}

/// Enumerate shares (NetShareEnumAll level 1) on `host`.
pub fn shares(smb: crate::smb::Smb2, host: &str) -> Result<Vec<ShareInfo>> {
    let mut rpc = RpcPipe::bind(smb, host, SRVS_PIPE, SRVS_UUID, 3, 0)
        .context("SRVS bind over \\pipe\\srvsvc")?;
    let mut all: Vec<ShareInfo> = Vec::new();
    let mut resume: u32 = 0;
    loop {
        let mut n = Ndr::new();
        n.u32(0); // server_unc null
        n.u32(1); // level
        n.u32(0x1000); // ctr1 referent
        n.u32(0xFFFF_FFFF); // max_buffer
        if resume == 0 {
            n.u32(0);
        } else {
            n.u32(0x1001);
        }
        let mut stub = n.finish();
        stub.extend_from_slice(&0u32.to_le_bytes()); // ctr count = 0
        stub.extend_from_slice(&0u32.to_le_bytes()); // array referent = 0
        if resume != 0 {
            stub.extend_from_slice(&resume.to_le_bytes());
        }
        let resp = rpc.call(15, &stub)?;
        if resp.len() < 4 {
            bail!("short NetShareEnumAll response");
        }
        let rc = u32::from_le_bytes(resp[resp.len() - 4..].try_into().unwrap());
        let mut page = parse_share_enum_response(&resp)?;
        let got = page.len();
        all.append(&mut page);
        if rc == 0 || got == 0 {
            break;
        }
        if rc != 234 {
            bail!("NetShareEnumAll failed: {}", win32_name(rc));
        }
        resume = extract_resume_handle(&resp).unwrap_or(0);
        if resume == 0 {
            break;
        }
    }
    Ok(all)
}

fn extract_resume_handle(resp: &[u8]) -> Option<u32> {
    // Deferred order: ctr struct, array, strings..., totalentries,
    // resume value, [return code is not part of the stub body we received
    // separately — our RpcPipe returns the stub after the 24-byte header,
    // whose last u32 is the return code appended by the server marshaler].
    // Totalentries + resume are the final two u32s before the return code
    // when resume was requested; scan backwards conservatively: the
    // resume value is resp[len-8..len-4].
    if resp.len() >= 12 {
        let v = u32::from_le_bytes(resp[resp.len() - 8..resp.len() - 4].try_into().unwrap());
        Some(v)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn deferred_str(out: &mut Vec<u8>, s: &str) {
        while out.len() % 4 != 0 {
            out.push(0);
        }
        let units: Vec<u16> = s.encode_utf16().collect();
        out.extend_from_slice(&(units.len() as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(units.len() as u32).to_le_bytes());
        for u in &units {
            out.extend_from_slice(&u.to_le_bytes());
        }
    }

    #[test]
    fn session_enum_parse_synthetic() {
        let mut buf = Vec::new();
        let p32 = |b: &mut Vec<u8>, v: u32| b.extend_from_slice(&v.to_le_bytes());
        p32(&mut buf, 502); // level
        p32(&mut buf, 0x1000); // ctr ref
        p32(&mut buf, 0); // resume ref
        p32(&mut buf, 1); // count
        p32(&mut buf, 0x1001); // array ref
        p32(&mut buf, 1); // max
        p32(&mut buf, 0); // off
        p32(&mut buf, 1); // actual
        // element: clientRef, userRef, num_open, time, idle, flags, typeRef, transportRef
        p32(&mut buf, 0x2000);
        p32(&mut buf, 0x2001);
        p32(&mut buf, 3);
        p32(&mut buf, 3600);
        p32(&mut buf, 60);
        p32(&mut buf, 1);
        p32(&mut buf, 0x2002);
        p32(&mut buf, 0x2003);
        deferred_str(&mut buf, "\\\\WS1");
        deferred_str(&mut buf, "alice");
        deferred_str(&mut buf, "Windows 10");
        deferred_str(&mut buf, "NT LANMAN 1.0");
        let got = parse_session_enum_response(&buf).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].client, "\\\\WS1");
        assert_eq!(got[0].user, "alice");
        assert_eq!(got[0].num_open, 3);
        assert_eq!(got[0].client_type, "Windows 10");
        assert_eq!(got[0].transport, "NT LANMAN 1.0");
    }

    #[test]
    fn share_enum_parse_synthetic() {
        let mut buf = Vec::new();
        let p32 = |b: &mut Vec<u8>, v: u32| b.extend_from_slice(&v.to_le_bytes());
        p32(&mut buf, 1); // level
        p32(&mut buf, 0x1000); // ctr ref
        p32(&mut buf, 0); // resume ref
        p32(&mut buf, 2); // count
        p32(&mut buf, 0x1001); // array ref
        p32(&mut buf, 2); // max
        p32(&mut buf, 0); // off
        p32(&mut buf, 2); // actual
        // elem1: nameRef, type=DISKTREE(0), commentRef
        p32(&mut buf, 0x2000);
        p32(&mut buf, 0);
        p32(&mut buf, 0x2001);
        // elem2: nameRef, type=IPC(3), commentRef=0
        p32(&mut buf, 0x2002);
        p32(&mut buf, 3);
        p32(&mut buf, 0);
        deferred_str(&mut buf, "C$");
        deferred_str(&mut buf, "Default share");
        deferred_str(&mut buf, "IPC");
        let got = parse_share_enum_response(&buf).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].name, "C$");
        assert_eq!(got[0].share_type, 0);
        assert_eq!(got[0].comment, "Default share");
        assert_eq!(got[1].name, "IPC");
        assert_eq!(got[1].share_type, 3);
    }
}
