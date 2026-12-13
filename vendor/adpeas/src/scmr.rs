// scmr.rs — DCE/RPC client over an SMB named pipe (ncacn_np): generic
// RpcPipe (bind + fragment reassembly + NDR stub plumbing) plus the
// MS-SCMR (svcctl) operations built on it: OpenSCManagerW / CreateServiceW /
// OpenServiceW / ChangeServiceConfigW / StartServiceW / DeleteService /
// CloseServiceHandle.
// Used by `certipy ca --backup` and by the SAMR/SRVS clients in this crate.

use anyhow::{bail, Context, Result};
use std::time::Duration;

// ---------------------------------------------------------------- uuid / rpc

fn uuid_wire(uuid: &str, major: u16, minor: u16) -> [u8; 20] {
    let hex: String = uuid.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    let mut raw = [0u8; 16];
    for i in 0..16 {
        raw[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap_or(0);
    }
    let mut out = [0u8; 20];
    // first three fields little-endian, remaining bytes verbatim
    out[0..4].copy_from_slice(&[raw[3], raw[2], raw[1], raw[0]]);
    out[4..6].copy_from_slice(&[raw[5], raw[4]]);
    out[6..8].copy_from_slice(&[raw[7], raw[6]]);
    out[8..16].copy_from_slice(&raw[8..16]);
    out[16..18].copy_from_slice(&major.to_le_bytes());
    out[18..20].copy_from_slice(&minor.to_le_bytes());
    out
}

const SCMR_UUID: &str = "367abb81-9844-35f1-ad32-98f038001003";
const NDR_TRANSFER: &str = "8a885d04-1ceb-11c9-9fe8-08002b104860";

// ---------------------------------------------------------------------- NDR

pub struct Ndr {
    buf: Vec<u8>,
    deferred: Vec<Vec<u8>>,
    next_ref: u32,
}

impl Ndr {
    pub fn new() -> Self {
        Ndr { buf: Vec::new(), deferred: Vec::new(), next_ref: 0x1000 }
    }

    fn align(&mut self, n: usize) {
        while self.buf.len() % n != 0 {
            self.buf.push(0);
        }
    }

    pub fn u16(&mut self, v: u16) {
        self.align(2);
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn u32(&mut self, v: u32) {
        self.align(4);
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn handle(&mut self, h: &[u8]) {
        // SC_RPC_HANDLE: 20 raw bytes, alignment 1
        self.buf.extend_from_slice(h);
    }

    fn wstr_body(s: &str) -> Vec<u8> {
        let mut units: Vec<u16> = s.encode_utf16().collect();
        units.push(0); // NUL terminator is part of [string] conformant arrays
        let mut out = Vec::new();
        out.extend_from_slice(&(units.len() as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(units.len() as u32).to_le_bytes());
        for u in units {
            out.extend_from_slice(&u.to_le_bytes());
        }
        out
    }

    /// Inline (non-pointer) WSTR: conformant array header + data.
    pub fn wstr(&mut self, s: &str) {
        self.align(4);
        self.buf.extend_from_slice(&Self::wstr_body(s));
    }

    /// Unique pointer to WSTR (LPWSTR); null pointer is a single zero u32.
    pub fn lpwstr(&mut self, s: Option<&str>) {
        self.align(4);
        match s {
            None => self.buf.extend_from_slice(&0u32.to_le_bytes()),
            Some(s) => {
                self.next_ref += 1;
                self.buf.extend_from_slice(&self.next_ref.to_le_bytes());
                self.deferred.push(Self::wstr_body(s));
            }
        }
    }

    /// Unique pointer to DWORD (LPDWORD).
    pub fn lpdword(&mut self, v: Option<u32>) {
        self.align(4);
        match v {
            None => self.buf.extend_from_slice(&0u32.to_le_bytes()),
            Some(v) => {
                self.next_ref += 1;
                self.buf.extend_from_slice(&self.next_ref.to_le_bytes());
                self.deferred.push(v.to_le_bytes().to_vec());
            }
        }
    }

    /// Unique pointer to a byte array (LPBYTE): conformant array of bytes.
    pub fn lpbyte(&mut self, data: Option<&[u8]>) {
        self.align(4);
        match data {
            None => self.buf.extend_from_slice(&0u32.to_le_bytes()),
            Some(d) => {
                self.next_ref += 1;
                self.buf.extend_from_slice(&self.next_ref.to_le_bytes());
                let mut body = Vec::new();
                body.extend_from_slice(&(d.len() as u32).to_le_bytes());
                body.extend_from_slice(&0u32.to_le_bytes());
                body.extend_from_slice(&(d.len() as u32).to_le_bytes());
                body.extend_from_slice(d);
                self.deferred.push(body);
            }
        }
    }

    /// RPC_UNICODE_STRING by value: Length(u16), MaximumLength(u16),
    /// Buffer unique referent + deferred conformant wchar array.
    /// `None` encodes zero lengths with a null referent.
    pub fn rpc_unicode_string(&mut self, s: Option<&str>) {
        self.align(2);
        match s {
            None => {
                self.buf.extend_from_slice(&0u16.to_le_bytes());
                self.buf.extend_from_slice(&0u16.to_le_bytes());
                self.u32(0);
            }
            Some(s) => {
                let units: Vec<u16> = s.encode_utf16().collect();
                let byte_len = (units.len() * 2) as u16;
                self.buf.extend_from_slice(&byte_len.to_le_bytes());
                self.buf.extend_from_slice(&byte_len.to_le_bytes());
                self.next_ref += 1;
                let r = self.next_ref;
                self.u32(r);
                let mut body = Vec::new();
                body.extend_from_slice(&(units.len() as u32).to_le_bytes());
                body.extend_from_slice(&0u32.to_le_bytes());
                body.extend_from_slice(&(units.len() as u32).to_le_bytes());
                for u in &units {
                    body.extend_from_slice(&u.to_le_bytes());
                }
                self.deferred.push(body);
            }
        }
    }

    /// RPC_SID by value (Revision, SubAuthorityCount, IdentifierAuthority,
    /// SubAuthority[]). Input is the binary SID.
    pub fn sid_inline(&mut self, sid: &[u8]) {
        self.align(4);
        self.buf.extend_from_slice(sid);
    }

    pub fn finish(mut self) -> Vec<u8> {
        let deferred = std::mem::take(&mut self.deferred);
        for chunk in deferred {
            self.align(4);
            self.buf.extend_from_slice(&chunk);
        }
        self.buf
    }
}

pub(crate) fn win32_name(code: u32) -> String {
    match code {
        0 => "ERROR_SUCCESS".into(),
        5 => "ERROR_ACCESS_DENIED".into(),
        1060 => "ERROR_SERVICE_DOES_NOT_EXIST".into(),
        1056 => "ERROR_SERVICE_ALREADY_RUNNING".into(),
        1073 => "ERROR_SERVICE_EXISTS".into(),
        1722 => "RPC_S_SERVER_UNAVAILABLE".into(),
        1753 => "RPC_S_NO_BINDINGS".into(),
        _ => format!("win32 error {}", code),
    }
}

// ------------------------------------------------------------------- client

pub struct RpcPipe {
    smb: crate::smb::Smb2,
    tree_id: u32,
    fid: [u8; 16],
    call_id: u32,
    rx: Vec<u8>,
}

const RPC_REQUEST: u8 = 0;
const RPC_RESPONSE: u8 = 2;
const RPC_FAULT: u8 = 3;
const RPC_BIND: u8 = 11;
const RPC_BIND_ACK: u8 = 12;
const RPC_BIND_NAK: u8 = 13;
const PFC_FIRST_FRAG: u8 = 0x01;
const PFC_LAST_FRAG: u8 = 0x02;

impl RpcPipe {
    /// Open `\\host\IPC$\pipe\<pipe>` on an authenticated SMB2 session and
    /// bind one presentation context (auth level: none; the SMB session
    /// carries the identity on named pipes).
    pub fn bind(
        mut smb: crate::smb::Smb2,
        host: &str,
        pipe: &str,
        uuid: &str,
        major: u16,
        minor: u16,
    ) -> Result<Self> {
        let tree_id = smb
            .tree_connect(&format!("\\\\{}\\IPC$", host))
            .with_context(|| format!("IPC$ tree connect for {}", pipe))?;
        let fid = smb
            .create_pipe(tree_id, pipe)
            .with_context(|| format!("open pipe {}", pipe))?;
        let mut c = RpcPipe { smb, tree_id, fid, call_id: 1, rx: Vec::new() };
        c.bind_rpc(uuid, major, minor)?;
        Ok(c)
    }

    fn header(&mut self, ptype: u8, body_len: usize) -> Vec<u8> {
        // rpcvers, minor, packet type, pfc flags, data representation
        // (little-endian integer / ASCII char / IEEE float), frag length,
        // auth length, call id.
        let mut h = Vec::with_capacity(16);
        h.push(5);
        h.push(0);
        h.push(ptype);
        h.push(PFC_FIRST_FRAG | PFC_LAST_FRAG);
        h.extend_from_slice(&[0x10, 0x00, 0x00, 0x00]);
        h.extend_from_slice(&((16 + body_len) as u16).to_le_bytes());
        h.extend_from_slice(&0u16.to_le_bytes());
        h.extend_from_slice(&self.call_id.to_le_bytes());
        self.call_id += 1;
        h
    }

    fn send_packet(&mut self, ptype: u8, body: &[u8]) -> Result<()> {
        let mut pkt = self.header(ptype, body.len());
        pkt.extend_from_slice(body);
        self.smb
            .pipe_write(self.tree_id, &self.fid, &pkt)
            .context("pipe write of RPC packet")?;
        Ok(())
    }

    /// Read one complete RPC PDU (reassembling fragments) from the pipe.
    /// Returns (packet type, stub after the PDU-specific header).
    fn read_pdu(&mut self) -> Result<(u8, Vec<u8>)> {
        let mut stub: Vec<u8> = Vec::new();
        let mut ptype: Option<u8> = None;
        loop {
            // top up the receive buffer until a full fragment is present
            loop {
                if self.rx.len() >= 16 {
                    let frag_len =
                        u16::from_le_bytes([self.rx[8], self.rx[9]]) as usize;
                    if frag_len >= 16 && self.rx.len() >= frag_len {
                        break;
                    }
                }
                let chunk = self
                    .smb
                    .pipe_read(self.tree_id, &self.fid, 4280)
                    .context("pipe read of RPC response")?;
                if chunk.is_empty() {
                    bail!("svcctl pipe closed while awaiting RPC response");
                }
                self.rx.extend_from_slice(&chunk);
            }
            let frag_len = u16::from_le_bytes([self.rx[8], self.rx[9]]) as usize;
            let pkt: Vec<u8> = self.rx.drain(..frag_len).collect();
            let this_type = pkt[2];
            let flags = pkt[3];
            if ptype.is_none() {
                ptype = Some(this_type);
            }
            // request/response PDUs carry a 24-byte header (common 16 +
            // alloc_hint/ctx_id/opnum-or-cancel+pad); bind PDUs carry 16.
            let hdr_len = match this_type {
                RPC_REQUEST | RPC_RESPONSE | RPC_FAULT => 24,
                _ => 16,
            };
            if pkt.len() > hdr_len {
                stub.extend_from_slice(&pkt[hdr_len..]);
            }
            if flags & PFC_LAST_FRAG != 0 {
                return Ok((ptype.unwrap_or(this_type), stub));
            }
        }
    }

    fn bind_rpc(&mut self, uuid: &str, major: u16, minor: u16) -> Result<()> {
        let mut body = Vec::new();
        body.extend_from_slice(&4280u16.to_le_bytes()); // max_tfrag
        body.extend_from_slice(&4280u16.to_le_bytes()); // max_rfrag
        body.extend_from_slice(&0u32.to_le_bytes()); // assoc group
        body.push(1); // ctx_num
        body.push(0); // reserved
        body.extend_from_slice(&0u16.to_le_bytes()); // reserved2
        body.extend_from_slice(&0u16.to_le_bytes()); // context id
        body.push(1); // transfer items
        body.push(0); // pad
        body.extend_from_slice(&uuid_wire(uuid, major, minor));
        body.extend_from_slice(&uuid_wire(NDR_TRANSFER, 2, 0));
        self.send_packet(RPC_BIND, &body)?;
        let (ptype, stub) = self.read_pdu()?;
        if ptype == RPC_BIND_NAK {
            let reason = if stub.len() >= 2 {
                u16::from_le_bytes([stub[0], stub[1]]) as u32
            } else {
                0
            };
            bail!("RPC bind refused (provider reason {})", reason);
        }
        if ptype != RPC_BIND_ACK {
            bail!("unexpected RPC packet type {} on bind", ptype);
        }
        // ack: max_tfrag(2) max_rfrag(2) assoc(4) secondary_len(2)
        // secondary_addr(n) pad-to-4 ctx_num(1) reserved(1) reserved2(2)
        // items: result(2) reason(2) transfer_syntax(20)
        if stub.len() < 14 {
            bail!("short bind ack");
        }
        let sec_len = u16::from_le_bytes([stub[8], stub[9]]) as usize;
        let mut off = 10 + sec_len;
        off += (4 - (off % 4)) % 4;
        if stub.len() < off + 4 {
            bail!("short bind ack context list");
        }
        let result = u16::from_le_bytes([stub[off], stub[off + 1]]);
        if result != 0 {
            let reason = u16::from_le_bytes([stub[off + 2], stub[off + 3]]);
            bail!("RPC context rejected (result {}, reason {})", result, reason);
        }
        Ok(())
    }

    pub fn call(&mut self, opnum: u16, stub: &[u8]) -> Result<Vec<u8>> {
        let mut body = Vec::with_capacity(8 + stub.len());
        body.extend_from_slice(&0u32.to_le_bytes()); // alloc hint
        body.extend_from_slice(&0u16.to_le_bytes()); // context id
        body.extend_from_slice(&opnum.to_le_bytes());
        body.extend_from_slice(stub);
        self.send_packet(RPC_REQUEST, &body)?;
        let (ptype, resp) = self.read_pdu()?;
        if ptype == RPC_FAULT {
            let status = if resp.len() >= 4 {
                u32::from_le_bytes([resp[0], resp[1], resp[2], resp[3]])
            } else {
                0
            };
            bail!("RPC fault on opnum {} (status 0x{:08x})", opnum, status);
        }
        if ptype != RPC_RESPONSE {
            bail!("unexpected RPC packet type {} for opnum {}", ptype, opnum);
        }
        Ok(resp)
    }

    pub fn disconnect(&mut self) {
        let _ = self.smb.close(self.tree_id, &self.fid);
    }
}

/// MS-SCMR (svcctl) client on top of RpcPipe.
/// Cursor reader for NDR response stubs (little-endian, aligned reads).
pub struct NdrReader<'a> {
    pub data: &'a [u8],
    pub pos: usize,
}

impl<'a> NdrReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        NdrReader { data, pos: 0 }
    }
    pub fn align(&mut self, n: usize) {
        self.pos = (self.pos + n - 1) & !(n - 1);
    }
    pub fn u8(&mut self) -> u8 {
        let v = self.data.get(self.pos).copied().unwrap_or(0);
        self.pos += 1;
        v
    }
    pub fn u16(&mut self) -> u16 {
        self.align(2);
        let v = self.data.get(self.pos..self.pos + 2).map(|s| u16::from_le_bytes([s[0], s[1]])).unwrap_or(0);
        self.pos += 2;
        v
    }
    pub fn u32(&mut self) -> u32 {
        self.align(4);
        let v = self.data.get(self.pos..self.pos + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]])).unwrap_or(0);
        self.pos += 4;
        v
    }
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        let v = self.data.get(self.pos..self.pos + n).unwrap_or(&[]).to_vec();
        self.pos += n;
        v
    }
    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }
    /// Read a deferred conformant wchar array (header + data); returns text.
    pub fn deferred_string(&mut self) -> String {
        self.align(4);
        let _max = self.u32();
        let _off = self.u32();
        let actual = self.u32() as usize;
        let mut units = Vec::with_capacity(actual);
        for _ in 0..actual {
            units.push(self.u16());
        }
        String::from_utf16_lossy(&units)
    }
    /// Read an inline RPC_UNICODE_STRING header (len, maxlen, referent).
    pub fn rpc_unicode_string_header(&mut self) -> (usize, u32) {
        self.align(2);
        let len = self.u16() as usize;
        let _max = self.u16();
        let referent = self.u32();
        (len, referent)
    }
}

pub struct Scmr {
    rpc: RpcPipe,
}

impl Scmr {
    pub fn bind(smb: crate::smb::Smb2, host: &str) -> Result<Self> {
        Ok(Scmr {
            rpc: RpcPipe::bind(smb, host, "\\svcctl", SCMR_UUID, 2, 0)?,
        })
    }

    fn check_error(resp: &[u8], err_at: usize) -> Result<u32> {
        if resp.len() < err_at + 4 {
            bail!("short SCMR response");
        }
        let code = u32::from_le_bytes([
            resp[err_at],
            resp[err_at + 1],
            resp[err_at + 2],
            resp[err_at + 3],
        ]);
        Ok(code)
    }

    /// ROpenSCManagerW (op 15). Returns the manager handle.
    pub fn open_sc_manager(&mut self) -> Result<Vec<u8>> {
        let mut n = Ndr::new();
        n.lpwstr(None); // lpMachineName
        n.lpwstr(None); // lpDatabaseName
        n.u32(0xF003F); // SC_MANAGER_ALL_ACCESS
        let resp = self.rpc.call(15, &n.finish())?;
        let code = Self::check_error(&resp, 20)?;
        if code != 0 {
            bail!("ROpenSCManagerW failed: {}", win32_name(code));
        }
        Ok(resp[..20].to_vec())
    }

    /// RCreateServiceW (op 12). Returns the service handle; Err carries the
    /// win32 code in the message (1073 = already exists) for the caller.
    pub fn create_service(&mut self, mgr: &[u8], name: &str, binary_path: &str) -> Result<Vec<u8>> {
        let mut n = Ndr::new();
        n.handle(mgr);
        n.wstr(name); // lpServiceName (non-pointer WSTR)
        n.lpwstr(Some(name)); // lpDisplayName
        n.u32(0xF01FF); // SERVICE_ALL_ACCESS
        n.u32(0x0000_0010); // SERVICE_WIN32_OWN_PROCESS
        n.u32(3); // SERVICE_DEMAND_START
        n.u32(0); // SERVICE_ERROR_IGNORE
        n.wstr(binary_path); // lpBinaryPathName (non-pointer WSTR)
        n.lpwstr(None); // lpLoadOrderGroup
        n.lpdword(None); // lpdwTagId
        n.lpbyte(None); // lpDependencies
        n.u32(0); // dwDependSize
        n.lpwstr(None); // lpServiceStartName
        n.lpbyte(None); // lpPassword
        n.u32(0); // dwPwSize
        let resp = self.rpc.call(12, &n.finish())?;
        // response: lpdwTagId referent(4) + handle(20) + errorcode(4) [+ deferred tag]
        let code = Self::check_error(&resp, 24)?;
        if code != 0 {
            bail!("RCreateServiceW failed: {}", win32_name(code));
        }
        Ok(resp[4..24].to_vec())
    }

    /// ROpenServiceW (op 16).
    pub fn open_service(&mut self, mgr: &[u8], name: &str) -> Result<Vec<u8>> {
        let mut n = Ndr::new();
        n.handle(mgr);
        n.wstr(name);
        n.u32(0xF01FF);
        let resp = self.rpc.call(16, &n.finish())?;
        let code = Self::check_error(&resp, 20)?;
        if code != 0 {
            bail!("ROpenServiceW failed: {}", win32_name(code));
        }
        Ok(resp[..20].to_vec())
    }

    /// RChangeServiceConfigW (op 11) with only the binary path changed.
    pub fn change_service_config(&mut self, svc: &[u8], binary_path: &str) -> Result<()> {
        const SERVICE_NO_CHANGE: u32 = 0xFFFF_FFFF;
        let mut n = Ndr::new();
        n.handle(svc);
        n.u32(SERVICE_NO_CHANGE); // dwServiceType
        n.u32(SERVICE_NO_CHANGE); // dwStartType
        n.u32(SERVICE_NO_CHANGE); // dwErrorControl
        n.lpwstr(Some(binary_path)); // lpBinaryPathName (LPWSTR here)
        n.lpwstr(None); // lpLoadOrderGroup
        n.lpdword(None); // lpdwTagId
        n.lpbyte(None); // lpDependencies
        n.u32(0); // dwDependSize
        n.lpwstr(None); // lpServiceStartName
        n.lpbyte(None); // lpPassword
        n.u32(0); // dwPwSize
        n.lpwstr(None); // lpDisplayName
        let resp = self.rpc.call(11, &n.finish())?;
        // response: lpdwTagId referent(4) + errorcode(4)
        let code = Self::check_error(&resp, 4)?;
        if code != 0 {
            bail!("RChangeServiceConfigW failed: {}", win32_name(code));
        }
        Ok(())
    }

    /// RStartServiceW (op 19) with no arguments.
    pub fn start_service(&mut self, svc: &[u8]) -> Result<()> {
        let mut n = Ndr::new();
        n.handle(svc);
        n.u32(0); // argc
        n.u32(0); // argv: null UNIQUE_STRING_PTRSW referent
        let resp = self.rpc.call(19, &n.finish())?;
        let code = Self::check_error(&resp, 0)?;
        if code != 0 && code != 1056 {
            bail!("RStartServiceW failed: {}", win32_name(code));
        }
        Ok(())
    }

    /// RDeleteService (op 2).
    pub fn delete_service(&mut self, svc: &[u8]) -> Result<()> {
        let mut n = Ndr::new();
        n.handle(svc);
        let resp = self.rpc.call(2, &n.finish())?;
        let code = Self::check_error(&resp, 0)?;
        if code != 0 {
            bail!("RDeleteService failed: {}", win32_name(code));
        }
        Ok(())
    }

    /// RCloseServiceHandle (op 0).
    pub fn close_handle(&mut self, handle: &[u8]) -> Result<()> {
        let mut n = Ndr::new();
        n.handle(handle);
        let resp = self.rpc.call(0, &n.finish())?;
        let code = Self::check_error(&resp, 20)?;
        if code != 0 {
            bail!("RCloseServiceHandle failed: {}", win32_name(code));
        }
        Ok(())
    }

    pub fn disconnect(&mut self) {
        self.rpc.disconnect();
    }
}

/// Sleep helper for the backup flow (certutil runtime granularity).
pub fn sleep_secs(secs: u64) {
    std::thread::sleep(Duration::from_secs(secs));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_wire_layout() {
        let w = uuid_wire(SCMR_UUID, 2, 0);
        assert_eq!(&w[0..4], &[0x81, 0xBB, 0x7A, 0x36]); // 367abb81 LE
        assert_eq!(&w[16..20], &[2, 0, 0, 0]);
        let t = uuid_wire(NDR_TRANSFER, 2, 0);
        assert_eq!(&t[0..4], &[0x04, 0x5D, 0x88, 0x8A]);
    }

    #[test]
    fn open_sc_manager_stub_bytes() {
        let mut n = Ndr::new();
        n.lpwstr(None);
        n.lpwstr(None);
        n.u32(0xF003F);
        let stub = n.finish();
        assert_eq!(stub.len(), 12);
        assert_eq!(&stub[0..8], &[0u8; 8]);
        assert_eq!(&stub[8..12], &0xF003Fu32.to_le_bytes());
    }

    #[test]
    fn wstr_counts_include_nul() {
        let body = Ndr::wstr_body("Certipy");
        assert_eq!(u32::from_le_bytes(body[0..4].try_into().unwrap()), 8);
        assert_eq!(u32::from_le_bytes(body[4..8].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(body[8..12].try_into().unwrap()), 8);
        assert_eq!(body.len(), 12 + 16);
        assert_eq!(&body[12..14], &('C' as u16).to_le_bytes());
        assert_eq!(&body[body.len() - 2..], &[0, 0]);
    }

    #[test]
    fn create_service_stub_shape() {
        let mgr = [0xABu8; 20];
        let mut n = Ndr::new();
        n.handle(&mgr);
        n.wstr("Certipy");
        n.lpwstr(Some("Certipy"));
        n.u32(0xF01FF);
        n.u32(0x10);
        n.u32(3);
        n.u32(0);
        n.wstr("cmd.exe /c certutil -backupkey");
        n.lpwstr(None);
        n.lpdword(None);
        n.lpbyte(None);
        n.u32(0);
        n.lpwstr(None);
        n.lpbyte(None);
        n.u32(0);
        let stub = n.finish();
        // handle at 0..20, inline service name header follows
        assert_eq!(&stub[0..20], &mgr);
        assert_eq!(u32::from_le_bytes(stub[20..24].try_into().unwrap()), 8);
        // deferred display name body appended at the end with same counts
        let tail = &stub[stub.len() - 28..];
        assert_eq!(u32::from_le_bytes(tail[0..4].try_into().unwrap()), 8);
        // null pointers present (at least the trailing four zero referents
        // and zero sizes are in the top-level region)
        assert!(stub.windows(4).any(|w| w == [0u8; 4]));
    }

    #[test]
    fn bind_body_length() {
        // MSRPCBind (12) + CtxItem (44) = 56 body bytes; +16 header = 72.
        let mut body = Vec::new();
        body.extend_from_slice(&4280u16.to_le_bytes());
        body.extend_from_slice(&4280u16.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        body.push(1);
        body.push(0);
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.push(1);
        body.push(0);
        body.extend_from_slice(&uuid_wire(SCMR_UUID, 2, 0));
        body.extend_from_slice(&uuid_wire(NDR_TRANSFER, 2, 0));
        assert_eq!(body.len(), 56);
    }
}
