// smb.rs — minimal SMB2 client: negotiate, NTLM session setup (SPNEGO),
// tree connect, file create/read/close, directory listing.
//
// Used to read GPO content from SYSVOL (Registry.pol, Registry.xml,
// ScheduledTasks.xml, scripts.ini) and to probe share accessibility.
// Error-tolerant: any failure surfaces as Err with a short reason.

use anyhow::{anyhow, bail, Result};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

pub struct Smb2 {
    stream: TcpStream,
    message_id: u32,
    session_id: u64,
    max_read: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
}

fn u16le(v: u16) -> [u8; 2] {
    v.to_le_bytes()
}
fn u32le(v: u32) -> [u8; 4] {
    v.to_le_bytes()
}
fn u64le(v: u64) -> [u8; 8] {
    v.to_le_bytes()
}

impl Smb2 {
    pub fn connect(host: &str, port: u16) -> Result<Self> {
        let mut stream = TcpStream::connect((host, port))
            .map_err(|e| anyhow!("SMB connect {}:{}: {}", host, port, e))?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        Ok(Smb2 { stream, message_id: 0, session_id: 0, max_read: 65536 })
    }

    fn send_recv(&mut self, packet: &[u8]) -> Result<Vec<u8>> {
        let mut frame = vec![0x00u8];
        // NTB header: 1 zero byte + 3-byte big-endian length
        frame.extend_from_slice(&(packet.len() as u32).to_be_bytes()[1..]);
        frame.extend_from_slice(packet);
        self.stream.write_all(&frame)?;
        let mut hdr = [0u8; 4];
        self.stream.read_exact(&mut hdr)?;
        let len = ((hdr[1] as usize) << 16) | ((hdr[2] as usize) << 8) | hdr[3] as usize;
        let mut body = vec![0u8; len];
        self.stream.read_exact(&mut body)?;
        if body.len() < 64 {
            bail!("short SMB2 response ({} bytes)", body.len());
        }
        let status = u32::from_le_bytes([body[8], body[9], body[10], body[11]]);
        if status != 0 {
            bail!("SMB2 status 0x{:08x}", status);
        }
        Ok(body)
    }

    fn header(&mut self, command: u16, tree_id: u32) -> Vec<u8> {
        let id = self.message_id;
        self.message_id += 1;
        let mut h = Vec::with_capacity(64);
        h.extend_from_slice(&[0xFE, 0x53, 0x4D, 0x42]);
        h.extend_from_slice(&u16le(64));
        h.extend_from_slice(&u16le(0)); // credit charge
        h.extend_from_slice(&u32le(0)); // status (request: 0)
        h.extend_from_slice(&u16le(command));
        h.extend_from_slice(&u16le(1)); // credits
        h.extend_from_slice(&u32le(0)); // flags
        h.extend_from_slice(&u32le(0)); // next command
        h.extend_from_slice(&u64le(id as u64));
        h.extend_from_slice(&u32le(0)); // async id / process id
        h.extend_from_slice(&u32le(tree_id));
        h.extend_from_slice(&u64le(self.session_id));
        h.extend_from_slice(&[0u8; 16]);
        h
    }

    pub fn negotiate(&mut self) -> Result<()> {
        let mut body = Vec::new();
        body.extend_from_slice(&u16le(36));
        body.extend_from_slice(&u16le(1)); // dialect count (SMB 2.1 below)
        body.extend_from_slice(&u16le(1)); // security mode: signing enabled
        body.extend_from_slice(&u16le(0)); // reserved
        body.extend_from_slice(&u32le(0)); // capabilities
        body.extend_from_slice(&[0u8; 16]); // client guid
        body.extend_from_slice(&u32le(0)); // client start time / reserved
        body.extend_from_slice(&u16le(0));
        body.extend_from_slice(&u16le(0));
        // SMB 2.1 only: offering 3.1.1 without negotiate contexts makes
        // modern servers reject the whole negotiate (STATUS_INVALID_PARAMETER).
        body.extend_from_slice(&u16le(0x0210)); // SMB 2.1
        let mut pkt = self.header(0, 0);
        pkt.extend_from_slice(&body);
        let resp = self.send_recv(&pkt)?;
        // max read size at offset 64+16 (after structure size/dialect rev)
        if resp.len() > 84 {
            let mr = u32::from_le_bytes([resp[80], resp[81], resp[82], resp[83]]);
            if mr > 4096 {
                self.max_read = mr.min(1 << 20);
            }
        }
        Ok(())
    }

    fn spnego_neg_token_init(ntlm: &[u8]) -> Vec<u8> {
        // mechTypes: SEQUENCE OF OID { 1.3.6.1.4.1.311.2.2.10 }
        let oid_ntlm: &[u8] = &[0x06, 0x08, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0A];
        let mech_types = seq(&[oid_ntlm]);
        let mechs_field = tlv(0xA0, &mech_types);
        let token_field = tlv(0xA2, &octet_wrap(ntlm));
        let neg = seq(&[&mechs_field, &token_field]);
        // GSS InitialContextToken: 0x60 len OID(1.3.6.1.5.5.2) neg
        let oid_spnego: &[u8] = &[0x06, 0x06, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x02];
        let mut inner = oid_spnego.to_vec();
        inner.extend_from_slice(&neg);
        tlv(0x60, &inner)
    }

    fn spnego_neg_token_resp(ntlm: &[u8]) -> Vec<u8> {
        let resp_field = tlv(0xA2, &octet_wrap(ntlm));
        let neg = seq(&[&resp_field]);
        tlv(0xA1, &neg)
    }

    fn session_setup(&mut self, secbuf: &[u8]) -> Result<Vec<u8>> {
        let mut body = Vec::new();
        body.extend_from_slice(&u16le(25));
        body.push(0); // flags
        body.push(1); // security mode: signing enabled
        body.extend_from_slice(&u32le(0)); // capabilities
        body.extend_from_slice(&u32le(0)); // channel
        body.extend_from_slice(&u16le(88)); // security buffer offset (header 64 + body 24)
        body.extend_from_slice(&u16le(secbuf.len() as u16));
        body.extend_from_slice(&u64le(0)); // previous session id
        let mut pkt = self.header(1, 0);
        pkt.extend_from_slice(&body);
        pkt.extend_from_slice(secbuf);
        // send_recv asserts status==0; session setup first leg returns
        // MORE_PROCESSING_REQUIRED (0xC0000016) - handle specially below.
        self.send_raw(&pkt)
    }

    fn send_raw(&mut self, packet: &[u8]) -> Result<Vec<u8>> {
        let mut frame = vec![0x00u8];
        frame.extend_from_slice(&(packet.len() as u32).to_be_bytes()[1..]);
        frame.extend_from_slice(packet);
        self.stream.write_all(&frame)?;
        let mut hdr = [0u8; 4];
        self.stream.read_exact(&mut hdr)?;
        let len = ((hdr[1] as usize) << 16) | ((hdr[2] as usize) << 8) | hdr[3] as usize;
        let mut body = vec![0u8; len];
        self.stream.read_exact(&mut body)?;
        Ok(body)
    }

    pub fn authenticate(&mut self, user: &str, domain: &str, password: &str) -> Result<()> {
        let nt = bloodyad::ntlm::nt_hash(password);
        self.authenticate_with_nt(user, domain, &nt)
    }

    /// Pass-the-hash variant: authenticate with a precomputed NT hash.
    pub fn authenticate_nt_hash(&mut self, user: &str, domain: &str, nt: &[u8; 16]) -> Result<()> {
        self.authenticate_with_nt(user, domain, nt)
    }

    fn authenticate_with_nt(&mut self, user: &str, domain: &str, nt: &[u8; 16]) -> Result<()> {
        match self.authenticate_inner(user, domain, nt, true) {
            Ok(()) => Ok(()),
            Err(e) => {
                // Some SMB servers reject the SPNEGO-wrapped token with
                // STATUS_INVALID_PARAMETER but accept raw NTLMSSP tokens in
                // the security buffer. Retry once with raw tokens.
                if e.to_string().contains("0xc000000d") {
                    self.session_id = 0;
                    self.authenticate_inner(user, domain, nt, false)
                        .map_err(|e2| anyhow!("{} (raw-NTLM retry also failed: {})", e, e2))
                } else {
                    Err(e)
                }
            }
        }
    }

    fn authenticate_inner(
        &mut self,
        user: &str,
        domain: &str,
        nt: &[u8; 16],
        spnego: bool,
    ) -> Result<()> {
        let t1 = bloodyad::ntlm::type1_message();
        let sec1 = if spnego {
            Self::spnego_neg_token_init(&t1)
        } else {
            t1
        };
        let resp1 = self.session_setup(&sec1)?;
        if resp1.len() < 64 {
            bail!("short session setup response");
        }
        // session id from header offset 40
        self.session_id = u64::from_le_bytes(resp1[40..48].try_into().unwrap());
        let status = u32::from_le_bytes([resp1[8], resp1[9], resp1[10], resp1[11]]);
        if status == 0 {
            return Ok(()); // authenticated in one step (rare)
        }
        if status != 0xC000_0016 {
            // not MORE_PROCESSING_REQUIRED: surface the server status
            bail!("SMB session setup step 1 failed (status 0x{:08x})", status);
        }
        // extract security buffer from response body: StructureSize(2)@64,
        // SessionFlags(2)@66, SecurityBufferOffset(2)@68, Length(2)@70
        if resp1.len() < 64 + 16 {
            bail!("session setup response too short");
        }
        let buf_off = u16::from_le_bytes([resp1[68], resp1[69]]) as usize;
        let buf_len = u16::from_le_bytes([resp1[70], resp1[71]]) as usize;
        if buf_off + buf_len > resp1.len() || buf_len == 0 {
            bail!("bad security buffer in session setup response (status 0x{:08x})", status);
        }
        let spnego_resp = &resp1[buf_off..buf_off + buf_len];
        let t2 = extract_ntlm_type2(spnego_resp).ok_or_else(|| anyhow!("no NTLM Type2 in SPNEGO response"))?;
        let (challenge, target_info) =
            bloodyad::ntlm::parse_type2(&t2).ok_or_else(|| anyhow!("invalid NTLM Type2"))?;
        let (d, u) = if domain.is_empty() && user.contains('\\') {
            let (a, b) = user.split_once('\\').unwrap();
            (a.to_string(), b.to_string())
        } else if domain.is_empty() && user.contains('@') {
            let (a, b) = user.split_once('@').unwrap();
            (b.to_string(), a.to_string())
        } else {
            (domain.to_string(), user.to_string())
        };
        let nt = *nt;
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64 / 100)
            .unwrap_or(0);
        let v2 = bloodyad::ntlm::ntlmv2_response(
            &nt,
            &u,
            &d,
            &challenge,
            &target_info,
            timestamp,
            [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
        );
        let t3 = bloodyad::ntlm::type3_message(&u, &d, "WORKSTATION", &v2.response);
        let sec3 = if spnego {
            Self::spnego_neg_token_resp(&t3)
        } else {
            t3
        };
        let resp3 = self.session_setup(&sec3)?;
        if resp3.len() >= 48 {
            self.session_id = u64::from_le_bytes(resp3[40..48].try_into().unwrap());
        }
        let st3 = if resp3.len() >= 12 {
            u32::from_le_bytes([resp3[8], resp3[9], resp3[10], resp3[11]])
        } else {
            0xFFFF_FFFF
        };
        if st3 != 0 {
            bail!("SMB session setup failed (status 0x{:08x})", st3);
        }
        Ok(())
    }

    pub fn tree_connect(&mut self, path: &str) -> Result<u32> {
        let utf16: Vec<u8> = path.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let mut body = Vec::new();
        body.extend_from_slice(&u16le(9));
        body.extend_from_slice(&u16le(0)); // flags
        body.extend_from_slice(&u16le(72)); // path offset (64 header + 8 body)
        body.extend_from_slice(&u16le(utf16.len() as u16));
        let mut pkt = self.header(3, 0);
        pkt.extend_from_slice(&body);
        pkt.extend_from_slice(&utf16);
        let resp = self.send_recv(&pkt)?;
        if resp.len() < 20 {
            bail!("short tree connect response");
        }
        Ok(u32::from_le_bytes([resp[16], resp[17], resp[18], resp[19]]))
    }

    pub fn create(&mut self, tree_id: u32, path: &str) -> Result<[u8; 16]> {
        self.create_with(tree_id, path, 0x0010_0080, 0x0020_0000)
    }

    /// SMB2 CREATE with caller-chosen access/options (named pipes need
    /// read+write access and FILE_NON_DIRECTORY_FILE).
    pub fn create_with(
        &mut self,
        tree_id: u32,
        path: &str,
        desired_access: u32,
        create_options: u32,
    ) -> Result<[u8; 16]> {
        let utf16: Vec<u8> = path.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let mut body = Vec::new();
        body.extend_from_slice(&u16le(57)); // structure size
        body.push(0); // security flags
        body.extend_from_slice(&u32le(desired_access));
        body.extend_from_slice(&u32le(0)); // allocation size
        body.extend_from_slice(&u32le(0x0000_0007)); // share access: read/write/delete
        body.extend_from_slice(&u32le(1)); // create disposition: OPEN
        body.extend_from_slice(&u32le(create_options));
        body.extend_from_slice(&u16le(bed_offset(body.len())));
        body.extend_from_slice(&u16le(utf16.len() as u16));
        body.extend_from_slice(&u32le(0)); // create contexts offset
        body.extend_from_slice(&u32le(0)); // create contexts length
        let mut pkt = self.header(5, tree_id);
        pkt.extend_from_slice(&body);
        pkt.extend_from_slice(&utf16);
        let resp = self.send_recv(&pkt)?;
        if resp.len() < 64 + 16 {
            bail!("short create response");
        }
        let mut fid = [0u8; 16];
        fid.copy_from_slice(&resp[64..80]);
        Ok(fid)
    }

    /// Open a named pipe (e.g. `\svcctl` on IPC$) for bidirectional RPC.
    pub fn create_pipe(&mut self, tree_id: u32, path: &str) -> Result<[u8; 16]> {
        // READ_CONTROL|SYNCHRONIZE|FILE_READ_DATA|FILE_WRITE_DATA|
        // FILE_READ_EA|FILE_WRITE_EA|FILE_READ_ATTRIBUTES|FILE_WRITE_ATTRIBUTES
        const PIPE_ACCESS: u32 = 0x0012_019B;
        const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
        self.create_with(tree_id, path, PIPE_ACCESS, FILE_NON_DIRECTORY_FILE)
    }

    /// SMB2 READ request body (48 bytes, MS-SMB2 2.2.19):
    /// StructureSize=49, Padding, Reserved, Length, Offset, FileId,
    /// MinimumCount, Channel, RemainingBytes, ReadChannelInfoOffset,
    /// ReadChannelInfoLength.
    fn read_request(&mut self, tree_id: u32, fid: &[u8; 16], offset: u64, len: u32) -> Vec<u8> {
        let mut pkt = self.header(8, tree_id);
        pkt.extend_from_slice(&u16le(49));
        pkt.push(0); // padding
        pkt.push(0); // reserved
        pkt.extend_from_slice(&u32le(len));
        pkt.extend_from_slice(&u64le(offset));
        pkt.extend_from_slice(fid);
        pkt.extend_from_slice(&u32le(0)); // minimum count
        pkt.extend_from_slice(&u32le(0)); // channel
        pkt.extend_from_slice(&u32le(0)); // remaining bytes
        pkt.extend_from_slice(&u16le(0)); // read channel info offset
        pkt.extend_from_slice(&u16le(0)); // read channel info length
        pkt
    }

    /// Parse an SMB2 READ response body (MS-SMB2 2.2.20): buffer starts at
    /// DataOffset (from the SMB2 header start), DataLength bytes long.
    fn parse_read_response(resp: &[u8]) -> Result<Vec<u8>> {
        if resp.len() < 64 + 16 {
            return Ok(vec![]);
        }
        let data_offset = resp[66] as usize;
        let data_len = u32::from_le_bytes([resp[68], resp[69], resp[70], resp[71]]) as usize;
        if data_offset == 0 || data_offset + data_len > resp.len() {
            bail!("read data out of bounds (offset {}, length {})", data_offset, data_len);
        }
        Ok(resp[data_offset..data_offset + data_len].to_vec())
    }

    pub fn read_file(&mut self, tree_id: u32, fid: &[u8; 16], offset: u64, len: u32) -> Result<Vec<u8>> {
        let pkt = self.read_request(tree_id, fid, offset, len);
        let resp = self.send_recv(&pkt)?;
        Self::parse_read_response(&resp)
    }

    /// Read from a named pipe: offset is ignored by the server; an
    /// STATUS_END_OF_FILE / no-data reply maps to an empty read.
    pub fn pipe_read(&mut self, tree_id: u32, fid: &[u8; 16], len: u32) -> Result<Vec<u8>> {
        let pkt = self.read_request(tree_id, fid, 0, len);
        let resp = self.send_raw(&pkt)?;
        if resp.len() < 12 {
            bail!("short pipe read response");
        }
        let status = u32::from_le_bytes([resp[8], resp[9], resp[10], resp[11]]);
        if status != 0 {
            // STATUS_END_OF_FILE / STATUS_NO_MORE_ENTRIES: no data ready.
            if status == 0xC000_0013 || status == 0xC000_0203 {
                return Ok(vec![]);
            }
            bail!("pipe read status 0x{:08x}", status);
        }
        Self::parse_read_response(&resp)
    }

    /// SMB2 WRITE request body (48 bytes fixed part, MS-SMB2 2.2.23):
    /// StructureSize=49, DataOffset=112, Length, Offset, FileId, Channel,
    /// RemainingBytes, WriteChannelInfoOffset/Length, Flags, Buffer.
    pub fn write_file(
        &mut self,
        tree_id: u32,
        fid: &[u8; 16],
        offset: u64,
        data: &[u8],
    ) -> Result<usize> {
        let mut pkt = self.header(9, tree_id);
        pkt.extend_from_slice(&u16le(49));
        pkt.extend_from_slice(&u16le(112)); // data offset = 64 header + 48 fixed
        pkt.extend_from_slice(&u32le(data.len() as u32));
        pkt.extend_from_slice(&u64le(offset));
        pkt.extend_from_slice(fid);
        pkt.extend_from_slice(&u32le(0)); // channel
        pkt.extend_from_slice(&u32le(0)); // remaining bytes
        pkt.extend_from_slice(&u16le(0)); // write channel info offset
        pkt.extend_from_slice(&u16le(0)); // write channel info length
        pkt.extend_from_slice(&u32le(0)); // flags
        pkt.extend_from_slice(data);
        let resp = self.send_recv(&pkt)?;
        if resp.len() < 72 {
            bail!("short write response");
        }
        Ok(u32::from_le_bytes([resp[68], resp[69], resp[70], resp[71]]) as usize)
    }

    /// Write to a named pipe (single SMB2 WRITE, partial writes retried).
    pub fn pipe_write(&mut self, tree_id: u32, fid: &[u8; 16], data: &[u8]) -> Result<usize> {
        let mut sent = 0usize;
        while sent < data.len() {
            let n = self.write_file(tree_id, fid, 0, &data[sent..])?;
            if n == 0 {
                bail!("pipe write returned 0 bytes");
            }
            sent += n;
        }
        Ok(sent)
    }

    pub fn close(&mut self, tree_id: u32, fid: &[u8; 16]) {
        let mut body = Vec::new();
        body.extend_from_slice(&u16le(18));
        body.extend_from_slice(&u16le(0)); // flags
        body.extend_from_slice(fid);
        let mut pkt = self.header(6, tree_id);
        pkt.extend_from_slice(&body);
        let _ = self.send_recv(&pkt);
    }

    pub fn read_all(&mut self, tree_id: u32, path: &str) -> Result<Vec<u8>> {
        let fid = self.create(tree_id, path)?;
        let mut out = Vec::new();
        let mut off = 0u64;
        loop {
            let chunk = match self.read_file(tree_id, &fid, off, self.max_read) {
                Ok(c) => c,
                Err(e) => {
                    self.close(tree_id, &fid);
                    if out.is_empty() {
                        return Err(e);
                    }
                    break;
                }
            };
            if chunk.is_empty() {
                break;
            }
            off += chunk.len() as u64;
            out.extend_from_slice(&chunk);
            if out.len() > (64 << 20) {
                break;
            }
        }
        self.close(tree_id, &fid);
        Ok(out)
    }

    /// List one directory (share-relative path, "" or "." for the share root).
    pub fn list_dir(&mut self, tree_id: u32, path: &str) -> Result<Vec<DirEntry>> {
        // FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES, FILE_DIRECTORY_FILE
        let fid = self.create_with(tree_id, path, 0x0010_0081, 0x0000_0001)?;
        let mut body = Vec::new();
        body.extend_from_slice(&u16le(33)); // StructureSize
        body.push(0x25); // FILE_ID_FULL_DIRECTORY_INFORMATION
        body.push(0); // flags: restart scan
        body.extend_from_slice(&u32le(0)); // file index
        body.extend_from_slice(&fid);
        body.extend_from_slice(&u16le(96)); // file name offset
        body.extend_from_slice(&u16le(0)); // file name length
        body.extend_from_slice(&u32le(65536)); // output buffer length
        body.push(0); // buffer
        let mut pkt = self.header(14, tree_id);
        pkt.extend_from_slice(&body);
        let resp = self.send_raw(&pkt)?;
        let status = if resp.len() >= 12 {
            u32::from_le_bytes([resp[8], resp[9], resp[10], resp[11]])
        } else {
            0xFFFF_FFFF
        };
        // STATUS_NO_MORE_FILES / STATUS_NO_SUCH_FILE: empty directory.
        if status == 0xC000_0203 || status == 0xC000_000F {
            self.close(tree_id, &fid);
            return Ok(Vec::new());
        }
        if status != 0 {
            self.close(tree_id, &fid);
            bail!("SMB2 query directory status 0x{:08x}", status);
        }
        let entries = Self::parse_query_directory(&resp);
        self.close(tree_id, &fid);
        Ok(entries)
    }

    /// Parse FILE_ID_FULL_DIRECTORY_INFORMATION records from a QUERY_DIRECTORY body.
    fn parse_query_directory(resp: &[u8]) -> Vec<DirEntry> {
        if resp.len() < 72 {
            return Vec::new();
        }
        let out_off = u16::from_le_bytes([resp[66], resp[67]]) as usize;
        let out_len = u32::from_le_bytes([resp[68], resp[69], resp[70], resp[71]]) as usize;
        if out_off == 0 || out_off + out_len > resp.len() {
            return Vec::new();
        }
        let data = &resp[out_off..out_off + out_len];
        let mut entries = Vec::new();
        let mut p = 0usize;
        while p + 80 <= data.len() {
            let next = u32::from_le_bytes([data[p], data[p + 1], data[p + 2], data[p + 3]]) as usize;
            let size = u64::from_le_bytes(data[p + 40..p + 48].try_into().unwrap_or([0; 8]));
            let attrs = u32::from_le_bytes([data[p + 56], data[p + 57], data[p + 58], data[p + 59]]);
            let name_len = u32::from_le_bytes([data[p + 60], data[p + 61], data[p + 62], data[p + 63]]) as usize;
            if p + 80 + name_len > data.len() {
                break;
            }
            let units: Vec<u16> = data[p + 80..p + 80 + name_len]
                .chunks(2)
                .map(|c| u16::from_le_bytes([c[0], c.get(1).copied().unwrap_or(0)]))
                .collect();
            let name = String::from_utf16_lossy(&units);
            if name != "." && name != ".." && !name.is_empty() {
                entries.push(DirEntry {
                    name,
                    is_dir: attrs & 0x0000_0010 != 0,
                    size,
                });
            }
            if next == 0 {
                break;
            }
            p += next;
        }
        entries
    }
}

fn bed_offset(body_len_so_far: usize) -> u16 {
    // filename offset from SMB2 header start: 64 + current body length
    (64 + body_len_so_far) as u16
}

fn octet_wrap(b: &[u8]) -> Vec<u8> {
    tlv(0x04, b)
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    let mut inner = Vec::new();
    for p in parts {
        inner.extend_from_slice(p);
    }
    tlv(0x30, &inner)
}

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = value.len();
    if len < 128 {
        out.push(len as u8);
    } else if len < 256 {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
    out.extend_from_slice(value);
    out
}

fn extract_ntlm_type2(spnego: &[u8]) -> Option<Vec<u8>> {
    // Find "NTLMSSP\0" signature followed by type 2.
    let sig = b"NTLMSSP\0";
    for i in 0..spnego.len().saturating_sub(8) {
        if &spnego[i..i + 8] == sig {
            if i + 12 <= spnego.len()
                && u32::from_le_bytes([spnego[i + 8], spnego[i + 9], spnego[i + 10], spnego[i + 11]]) == 2
            {
                return Some(spnego[i..].to_vec());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(next: u32, name: &str, is_dir: bool, size: u64) -> Vec<u8> {
        let units: Vec<u8> = name.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let mut e = vec![0u8; 80];
        e[0..4].copy_from_slice(&next.to_le_bytes());
        e[40..48].copy_from_slice(&size.to_le_bytes());
        let attrs: u32 = if is_dir { 0x10 } else { 0x80 };
        e[56..60].copy_from_slice(&attrs.to_le_bytes());
        e[60..64].copy_from_slice(&(units.len() as u32).to_le_bytes());
        e.extend_from_slice(&units);
        e
    }

    #[test]
    fn parses_directory_listing() {
        let first = entry(88, "docs", true, 0);
        let second = entry(0, "notes.txt", false, 12345);
        let mut body = vec![0u8; 72];
        body[64] = 9; // StructureSize
        body[66..68].copy_from_slice(&72u16.to_le_bytes());
        let all = [first, second].concat();
        body[68..72].copy_from_slice(&(all.len() as u32).to_le_bytes());
        let resp = [body, all.clone()].concat();
        let entries = Smb2::parse_query_directory(&resp);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0], DirEntry { name: "docs".into(), is_dir: true, size: 0 });
        assert_eq!(entries[1], DirEntry { name: "notes.txt".into(), is_dir: false, size: 12345 });
    }

    #[test]
    fn skips_dot_entries() {
        let dot = entry(82, ".", true, 0);
        let dotdot = entry(84, "..", true, 0);
        let file = entry(0, "a.txt", false, 1);
        let all = [dot, dotdot, file].concat();
        let mut body = vec![0u8; 72];
        body[64] = 9;
        body[66..68].copy_from_slice(&72u16.to_le_bytes());
        body[68..72].copy_from_slice(&(all.len() as u32).to_le_bytes());
        let entries = Smb2::parse_query_directory(&[body, all].concat());
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "a.txt");
    }
}