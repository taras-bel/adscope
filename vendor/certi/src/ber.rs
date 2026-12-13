// ber.rs — minimal BER encoder/parser for LDAP.

pub fn enc_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else {
        let mut bytes = Vec::new();
        let mut l = len;
        while l > 0 { bytes.push((l & 0xFF) as u8); l >>= 8; }
        bytes.reverse();
        let mut out = vec![0x80 | bytes.len() as u8];
        out.extend(bytes);
        out
    }
}

pub fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(enc_len(value.len()));
    out.extend_from_slice(value);
    out
}

pub fn int(v: i64) -> Vec<u8> {
    let mut bytes = v.to_be_bytes().to_vec();
    while bytes.len() > 1
        && ((bytes[0] == 0 && bytes[1] & 0x80 == 0) || (bytes[0] == 0xFF && bytes[1] & 0x80 != 0))
    {
        bytes.remove(0);
    }
    tlv(0x02, &bytes)
}

pub fn octet(s: &[u8]) -> Vec<u8> { tlv(0x04, s) }
pub fn boolean(b: bool) -> Vec<u8> { tlv(0x01, &[if b { 0xFF } else { 0 }]) }
pub fn enumerated(v: u8) -> Vec<u8> { tlv(0x0A, &[v]) }
pub fn seq(parts: &[Vec<u8>]) -> Vec<u8> { tlv(0x30, &parts.concat()) }

#[derive(Debug, Clone)]
pub struct Node {
    pub tag: u8,
    pub value: Vec<u8>,
    pub children: Vec<Node>,
}

pub fn parse(data: &[u8]) -> Option<(Node, usize)> {
    if data.len() < 2 { return None; }
    let tag = data[0];
    let mut p = 1usize;
    let len = if data[p] & 0x80 != 0 {
        let n = (data[p] & 0x7F) as usize;
        p += 1;
        if n == 0 || n > 4 || p + n > data.len() { return None; }
        let mut l = 0usize;
        for _ in 0..n { l = (l << 8) | data[p] as usize; p += 1; }
        l
    } else {
        let l = data[p] as usize;
        p += 1;
        l
    };
    if p + len > data.len() { return None; }
    let value = data[p..p + len].to_vec();
    let mut children = Vec::new();
    if tag & 0x20 != 0 {
        let mut q = 0usize;
        while q < value.len() {
            let (child, used) = parse(&value[q..])?;
            children.push(child);
            q += used;
        }
    }
    Some((Node { tag, value, children }, p + len))
}

pub fn filter_eq(attr: &str, value: &str) -> Vec<u8> {
    tlv(0xA3, &[octet(attr.as_bytes()), octet(value.as_bytes())].concat())
}

pub fn filter_present(attr: &str) -> Vec<u8> {
    tlv(0x87, attr.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let msg = seq(&[octet(b"abc"), int(7)]);
        let node = parse(&msg).unwrap().0;
        assert_eq!(node.children[0].value, b"abc");
        assert_eq!(enc_len(242), vec![0x81, 0xF2]);
    }
}
