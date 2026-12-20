//! Minimal DNS wire-format codec (RFC 1035) for DoH (RFC 8484).
//!
//! Only builds A/AAAA queries and extracts A/AAAA answers. All parsing is
//! bounds-checked and never panics on malformed input: responses come from a
//! network peer and are untrusted.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;

/// Most addresses returned from one response; extra matching records are ignored.
pub const MAX_ADDRS: usize = 64;
/// Smallest possible question entry: root name (1) + qtype + qclass.
const MIN_QUESTION: usize = 5;
/// Smallest possible resource record: root name (1) + type, class, ttl, rdlength.
const MIN_RECORD: usize = 11;

#[derive(Debug, PartialEq, Eq)]
pub enum DnsError {
    BadName(String),
    Truncated,
    Malformed(&'static str),
    ServerFailure(u8),
}

impl std::fmt::Display for DnsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DnsError::BadName(n) => write!(f, "invalid DNS name '{n}'"),
            DnsError::Truncated => write!(f, "truncated DNS message"),
            DnsError::Malformed(why) => write!(f, "malformed DNS message: {why}"),
            DnsError::ServerFailure(rcode) => write!(f, "DNS server returned rcode {rcode}"),
        }
    }
}

impl std::error::Error for DnsError {}

/// Build a recursive query. The ID is 0, as RFC 8484 recommends for cacheability.
pub fn build_query(name: &str, qtype: u16) -> Result<Vec<u8>, DnsError> {
    let host = name.strip_suffix('.').unwrap_or(name);
    if host.is_empty() || host.len() > 253 || !host.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(DnsError::BadName(name.into()));
    }
    let mut out = Vec::with_capacity(host.len() + 18);
    out.extend_from_slice(&[0, 0]); // id
    out.extend_from_slice(&[0x01, 0x00]); // flags: RD
    out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]); // qd=1, an=ns=ar=0
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(DnsError::BadName(name.into()));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&[0, 1]); // class IN
    Ok(out)
}

fn u16_at(buf: &[u8], pos: usize) -> Result<u16, DnsError> {
    let b = buf.get(pos..pos + 2).ok_or(DnsError::Truncated)?;
    Ok(u16::from_be_bytes([b[0], b[1]]))
}

/// Advance past an encoded name. Compression pointers end a name and are not followed.
fn skip_name(buf: &[u8], mut pos: usize) -> Result<usize, DnsError> {
    loop {
        let len = *buf.get(pos).ok_or(DnsError::Truncated)?;
        match len {
            0 => return Ok(pos + 1),
            l if l & 0xC0 == 0xC0 => {
                buf.get(pos + 1).ok_or(DnsError::Truncated)?;
                return Ok(pos + 2);
            }
            l if l & 0xC0 != 0 => return Err(DnsError::Malformed("reserved label type")),
            l => pos += 1 + l as usize,
        }
    }
}

/// Extract the addresses of `qtype` (A or AAAA) from a response, plus their smallest TTL in seconds.
pub fn parse_response(buf: &[u8], qtype: u16) -> Result<(Vec<IpAddr>, u32), DnsError> {
    if buf.len() < 12 {
        return Err(DnsError::Truncated);
    }
    if buf[2] & 0x80 == 0 {
        return Err(DnsError::Malformed("not a response"));
    }
    let rcode = buf[3] & 0x0F;
    if rcode != 0 {
        return Err(DnsError::ServerFailure(rcode));
    }
    let qd = u16_at(buf, 4)?;
    let an = u16_at(buf, 6)?;

    // Fail fast when the header claims more entries than can fit in the message,
    // so a tiny packet cannot make us loop over a huge count.
    let claimed = usize::from(qd) * MIN_QUESTION + usize::from(an) * MIN_RECORD;
    if claimed > buf.len() - 12 {
        return Err(DnsError::Truncated);
    }

    let mut pos = 12;
    for _ in 0..qd {
        pos = skip_name(buf, pos)? + 4;
        if pos > buf.len() {
            return Err(DnsError::Truncated);
        }
    }

    let mut addrs = Vec::new();
    let mut ttl = u32::MAX;
    for _ in 0..an {
        pos = skip_name(buf, pos)?;
        let rtype = u16_at(buf, pos)?;
        let rttl = u32::from(u16_at(buf, pos + 4)?) << 16 | u32::from(u16_at(buf, pos + 6)?);
        let rdlen = u16_at(buf, pos + 8)? as usize;
        let start = pos + 10;
        let rdata = buf.get(start..start + rdlen).ok_or(DnsError::Truncated)?;
        if addrs.len() >= MAX_ADDRS {
            break;
        }
        match (rtype == qtype, rtype, rdlen) {
            (true, TYPE_A, 4) => {
                addrs.push(IpAddr::V4(Ipv4Addr::new(
                    rdata[0], rdata[1], rdata[2], rdata[3],
                )));
                ttl = ttl.min(rttl);
            }
            (true, TYPE_AAAA, 16) => {
                let mut o = [0u8; 16];
                o.copy_from_slice(rdata);
                addrs.push(IpAddr::V6(Ipv6Addr::from(o)));
                ttl = ttl.min(rttl);
            }
            _ => {}
        }
        pos = start + rdlen;
    }
    let ttl = if addrs.is_empty() { 0 } else { ttl };
    Ok((addrs, ttl))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(rcode: u8, answers: &[(u16, &[u8])]) -> Vec<u8> {
        let mut r = vec![
            0,
            0,
            0x81,
            0x80 | rcode,
            0,
            1,
            0,
            answers.len() as u8,
            0,
            0,
            0,
            0,
        ];
        r.extend_from_slice(&[
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
        ]);
        r.extend_from_slice(&[0, 1, 0, 1]);
        for (ty, rdata) in answers {
            r.extend_from_slice(&[0xC0, 0x0C]); // pointer to the question name
            r.extend_from_slice(&ty.to_be_bytes());
            r.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
            r.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            r.extend_from_slice(rdata);
        }
        r
    }

    #[test]
    fn builds_expected_query() {
        let q = build_query("example.com", TYPE_A).unwrap();
        assert_eq!(&q[..12], &[0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&q[12..25], b"\x07example\x03com\x00");
        assert_eq!(&q[25..], &[0, 1, 0, 1]);
    }

    #[test]
    fn rejects_bad_names() {
        assert!(build_query("", TYPE_A).is_err());
        assert!(build_query("a..b", TYPE_A).is_err());
        assert!(build_query(&"a".repeat(64), TYPE_A).is_err());
        assert!(build_query("bücher.example", TYPE_A).is_err());
    }

    #[test]
    fn parses_a_and_aaaa() {
        let a = response(0, &[(TYPE_A, &[93, 184, 216, 34])]);
        assert_eq!(
            parse_response(&a, TYPE_A).unwrap(),
            (vec![IpAddr::from([93, 184, 216, 34])], 60)
        );
        let aaaa = response(
            0,
            &[(
                TYPE_AAAA,
                &[0x26, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            )],
        );
        assert_eq!(parse_response(&aaaa, TYPE_AAAA).unwrap().0.len(), 1);
    }

    #[test]
    fn ignores_cname_and_wrong_type() {
        let r = response(0, &[(5, &[0xC0, 0x0C]), (TYPE_A, &[1, 2, 3, 4])]);
        assert_eq!(
            parse_response(&r, TYPE_A).unwrap(),
            (vec![IpAddr::from([1, 2, 3, 4])], 60)
        );
        assert_eq!(parse_response(&r, TYPE_AAAA).unwrap(), (vec![], 0));
    }

    #[test]
    fn reports_server_failure() {
        assert_eq!(
            parse_response(&response(3, &[]), TYPE_A),
            Err(DnsError::ServerFailure(3))
        );
    }

    #[test]
    fn never_panics_on_truncation_or_garbage() {
        let full = response(0, &[(TYPE_A, &[1, 2, 3, 4]), (TYPE_A, &[5, 6, 7, 8])]);
        for n in 0..full.len() {
            let _ = parse_response(&full[..n], TYPE_A);
        }
        for seed in 0u32..2000 {
            let mut x = seed.wrapping_mul(2654435761).wrapping_add(1);
            let junk: Vec<u8> = (0..(seed % 64) as usize)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 17;
                    x ^= x << 5;
                    x as u8
                })
                .collect();
            let _ = parse_response(&junk, TYPE_A);
        }
    }
}

#[cfg(test)]
mod proptests;
