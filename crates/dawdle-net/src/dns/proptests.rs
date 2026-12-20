//! Property tests: the codec parses untrusted input and must never panic,
//! loop, or return unbounded output.

use super::*;
use proptest::prelude::*;

fn label() -> impl Strategy<Value = String> {
    "[a-z0-9_]([a-z0-9_-]{0,20}[a-z0-9_])?"
}

fn name() -> impl Strategy<Value = String> {
    prop::collection::vec(label(), 1..6).prop_map(|l| l.join("."))
}

/// Reference decoder for a query: returns (name, qtype, qclass), checking the layout.
fn decode_query(q: &[u8]) -> (String, u16, u16) {
    assert_eq!(&q[..12], &[0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    let mut pos = 12;
    let mut labels = Vec::new();
    loop {
        let n = q[pos] as usize;
        pos += 1;
        if n == 0 {
            break;
        }
        assert!(n <= 63);
        labels.push(String::from_utf8(q[pos..pos + n].to_vec()).unwrap());
        pos += n;
    }
    assert_eq!(q.len(), pos + 4, "no trailing bytes");
    let t = u16::from_be_bytes([q[pos], q[pos + 1]]);
    let c = u16::from_be_bytes([q[pos + 2], q[pos + 3]]);
    (labels.join("."), t, c)
}

#[derive(Debug, Clone)]
enum Rec {
    A([u8; 4]),
    Aaaa([u8; 16]),
    Cname,
    /// Arbitrary type and rdata (may mismatch lengths for A/AAAA).
    Other(u16, Vec<u8>),
}

fn rec() -> impl Strategy<Value = Rec> {
    prop_oneof![
        any::<[u8; 4]>().prop_map(Rec::A),
        any::<[u8; 16]>().prop_map(Rec::Aaaa),
        Just(Rec::Cname),
        (any::<u16>(), prop::collection::vec(any::<u8>(), 0..40))
            .prop_map(|(t, d)| Rec::Other(t, d)),
    ]
}

#[derive(Debug, Clone, Copy)]
enum Owner {
    Root,
    PointerToQuestion,
    PointerToSelf,
    PointerForward,
    ReservedLabel,
    Inline,
}

fn owner() -> impl Strategy<Value = Owner> {
    prop_oneof![
        4 => Just(Owner::PointerToQuestion),
        1 => Just(Owner::Root),
        1 => Just(Owner::Inline),
        1 => Just(Owner::PointerToSelf),
        1 => Just(Owner::PointerForward),
        1 => Just(Owner::ReservedLabel),
    ]
}

fn build(
    qname: &str,
    recs: &[(Owner, Rec)],
    rdlen_lie: Option<(usize, i32)>,
    counts: (u16, u16),
) -> Vec<u8> {
    let mut r = vec![0, 0, 0x81, 0x80];
    r.extend_from_slice(&counts.0.to_be_bytes());
    r.extend_from_slice(&counts.1.to_be_bytes());
    r.extend_from_slice(&[0; 4]);
    for l in qname.split('.') {
        r.push(l.len() as u8);
        r.extend_from_slice(l.as_bytes());
    }
    r.extend_from_slice(&[0, 0, 1, 0, 1]);
    for (i, (o, rec)) in recs.iter().enumerate() {
        let here = r.len() as u16;
        match o {
            Owner::Root => r.push(0),
            Owner::PointerToQuestion => r.extend_from_slice(&[0xC0, 12]),
            Owner::PointerToSelf => r.extend_from_slice(&(0xC000 | here).to_be_bytes()),
            Owner::PointerForward => r.extend_from_slice(&(0xC000 | (here + 200)).to_be_bytes()),
            Owner::ReservedLabel => r.extend_from_slice(&[0x80, 1, 0]),
            Owner::Inline => r.extend_from_slice(&[1, b'x', 0]),
        }
        let (ty, data): (u16, Vec<u8>) = match rec {
            Rec::A(a) => (TYPE_A, a.to_vec()),
            Rec::Aaaa(a) => (TYPE_AAAA, a.to_vec()),
            Rec::Cname => (5, vec![0xC0, 12]),
            Rec::Other(t, d) => (*t, d.clone()),
        };
        let mut len = data.len() as i64;
        if let Some((idx, delta)) = rdlen_lie {
            if idx % recs.len().max(1) == i {
                len = (len + i64::from(delta)).clamp(0, 65535);
            }
        }
        r.extend_from_slice(&ty.to_be_bytes());
        r.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
        r.extend_from_slice(&(len as u16).to_be_bytes());
        r.extend_from_slice(&data);
    }
    r
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn arbitrary_bytes_never_panic(buf in prop::collection::vec(any::<u8>(), 0..600), qt in any::<u16>()) {
        let r = parse_response(&buf, qt);
        if let Ok((a, _)) = r { prop_assert!(a.len() <= MAX_ADDRS); }
    }

    /// Arbitrary bytes behind a plausible header, so deeper code paths are reached.
    #[test]
    fn bytes_behind_valid_header_never_panic(
        body in prop::collection::vec(any::<u8>(), 0..600),
        qd in 0u16..4, an in 0u16..20, qt in prop::sample::select(vec![TYPE_A, TYPE_AAAA]),
    ) {
        let mut buf = vec![0, 0, 0x81, 0x80];
        buf.extend_from_slice(&qd.to_be_bytes());
        buf.extend_from_slice(&an.to_be_bytes());
        buf.extend_from_slice(&[0; 4]);
        buf.extend_from_slice(&body);
        let _ = parse_response(&buf, qt);
    }

    #[test]
    fn valid_records_round_trip(
        qn in name(),
        recs in prop::collection::vec(rec(), 0..30),
        v6 in any::<bool>(),
    ) {
        let qt = if v6 { TYPE_AAAA } else { TYPE_A };
        let tagged: Vec<_> = recs.iter().cloned().map(|r| (Owner::PointerToQuestion, r)).collect();
        let msg = build(&qn, &tagged, None, (1, tagged.len() as u16));
        let expected: Vec<IpAddr> = recs.iter().filter_map(|r| match (r, v6) {
            (Rec::A(a), false) => Some(IpAddr::from(*a)),
            (Rec::Aaaa(a), true) => Some(IpAddr::from(*a)),
            _ => None,
        }).collect();
        let got = parse_response(&msg, qt).map(|(a, _)| a);
        prop_assert_eq!(got, Ok(expected));
    }

    #[test]
    fn hostile_structures_never_panic(
        qn in name(),
        recs in prop::collection::vec((owner(), rec()), 0..30),
        lie in prop::option::of((any::<usize>(), -70i32..70)),
        qd in prop_oneof![Just(1u16), any::<u16>()],
        an_delta in -3i32..3,
        huge_an in prop::option::of(any::<u16>()),
        cut in prop::option::of(any::<prop::sample::Index>()),
        qt in any::<u16>(),
    ) {
        let an = huge_an.unwrap_or((recs.len() as i32 + an_delta).clamp(0, 65535) as u16);
        let mut msg = build(&qn, &recs, lie, (qd, an));
        if let Some(c) = cut { msg.truncate(c.index(msg.len() + 1)); }
        if let Ok((a, _)) = parse_response(&msg, qt) { prop_assert!(a.len() <= MAX_ADDRS); }
    }

    #[test]
    fn query_round_trips_through_reference_decoder(n in name(), t in any::<u16>(), dot in any::<bool>()) {
        let input = if dot { format!("{n}.") } else { n.clone() };
        if n.len() <= 253 {
            let q = build_query(&input, t).unwrap();
            prop_assert_eq!(decode_query(&q), (n, t, 1));
        }
    }

    #[test]
    fn arbitrary_names_never_panic_and_ok_output_is_decodable(s in "\\PC{0,300}", t in any::<u16>()) {
        if let Ok(q) = build_query(&s, t) {
            let (n, qt, _) = decode_query(&q);
            prop_assert_eq!(qt, t);
            prop_assert_eq!(n.as_str(), s.strip_suffix('.').unwrap_or(&s));
        }
    }

    #[test]
    fn invalid_names_are_rejected(
        good in name(),
        bad in prop_oneof![
            Just(String::new()), Just(".".to_string()), Just("a..b".to_string()),
            Just(".a".to_string()), Just("a b".to_string()), Just("a\0b".to_string()),
            Just("b\u{fc}cher.example".to_string()), Just("a.b..".to_string()),
            Just("a\nb".to_string()),
            (64usize..200).prop_map(|n| "a".repeat(n)),
            (254usize..400).prop_map(|n| vec!["abcdefghi"; n / 10 + 1].join(".")),
        ],
    ) {
        prop_assert!(build_query(&bad, TYPE_A).is_err());
        let joined = format!("{}.{}", good, bad);
        prop_assert!(build_query(&joined, TYPE_A).is_err() || bad.is_empty());
    }
}

#[test]
fn huge_counts_in_tiny_message_fail_fast() {
    // Header claims 65535 questions and 65535 answers in a 40-byte message.
    let mut m = vec![0, 0, 0x81, 0x80, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0];
    m.extend_from_slice(&[0; 28]);
    assert_eq!(parse_response(&m, TYPE_A), Err(DnsError::Truncated));
}

#[test]
fn pointer_loop_in_answer_owner_is_not_followed() {
    let mut m = vec![0, 0, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0];
    m.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
    assert_eq!(parse_response(&m, TYPE_A).unwrap().0.len(), 1);
}

#[test]
fn reserved_label_types_are_errors() {
    for b in [0x40u8, 0x80] {
        let m = [
            0, 0, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, b, 0, 0, 0, 0, 0, 0,
        ];
        assert!(matches!(
            parse_response(&m, TYPE_A),
            Err(DnsError::Malformed(_))
        ));
    }
}

#[test]
fn rdlength_past_end_is_truncated() {
    let mut m = vec![0, 0, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0];
    m.extend_from_slice(&[0, 0, 1, 0, 1, 0, 0, 0, 60, 0xFF, 0xFF, 1, 2, 3, 4]);
    assert_eq!(parse_response(&m, TYPE_A), Err(DnsError::Truncated));
}

#[test]
fn returned_addresses_are_capped() {
    let recs: Vec<_> = (0..500)
        .map(|i| {
            (
                Owner::PointerToQuestion,
                Rec::A([10, 0, (i >> 8) as u8, i as u8]),
            )
        })
        .collect();
    let m = build("example.com", &recs, None, (1, 500));
    let (a, _) = parse_response(&m, TYPE_A).unwrap();
    assert_eq!(a.len(), MAX_ADDRS);
    assert_eq!(a[0], IpAddr::from([10, 0, 0, 0]));
}

#[test]
fn query_names_with_control_chars_or_spaces_are_rejected() {
    for n in ["a b.com", "a\tb.com", "a\0.com", "a\r\nb.com", "a\x7f.com"] {
        assert!(build_query(n, TYPE_A).is_err(), "{n:?}");
    }
}
