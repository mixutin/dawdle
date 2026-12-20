#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // First byte picks the qtype (A, AAAA, or arbitrary); the rest is the message.
    let Some((&sel, msg)) = data.split_first() else {
        return;
    };
    let qtype = match sel % 3 {
        0 => 1,
        1 => 28,
        _ => u16::from(sel),
    };
    if let Ok((addrs, _ttl)) = dawdle_net::fuzzing::parse_response(msg, qtype) {
        assert!(addrs.len() <= 64);
    }
});
