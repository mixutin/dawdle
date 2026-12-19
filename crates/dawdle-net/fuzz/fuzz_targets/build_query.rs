#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&t, rest)) = data.split_first() else {
        return;
    };
    let Ok(name) = std::str::from_utf8(rest) else {
        return;
    };
    if let Ok(q) = dawdle_net::fuzzing::build_query(name, u16::from(t)) {
        // 12-byte header + name (<= 255) + qtype + qclass.
        assert!(q.len() >= 12 + 3 + 4 && q.len() <= 12 + 255 + 4);
    }
});
