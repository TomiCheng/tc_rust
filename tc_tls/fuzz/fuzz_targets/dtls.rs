#![no_main]

// DTLS 的一端收到任意的資料包：第一個位元組選設定，第二個選由誰來收

use libfuzzer_sys::fuzz_target;
use tc_tls_fuzz::{DTLS_CASES, IDENTITIES, accept, connect, verify};

fuzz_target!(|input: &[u8]| {
    let [index, role, datagrams @ ..] = input else {
        return;
    };
    let _ = &*IDENTITIES;
    let case = DTLS_CASES[usize::from(*index) % DTLS_CASES.len()]();
    match role % 3 {
        0 => accept(&case, datagrams),
        1 => connect(&case, datagrams),
        _ => verify(&case, datagrams),
    };
});
