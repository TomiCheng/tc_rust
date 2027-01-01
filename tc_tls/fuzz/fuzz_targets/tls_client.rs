#![no_main]

// 用戶端收到任意的位元組：第一個選設定，其餘是線上的內容

use libfuzzer_sys::fuzz_target;
use tc_tls_fuzz::{CASES, IDENTITIES, connect_tls};

fuzz_target!(|input: &[u8]| {
    let Some((&index, wire)) = input.split_first() else {
        return;
    };
    let _ = &*IDENTITIES;
    let case = CASES[usize::from(index) % CASES.len()]();
    connect_tls(&case, wire);
});
