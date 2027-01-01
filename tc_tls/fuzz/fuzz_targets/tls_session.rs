#![no_main]

// 兩端真的握手並往來，輸入決定怎麼改動：一份改加密之前的訊息與記錄，一份改線上的位元組

use libfuzzer_sys::fuzz_target;
use tc_tls::fuzzing::set_tamper;
use tc_tls_fuzz::{CASES, IDENTITIES, Operations, reset_random, run};

fuzz_target!(|input: &[u8]| {
    let [index, split, rest @ ..] = input else {
        return;
    };
    let _ = &*IDENTITIES;
    set_tamper(None);
    let case = CASES[usize::from(*index) % CASES.len()]();
    reset_random(9);
    let (wire, content) = rest.split_at(rest.len().min((*split).into()));
    let content = content.to_vec();
    let mut used = 0;
    set_tamper(Some(Box::new(move |_, code, bytes| {
        let mut operations = Operations::new(&content[used..]);
        operations.apply(code, bytes);
        used = content.len() - operations.remaining();
    })));
    run(&case, wire);
    set_tamper(None);
});
