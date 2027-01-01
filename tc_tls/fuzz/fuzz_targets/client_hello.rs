#![no_main]

// 解得開的 ClientHello，再編碼、再解碼之後要相同

use libfuzzer_sys::fuzz_target;
use tc_tls::{ClientHello, TlsRead, TlsWrite};

fuzz_target!(|input: &[u8]| {
    let Ok(hello) = ClientHello::decode(&mut &*input) else {
        return;
    };
    let mut encoded = Vec::new();
    // 收得下的內容不一定編得回去，例如超過長度的填補；編得回去就要一致
    if hello.encode(&mut encoded).is_err() {
        return;
    }
    let mut rest = &encoded[..];
    assert_eq!(ClientHello::decode(&mut rest).unwrap(), hello);
    assert!(rest.is_empty());
});
