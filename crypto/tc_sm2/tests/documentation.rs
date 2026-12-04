const METHODS: [&str; 24] = [
    "fmt",
    "init",
    "decode_point",
    "encrypt",
    "decrypt",
    "next_k",
    "coordinates",
    "encode_uncompressed",
    "kdf",
    "field_length",
    "g",
    "shared",
    "z",
    "tag",
    "coordinate",
    "reduce",
    "start",
    "begin",
    "finish",
    "x_coordinate",
    "max_signature_size",
    "update",
    "generate_signature",
    "verify_signature",
];

fn checked(line: &str) -> bool {
    if line.starts_with("pub fn ") || line.starts_with("pub(crate) fn ") {
        return true;
    }
    line.strip_prefix("fn ")
        .and_then(|rest| rest.split(['(', '<']).next())
        .is_some_and(|name| METHODS.contains(&name))
}

fn missing_timing_docs(source: &str) -> (usize, Vec<String>) {
    let mut docs = String::new();
    let mut attribute_depth = 0_i32;
    let mut count = 0;
    let mut missing = Vec::new();
    let mut in_tests = false;
    for line in source.lines().map(str::trim) {
        if line == "mod tests {" {
            in_tests = true;
        }
        if let Some(comment) = line.strip_prefix("///") {
            docs.push_str(comment.trim());
            continue;
        }
        if line.starts_with("#[") || attribute_depth > 0 {
            attribute_depth += line.chars().filter(|&c| c == '[').count() as i32;
            attribute_depth -= line.chars().filter(|&c| c == ']').count() as i32;
            continue;
        }
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        if !in_tests && checked(line) {
            count += 1;
            if docs.contains("常數時間") == docs.contains("變動時間") {
                missing.push(line.to_owned());
            }
        }
        docs.clear();
    }
    (count, missing)
}

#[test]
fn every_public_method_and_helper_states_constant_or_variable_time() {
    for (name, source, minimum) in [
        (
            "sm2_curve.rs",
            include_str!("../src/traits/sm2_curve.rs"),
            3,
        ),
        ("engine.rs", include_str!("../src/engine.rs"), 14),
        ("error.rs", include_str!("../src/error.rs"), 1),
        (
            "key_exchange.rs",
            include_str!("../src/key_exchange.rs"),
            11,
        ),
        (
            "key_exchange_params.rs",
            include_str!("../src/params/key_exchange_params.rs"),
            10,
        ),
        ("signer.rs", include_str!("../src/signer.rs"), 15),
        (
            "signer_params.rs",
            include_str!("../src/params/signer_params.rs"),
            4,
        ),
        ("user_id.rs", include_str!("../src/user_id.rs"), 2),
    ] {
        let (count, missing) = missing_timing_docs(source);
        assert!(count >= minimum, "only {count} methods scanned in {name}");
        assert!(
            missing.is_empty(),
            "missing timing docs in {name}: {missing:?}"
        );
    }
}
