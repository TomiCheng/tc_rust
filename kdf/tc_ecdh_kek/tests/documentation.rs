//! Every public method and trait method the crate implements states its timing.

const METHODS: [&str; 13] = [
    "fmt",
    "init",
    "agreement_size",
    "calculate_agreement",
    "generate_bytes",
    "key_info",
    "key_size",
    "secret",
    "extra_info",
    "drop",
    "params",
    "ukm",
    "clone",
];

fn checked(line: &str) -> bool {
    if ["pub fn ", "pub const fn ", "pub(crate) fn "]
        .iter()
        .any(|prefix| line.starts_with(prefix))
    {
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
            docs.push(' ');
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
            let docs = docs.to_ascii_lowercase();
            if docs.contains("constant time") == docs.contains("variable time") {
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
            "agreement_with_kdf.rs",
            include_str!("../src/agreement_with_kdf.rs"),
            4,
        ),
        (
            "ukm_params_owned.rs",
            include_str!("../src/params/ukm_params_owned.rs"),
            4,
        ),
        (
            "ukm_params_ref.rs",
            include_str!("../src/params/ukm_params_ref.rs"),
            5,
        ),
        ("ecdh_kek.rs", include_str!("../src/ecdh_kek.rs"), 3),
        ("raw_ukm_kek.rs", include_str!("../src/raw_ukm_kek.rs"), 3),
        (
            "ecdh_kek_params_ref.rs",
            include_str!("../src/params/ecdh_kek_params_ref.rs"),
            6,
        ),
        (
            "ecdh_kek_params_owned.rs",
            include_str!("../src/params/ecdh_kek_params_owned.rs"),
            7,
        ),
        (
            "agreement_with_kdf_error.rs",
            include_str!("../src/agreement_with_kdf_error.rs"),
            1,
        ),
    ] {
        let (count, missing) = missing_timing_docs(source);
        assert!(count >= minimum, "only {count} methods scanned in {name}");
        assert!(
            missing.is_empty(),
            "missing timing docs in {name}: {missing:?}"
        );
    }
}
