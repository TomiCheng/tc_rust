use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

const ABC_SHA256_HEX: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const ABC_SHA256_BASE64: &str = "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=";

fn tcli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tcli"))
        .args(args)
        .output()
        .expect("tcli runs")
}

fn tcli_with_stdin(args: &[&str], stdin: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tcli"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("tcli runs");
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    child.wait_with_output().unwrap()
}

fn temp_file(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("tcli-{name}"))
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

#[test]
fn hashing_text_from_the_command_line_prints_lowercase_hex_and_a_newline() {
    let output = tcli(&["algo", "digest", "-n", "SHA256", "-i", "abc"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(stdout(&output), format!("{ABC_SHA256_HEX}\n"));
}

#[test]
fn the_hash_command_and_the_default_command_give_the_same_output() {
    let default = tcli(&["algo", "digest", "-n", "SHA256", "-i", "abc"]);
    let explicit = tcli(&["algo", "digest", "hash", "-n", "SHA256", "-i", "abc"]);
    assert_eq!(explicit.status.code(), Some(0));
    assert_eq!(explicit.stdout, default.stdout);
}

#[test]
fn a_name_and_its_alias_select_the_same_digest() {
    let name = tcli(&["algo", "digest", "-n", "SHA-256", "-i", "abc"]);
    let alias = tcli(&["algo", "digest", "-n", "sha256", "-i", "abc"]);
    assert_eq!(name.stdout, alias.stdout);
}

#[test]
fn a_name_and_its_oid_select_the_same_digest() {
    let name = tcli(&["algo", "digest", "-n", "SHA-256", "-i", "abc"]);
    let oid = tcli(&[
        "algo",
        "digest",
        "-n",
        "2.16.840.1.101.3.4.2.1",
        "-i",
        "abc",
    ]);
    assert_eq!(oid.status.code(), Some(0));
    assert_eq!(oid.stdout, name.stdout);
}

#[test]
fn an_oid_with_no_digest_is_an_error_that_names_it() {
    let output = tcli(&["algo", "digest", "-n", "1.2.3.4", "-i", "abc"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("1.2.3.4"));
}

#[test]
fn options_may_come_in_any_order() {
    let output = tcli(&["algo", "digest", "-i", "abc", "-n", "SHA256"]);
    assert_eq!(stdout(&output), format!("{ABC_SHA256_HEX}\n"));
}

#[test]
fn input_file_and_standard_input_give_the_same_hash_as_the_command_line() {
    let path = temp_file("input-file.txt");
    fs::write(&path, b"abc").unwrap();
    let from_file = tcli(&[
        "algo",
        "digest",
        "-n",
        "SHA256",
        "--input-file",
        path.to_str().unwrap(),
    ]);
    let from_stdin = tcli_with_stdin(&["algo", "digest", "-n", "SHA256"], b"abc");
    assert_eq!(stdout(&from_file), format!("{ABC_SHA256_HEX}\n"));
    assert_eq!(stdout(&from_stdin), format!("{ABC_SHA256_HEX}\n"));
}

#[test]
fn hex_and_base64_input_are_decoded_before_hashing() {
    let hex = tcli(&[
        "algo",
        "digest",
        "-n",
        "SHA256",
        "-i",
        "616263",
        "--input-format",
        "hex",
    ]);
    let base64 = tcli(&[
        "algo",
        "digest",
        "-n",
        "SHA256",
        "-i",
        "YWJj",
        "--input-format",
        "base64",
    ]);
    assert_eq!(stdout(&hex), format!("{ABC_SHA256_HEX}\n"));
    assert_eq!(stdout(&base64), format!("{ABC_SHA256_HEX}\n"));
}

#[test]
fn base64_output_uses_the_standard_alphabet_with_padding() {
    let output = tcli(&[
        "algo",
        "digest",
        "-n",
        "SHA256",
        "-i",
        "abc",
        "--output-format",
        "base64",
    ]);
    assert_eq!(stdout(&output), format!("{ABC_SHA256_BASE64}\n"));
}

#[test]
fn raw_output_written_to_a_file_is_the_bare_hash() {
    let path = temp_file("raw-output.bin");
    let output = tcli(&[
        "algo",
        "digest",
        "-n",
        "SHA256",
        "-i",
        "abc",
        "--output-format",
        "raw",
        "--output-file",
        path.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty());
    let written = fs::read(&path).unwrap();
    assert_eq!(written.len(), 32);
    assert_eq!(written[..4], [0xba, 0x78, 0x16, 0xbf]);
}

#[test]
fn a_matching_hash_exits_with_zero_and_prints_nothing() {
    let output = tcli(&[
        "algo",
        "digest",
        "verify",
        "-n",
        "SHA256",
        "-i",
        "abc",
        "--hash",
        ABC_SHA256_HEX,
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());
}

#[test]
fn a_matching_base64_hash_verifies_when_its_format_is_given() {
    let output = tcli(&[
        "algo",
        "digest",
        "verify",
        "-n",
        "SHA256",
        "-i",
        "abc",
        "--hash",
        ABC_SHA256_BASE64,
        "--hash-format",
        "base64",
    ]);
    assert_eq!(output.status.code(), Some(0));
}

#[test]
fn a_hash_read_from_a_raw_file_verifies() {
    let path = temp_file("raw-hash.bin");
    tcli(&[
        "algo",
        "digest",
        "-n",
        "SHA256",
        "-i",
        "abc",
        "--output-format",
        "raw",
        "--output-file",
        path.to_str().unwrap(),
    ]);
    let output = tcli(&[
        "algo",
        "digest",
        "verify",
        "-n",
        "SHA256",
        "-i",
        "abc",
        "--hash-file",
        path.to_str().unwrap(),
        "--hash-format",
        "raw",
    ]);
    assert_eq!(output.status.code(), Some(0));
}

#[test]
fn a_mismatching_hash_exits_with_one_and_says_so_on_stderr() {
    let output = tcli(&[
        "algo",
        "digest",
        "verify",
        "-n",
        "SHA256",
        "-i",
        "abd",
        "--hash",
        ABC_SHA256_HEX,
    ]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(stderr(&output).contains("verification failed"));
}

#[test]
fn a_hash_in_the_wrong_format_is_an_error_not_a_mismatch() {
    let output = tcli(&[
        "algo",
        "digest",
        "verify",
        "-n",
        "SHA256",
        "-i",
        "abc",
        "--hash",
        ABC_SHA256_BASE64,
    ]);
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn a_raw_hash_on_the_command_line_is_an_error() {
    let output = tcli(&[
        "algo",
        "digest",
        "verify",
        "-n",
        "SHA256",
        "-i",
        "abc",
        "--hash",
        "00",
        "--hash-format",
        "raw",
    ]);
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn verify_needs_exactly_one_of_hash_and_hash_file() {
    let neither = tcli(&["algo", "digest", "verify", "-n", "SHA256", "-i", "abc"]);
    let both = tcli(&[
        "algo",
        "digest",
        "verify",
        "-n",
        "SHA256",
        "-i",
        "abc",
        "--hash",
        "00",
        "--hash-file",
        "h.bin",
    ]);
    assert_eq!(neither.status.code(), Some(2));
    assert_eq!(both.status.code(), Some(2));
}

#[test]
fn an_unknown_digest_name_is_an_error_that_names_it() {
    let output = tcli(&["algo", "digest", "-n", "NO-SUCH-DIGEST", "-i", "abc"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("NO-SUCH-DIGEST"));
}

#[test]
fn a_missing_input_file_is_an_error_that_names_it() {
    let output = tcli(&[
        "algo",
        "digest",
        "-n",
        "SHA256",
        "--input-file",
        "no-such-file.txt",
    ]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("no-such-file.txt"));
}

#[test]
fn hashing_without_a_name_is_a_usage_error() {
    let output = tcli(&["algo", "digest", "-i", "abc"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("--name"));
}

#[test]
fn input_and_input_file_cannot_be_given_together() {
    let output = tcli(&[
        "algo",
        "digest",
        "-n",
        "SHA256",
        "-i",
        "abc",
        "--input-file",
        "a.txt",
    ]);
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn list_prints_one_name_per_line_without_aliases() {
    let output = tcli(&["algo", "digest", "list"]);
    assert_eq!(output.status.code(), Some(0));
    let names = stdout(&output);
    assert!(names.lines().any(|line| line == "SHA-256"));
    assert!(!names.lines().any(|line| line == "SHA256"));
}

#[test]
fn list_with_aliases_prints_a_name_and_one_alias_per_line() {
    let output = tcli(&["algo", "digest", "list", "--aliases"]);
    let lines = stdout(&output);
    assert!(lines.lines().any(|line| line == "SHA-256 SHA256"));
    assert!(lines.lines().all(|line| line.split(' ').count() == 2));
}

#[test]
fn list_with_oids_prints_a_name_and_one_oid_per_line() {
    let output = tcli(&["algo", "digest", "list", "--oids"]);
    let lines = stdout(&output);
    assert!(
        lines
            .lines()
            .any(|line| line == "SHA-256 2.16.840.1.101.3.4.2.1")
    );
    assert!(
        lines
            .lines()
            .any(|line| line == "SHA-256 1.2.840.113549.2.9")
    );
    assert!(lines.lines().all(|line| line.split(' ').count() == 2));
}

#[test]
fn aliases_and_oids_cannot_be_listed_together() {
    let output = tcli(&["algo", "digest", "list", "--aliases", "--oids"]);
    assert_eq!(output.status.code(), Some(2));
}

// RFC 4231 test case 2
const JEFE_HEX: &str = "4a656665";
const JEFE_MESSAGE: &str = "what do ya want for nothing?";
const JEFE_HMAC_SHA256: &str = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";

#[test]
fn mac_computes_the_tag_with_a_hex_key() {
    let output = tcli(&[
        "algo",
        "mac",
        "-n",
        "HMAC-SHA256",
        "--key",
        JEFE_HEX,
        "-i",
        JEFE_MESSAGE,
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        stdout(&output),
        format!(
            "{JEFE_HMAC_SHA256}
"
        )
    );
}

#[test]
fn mac_reads_a_raw_key_from_a_file() {
    let path = temp_file("jefe.bin");
    fs::write(&path, b"Jefe").unwrap();
    let output = tcli(&[
        "algo",
        "mac",
        "compute",
        "-n",
        "HMAC-SHA256",
        "--key-file",
        path.to_str().unwrap(),
        "--key-format",
        "raw",
        "-i",
        JEFE_MESSAGE,
    ]);
    assert_eq!(
        stdout(&output),
        format!(
            "{JEFE_HMAC_SHA256}
"
        )
    );
}

#[test]
fn mac_verify_exits_with_zero_on_the_right_tag_and_one_on_a_wrong_one() {
    let mut wrong = JEFE_HMAC_SHA256.to_string();
    wrong.replace_range(62.., "00");
    let verify = |tag: &str| {
        tcli(&[
            "algo",
            "mac",
            "verify",
            "-n",
            "HMAC-SHA256",
            "--key",
            JEFE_HEX,
            "-i",
            JEFE_MESSAGE,
            "--tag",
            tag,
        ])
    };
    assert_eq!(verify(JEFE_HMAC_SHA256).status.code(), Some(0));
    assert_eq!(verify(&wrong).status.code(), Some(1));
}

#[test]
fn mac_without_a_key_is_a_usage_error() {
    let output = tcli(&["algo", "mac", "-n", "HMAC-SHA256", "-i", "abc"]);
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn a_raw_key_on_the_command_line_is_an_error() {
    let output = tcli(&[
        "algo",
        "mac",
        "-n",
        "HMAC-SHA256",
        "--key",
        "Jefe",
        "--key-format",
        "raw",
        "-i",
        "abc",
    ]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("--key-file"));
}

#[test]
fn a_key_the_mac_refuses_is_an_error() {
    let output = tcli(&["algo", "mac", "-n", "AESCMAC", "--key", "00", "-i", "abc"]);
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn mac_and_kdf_list_their_names() {
    let mac = tcli(&["algo", "mac", "list"]);
    let kdf = tcli(&["algo", "kdf", "list"]);
    assert!(stdout(&mac).lines().any(|line| line == "HMAC-SHA256"));
    assert!(!stdout(&kdf).is_empty());
}

#[test]
fn drbg_lists_its_names() {
    let output = tcli(&["algo", "drbg", "list"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).lines().any(|line| line == "HMAC/SHA-256"));
}

const EMPTY_SHAKE128_32: &str = "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26";

#[test]
fn xof_without_a_length_outputs_its_digest_size() {
    let output = tcli(&["algo", "xof", "-n", "SHAKE128", "-i", ""]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        stdout(&output),
        format!(
            "{EMPTY_SHAKE128_32}
"
        )
    );
}

#[test]
fn xof_with_a_length_outputs_that_many_bytes_of_the_same_stream() {
    let output = tcli(&[
        "algo", "xof", "hash", "-n", "SHAKE128", "-i", "", "--length", "16",
    ]);
    assert_eq!(
        stdout(&output),
        format!(
            "{}
",
            &EMPTY_SHAKE128_32[..32]
        )
    );
}

#[test]
fn xof_verify_takes_the_length_of_the_expected_hash() {
    let short = tcli(&[
        "algo",
        "xof",
        "verify",
        "-n",
        "SHAKE128",
        "-i",
        "",
        "--hash",
        &EMPTY_SHAKE128_32[..8],
    ]);
    let wrong = tcli(&[
        "algo", "xof", "verify", "-n", "SHAKE128", "-i", "", "--hash", "7f9c2ba5",
    ]);
    assert_eq!(short.status.code(), Some(0));
    assert_eq!(wrong.status.code(), Some(1));
}

#[test]
fn xof_verify_takes_no_length() {
    let output = tcli(&[
        "algo", "xof", "verify", "-n", "SHAKE128", "-i", "", "--hash", "7f9c", "--length", "2",
    ]);
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn an_xof_is_found_by_its_oid() {
    let output = tcli(&["algo", "xof", "-n", "2.16.840.1.101.3.4.2.11", "-i", ""]);
    assert_eq!(
        stdout(&output),
        format!(
            "{EMPTY_SHAKE128_32}
"
        )
    );
}

#[test]
fn xof_lists_its_names() {
    let output = tcli(&["algo", "xof", "list"]);
    assert!(stdout(&output).lines().any(|line| line == "SHAKE256"));
}

#[test]
fn drbg_prints_the_asked_number_of_bytes_in_hex() {
    let output = tcli(&["algo", "drbg", "-n", "HMAC/SHA-256", "--length", "32"]);
    assert_eq!(output.status.code(), Some(0));
    let hex = stdout(&output);
    assert_eq!(hex.len(), 65);
    assert!(hex.trim_end().bytes().all(|b| b.is_ascii_hexdigit()));
}

#[test]
fn the_generate_command_and_the_default_command_both_generate() {
    let output = tcli(&[
        "algo",
        "drbg",
        "generate",
        "-n",
        "CTR/AES-256",
        "--length",
        "16",
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(stdout(&output).len(), 33);
}

#[test]
fn two_drbg_runs_give_different_bytes() {
    let first = tcli(&["algo", "drbg", "-n", "HASH/SHA-512", "--length", "32"]);
    let second = tcli(&["algo", "drbg", "-n", "HASH/SHA-512", "--length", "32"]);
    assert_ne!(first.stdout, second.stdout);
}

#[test]
fn raw_drbg_output_written_to_a_file_has_the_asked_length() {
    let path = temp_file("drbg.bin");
    let output = tcli(&[
        "algo",
        "drbg",
        "-n",
        "HMAC/SHA-512",
        "--length",
        "100",
        "--output-format",
        "raw",
        "--output-file",
        path.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(fs::read(&path).unwrap().len(), 100);
}

#[test]
fn drbg_without_a_length_is_a_usage_error() {
    let output = tcli(&["algo", "drbg", "-n", "HMAC/SHA-256"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("--length"));
}

#[test]
fn an_unknown_drbg_name_is_an_error_that_names_it() {
    let output = tcli(&["algo", "drbg", "-n", "NO-SUCH-DRBG", "--length", "4"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("NO-SUCH-DRBG"));
}

#[test]
fn lower_case_v_prints_the_version() {
    let output = tcli(&["-v"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        stdout(&output),
        format!("tcli {}\n", env!("CARGO_PKG_VERSION"))
    );
}
