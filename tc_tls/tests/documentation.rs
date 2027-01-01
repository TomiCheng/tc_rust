// 每個公開函式都要在 doc 標明常數時間或變動時間，恰好擇一；秘密的比較只能用常數時間的函式。
// 掃描整個 src，新增的檔案不必另外登記。

use std::fs;
use std::path::{Path, PathBuf};

fn sources(directory: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, found);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(path);
        }
    }
}

fn source_files() -> Vec<(String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found = Vec::new();
    sources(&root, &mut found);
    found
        .into_iter()
        .map(|path| {
            let name = path.strip_prefix(&root).unwrap().display().to_string();
            (name.replace('\\', "/"), fs::read_to_string(&path).unwrap())
        })
        .collect()
}

// 測試模組以外的部分
fn production(source: &str) -> &str {
    source.split("#[cfg(test)]").next().unwrap()
}

fn missing_timing_docs(source: &str) -> (usize, Vec<String>) {
    let mut docs = String::new();
    let mut count = 0;
    let mut missing = Vec::new();
    for line in production(source).lines().map(str::trim) {
        if let Some(comment) = line.strip_prefix("///") {
            docs.push_str(comment.trim());
            continue;
        }
        if line.is_empty() || line.starts_with("#[") || line.starts_with("//") {
            continue;
        }
        if line.starts_with("pub fn ") || line.starts_with("pub const fn ") {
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
fn every_public_function_states_constant_or_variable_time() {
    let mut total = 0;
    for (name, source) in source_files() {
        let (count, missing) = missing_timing_docs(&source);
        assert!(missing.is_empty(), "missing in {name}: {missing:#?}");
        total += count;
    }
    // 掃描若失效，數量會掉到接近零
    assert!(total >= 70, "only {total} functions scanned");
}

#[test]
fn finished_messages_and_binders_are_only_compared_in_constant_time() {
    let mut calls = 0;
    for (name, source) in source_files() {
        for line in production(&source).lines().map(str::trim) {
            if line.starts_with("//") {
                continue;
            }
            if line.contains("fixed_time_eq") {
                calls += 1;
            }
            let compares = line.contains("==") || line.contains("!=");
            for secret in [
                "verify_data",
                "expected",
                "secret",
                "key_block",
                "binder",
                "cookie",
                "tag",
                "padding",
                "computed",
                "password",
            ] {
                assert!(
                    !(compares && line.contains(secret)),
                    "{name} compares {secret} in variable time: {line}"
                );
            }
        }
    }
    // 只有 Finished、PSK 的 binder、DTLS 的 cookie 與先加密再算的 MAC
    assert_eq!(calls, 4);
}
