use std::env;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    // Only check .git/HEAD dirty status if it exists - doing so when
    // building dependent crates may lead to false positives and rebuilds
    if Path::new(".git/HEAD").exists() {
        println!("cargo:rerun-if-changed=.git/HEAD");
    }

    println!("cargo:rerun-if-env-changed=CFG_RELEASE_CHANNEL");

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").unwrap());

    // Only the Ohm compiler has the compact string table expression.
    println!("cargo:rustc-check-cfg=cfg(ohm_string_table)");
    println!("cargo:rerun-if-env-changed=RUSTC");
    println!("cargo:rerun-if-env-changed=CARGO_ENCODED_RUSTFLAGS");
    let source = out_dir.join("string_table_probe.rs");
    std::fs::write(
        &source,
        "#![feature(rustc_private)]\nextern crate rustc_ast;\nuse rustc_ast::ast::ExprKind;\n\
         pub fn probe(expr: &ExprKind) -> bool { matches!(expr, ExprKind::StringTable { .. }) }\n",
    )
    .unwrap();
    // Bootstrap selects compiler libraries through the target and its rustflags.
    let result = Command::new(env::var_os("RUSTC").unwrap())
        .args(
            env::var("CARGO_ENCODED_RUSTFLAGS")
                .unwrap_or_default()
                .split('\u{1f}')
                .filter(|s| !s.is_empty()),
        )
        .arg("--target")
        .arg(env::var_os("TARGET").unwrap())
        .args(["--crate-type=lib", "--emit=metadata", "--out-dir"])
        .arg(&out_dir)
        .arg(source)
        .output()
        .unwrap();
    if result.status.success() {
        println!("cargo:rustc-cfg=ohm_string_table");
    }

    File::create(out_dir.join("commit-info.txt"))
        .unwrap()
        .write_all(commit_info().as_bytes())
        .unwrap();
}

// Try to get hash and date of the last commit on a best effort basis. If anything goes wrong
// (git not installed or if this is not a git repository) just return an empty string.
fn commit_info() -> String {
    match (channel(), commit_hash(), commit_date()) {
        (channel, Some(hash), Some(date)) => format!("{} ({} {})", channel, hash, date),
        _ => String::new(),
    }
}

fn channel() -> String {
    if let Ok(channel) = env::var("CFG_RELEASE_CHANNEL") {
        channel
    } else {
        "nightly".to_owned()
    }
}

fn commit_hash() -> Option<String> {
    let output = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()?;
    let mut stdout = output.status.success().then_some(output.stdout)?;
    stdout.truncate(10);
    String::from_utf8(stdout).ok()
}

fn commit_date() -> Option<String> {
    let output = Command::new("git")
        .args(["log", "-1", "--date=short", "--pretty=format:%cd"])
        .output()
        .ok()?;
    let stdout = output.status.success().then_some(output.stdout)?;
    String::from_utf8(stdout).ok()
}
