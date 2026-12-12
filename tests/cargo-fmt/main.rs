// Integration tests for cargo-fmt.

use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;

use rustfmt_config_proc_macro::rustfmt_only_ci_test;
use sha2::{Digest, Sha256};

/// Runs the paired cargo-fmt and rustfmt executables from the local target directory.
fn cargo_fmt_command() -> Command {
    let mut bin_dir = env::current_exe().unwrap();
    bin_dir.pop(); // chop off test exe name

    // Handle Cargo's old and new filesystem layouts
    // * v1: `target/<profile>/deps/test-bin-[HASH][EXE]`
    // * v2: `target/<profile>/build/<pkgname>/[HASH]/out/test-bin-[HASH][EXE]`
    if bin_dir.ends_with("deps") {
        bin_dir.pop();
    } else if bin_dir.ends_with("out") {
        bin_dir.pop(); // chop off `out`
        bin_dir.pop(); // chop off `<hash>`
        bin_dir.pop(); // chop off `<pkgname>`
        bin_dir.pop(); // chop off `build`
    }
    let cmd = bin_dir.join(format!("cargo-fmt{}", env::consts::EXE_SUFFIX));

    // Ensure cargo-fmt runs the rustfmt binary from the local target dir.
    let path = env::var_os("PATH").unwrap_or_default();
    let mut paths = env::split_paths(&path).collect::<Vec<_>>();
    paths.insert(0, bin_dir);
    let new_path = env::join_paths(paths).unwrap();

    let mut command = Command::new(cmd);
    command.env("PATH", new_path);
    command
}

#[cfg(unix)]
#[test]
fn non_unicode_manifest_path_is_reported() {
    use std::os::unix::ffi::OsStrExt;

    let output = cargo_fmt_command()
        .args(["fmt", "--manifest-path"])
        .arg(std::ffi::OsStr::from_bytes(b"\xff/Cargo.toml"))
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("invalid UTF-8"), "{stderr}");
}

#[test]
fn direct_invocation_accepts_a_package_named_fmt() -> std::io::Result<()> {
    let project = tempfile::tempdir()?;
    fs::write(
        project.path().join("Cargo.toml"),
        "[package]\nname = 'fmt'\nversion = '0.1.0'\nedition = '2021'\n\
         [lib]\npath = 'lib.rs'\n[workspace]\n",
    )?;
    fs::write(project.path().join("lib.rs"), "pub fn format() {}\n")?;
    let output = cargo_fmt_command()
        .current_dir(project.path())
        .args(["--package", "fmt", "--check"])
        .output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

#[test]
fn clustered_rustfmt_version_needs_no_manifest() -> std::io::Result<()> {
    let project = tempfile::tempdir()?;
    let output = cargo_fmt_command()
        .current_dir(project.path())
        .args(["--", "-qV"])
        .output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.starts_with(b"rustfmt "));
    Ok(())
}

#[test]
fn check_preserves_source_with_forwarded_rustfmt_arguments() -> std::io::Result<()> {
    let project = tempfile::tempdir()?;
    fs::write(
        project.path().join("Cargo.toml"),
        "[package]\nname = 'fixture'\nversion = '0.1.0'\nedition = '2021'\n\
         [lib]\npath = 'lib.rs'\n",
    )?;
    let source = project.path().join("lib.rs");
    let original = "pub fn example(){}\n";
    fs::write(&source, original)?;
    for config in ["--check", "--version"] {
        fs::write(project.path().join(config), "max_width = 100\n")?;
    }
    for args in [
        ["--config-path", "--check"],
        ["--config-path", "--version"],
        ["--", "lib.rs"],
    ] {
        let output = cargo_fmt_command()
            .current_dir(project.path())
            .args(["--check", "--"])
            .args(args)
            .output()?;
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("+pub fn example() {}"));
        assert_eq!(fs::read_to_string(&source)?, original, "{args:?}");
    }
    Ok(())
}

/// Run the cargo-fmt executable and return its output.
fn cargo_fmt(args: &[&str]) -> (String, String) {
    let mut command = cargo_fmt_command();
    command.args(args);
    match command.output() {
        Ok(output) => (
            String::from_utf8(output.stdout).expect("utf-8"),
            String::from_utf8(output.stderr).expect("utf-8"),
        ),
        Err(e) => panic!("failed to run `{command:?} {args:?}`: {e}"),
    }
}

macro_rules! assert_that {
    ($args:expr, $check:ident $check_args:tt) => {
        let (stdout, stderr) = cargo_fmt($args);
        if !stdout.$check$check_args {
            panic!(
                "Output not expected for cargo-fmt {:?}\n\
                 expected: {}{}\n\
                 actual stdout:\n{}\n\
                 actual stderr:\n{}",
                $args,
                stringify!($check),
                stringify!($check_args),
                stdout,
                stderr
            );
        }
    };
}

#[rustfmt_only_ci_test]
#[test]
fn version() {
    assert_that!(&["--version"], starts_with("rustfmt "));
    assert_that!(&["--version"], starts_with("rustfmt "));
    assert_that!(&["--", "-V"], starts_with("rustfmt "));
    assert_that!(&["--", "--version"], starts_with("rustfmt "));
}

#[rustfmt_only_ci_test]
#[test]
fn print_config() {
    assert_that!(
        &["--", "--print-config", "current", "."],
        contains("max_width = ")
    );
}

#[rustfmt_only_ci_test]
#[test]
fn rustfmt_help() {
    assert_that!(&["--", "--help"], contains("Format Rust code"));
    assert_that!(&["--", "-h"], contains("Format Rust code"));
    assert_that!(&["--", "--help=config"], contains("Configuration Options:"));
}

#[rustfmt_only_ci_test]
#[test]
fn cargo_fmt_out_of_line_test_modules() {
    // See also https://github.com/rust-lang/rustfmt/issues/5119
    let expected_modified_files = [
        "tests/mod-resolver/test-submodule-issue-5119/src/lib.rs",
        "tests/mod-resolver/test-submodule-issue-5119/tests/test1.rs",
        "tests/mod-resolver/test-submodule-issue-5119/tests/test1/sub1.rs",
        "tests/mod-resolver/test-submodule-issue-5119/tests/test1/sub2.rs",
        "tests/mod-resolver/test-submodule-issue-5119/tests/test1/sub3/sub4.rs",
    ];
    let args = [
        "-v",
        "--check",
        "--manifest-path",
        "tests/mod-resolver/test-submodule-issue-5119/Cargo.toml",
    ];
    let (stdout, _) = cargo_fmt(&args);
    for file in expected_modified_files {
        let path = Path::new(file).canonicalize().unwrap();
        assert!(stdout.contains(&format!("Diff in {}", path.display())));
    }
}

#[rustfmt_only_ci_test]
#[test]
fn cargo_fmt_emits_error_on_line_overflow_true() {
    // See also https://github.com/rust-lang/rustfmt/issues/3164
    let args = [
        "--check",
        "--manifest-path",
        "tests/cargo-fmt/source/issue_3164/Cargo.toml",
        "--",
        "--config",
        "error_on_line_overflow=true",
    ];

    let (_stdout, stderr) = cargo_fmt(&args);
    assert!(stderr.contains(
        "line formatted, but exceeded maximum width (maximum: 100 (see `max_width` option)"
    ))
}

#[test]
fn cargo_fmt_never_inherits_internal_module_handoffs() -> std::io::Result<()> {
    let directory = tempfile::tempdir()?;
    let package = directory.path().canonicalize()?;
    let sources = package.join("src");
    fs::create_dir(&sources)?;
    let manifest = package.join("Cargo.toml");
    let leaf = sources.join("child.rs");
    let sibling = sources.join("sibling.rs");
    let untrusted_manifest = package.join("untrusted-modules.json");
    fs::write(
        &manifest,
        "[package]\nname = \"handoff-isolation\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )?;
    fs::write(sources.join("lib.rs"), "mod child;\nmod sibling;\n")?;
    fs::write(&leaf, "fn child() {}\n")?;
    fs::write(&sibling, "fn sibling( ){ }\n")?;

    let mut topology = Sha256::new();
    topology.update(b"ohm.rustfmt.module-topology.v1\0");
    topology.update(0_u64.to_le_bytes());
    let topology = format!("{:x}", topology.finalize());

    for enabled in ["0", "1"] {
        let output = cargo_fmt_command()
            .arg("--check")
            .arg("--manifest-path")
            .arg(&manifest)
            .env("OHM_INCREMENTAL_FMT", enabled)
            .env("OHM_INCREMENTAL_FMT_CACHE_DIR", package.join("cache"))
            .env("OHM_RUSTFMT_MODULE_MANIFEST", &untrusted_manifest)
            .env("OHM_RUSTFMT_CHANGED_MODULE", &leaf)
            .env("OHM_RUSTFMT_MODULE_TOPOLOGY", &topology)
            .env("OHM_RUSTFMT_ALLOW_MODULE_WRITE", "1")
            .output()?;

        assert_eq!(
            output.status.code(),
            Some(1),
            "incremental={enabled}\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains(sibling.to_string_lossy().as_ref()));
        assert!(!untrusted_manifest.exists());
    }
    Ok(())
}

#[test]
fn cargo_fmt_logging_preserves_root_and_sibling_events_after_a_leaf_edit() -> std::io::Result<()> {
    let directory = tempfile::tempdir()?;
    let package = directory.path().canonicalize()?;
    let sources = package.join("src");
    fs::create_dir(&sources)?;
    let manifest = package.join("Cargo.toml");
    let leaf = sources.join("child.rs");
    fs::write(
        &manifest,
        "[package]\nname = \"formatter-logging\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )?;
    fs::write(
        sources.join("lib.rs"),
        "mod child;\nmod sibling;\n\npub fn root() {\n    let _root = 1;\n}\n",
    )?;
    fs::write(&leaf, "pub fn child() {\n    let _child = 1;\n}\n")?;
    fs::write(
        sources.join("sibling.rs"),
        "pub fn sibling() {\n    let _sibling = 2;\n}\n",
    )?;

    let run = |enabled: &str, trace: bool| {
        let mut command = cargo_fmt_command();
        command
            .arg("--check")
            .arg("--manifest-path")
            .arg(&manifest)
            .current_dir(&package)
            .env("OHM_INCREMENTAL_FMT", enabled)
            .env("OHM_INCREMENTAL_FMT_CACHE_DIR", package.join("cache"))
            .env("RUSTFMT_LOG", "rustfmt_nightly::visitor=debug");
        if trace {
            command.env("OHM_INCREMENTAL_FMT_TRACE", "1");
        } else {
            command.env_remove("OHM_INCREMENTAL_FMT_TRACE");
        }
        command.output()
    };

    let warmed = run("1", false)?;
    assert!(
        warmed.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&warmed.stdout),
        String::from_utf8_lossy(&warmed.stderr),
    );
    fs::write(
        &leaf,
        "pub fn child() {\n    let _changed_child = 333;\n}\n",
    )?;

    let incremental = run("1", true)?;
    let native = run("0", false)?;

    assert!(incremental.status.success());
    assert_eq!(incremental.status.code(), native.status.code());
    let incremental_stdout = String::from_utf8_lossy(&incremental.stdout);
    let native_stdout = String::from_utf8_lossy(&native.stdout);
    assert!(incremental_stdout.contains("child.rs"));
    assert!(incremental_stdout.contains("sibling.rs"));
    assert!(incremental_stdout.contains("lib.rs"));
    assert_eq!(
        incremental_stdout.matches("visit_stmt:").count(),
        native_stdout.matches("visit_stmt:").count(),
    );
    assert!(
        String::from_utf8_lossy(&incremental.stderr)
            .contains("formatting the complete target to preserve formatter logging")
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn fallback_formatter_can_lock_the_cache() -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    if let Some(path) = env::var_os("OHM_TEST_FALLBACK_LOCK") {
        let file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        return file.try_lock().map_err(std::io::Error::other);
    }

    let directory = tempfile::tempdir()?;
    let hook = directory.path().join("rustfmt-hook");
    fs::write(
        &hook,
        "#!/bin/sh\nexec \"$OHM_TEST_HARNESS\" --exact fallback_formatter_can_lock_the_cache\n",
    )?;
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o755))?;
    let output = cargo_fmt_command()
        .args([
            "--check",
            "--manifest-path",
            "tests/cargo-fmt/source/issue_3164/Cargo.toml",
        ])
        .env("RUSTFMT", hook)
        .env("OHM_INCREMENTAL_FMT", "1")
        .env("OHM_INCREMENTAL_FMT_CACHE_DIR", directory.path())
        .env("OHM_TEST_HARNESS", env::current_exe()?)
        .env("OHM_TEST_FALLBACK_LOCK", directory.path().join(".lock"))
        .output()?;
    assert!(output.status.success(), "{output:?}");
    Ok(())
}

#[cfg(unix)]
#[test]
fn a_path_lookup_cannot_reuse_the_working_directory_formatter() -> std::io::Result<()> {
    let directory = tempfile::tempdir()?;
    let package = directory.path().canonicalize()?;
    let (tools, libraries) = trusted_formatter_tools(&package)?;
    fs::write(
        package.join("Cargo.toml"),
        "[package]\nname = 'lookup'\nversion = '0.1.0'\nedition = '2021'\n[lib]\npath = 'lib.rs'\n",
    )?;
    fs::write(package.join("lib.rs"), "pub fn clean() {}\n")?;

    let mut command = Command::new(tools.join("cargo-fmt"));
    command
        .arg("--check")
        .current_dir(&package)
        .env("OHM_INCREMENTAL_FMT", "1")
        .env("OHM_INCREMENTAL_FMT_CACHE_DIR", package.join("cache"))
        .env("LD_LIBRARY_PATH", &libraries)
        .env("DYLD_LIBRARY_PATH", &libraries)
        .env_remove("DYLD_FALLBACK_LIBRARY_PATH")
        .env_remove("RUSTFMT");
    assert!(command.output()?.status.success());

    // The alias resolves to the native sibling only when looked up from the
    // project. It is deliberately absent from the child's PATH.
    let name = "ohm-rustfmt-test-lookup";
    std::os::unix::fs::symlink(tools.join("rustfmt"), package.join(name))?;
    let path = env::var_os("PATH").unwrap_or_default();
    let paths = env::split_paths(&path).filter(|p| p.is_absolute());
    command.env("PATH", env::join_paths(paths).unwrap());
    let output = command.env("RUSTFMT", name).output()?;
    assert!(!output.status.success());
    Ok(())
}

#[cfg(unix)]
fn trusted_formatter_tools(
    package: &Path,
) -> std::io::Result<(std::path::PathBuf, std::path::PathBuf)> {
    let tools = package.join("tools");
    fs::create_dir(&tools)?;
    let executable = cargo_fmt_command().get_program().to_owned();
    let formatter = Path::new(&executable).with_file_name("rustfmt");
    fs::copy(&executable, tools.join("cargo-fmt"))?;
    fs::copy(formatter, tools.join("rustfmt"))?;
    let compiler = if let Some(compiler) = env::var_os("RUSTC") {
        std::path::PathBuf::from(compiler)
    } else {
        let sysroot = Command::new("rustc")
            .args(["--print", "sysroot"])
            .output()?;
        if !sysroot.status.success() {
            return Err(std::io::Error::other(
                "the integration compiler sysroot is unavailable",
            ));
        }
        let sysroot = std::str::from_utf8(&sysroot.stdout)
            .map_err(std::io::Error::other)?
            .trim();
        Path::new(sysroot).join("bin").join("rustc")
    };
    let compiler = compiler.canonicalize()?;
    let compiler_libraries = compiler
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| std::io::Error::other("the integration compiler has no sysroot"))?
        .join("lib");
    std::os::unix::fs::symlink(&compiler, tools.join("rustc"))?;
    Ok((tools, compiler_libraries))
}

/// Creates a 2021 library and a 2024 binary that can format the same module.
#[cfg(unix)]
fn shared_module_formatter(package: &Path) -> std::io::Result<Command> {
    let (tools, compiler_libraries) = trusted_formatter_tools(package)?;
    fs::write(
        package.join("Cargo.toml"),
        "[package]\nname = 'mixed'\nversion = '0.1.0'\nedition = '2021'\n\
         [lib]\npath = 'lib.rs'\n\
         [[bin]]\nname = 'mixed'\npath = 'main.rs'\nedition = '2024'\n",
    )?;
    fs::write(package.join("lib.rs"), "pub struct A;\n")?;
    fs::write(package.join("main.rs"), "mod shared;\nfn main() {}\n")?;
    // Rust 2021 expands the if-expression. Rust 2024 formats it last and keeps it on one line.
    let expected = "pub fn pick(x: bool) -> u8 {\n    if x { 1 } else { 2 }\n}\n";
    fs::write(package.join("shared.rs"), expected)?;

    let mut fmt = Command::new(tools.join("cargo-fmt"));
    fmt.current_dir(package)
        .env("OHM_INCREMENTAL_FMT", "1")
        .env("OHM_INCREMENTAL_FMT_TRACE", "1")
        .env("OHM_INCREMENTAL_FMT_CACHE_DIR", package.join("cache"))
        .env("DYLD_LIBRARY_PATH", &compiler_libraries)
        .env("LD_LIBRARY_PATH", &compiler_libraries)
        .env_remove("DYLD_FALLBACK_LIBRARY_PATH");
    Ok(fmt)
}

#[cfg(unix)]
#[test]
fn formatting_with_a_skipped_example_preserves_edition_order() -> std::io::Result<()> {
    let directory = tempfile::tempdir()?;
    let package = directory.path().canonicalize()?;
    let mut fmt = shared_module_formatter(&package)?;
    let shared = package.join("shared.rs");
    let expected = fs::read_to_string(&shared)?;
    fs::create_dir(package.join("examples"))?;
    let example = package.join("examples/side.rs");
    fs::write(&example, "fn main() {}\n")?;
    let initial = fmt.output()?;
    assert!(initial.status.success(), "{initial:?}");

    // Skipping a root prevents rustfmt from publishing a complete module manifest.
    fs::write(
        &example,
        "#![cfg_attr(rustfmt, rustfmt::skip)]\nfn main() {}\n",
    )?;
    fs::write(package.join("lib.rs"), "pub mod shared;\n")?;
    let output = fmt.output()?;
    assert!(output.status.success(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("2 of 3 targets"), "{stderr}");
    assert_eq!(fs::read_to_string(&shared)?, expected);
    Ok(())
}

#[cfg(unix)]
#[test]
fn formatting_a_new_hard_link_preserves_edition_order() -> std::io::Result<()> {
    let directory = tempfile::tempdir()?;
    let package = directory.path().canonicalize()?;
    let mut fmt = shared_module_formatter(&package)?;
    let library = package.join("lib.rs");
    let shared = package.join("shared.rs");
    let expected = fs::read_to_string(&shared)?;
    fs::hard_link(&shared, package.join("alias.rs"))?;

    // This newly discovered configuration prevents taking a snapshot after the write.
    fs::create_dir(package.join("nested"))?;
    fs::hard_link(&shared, package.join("nested/mod.rs"))?;
    fs::write(package.join("nested/rustfmt.toml"), "make_backup = true\n")?;
    for (module, attribute) in [
        ("alias", ""),
        ("alias", "#[cfg(any())]\n#[rustfmt_skip]\nfn old() {}\n"),
        ("nested", ""),
    ] {
        fs::write(&library, "pub struct A;\n")?;
        let initial = fmt.output()?;
        assert!(initial.status.success(), "{initial:?}");

        fs::write(&library, format!("pub mod {module};\n{attribute}"))?;
        let output = fmt.output()?;
        assert!(output.status.success(), "{output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("1 of 2 targets"), "{stderr}");
        if !attribute.is_empty() {
            assert_eq!(stderr.matches("is deprecated").count(), 1, "{stderr}");
        }
        assert_eq!(fs::read_to_string(&shared)?, expected);
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn paired_source_and_manifest_edits_keep_edition_and_config_checks() -> std::io::Result<()> {
    let directory = tempfile::tempdir()?;
    let package = directory.path().canonicalize()?;
    let (tools, libraries) = trusted_formatter_tools(&package)?;
    let manifest = package.join("Cargo.toml");
    let project = "[package]\nname = 'testcfg'\nversion = '0.1.0'\nedition.workspace = true\n\
                   [workspace.package]\nedition = '2021'\n";
    fs::write(&manifest, project)?;
    let config = package.join("rustfmt.toml");
    fs::write(&config, "hard_tabs = false\n")?;
    let src = package.join("src");
    fs::create_dir(&src)?;
    fs::write(src.join("lib.rs"), "pub fn gen() -> u32 {\n    7\n}\n")?;
    fs::write(src.join("main.rs"), "fn main() {}\n")?;
    let check = |enabled: &str| {
        Command::new(tools.join("cargo-fmt"))
            .args(["--all", "--", "--check"])
            .current_dir(&package)
            .env("OHM_INCREMENTAL_FMT", enabled)
            .env_remove("OHM_INCREMENTAL_FMT_TRACE")
            .env("OHM_INCREMENTAL_FMT_CACHE_DIR", package.join("cache"))
            .env("DYLD_LIBRARY_PATH", &libraries)
            .env("LD_LIBRARY_PATH", &libraries)
            .env_remove("DYLD_FALLBACK_LIBRARY_PATH")
            .output()
    };
    let warm = check("1")?;
    assert!(warm.status.success(), "{warm:?}");
    fs::write(src.join("main.rs"), "// Edited.\nfn main() {}\n")?;

    // Cargo must pass the new inherited edition to the untouched library.
    fs::write(&manifest, project.replace("2021", "2024"))?;
    let error = check("1")?;
    assert!(!error.status.success());
    assert!(String::from_utf8_lossy(&error.stderr).contains("gen"));
    assert_eq!(error, check("0")?);

    // Restore the edition but change both manifest bytes and formatter settings.
    fs::write(&manifest, format!("{project}# Edited.\n"))?;
    fs::write(&config, "hard_tabs = true\n")?;
    let diff = check("1")?;
    assert_eq!(diff.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&diff.stdout).contains("lib.rs"));
    assert_eq!(diff, check("0")?);
    Ok(())
}

#[cfg(unix)]
#[test]
fn failed_mixed_edition_check_cleans_up_module_manifests() -> std::io::Result<()> {
    let directory = tempfile::tempdir()?;
    let package = directory.path().canonicalize()?;
    let (tools, compiler_libraries) = trusted_formatter_tools(&package)?;
    fs::write(
        package.join("Cargo.toml"),
        "[package]\nname = 'mixed'\nversion = '0.1.0'\nedition = '2021'\n\
         [lib]\npath = 'lib.rs'\n\
         [[bin]]\nname = 'mixed'\npath = 'main.rs'\nedition = '2024'\n",
    )?;
    fs::write(package.join("lib.rs"), "pub fn clean() {}\n")?;
    fs::write(package.join("main.rs"), "fn main( ) {}\n")?;
    let cache = package.join("cache");
    let output = Command::new(tools.join("cargo-fmt"))
        .arg("--check")
        .current_dir(&package)
        .env("OHM_INCREMENTAL_FMT", "1")
        .env("OHM_INCREMENTAL_FMT_CACHE_DIR", &cache)
        .env("DYLD_LIBRARY_PATH", &compiler_libraries)
        .env("LD_LIBRARY_PATH", &compiler_libraries)
        .env_remove("DYLD_FALLBACK_LIBRARY_PATH")
        .output()?;
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).contains("main.rs"));
    for entry in fs::read_dir(cache)? {
        assert_eq!(entry?.file_name(), ".lock");
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn cargo_fmt_caches_clean_checks_without_a_second_formatter_pass() -> std::io::Result<()> {
    let directory = tempfile::tempdir()?;
    let package = directory.path().canonicalize()?;
    let (tools, compiler_libraries) = trusted_formatter_tools(&package)?;
    let sources = package.join("src");
    fs::create_dir(&sources)?;
    let manifest = package.join("Cargo.toml");
    fs::write(
        &manifest,
        "[package]\nname = \"single-pass-check\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )?;
    fs::write(sources.join("lib.rs"), "pub fn formatted() {}\n")?;

    let run = || {
        Command::new(tools.join("cargo-fmt"))
            .arg("--check")
            .arg("--manifest-path")
            .arg(&manifest)
            .current_dir(&package)
            .env("OHM_INCREMENTAL_FMT", "1")
            .env("OHM_INCREMENTAL_FMT_TRACE", "1")
            .env("OHM_INCREMENTAL_FMT_CACHE_DIR", package.join("cache"))
            .env("DYLD_LIBRARY_PATH", &compiler_libraries)
            .env("LD_LIBRARY_PATH", &compiler_libraries)
            .env_remove("DYLD_FALLBACK_LIBRARY_PATH")
            .output()
    };

    let first = run()?;
    assert!(first.status.success());
    let first_trace = String::from_utf8_lossy(&first.stderr);
    assert!(
        first_trace.contains("caching a clean read-only formatter pass without reverification"),
        "{first_trace}",
    );

    let second = run()?;
    assert!(second.status.success());
    assert!(
        String::from_utf8_lossy(&second.stderr).contains("cache hit: 1 unchanged packages"),
        "{}",
        String::from_utf8_lossy(&second.stderr),
    );

    let format = || {
        Command::new(tools.join("cargo-fmt"))
            .arg("--manifest-path")
            .arg(&manifest)
            .current_dir(&package)
            .env("OHM_INCREMENTAL_FMT", "1")
            .env("OHM_INCREMENTAL_FMT_TRACE", "1")
            .env("OHM_INCREMENTAL_FMT_CACHE_DIR", package.join("cache"))
            .env("DYLD_LIBRARY_PATH", &compiler_libraries)
            .env("LD_LIBRARY_PATH", &compiler_libraries)
            .env_remove("DYLD_FALLBACK_LIBRARY_PATH")
            .output()
    };
    let checked_then_formatted = format()?;
    assert!(checked_then_formatted.status.success());
    assert!(
        String::from_utf8_lossy(&checked_then_formatted.stderr)
            .contains("cache hit: 1 unchanged packages"),
        "{}",
        String::from_utf8_lossy(&checked_then_formatted.stderr),
    );

    fs::write(sources.join("lib.rs"), "pub fn rewritten( ){ }\n")?;
    let rewritten = format()?;
    assert!(rewritten.status.success());
    assert!(
        !String::from_utf8_lossy(&rewritten.stderr)
            .contains("caching an unchanged formatter pass without reverification"),
        "{}",
        String::from_utf8_lossy(&rewritten.stderr),
    );
    assert_eq!(
        fs::read_to_string(sources.join("lib.rs"))?,
        "pub fn rewritten() {}\n",
    );

    let formatted_then_checked = run()?;
    assert!(formatted_then_checked.status.success());
    assert!(
        String::from_utf8_lossy(&formatted_then_checked.stderr)
            .contains("cache hit: 1 unchanged packages"),
        "{}",
        String::from_utf8_lossy(&formatted_then_checked.stderr),
    );

    fs::remove_dir_all(package.join("cache"))?;
    let clean_write = format()?;
    assert!(clean_write.status.success());
    assert!(
        String::from_utf8_lossy(&clean_write.stderr)
            .contains("caching an unchanged formatter pass without reverification"),
        "{}",
        String::from_utf8_lossy(&clean_write.stderr),
    );
    let clean_write_then_checked = run()?;
    assert!(clean_write_then_checked.status.success());
    assert!(
        String::from_utf8_lossy(&clean_write_then_checked.stderr)
            .contains("cache hit: 1 unchanged packages"),
        "{}",
        String::from_utf8_lossy(&clean_write_then_checked.stderr),
    );

    let with_file_emission = |check: bool, inline: bool| {
        let mut command = Command::new(tools.join("cargo-fmt"));
        command
            .arg("--manifest-path")
            .arg(&manifest)
            .current_dir(&package)
            .env("OHM_INCREMENTAL_FMT", "1")
            .env("OHM_INCREMENTAL_FMT_TRACE", "1")
            .env("OHM_INCREMENTAL_FMT_CACHE_DIR", package.join("cache"))
            .env("DYLD_LIBRARY_PATH", &compiler_libraries)
            .env("LD_LIBRARY_PATH", &compiler_libraries)
            .env_remove("DYLD_FALLBACK_LIBRARY_PATH");
        if check {
            command.arg("--check");
        }
        command.arg("--");
        if inline {
            command.arg("--emit=files");
        } else {
            command.args(["--emit", "files"]);
        }
        command.output()
    };

    for inline in [false, true] {
        let formatted = with_file_emission(false, inline)?;
        assert!(formatted.status.success());

        let rejected = with_file_emission(true, inline)?;
        assert_eq!(rejected.status.code(), Some(1));
        let error = String::from_utf8_lossy(&rejected.stderr);
        assert!(
            error.contains("Invalid to use `--emit` and `--check`"),
            "{error}"
        );
        assert!(!error.contains("cache hit"), "{error}");
    }

    fs::write(
        package.join("rustfmt.toml"),
        "unknown_formatter_key = true\n",
    )?;
    for output in [run()?, format()?, run()?] {
        assert!(output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        let warning = "Unknown configuration option `unknown_formatter_key`";
        assert_eq!(stderr.matches(warning).count(), 1, "{stderr}");
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn cargo_fmt_verifies_only_rewritten_direct_leaves() -> std::io::Result<()> {
    let directory = tempfile::tempdir()?;
    for (name, verify_leaves) in [("ordinary", true), ("with:separator", false)] {
        let package = directory.path().canonicalize()?.join(name);
        fs::create_dir(&package)?;
        let (tools, compiler_libraries) = trusted_formatter_tools(&package)?;
        let sources = package.join("src");
        fs::create_dir(&sources)?;
        let manifest = package.join("Cargo.toml");
        fs::write(
            &manifest,
            "[package]\nname = \"rewritten-leaf-check\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )?;
        fs::write(sources.join("lib.rs"), "mod child;\nmod sibling;\n")?;
        let child = sources.join("child.rs");
        let sibling = sources.join("sibling.rs");
        fs::write(&child, "pub fn child() {}\n")?;
        fs::write(&sibling, "pub fn sibling() {}\n")?;

        let run = |enabled: &str| {
            Command::new(tools.join("cargo-fmt"))
                .arg("--manifest-path")
                .arg(&manifest)
                .current_dir(&package)
                .env("OHM_INCREMENTAL_FMT", enabled)
                .env("OHM_INCREMENTAL_FMT_TRACE", "1")
                .env("OHM_INCREMENTAL_FMT_CACHE_DIR", package.join("cache"))
                .env("DYLD_LIBRARY_PATH", &compiler_libraries)
                .env("LD_LIBRARY_PATH", &compiler_libraries)
                .env_remove("DYLD_FALLBACK_LIBRARY_PATH")
                .output()
        };
        assert!(run("1")?.status.success());

        fs::write(&child, "pub fn changed( ){ }\n")?;
        let changed = std::time::UNIX_EPOCH + std::time::Duration::from_secs(2_000_000_000);
        fs::OpenOptions::new()
            .write(true)
            .open(&child)?
            .set_times(fs::FileTimes::new().set_modified(changed))?;
        let incremental = run("1")?;
        assert!(incremental.status.success());
        let trace = String::from_utf8_lossy(&incremental.stderr);
        assert_eq!(
            trace.contains("formatted one direct leaf with a pending write certificate"),
            verify_leaves,
            "{trace}",
        );
        assert_eq!(
            trace.contains("verifying 1 rewritten direct leaves"),
            verify_leaves,
            "{trace}",
        );
        assert_eq!(
            trace.contains("verified rewritten direct leaves with authoritative certificates"),
            verify_leaves,
            "{trace}",
        );
        let formatted = fs::read_to_string(&child)?;
        assert_eq!(formatted, "pub fn changed() {}\n");
        assert_eq!(fs::read_to_string(&sibling)?, "pub fn sibling() {}\n");

        let cached = run("1")?;
        assert!(cached.status.success());
        let trace = String::from_utf8_lossy(&cached.stderr);
        assert!(trace.contains("cache hit: 1 unchanged packages"), "{trace}");

        fs::write(&child, "pub fn changed( ){ }\n")?;
        let native = run("0")?;
        assert_eq!(incremental.status.code(), native.status.code());
        assert_eq!(incremental.stdout, native.stdout);
        assert_eq!(fs::read_to_string(&child)?, formatted);
        assert_eq!(fs::read_to_string(&sibling)?, "pub fn sibling() {}\n");
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn cargo_fmt_batches_clean_leaves_without_hiding_multiple_formatting_errors() -> std::io::Result<()>
{
    let directory = tempfile::tempdir()?;
    let package = directory.path().canonicalize()?;
    let (tools, compiler_libraries) = trusted_formatter_tools(&package)?;
    let sources = package.join("src");
    fs::create_dir(&sources)?;
    let manifest = package.join("Cargo.toml");
    fs::write(
        &manifest,
        "[package]\nname = \"multiple-leaf-check\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )?;
    fs::write(
        sources.join("lib.rs"),
        concat!(
            "mod first;\nmod second;\nmod unchanged_first;\n",
            "mod unchanged_second;\nmod unchanged_third;\n",
        ),
    )?;
    let first = sources.join("first.rs");
    let second = sources.join("second.rs");
    fs::write(&first, "pub fn first() {}\n")?;
    fs::write(&second, "pub fn second() {}\n")?;
    for name in ["unchanged_first", "unchanged_second", "unchanged_third"] {
        fs::write(
            sources.join(format!("{name}.rs")),
            format!("pub fn {name}() {{}}\n"),
        )?;
    }

    let run = |enabled: &str| {
        Command::new(tools.join("cargo-fmt"))
            .arg("--check")
            .arg("--manifest-path")
            .arg(&manifest)
            .current_dir(&package)
            .env("OHM_INCREMENTAL_FMT", enabled)
            .env("OHM_INCREMENTAL_FMT_TRACE", "1")
            .env("OHM_INCREMENTAL_FMT_CACHE_DIR", package.join("cache"))
            .env("DYLD_LIBRARY_PATH", &compiler_libraries)
            .env("LD_LIBRARY_PATH", &compiler_libraries)
            .env_remove("DYLD_FALLBACK_LIBRARY_PATH")
            .output()
    };

    assert!(run("1")?.status.success());
    fs::write(&first, "pub fn changed_first() {}\n")?;
    fs::write(&second, "pub fn changed_second() {}\n")?;
    let changed = std::time::UNIX_EPOCH + std::time::Duration::from_secs(2_000_000_000);
    for source in [&first, &second] {
        fs::OpenOptions::new()
            .write(true)
            .open(source)?
            .set_times(fs::FileTimes::new().set_modified(changed))?;
    }
    let batched = run("1")?;
    assert!(batched.status.success());
    assert!(
        String::from_utf8_lossy(&batched.stderr).contains("formatted 2 unchanged direct leaves"),
        "{}",
        String::from_utf8_lossy(&batched.stderr),
    );

    fs::write(&first, "pub fn first( ){ }\n")?;
    fs::write(&second, "pub fn second( ){ }\n")?;
    let incremental = run("1")?;
    let native = run("0")?;
    assert_eq!(incremental.status.code(), Some(1));
    assert_eq!(incremental.status.code(), native.status.code());
    assert_eq!(incremental.stdout, native.stdout);
    let stdout = String::from_utf8_lossy(&incremental.stdout);
    assert!(stdout.contains("first.rs"));
    assert!(stdout.contains("second.rs"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn a_removed_module_does_not_permanently_disable_caching() -> std::io::Result<()> {
    let directory = tempfile::tempdir()?;
    let package = directory.path().canonicalize()?;
    let (tools, libraries) = trusted_formatter_tools(&package)?;
    let manifest = package.join("Cargo.toml");
    let project = "[package]\nname='recheck'\nversion='0.1.0'\nedition='2021'\n";
    fs::write(&manifest, project)?;
    let src = package.join("src");
    fs::create_dir(&src)?;
    fs::write(src.join("main.rs"), "fn main() {}\n")?;
    fs::write(src.join("lib.rs"), "pub mod old;\n")?;
    fs::write(src.join("old.rs"), "pub fn f() {}\n")?;
    let check = || {
        Command::new(tools.join("cargo-fmt"))
            .arg("--check")
            .current_dir(&package)
            .env("OHM_INCREMENTAL_FMT", "1")
            .env("OHM_INCREMENTAL_FMT_TRACE", "1")
            .env("OHM_INCREMENTAL_FMT_CACHE_DIR", package.join("cache"))
            .env("DYLD_LIBRARY_PATH", &libraries)
            .env("LD_LIBRARY_PATH", &libraries)
            .env_remove("DYLD_FALLBACK_LIBRARY_PATH")
            .output()
    };
    assert!(check()?.status.success());
    fs::write(&manifest, format!("{project}# Edited.\n"))?;
    fs::write(src.join("lib.rs"), "pub fn g() {}\n")?;
    assert!(check()?.status.success());
    assert!(check()?.status.success());
    let repeat = check()?;
    assert!(repeat.status.success());
    assert!(
        String::from_utf8_lossy(&repeat.stderr).contains("cache hit"),
        "{repeat:?}"
    );
    fs::write(src.join("old.rs"), "pub fn f( ){}\n")?;
    fs::write(src.join("lib.rs"), "pub mod old;\n")?;
    assert_eq!(check()?.status.code(), Some(1));
    Ok(())
}

#[cfg(unix)]
#[test]
fn a_signaled_formatter_is_not_a_successful_version_request() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let formatter = dir.path().join("rustfmt");
    fs::write(&formatter, "#!/bin/sh\nkill -TERM $$\n").unwrap();
    fs::set_permissions(&formatter, fs::Permissions::from_mode(0o700)).unwrap();
    let status = cargo_fmt_command()
        .env("RUSTFMT", &formatter)
        .args(["fmt", "--version"])
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(1));
}

#[cfg(unix)]
#[test]
fn a_signaled_formatter_is_not_a_successful_check() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"signal\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::create_dir(dir.path().join("src")).unwrap();
    // With sh as the formatter, the first target path is its script argument.
    let script = dir.path().join("src/lib.rs");
    for (body, expected) in [("exit 0", 0), ("exit 7", 7), ("kill -TERM $$", 1)] {
        fs::write(&script, body).unwrap();
        let output = cargo_fmt_command()
            .current_dir(dir.path())
            .env("RUSTFMT", "/bin/sh")
            .args(["fmt", "--check"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(expected), "{output:?}");
    }
}
