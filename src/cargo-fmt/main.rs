// Inspired by Paul Woolcock's cargo-fmt (https://github.com/pwoolcoc/cargo-fmt/).

#![deny(warnings)]
#![allow(clippy::match_like_matches_macro)]

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::env;
use std::fs;
use std::hash::{Hash, Hasher};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::str;

use cargo_metadata::Edition;
use clap::{CommandFactory, Parser};

mod incremental;

#[path = "../path_utils.rs"]
mod path_utils;

#[path = "test/mod.rs"]
#[cfg(test)]
mod cargo_fmt_tests;

const fn is_nightly() -> bool {
    match option_env!("CFG_RELEASE_CHANNEL") {
        None => true,
        Some(c) => matches!(c.as_bytes(), b"nightly" | b"dev"),
    }
}

const MESSAGE_FORMATS: &str = if is_nightly() {
    "short|json|human"
} else {
    "short|human"
};

const CHANGED_MODULE_ENVIRONMENT: &str = "OHM_RUSTFMT_CHANGED_MODULE";
const MODULE_TOPOLOGY_ENVIRONMENT: &str = "OHM_RUSTFMT_MODULE_TOPOLOGY";
const MODULE_WRITE_ENVIRONMENT: &str = "OHM_RUSTFMT_ALLOW_MODULE_WRITE";

#[derive(Parser)]
#[command(
    disable_version_flag = true,
    bin_name = "cargo fmt",
    about = "This utility formats all bin and lib files of \
             the current crate using rustfmt."
)]
#[command(styles = clap_cargo::style::CLAP_STYLING)]
pub struct Opts {
    /// No output printed to stdout
    #[arg(short = 'q', long = "quiet")]
    quiet: bool,

    /// Use verbose output
    #[arg(short = 'v', long = "verbose")]
    verbose: bool,

    /// Print rustfmt version and exit
    #[arg(long = "version")]
    version: bool,

    /// Specify package to format
    #[arg(
        short = 'p',
        long = "package",
        value_name = "package",
        num_args = 1..
    )]
    packages: Vec<String>,

    /// Specify path to Cargo.toml
    #[arg(long = "manifest-path", value_name = "manifest-path")]
    manifest_path: Option<String>,

    #[arg(
        long = "message-format",
        value_name = "message-format",
        help = format!("Specify message-format: {MESSAGE_FORMATS}")
    )]
    message_format: Option<String>,

    /// Options passed to rustfmt
    // 'raw = true' to make `--` explicit.
    #[arg(id = "rustfmt_options", raw = true)]
    rustfmt_options: Vec<String>,

    /// Format all packages, and also their local path-based dependencies
    #[arg(long = "all")]
    format_all: bool,

    /// Run rustfmt in check mode
    #[arg(long = "check")]
    check: bool,
}

fn main() {
    let exit_status = execute();
    std::io::stdout().flush().unwrap();
    std::process::exit(exit_status);
}

const SUCCESS: i32 = 0;
const FAILURE: i32 = 1;

fn execute() -> i32 {
    // Drop extra `fmt` argument provided by `cargo`.
    let args = env::args_os()
        .enumerate()
        .filter_map(|(index, arg)| (index != 1 || arg != "fmt").then_some(arg));

    let opts = Opts::parse_from(args);

    let verbosity = match (opts.verbose, opts.quiet) {
        (false, false) => Verbosity::Normal,
        (false, true) => Verbosity::Quiet,
        (true, false) => Verbosity::Verbose,
        (true, true) => {
            print_usage_to_stderr("quiet mode and verbose mode are not compatible");
            return FAILURE;
        }
    };

    if opts.version {
        return handle_command_status(get_rustfmt_info(&[String::from("--version")]));
    }
    if rustfmt_options(&opts.rustfmt_options).any(|(s, _)| {
        matches!(s, "--print-config" | "--help" | "--version")
            || contains_short_flag(s, &['h', 'V'])
            || s.starts_with("--help=")
            || s.starts_with("--print-config=")
    }) {
        return handle_command_status(get_rustfmt_info(&opts.rustfmt_options));
    }

    let strategy = CargoFmtStrategy::from_opts(&opts);
    let mut rustfmt_args = opts.rustfmt_options;
    if opts.check && !has_rustfmt_check(&rustfmt_args) {
        add_rustfmt_options(&mut rustfmt_args, &["--check"]);
    }
    if let Some(message_format) = opts.message_format {
        if let Err(msg) = convert_message_format_to_rustfmt_args(&message_format, &mut rustfmt_args)
        {
            print_usage_to_stderr(&msg);
            return FAILURE;
        }
    }

    if let Some(specified_manifest_path) = opts.manifest_path {
        if !specified_manifest_path.ends_with("Cargo.toml") {
            print_usage_to_stderr("the manifest-path must be a path to a Cargo.toml file");
            return FAILURE;
        }
        let manifest_path = PathBuf::from(specified_manifest_path);
        handle_command_status(format_crate(
            verbosity,
            &strategy,
            rustfmt_args,
            Some(&manifest_path),
        ))
    } else {
        handle_command_status(format_crate(verbosity, &strategy, rustfmt_args, None))
    }
}

fn rustfmt_command() -> Command {
    let rustfmt = match env::var_os("RUSTFMT") {
        Some(rustfmt) => PathBuf::from(rustfmt),
        None => env::current_exe()
            .expect("current executable path invalid")
            .with_file_name("rustfmt"),
    };

    let mut command = Command::new(rustfmt);
    for variable in [
        "OHM_RUSTFMT_MODULE_MANIFEST",
        "OHM_RUSTFMT_EXPECTED_CONFIGURATION",
        "OHM_RUSTFMT_CHANGED_MODULE",
        "OHM_RUSTFMT_MODULE_TOPOLOGY",
        "OHM_RUSTFMT_ALLOW_MODULE_WRITE",
    ] {
        command.env_remove(variable);
    }
    command
}

/// Rustfmt options that consume the next argument when their value is passed separately.
const RUSTFMT_VALUE_OPTIONS: &[&str] = &[
    "--color",
    "--config",
    "--config-path",
    "--edition",
    "--emit",
    "--file-lines",
    "--print-config",
    "--style-edition",
];

/// Groups forwarded rustfmt options with their values without changing the command line.
fn rustfmt_options(mut arguments: &[String]) -> impl Iterator<Item = (&str, &[String])> {
    std::iter::from_fn(move || {
        let (option, rest) = arguments.split_first()?;
        let value_count = match option.as_str() {
            "--" => rest.len(),
            name if RUSTFMT_VALUE_OPTIONS.contains(&name) => rest.len().min(1),
            _ => 0,
        };
        let (values, tail) = rest.split_at(value_count);
        arguments = tail;
        Some((option.as_str(), values))
    })
}

/// Checks whether a single-dash rustfmt argument contains any of the given flags.
fn contains_short_flag(argument: &str, flags: &[char]) -> bool {
    argument
        .strip_prefix('-')
        .is_some_and(|short| !short.starts_with('-') && short.contains(flags))
}

/// Returns whether rustfmt received a check flag outside an option value.
fn has_rustfmt_check(arguments: &[String]) -> bool {
    rustfmt_options(arguments).any(|(option, _)| option == "--check")
}

/// Inserts generated options before a terminator or an option missing its value.
fn add_rustfmt_options(arguments: &mut Vec<String>, options: &[&str]) {
    let mut index = 0;
    for (name, values) in rustfmt_options(arguments) {
        if name == "--" || (values.is_empty() && RUSTFMT_VALUE_OPTIONS.contains(&name)) {
            break;
        }
        index += 1 + values.len();
    }
    arguments.splice(index..index, options.iter().copied().map(String::from));
}

fn convert_message_format_to_rustfmt_args(
    message_format: &str,
    rustfmt_args: &mut Vec<String>,
) -> Result<(), String> {
    let mut contains_emit_mode = false;
    let mut contains_check = false;
    let mut contains_list_files = false;
    for (arg, _) in rustfmt_options(rustfmt_args) {
        if arg == "--emit" || arg.starts_with("--emit=") {
            contains_emit_mode = true;
        }
        if arg == "--check" {
            contains_check = true;
        }
        if arg == "--files-with-diff" || contains_short_flag(arg, &['l']) {
            contains_list_files = true;
        }
    }
    match message_format {
        "short" => {
            if !contains_list_files {
                add_rustfmt_options(rustfmt_args, &["-l"]);
            }
            Ok(())
        }
        "json" => {
            if !is_nightly() {
                return Err(String::from(
                    "--message-format json is only supported in nightly builds",
                ));
            }
            if contains_emit_mode {
                return Err(String::from(
                    "cannot include --emit arg when --message-format is set to json",
                ));
            }
            if contains_check {
                return Err(String::from(
                    "cannot include --check arg when --message-format is set to json",
                ));
            }
            add_rustfmt_options(rustfmt_args, &["--emit", "json"]);
            Ok(())
        }
        "human" => Ok(()),
        _ => Err(format!(
            "invalid --message-format value: {message_format}. Allowed values are: \
                {MESSAGE_FORMATS}"
        )),
    }
}

fn print_usage_to_stderr(reason: &str) {
    eprintln!("{reason}");
    let app = Opts::command();
    let help = app.after_help("").render_help();
    eprintln!("{help}");
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verbosity {
    Verbose,
    Normal,
    Quiet,
}

fn handle_command_status(status: Result<i32, io::Error>) -> i32 {
    match status {
        Err(e) => {
            print_usage_to_stderr(&e.to_string());
            FAILURE
        }
        Ok(status) => status,
    }
}

fn get_rustfmt_info(args: &[String]) -> Result<i32, io::Error> {
    let mut command = rustfmt_command()
        .stdout(std::process::Stdio::inherit())
        .args(args)
        .spawn()
        .map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => io::Error::new(
                io::ErrorKind::Other,
                "Could not run rustfmt, please make sure it is in your PATH.",
            ),
            _ => e,
        })?;
    let result = command.wait()?;
    if result.success() {
        Ok(SUCCESS)
    } else {
        Ok(result.code().unwrap_or(SUCCESS))
    }
}

fn format_crate(
    verbosity: Verbosity,
    strategy: &CargoFmtStrategy,
    rustfmt_args: Vec<String>,
    manifest_path: Option<&Path>,
) -> Result<i32, io::Error> {
    let targets = get_targets(strategy, manifest_path)?;

    if incremental::enabled() {
        return incremental::format(&targets, &rustfmt_args, verbosity, manifest_path);
    }

    // Currently only bin and lib files get formatted.
    run_rustfmt(&targets, &rustfmt_args, verbosity)
}

/// Target uses a `path` field for equality and hashing.
#[derive(Debug, Clone)]
pub struct Target {
    /// A path to the main source file of the target.
    path: PathBuf,
    /// A kind of target (e.g., lib, bin, example, ...).
    kind: String,
    /// Rust edition for this target.
    edition: Edition,
    /// Root directory of the Cargo package that owns this target.
    package_root: PathBuf,
}

impl Target {
    pub fn from_target(target: &cargo_metadata::Target, manifest_path: &Path) -> Self {
        let path = PathBuf::from(&target.src_path);
        let canonicalized = fs::canonicalize(&path).unwrap_or(path);
        let package_root = manifest_path
            .parent()
            .map(|path| fs::canonicalize(path).unwrap_or_else(|_| path.to_owned()))
            .unwrap_or_default();

        Target {
            path: canonicalized,
            kind: target.kind[0].to_string(),
            edition: target.edition,
            package_root,
        }
    }
}

impl PartialEq for Target {
    fn eq(&self, other: &Target) -> bool {
        self.path == other.path
    }
}

impl PartialOrd for Target {
    fn partial_cmp(&self, other: &Target) -> Option<Ordering> {
        Some(self.path.cmp(&other.path))
    }
}

impl Ord for Target {
    fn cmp(&self, other: &Target) -> Ordering {
        self.path.cmp(&other.path)
    }
}

impl Eq for Target {}

impl Hash for Target {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.path.hash(state);
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum CargoFmtStrategy {
    /// Format every packages and dependencies.
    All,
    /// Format packages that are specified by the command line argument.
    Some(Vec<String>),
    /// Format the root packages only.
    Root,
}

impl CargoFmtStrategy {
    pub fn from_opts(opts: &Opts) -> CargoFmtStrategy {
        match (opts.format_all, opts.packages.is_empty()) {
            (false, true) => CargoFmtStrategy::Root,
            (true, _) => CargoFmtStrategy::All,
            (false, false) => CargoFmtStrategy::Some(opts.packages.clone()),
        }
    }
}

/// Based on the specified `CargoFmtStrategy`, returns a set of main source files.
fn get_targets(
    strategy: &CargoFmtStrategy,
    manifest_path: Option<&Path>,
) -> Result<BTreeSet<Target>, io::Error> {
    let mut targets = BTreeSet::new();

    match *strategy {
        CargoFmtStrategy::Root => get_targets_root_only(manifest_path, &mut targets)?,
        CargoFmtStrategy::All => {
            get_targets_recursive(manifest_path, &mut targets, &mut BTreeSet::new())?
        }
        CargoFmtStrategy::Some(ref hitlist) => {
            get_targets_with_hitlist(manifest_path, hitlist, &mut targets)?
        }
    }

    if targets.is_empty() {
        Err(io::Error::new(
            io::ErrorKind::Other,
            "Failed to find targets".to_owned(),
        ))
    } else {
        Ok(targets)
    }
}

fn get_targets_root_only(
    manifest_path: Option<&Path>,
    targets: &mut BTreeSet<Target>,
) -> Result<(), io::Error> {
    let metadata = get_cargo_metadata(manifest_path)?;
    // `workspace_root_path` is the path to the workspace's root directory
    let workspace_root_path = PathBuf::from(&metadata.workspace_root).canonicalize()?;
    let (in_workspace_root, current_dir_manifest) = if let Some(target_manifest) = manifest_path {
        // `target_manifest` is the canonicalized path to a `Cargo.toml` file
        let target_manifest = target_manifest.canonicalize()?;
        (
            target_manifest
                .parent()
                .is_some_and(|manifest_dir| workspace_root_path == manifest_dir),
            target_manifest,
        )
    } else {
        let current_dir = env::current_dir()?.canonicalize()?;
        (
            workspace_root_path == current_dir,
            current_dir.join("Cargo.toml"),
        )
    };

    let packages = match metadata.packages.len() {
        1 => metadata.packages,
        _ => metadata
            .packages
            .into_iter()
            .filter(|p| {
                in_workspace_root
                    || PathBuf::from(&p.manifest_path)
                        .canonicalize()
                        .unwrap_or_default()
                        == current_dir_manifest
            })
            .collect(),
    };

    for package in packages {
        add_targets(
            &package.targets,
            package.manifest_path.as_std_path(),
            targets,
        );
    }

    Ok(())
}

fn get_targets_recursive(
    manifest_path: Option<&Path>,
    targets: &mut BTreeSet<Target>,
    visited: &mut BTreeSet<String>,
) -> Result<(), io::Error> {
    let metadata = get_cargo_metadata(manifest_path)?;
    let workspace_manifests: HashSet<&Path> = metadata
        .packages
        .iter()
        .map(|package| package.manifest_path.as_std_path())
        .collect();
    for package in &metadata.packages {
        add_targets(
            &package.targets,
            package.manifest_path.as_std_path(),
            targets,
        );

        // Look for local dependencies using information available since cargo v1.51
        // It's theoretically possible someone could use a newer version of rustfmt with
        // a much older version of `cargo`, but we don't try to explicitly support that scenario.
        // If someone reports an issue with path-based deps not being formatted, be sure to
        // confirm their version of `cargo` (not `cargo-fmt`) is >= v1.51
        // https://github.com/rust-lang/cargo/pull/8994
        for dependency in &package.dependencies {
            if dependency.path.is_none() || visited.contains(&dependency.name) {
                continue;
            }

            let manifest_path = PathBuf::from(dependency.path.as_ref().unwrap()).join("Cargo.toml");
            if !workspace_manifests.contains(manifest_path.as_path()) && manifest_path.exists() {
                visited.insert(dependency.name.to_owned());
                get_targets_recursive(Some(&manifest_path), targets, visited)?;
            }
        }
    }

    Ok(())
}

fn get_targets_with_hitlist(
    manifest_path: Option<&Path>,
    hitlist: &[String],
    targets: &mut BTreeSet<Target>,
) -> Result<(), io::Error> {
    let metadata = get_cargo_metadata(manifest_path)?;
    let mut workspace_hitlist: BTreeSet<&str> =
        BTreeSet::from_iter(hitlist.into_iter().map(|s| s.as_str()));

    for package in metadata.packages {
        if workspace_hitlist.remove(package.name.as_ref()) {
            add_targets(
                &package.targets,
                package.manifest_path.as_std_path(),
                targets,
            );
        }
    }

    if workspace_hitlist.is_empty() {
        Ok(())
    } else {
        let package = workspace_hitlist.iter().next().unwrap();
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("package `{package}` is not a member of the workspace"),
        ))
    }
}

fn add_targets(
    target_paths: &[cargo_metadata::Target],
    manifest_path: &Path,
    targets: &mut BTreeSet<Target>,
) {
    for target in target_paths {
        targets.insert(Target::from_target(target, manifest_path));
    }
}

fn run_rustfmt(
    targets: &BTreeSet<Target>,
    fmt_args: &[String],
    verbosity: Verbosity,
) -> Result<i32, io::Error> {
    Ok(run_rustfmt_with_output(
        targets,
        fmt_args,
        verbosity,
        RustfmtOutputMode::Inherit,
        None,
        None,
    )?
    .status)
}

/// Keeps ordinary formatter output visible while allowing a silent verification pass.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RustfmtOutputMode {
    Inherit,
    DeferDiagnostics,
    ForwardDiagnostics,
    CaptureQuietly,
}

/// Combines subprocess status, captured diagnostics, and edition-specific module graphs.
struct RustfmtOutput {
    status: i32,
    emitted_diagnostics: bool,
    deferred_diagnostics: Vec<u8>,
    module_manifests: Vec<PathBuf>,
}

/// Runs each edition independently without changing ordinary stdout/stderr ordering.
fn run_rustfmt_with_output(
    targets: &BTreeSet<Target>,
    fmt_args: &[String],
    verbosity: Verbosity,
    output_mode: RustfmtOutputMode,
    manifest_inputs: Option<(&Path, &incremental::Snapshot)>,
    changed_modules: Option<&[(PathBuf, String)]>,
) -> Result<RustfmtOutput, io::Error> {
    let by_edition = targets
        .iter()
        .inspect(|t| {
            if verbosity == Verbosity::Verbose {
                println!("[{} ({})] {:?}", t.kind, t.edition, t.path)
            }
        })
        .fold(BTreeMap::new(), |mut h, t| {
            h.entry(&t.edition).or_insert_with(Vec::new).push(&t.path);
            h
        });

    let mut status = None;
    let mut emitted_diagnostics = false;
    let mut deferred_diagnostics = Vec::new();
    let mut module_manifests = Vec::new();
    for (edition, files) in by_edition {
        let stdout =
            if verbosity == Verbosity::Quiet || output_mode == RustfmtOutputMode::CaptureQuietly {
                std::process::Stdio::null()
            } else {
                std::process::Stdio::inherit()
            };

        if verbosity == Verbosity::Verbose {
            print!("rustfmt");
            print!(" --edition {edition}");
            fmt_args.iter().for_each(|f| print!(" {}", f));
            files.iter().for_each(|f| print!(" {}", f.display()));
            println!();
        }

        let mut command = rustfmt_command();
        command
            .stdout(stdout)
            .args(&files)
            .args(["--edition", edition.as_str()])
            .args(fmt_args);

        if let Some((directory, snapshot)) = manifest_inputs {
            let manifest = directory.join(format!(
                ".modules-{}-{}.json",
                std::process::id(),
                edition.as_str()
            ));
            match fs::remove_file(&manifest) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            command.env("OHM_RUSTFMT_MODULE_MANIFEST", &manifest);
            command.env(
                "OHM_RUSTFMT_EXPECTED_CONFIGURATION",
                snapshot.configuration_digest(&files, fmt_args),
            );
            module_manifests.push(manifest);
        }
        if let Some(modules) = changed_modules {
            let paths =
                env::join_paths(modules.iter().map(|(path, _)| path)).map_err(io::Error::other)?;
            let topologies = modules
                .iter()
                .map(|(_, topology)| topology.as_str())
                .collect::<Vec<_>>()
                .join(",");
            command.env(CHANGED_MODULE_ENVIRONMENT, paths);
            command.env(MODULE_TOPOLOGY_ENVIRONMENT, topologies);
            if modules.len() == 1 && !has_rustfmt_check(fmt_args) {
                command.env(MODULE_WRITE_ENVIRONMENT, "1");
            }
        }
        if manifest_inputs.is_some() || output_mode != RustfmtOutputMode::Inherit {
            command.stderr(std::process::Stdio::piped());
        }

        let mut child =
            spawn_rustfmt(&mut command, changed_modules.is_some()).map_err(|e| match e.kind() {
                io::ErrorKind::NotFound => io::Error::new(
                    io::ErrorKind::Other,
                    "Could not run rustfmt, please make sure it is in your PATH.",
                ),
                _ => e,
            })?;

        let diagnostics = match child.stderr.take() {
            Some(mut pipe)
                if matches!(
                    output_mode,
                    RustfmtOutputMode::Inherit | RustfmtOutputMode::ForwardDiagnostics
                ) =>
            {
                io::copy(&mut pipe, &mut io::stderr().lock())
            }
            Some(mut pipe) if output_mode == RustfmtOutputMode::DeferDiagnostics => {
                io::copy(&mut pipe, &mut deferred_diagnostics)
            }
            Some(mut pipe) => io::copy(&mut pipe, &mut io::sink()),
            None => Ok(0),
        };
        let edition_status = child.wait()?;
        emitted_diagnostics |= diagnostics? != 0;
        if !edition_status.success() {
            // On Unix a signaled child has no exit code. Preserve the first failure.
            status.get_or_insert(edition_status.code().unwrap_or(FAILURE));
        }
    }

    if emitted_diagnostics {
        for manifest in module_manifests.drain(..) {
            let _ = fs::remove_file(manifest);
        }
    }

    Ok(RustfmtOutput {
        status: status.unwrap_or(SUCCESS),
        emitted_diagnostics,
        deferred_diagnostics,
        module_manifests,
    })
}

/// Starts rustfmt with the full target if the OS rejects the optional module list.
fn spawn_rustfmt(command: &mut Command, has_changed_modules: bool) -> io::Result<Child> {
    match command.spawn() {
        Err(error) if has_changed_modules && error.kind() == io::ErrorKind::ArgumentListTooLong => {
            command
                .env_remove(CHANGED_MODULE_ENVIRONMENT)
                .env_remove(MODULE_TOPOLOGY_ENVIRONMENT)
                .env_remove(MODULE_WRITE_ENVIRONMENT)
                .spawn()
        }
        result => result,
    }
}

fn get_cargo_metadata(manifest_path: Option<&Path>) -> Result<cargo_metadata::Metadata, io::Error> {
    let mut cmd = cargo_metadata::MetadataCommand::new();
    cmd.no_deps();
    if let Some(manifest_path) = manifest_path {
        cmd.manifest_path(manifest_path);
    }
    cmd.other_options(vec![String::from("--offline")]);

    match cmd.exec() {
        Ok(metadata) => Ok(metadata),
        Err(_) => {
            cmd.other_options(vec![]);
            match cmd.exec() {
                Ok(metadata) => Ok(metadata),
                Err(error) => Err(io::Error::new(io::ErrorKind::Other, error.to_string())),
            }
        }
    }
}
