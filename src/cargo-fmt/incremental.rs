use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::path_utils::{SourceFingerprint, canonicalize, canonicalize_with_metadata};

use super::{
    RustfmtOutput, RustfmtOutputMode, SUCCESS, Target, Verbosity, add_rustfmt_options,
    has_rustfmt_check, run_rustfmt, run_rustfmt_with_output, rustfmt_command, rustfmt_options,
};

const CACHE_VERSION: u32 = 23;
const MODULE_MANIFEST_VERSION: u32 = 8;
const MODULE_MANIFEST_SCHEMA: &str = "ohm.rustfmt-files";
const MODULE_MANIFEST_ENVIRONMENT: &str = "OHM_RUSTFMT_MODULE_MANIFEST";
const CHANGED_MODULE_ENVIRONMENT: &str = "OHM_RUSTFMT_CHANGED_MODULE";
const MODULE_TOPOLOGY_ENVIRONMENT: &str = "OHM_RUSTFMT_MODULE_TOPOLOGY";
const MODULE_WRITE_ENVIRONMENT: &str = "OHM_RUSTFMT_ALLOW_MODULE_WRITE";
const LEAF_CERTIFICATE_SCHEMA: &str = "ohm.rustfmt-leaf";
const LEAF_CERTIFICATE_VERSION: u32 = 13;
const LEAF_WRITE_CERTIFICATE_VERSION: u32 = 14;
const ENABLE_ENVIRONMENT: &str = "OHM_INCREMENTAL_FMT";
const CACHE_ENVIRONMENT: &str = "OHM_INCREMENTAL_FMT_CACHE_DIR";
const TRACE_ENVIRONMENT: &str = "OHM_INCREMENTAL_FMT_TRACE";

type ModuleGraph = BTreeMap<String, BTreeMap<String, SourceFingerprint>>;
type LeafGraph = BTreeMap<String, BTreeMap<String, String>>;
type ProbeGraph = BTreeMap<String, BTreeMap<String, ProbeObservation>>;

/// Versioned proof that a specific invocation formatted every recorded package successfully.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Snapshot {
    version: u32,
    invocation: String,
    configuration: BTreeMap<String, String>,
    packages: BTreeMap<String, PackageSnapshot>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    source_digests: BTreeMap<String, String>,
}

/// Associates each target with its parser-loaded sources and native resolution probes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PackageSnapshot {
    targets: ModuleGraph,
    leaves: LeafGraph,
    probes: BTreeMap<String, BTreeMap<String, ProbeObservation>>,
}

/// Captures existence, symlink destination, and directory-sensitive module resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum ProbeObservation {
    Missing,
    File,
    Directory,
    FileAlias(String),
    DirectoryAlias(String),
}

impl ProbeObservation {
    /// The map key already stores an exact destination for a canonical probe.
    fn canonical<'a>(&'a self, key: &'a str) -> Option<&'a str> {
        match self {
            Self::Missing => None,
            Self::File | Self::Directory => Some(key),
            Self::FileAlias(path) | Self::DirectoryAlias(path) => Some(path),
        }
    }

    fn is_directory(&self) -> bool {
        matches!(self, Self::Directory | Self::DirectoryAlias(_))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ModuleManifest {
    schema: String,
    version: u32,
    #[serde(default)]
    unchanged: bool,
    roots: Vec<ModuleRoot>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ModuleRoot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_digest: Option<String>,
    path: String,
    files: Vec<String>,
    leaves: BTreeMap<String, String>,
    dependencies: Vec<String>,
    probes: Vec<ModuleProbe>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ModuleProbe {
    fingerprint: Option<SourceFingerprint>,
    path: String,
    canonical: Option<String>,
    exists: bool,
    is_directory: bool,
}

/// Complete native source and probe graphs returned by one or more formatter processes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Discovery {
    source_digests: BTreeMap<String, String>,
    modules: ModuleGraph,
    leaves: LeafGraph,
    probes: ProbeGraph,
    unchanged: bool,
}

/// Identifies a clean, context-preserving formatter run over verified direct leaves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LeafCertificate {
    schema: String,
    version: u32,
    root: String,
    leaves: Vec<CertifiedLeaf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CertifiedLeaf {
    leaf: String,
    topology: String,
    inputs: crate::path_utils::LeafInputs,
}

/// Separates an unchanged proof from a write that still needs read-only verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeafCertificateKind {
    Unchanged,
    Rewritten,
}

/// Preserves the previously verified ownership of a uniquely changed direct child.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ChangedLeaf {
    root: String,
    path: String,
    topology: String,
}

/// Couples the previous successful snapshot with the current filesystem observations.
struct Plan {
    cache_path: PathBuf,
    previous: Option<Snapshot>,
    current: Snapshot,
}

/// Enables incremental formatting by default unless its switch explicitly opts out.
pub(super) fn enabled() -> bool {
    incremental_formatting_enabled(env::var(ENABLE_ENVIRONMENT))
}

/// Resolves the Ohm default without accepting malformed or non-Unicode overrides.
fn incremental_formatting_enabled(value: Result<String, env::VarError>) -> bool {
    match value {
        Ok(value) => matches!(value.as_str(), "1" | "true"),
        Err(env::VarError::NotPresent) => true,
        Err(env::VarError::NotUnicode(_)) => false,
    }
}

/// Formats only invalidated targets while preserving normal output and fail-closed semantics.
///
/// Read-only checks and unchanged writes publish their clean authoritative proof immediately;
/// rewritten sources still require a second pass before updating the cache.
pub(super) fn format(
    targets: &BTreeSet<Target>,
    arguments: &[String],
    verbosity: Verbosity,
    manifest_path: Option<&Path>,
) -> Result<i32, io::Error> {
    if env::var_os("RUSTFMT_LOG").is_some() {
        trace("formatting the complete target to preserve formatter logging");
        return run_rustfmt(targets, arguments, verbosity);
    }

    if verbosity == Verbosity::Verbose || has_observable_emit_mode(arguments) {
        trace("falling back to complete formatting for observable output");
        return run_rustfmt(targets, arguments, verbosity);
    }

    let cache_lock = match lock_cache(manifest_path) {
        Ok(lock) => lock,
        Err(error) => {
            trace(&format!("falling back to complete formatting: {error}"));
            return run_rustfmt(targets, arguments, verbosity);
        }
    };

    let plan = match Plan::prepare(targets, arguments, manifest_path) {
        Ok(plan) => plan,
        Err(error) => {
            drop(cache_lock);
            trace(&format!("falling back to complete formatting: {error}"));
            return run_rustfmt(targets, arguments, verbosity);
        }
    };

    let mut changed_roots = plan.changed_targets(arguments);
    if changed_roots.is_empty() {
        trace(&format!(
            "cache hit: {} unchanged packages",
            plan.current.packages.len()
        ));
        return Ok(SUCCESS);
    }

    let mut changed_targets: BTreeSet<_> = targets
        .iter()
        .filter(|target| {
            target
                .path
                .to_str()
                .is_some_and(|path| changed_roots.contains(path))
        })
        .cloned()
        .collect();
    if changed_targets.len() != changed_roots.len() {
        trace("falling back to complete formatting for an ambiguous target");
        return run_rustfmt(targets, arguments, verbosity);
    }

    // Preserve the piped stderr of an ordinary incremental check, even if stderr
    // is a terminal. Replaying without a manifest would otherwise enable colors.
    let replay_check = || {
        run_rustfmt_with_output(
            targets,
            arguments,
            verbosity,
            RustfmtOutputMode::ForwardDiagnostics,
            None,
            None,
        )
        .map(|output| output.status)
    };
    let combined = changed_targets.len() < targets.len()
        && plan
            .previous
            .as_ref()
            .is_some_and(|previous| previous.configuration != plan.current.configuration);
    let changed_packages: BTreeSet<_> = changed_targets
        .iter()
        .map(|target| target.package_root.as_path())
        .collect();
    trace(&format!(
        "formatting {} of {} packages ({} of {} targets)",
        changed_packages.len(),
        plan.current.packages.len(),
        changed_targets.len(),
        targets.len()
    ));

    // A failed check can return before consuming another edition's manifest.
    let Some(manifests) = plan
        .cache_path
        .parent()
        .and_then(|directory| tempfile::tempdir_in(directory).ok())
    else {
        trace("falling back to complete formatting without a module manifest directory");
        return run_rustfmt(targets, arguments, verbosity);
    };
    let changed_leaves = plan.changed_leaves(&changed_roots);
    let requested_modules = changed_leaves.as_ref().map(|leaves| {
        leaves
            .iter()
            .map(|leaf| (PathBuf::from(&leaf.path), leaf.topology.clone()))
            .collect::<Vec<_>>()
    });
    let batch = changed_leaves
        .as_ref()
        .is_some_and(|leaves| leaves.len() > 1);
    let check_only = has_rustfmt_check(arguments);
    let partial_write = !check_only && changed_targets.len() < targets.len();
    let reformat_all = || {
        trace("reformatting all targets after a write changed a skipped source");
        run_rustfmt(targets, arguments, verbosity)
    };
    let mut output = run_rustfmt_with_output(
        &changed_targets,
        arguments,
        verbosity,
        if batch || combined {
            RustfmtOutputMode::CaptureQuietly
        } else if partial_write {
            RustfmtOutputMode::DeferDiagnostics
        } else {
            RustfmtOutputMode::Inherit
        },
        Some((manifests.path(), &plan.current)),
        requested_modules.as_deref(),
    )?;
    if output.status != SUCCESS || output.emitted_diagnostics {
        if combined {
            trace("reformatting all targets after an unsuccessful partial check");
            return replay_check();
        }
        // Rustfmt can write through an alias before reporting a warning or error.
        // Only print the diagnostics of the run whose result we return.
        if partial_write && plan.current.skipped_source_changed(&changed_roots, None) {
            return reformat_all();
        }
        if !output.deferred_diagnostics.is_empty() {
            io::stderr()
                .lock()
                .write_all(&output.deferred_diagnostics)?;
        }
        if batch {
            trace(
                "reformatting the complete target after a leaf batch failed or emitted diagnostics",
            );
            return run_rustfmt(&changed_targets, arguments, verbosity);
        }
        trace("retaining the previous cache after formatter errors or diagnostics");
        return Ok(output.status);
    }

    let leaf_certificate = changed_leaves.as_ref().and_then(|leaves| {
        read_leaf_certificate(&output.module_manifests, leaves, &plan.current).ok()
    });
    let rewritten_leaf = leaf_certificate == Some(LeafCertificateKind::Rewritten);
    if let Some(leaves) = changed_leaves.as_ref() {
        if leaf_certificate == Some(LeafCertificateKind::Unchanged) {
            match Snapshot::capture_from_snapshot(
                Some(&plan.current),
                targets,
                arguments,
                manifest_path,
                None,
            ) {
                Ok(updated) if updated == plan.current => {
                    trace(&format!(
                        "formatted {} unchanged direct leaves",
                        leaves.len()
                    ));
                    if let Err(error) = write_cache(&plan.cache_path, &updated) {
                        trace(&format!("could not update the formatting cache: {error}"));
                    }
                }
                Ok(_) => {
                    trace("reformatting the complete target after a concurrent descendant edit");
                    return run_rustfmt(&changed_targets, arguments, verbosity);
                }
                Err(error) => {
                    trace(&format!(
                        "reformatting the complete target after unverifiable leaf inputs: {error}"
                    ));
                    return run_rustfmt(&changed_targets, arguments, verbosity);
                }
            }
            return Ok(output.status);
        }
    }

    let mut discovered = if rewritten_leaf {
        trace("formatted one direct leaf with a pending write certificate");
        // Reuse the cached graph only after validating that the requested leaf
        // alone changed, a read-only pass proves it clean, and the full snapshot is stable.
        Discovery {
            source_digests: BTreeMap::new(),
            modules: ModuleGraph::new(),
            leaves: LeafGraph::new(),
            probes: ProbeGraph::new(),
            unchanged: false,
        }
    } else {
        match read_module_manifests(&output.module_manifests, &changed_targets) {
            Ok(discovered) => discovered,
            Err(error) => {
                // A skipped root can prevent discovery even if another root wrote
                // a module shared with a target we left out of this invocation.
                if partial_write && plan.current.skipped_source_changed(&changed_roots, None) {
                    return reformat_all();
                }
                if combined {
                    trace("reformatting all targets without an authoritative partial check");
                    return replay_check();
                }
                if changed_leaves.is_some() {
                    trace(&format!(
                        "reformatting the target without an authoritative leaf proof: {error}"
                    ));
                    return run_rustfmt(&changed_targets, arguments, verbosity);
                }
                trace(&format!(
                    "not caching without a complete authoritative module manifest: {error}"
                ));
                return Ok(output.status);
            }
        }
    };

    let mut modules = plan.current.module_graph();
    if !rewritten_leaf && discovers_new_shared_owner(&modules, &discovered.modules, &changed_roots)
    {
        trace("reformatting all targets after discovering a new shared module owner");
        changed_targets = targets.clone();
        changed_roots = plan
            .current
            .packages
            .values()
            .flat_map(|package| package.targets.keys().map(String::as_str))
            .collect();
        output = run_rustfmt_with_output(
            &changed_targets,
            arguments,
            verbosity,
            RustfmtOutputMode::Inherit,
            Some((manifests.path(), &plan.current)),
            None,
        )?;
        if output.status != SUCCESS || output.emitted_diagnostics {
            return Ok(output.status);
        }
        discovered = match read_module_manifests(&output.module_manifests, &changed_targets) {
            Ok(discovered) => discovered,
            Err(error) => {
                trace(&format!(
                    "not caching without a complete authoritative module manifest: {error}"
                ));
                return Ok(output.status);
            }
        };
    }

    let unchanged = discovered.unchanged;
    let mut leaves = plan.current.leaf_graph();
    let mut probes = plan.current.probe_graph();
    modules.extend(discovered.modules);
    leaves.extend(discovered.leaves);
    probes.extend(discovered.probes);
    let snapshot = Snapshot::capture(
        targets,
        arguments,
        manifest_path,
        &modules,
        &leaves,
        &probes,
        None,
    );
    // A skipped target may have changed while the formatter was running.
    // Revalidate both the snapshot and the byte proofs before accepting a
    // partial result across a Cargo configuration edit.
    if combined
        && changed_targets.len() < targets.len()
        && !snapshot.as_ref().is_ok_and(|updated| {
            plan.confirm_partial_check(updated, &changed_roots, arguments)
                && updated.probe_graph() == probes
                && updated.matches_source_inputs(&modules)
        })
    {
        trace("reformatting all targets after a concurrent partial-check input change");
        let status = replay_check()?;
        if status == SUCCESS {
            plan.discard_previous_graph();
        }
        return Ok(status);
    }
    match snapshot {
        Ok(updated)
            if plan.can_record(&updated, &changed_roots, check_only || unchanged)
                && updated.matches_probes(&probes)
                && (!rewritten_leaf
                    || plan.can_record_leaf_rewrite(
                        &updated,
                        &changed_roots,
                        changed_leaves.as_deref().unwrap_or_default(),
                    )) =>
        {
            let Some(verification_targets) = plan.verification_targets(
                &updated,
                !rewritten_leaf
                    && (check_only || unchanged)
                    && updated.matches_source_inputs(&modules),
                targets,
                &changed_targets,
            ) else {
                if check_only {
                    trace("caching a clean read-only formatter pass without reverification");
                } else {
                    trace("caching an unchanged formatter pass without reverification");
                }
                let mut updated = updated;
                if arguments == ["--check"]
                    && changed_targets == *targets
                    && changed_leaves.is_none()
                {
                    updated.source_digests = discovered.source_digests;
                }
                if let Err(error) = write_cache(&plan.cache_path, &updated) {
                    trace(&format!("could not update the formatting cache: {error}"));
                }
                return Ok(output.status);
            };

            let verification_leaves = if rewritten_leaf {
                changed_leaves.clone()
            } else {
                Plan::changed_leaves_between(&plan.current, &updated, &changed_roots)
            };
            let verification_modules = verification_leaves.as_ref().map(|leaves| {
                leaves
                    .iter()
                    .map(|leaf| (PathBuf::from(&leaf.path), leaf.topology.clone()))
                    .collect::<Vec<_>>()
            });
            if let Some(leaves) = verification_leaves.as_ref() {
                trace(&format!(
                    "verifying {} rewritten direct leaves",
                    leaves.len()
                ));
            }
            let verification = verify_formatted_targets(
                verification_targets,
                arguments,
                (manifests.path(), &updated),
                verification_modules.as_deref(),
            )?;
            if verification.emitted_diagnostics {
                trace("not caching a formatter invocation that emitted diagnostics");
                return Ok(output.status);
            }
            if verification.status != SUCCESS {
                trace("not caching files changed concurrently with formatting");
                return Ok(output.status);
            }
            let certified_leaves = verification_leaves.as_ref().is_some_and(|leaves| {
                read_leaf_certificate(&verification.module_manifests, leaves, &updated)
                    .is_ok_and(|kind| kind == LeafCertificateKind::Unchanged)
            });
            if certified_leaves {
                trace("verified rewritten direct leaves with authoritative certificates");
            } else {
                if rewritten_leaf {
                    trace("not caching without an unchanged leaf proof");
                    return Ok(output.status);
                }
                let verification_discovery = match read_module_manifests(
                    &verification.module_manifests,
                    verification_targets,
                ) {
                    Ok(discovery) => discovery,
                    Err(error) => {
                        trace(&format!(
                            "not caching without a complete verification module manifest: {error}"
                        ));
                        return Ok(output.status);
                    }
                };
                if !discovery_matches(&verification_discovery, &updated) {
                    trace("not caching a module graph changed concurrently with formatting");
                    return Ok(output.status);
                }
            }

            let verified = match Snapshot::capture(
                targets,
                arguments,
                manifest_path,
                &modules,
                &leaves,
                &probes,
                None,
            ) {
                Ok(verified) if verified == updated => verified,
                Ok(_) => {
                    trace("not caching files changed concurrently with formatting");
                    return Ok(output.status);
                }
                Err(error) => {
                    trace(&format!("could not verify formatted files: {error}"));
                    return Ok(output.status);
                }
            };

            if let Err(error) = write_cache(&plan.cache_path, &verified) {
                trace(&format!("could not update the formatting cache: {error}"));
            }
        }
        snapshot => {
            // A hard link can change a skipped source even when the paths differ.
            // Check its metadata directly if a new configuration prevented capture.
            if !check_only
                && !unchanged
                && changed_targets.len() < targets.len()
                && plan
                    .current
                    .skipped_source_changed(&changed_roots, snapshot.as_ref().ok())
            {
                return reformat_all();
            }
            match snapshot {
                Ok(_) => trace("not caching files changed concurrently with formatting"),
                Err(error) => trace(&format!("could not verify formatted files: {error}")),
            }
            if check_only {
                plan.discard_previous_graph();
            }
            if rewritten_leaf {
                return run_rustfmt(&changed_targets, arguments, verbosity);
            }
        }
    }

    Ok(output.status)
}

/// Consumes only a regular, exact-root certificate published by the trusted formatter.
fn read_leaf_certificate(
    paths: &[PathBuf],
    selected: &[ChangedLeaf],
    snapshot: &Snapshot,
) -> io::Result<LeafCertificateKind> {
    let [path] = paths else {
        return Err(unsupported(
            "an incremental leaf needs exactly one certificate",
        ));
    };
    if !fs::symlink_metadata(path)?.file_type().is_file() {
        return Err(unsupported(
            "the incremental leaf certificate is not a regular file",
        ));
    }
    let file = File::open(path)?;
    let certificate: LeafCertificate =
        serde_json::from_reader(io::BufReader::new(file)).map_err(io::Error::other)?;
    let kind = match certificate.version {
        LEAF_CERTIFICATE_VERSION => LeafCertificateKind::Unchanged,
        LEAF_WRITE_CERTIFICATE_VERSION if selected.len() == 1 => LeafCertificateKind::Rewritten,
        _ => {
            return Err(unsupported(
                "unsupported incremental leaf certificate version",
            ));
        }
    };
    let sources = snapshot
        .packages
        .values()
        .find_map(|package| package.targets.get(&certificate.root))
        .ok_or_else(|| unsupported("missing snapshot for direct-module certificate"))?;
    if certificate.schema != LEAF_CERTIFICATE_SCHEMA
        || selected.is_empty()
        || selected.iter().any(|leaf| leaf.root != certificate.root)
        || certificate.leaves.len() != selected.len()
        || certificate
            .leaves
            .iter()
            .zip(selected)
            .any(|(proof, leaf)| {
                proof.leaf != leaf.path
                    || sources.get(&leaf.root) != Some(&proof.inputs.root)
                    || sources.get(&leaf.path) != Some(&proof.inputs.leaf)
                    || proof.topology != leaf.topology
                    || !valid_topology_digest(&proof.topology)
                    || !canonical_module_path(&proof.leaf)
                        .is_ok_and(|canonical| canonical == Path::new(&proof.leaf))
            })
        || canonical_module_path(&certificate.root)? != Path::new(&certificate.root)
    {
        return Err(unsupported(
            "the incremental leaf certificate does not match its target",
        ));
    }
    fs::remove_file(path)?;
    Ok(kind)
}

/// Accepts only the exact lowercase SHA-256 domain used by the trusted producer.
fn valid_topology_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

/// Serializes cache discovery, formatting, verification, and publication across processes.
fn lock_cache(manifest_path: Option<&Path>) -> io::Result<File> {
    let directory = cache_directory(manifest_path)?;
    fs::create_dir_all(&directory)?;
    lock_cache_file(&directory.join(".lock"))
}

/// Acquires the cache's own regular lock file without following a link to another inode.
fn lock_cache_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    options
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(not(any(unix, windows)))]
    if path.is_symlink() {
        return Err(unsupported("the formatter cache lock is a symbolic link"));
    }

    let lock = options.open(path)?;
    let metadata = lock.metadata()?;
    if !metadata.is_file() {
        return Err(unsupported(
            "the formatter cache lock is not a regular file",
        ));
    }
    #[cfg(unix)]
    let links = std::os::unix::fs::MetadataExt::nlink(&metadata);
    #[cfg(windows)]
    let links = winapi_util::file::information(&lock)?.number_of_links();
    #[cfg(any(unix, windows))]
    if links != 1 {
        return Err(unsupported(
            "the formatter cache lock has extra or missing links",
        ));
    }

    lock.lock()?;
    Ok(lock)
}

/// Silently rechecks formatted targets or leaves with authoritative producer output.
fn verify_formatted_targets(
    targets: &BTreeSet<Target>,
    arguments: &[String],
    manifest_inputs: (&Path, &Snapshot),
    changed_modules: Option<&[(PathBuf, String)]>,
) -> io::Result<RustfmtOutput> {
    let check_arguments = verification_arguments(arguments);
    run_rustfmt_with_output(
        targets,
        &check_arguments,
        Verbosity::Quiet,
        RustfmtOutputMode::CaptureQuietly,
        Some(manifest_inputs),
        changed_modules,
    )
}

/// Checks that the read-only pass saw the versions in the snapshot we plan to
/// publish. Only the targets selected for verification appear in the discovery.
fn discovery_matches(discovered: &Discovery, snapshot: &Snapshot) -> bool {
    let mut verified = 0;
    for package in snapshot.packages.values() {
        for (root, sources) in &package.targets {
            let Some(files) = discovered.modules.get(root) else {
                continue;
            };
            if files != sources
                || discovered.leaves.get(root) != package.leaves.get(root)
                || discovered.probes.get(root) != package.probes.get(root)
            {
                return false;
            }
            verified += 1;
        }
    }
    verified == discovered.modules.len()
        && verified == discovered.leaves.len()
        && verified == discovered.probes.len()
}

/// Detects newly discovered modules that also belong to a previously unselected target.
fn discovers_new_shared_owner(
    previous: &ModuleGraph,
    discovered: &ModuleGraph,
    selected: &BTreeSet<&str>,
) -> bool {
    // A complete formatting pass has no other owners to discover. For a
    // partial pass, filter roots once instead of for every new file.
    let unselected: Vec<_> = previous
        .iter()
        .filter(|(root, _)| !selected.contains(root.as_str()))
        .map(|(_, files)| files)
        .collect();
    if unselected.is_empty() {
        return false;
    }
    discovered.iter().any(|(root, files)| {
        let old_files = previous.get(root);
        files.keys().any(|file| {
            !old_files.is_some_and(|previous| previous.contains_key(file))
                && unselected.iter().any(|other| other.contains_key(file))
        })
    })
}

/// Normalizes file-emission options before inserting the otherwise incompatible `--check`.
fn verification_arguments(arguments: &[String]) -> Vec<String> {
    let mut normalized = Vec::with_capacity(arguments.len() + 1);
    for (argument, values) in rustfmt_options(arguments) {
        if argument == "--emit=files"
            || (argument == "--emit" && values.first().is_some_and(|mode| mode == "files"))
        {
            continue;
        }
        normalized.push(argument.to_owned());
        normalized.extend_from_slice(values);
    }

    if !has_rustfmt_check(&normalized) {
        add_rustfmt_options(&mut normalized, &["--check"]);
    }
    normalized
}

impl Plan {
    /// Removing a module declaration without deleting its file can make the old graph
    /// disagree with every successful check. Keep the concurrent-edit guards, but let
    /// the next check rediscover its inputs from scratch. The cache lock is still held.
    fn discard_previous_graph(&self) {
        if self.previous.is_some() {
            if let Err(error) = fs::remove_file(&self.cache_path) {
                trace(&format!(
                    "could not discard the old formatting graph: {error}"
                ));
            }
        }
    }

    /// Restores a matching snapshot, falling back to root-only discovery if its graph vanished.
    fn prepare(
        targets: &BTreeSet<Target>,
        arguments: &[String],
        manifest_path: Option<&Path>,
    ) -> io::Result<Self> {
        if targets.is_empty() {
            return Err(unsupported("there are no formatter targets to cache"));
        }
        if env::var_os(MODULE_MANIFEST_ENVIRONMENT).is_some()
            || env::var_os(CHANGED_MODULE_ENVIRONMENT).is_some()
            || env::var_os(MODULE_TOPOLOGY_ENVIRONMENT).is_some()
            || env::var_os(MODULE_WRITE_ENVIRONMENT).is_some()
        {
            return Err(unsupported(
                "an external formatter handoff request cannot be cached safely",
            ));
        }

        let invocation = invocation_key(targets, arguments)?;
        let directory = cache_directory(manifest_path)?;
        let cache_path = directory.join(format!("{invocation}.json"));
        let mut previous = read_cache(&cache_path, &invocation)?;
        let current = match Snapshot::capture_from_snapshot(
            previous.as_ref(),
            targets,
            arguments,
            manifest_path,
            Some(&invocation),
        ) {
            Ok(current) => current,
            Err(_) if previous.is_some() => {
                trace("rediscovering an unavailable cached module graph");
                previous = None;
                Snapshot::capture_from_snapshot(
                    None,
                    targets,
                    arguments,
                    manifest_path,
                    Some(&invocation),
                )?
            }
            Err(error) => return Err(error),
        };

        Ok(Self {
            cache_path,
            previous,
            current,
        })
    }

    /// Expands invalidations transitively across targets that share parser-loaded files.
    fn changed_targets(&self, arguments: &[String]) -> BTreeSet<&str> {
        let all = || {
            self.current
                .packages
                .values()
                .flat_map(|package| package.targets.keys().map(String::as_str))
                .collect()
        };

        let Some(previous) = self.previous.as_ref() else {
            return all();
        };
        if previous.version != CACHE_VERSION
            || previous.invocation != self.current.invocation
            || !previous.same_formatter_configuration(&self.current, arguments)
            || previous.packages.len() != self.current.packages.len()
        {
            return all();
        }

        let mut changed: BTreeSet<_> = self
            .current
            .packages
            .iter()
            .flat_map(|(package_path, package)| {
                package.targets.iter().filter_map(|(target_path, files)| {
                    let previous_package = previous.packages.get(package_path);
                    let previous_files =
                        previous_package.and_then(|previous| previous.targets.get(target_path));
                    let previous_probes =
                        previous_package.and_then(|previous| previous.probes.get(target_path));
                    let current_probes = package.probes.get(target_path);
                    (previous_files != Some(files) || previous_probes != current_probes)
                        .then_some(target_path.as_str())
                })
            })
            .collect();

        if changed.is_empty() {
            return changed;
        }

        loop {
            let shared_files: HashSet<_> = self
                .current
                .packages
                .values()
                .flat_map(|package| {
                    package
                        .targets
                        .iter()
                        .filter(|(target, _)| changed.contains(target.as_str()))
                        .flat_map(|(_, files)| files.keys().map(String::as_str))
                })
                .collect();
            let additional: Vec<_> = self
                .current
                .packages
                .values()
                .flat_map(|package| {
                    package.targets.iter().filter_map(|(target, files)| {
                        (!changed.contains(target.as_str())
                            && files
                                .keys()
                                .any(|path| shared_files.contains(path.as_str())))
                        .then_some(target.as_str())
                    })
                })
                .collect();
            if additional.is_empty() {
                return changed;
            }
            changed.extend(additional);
        }
    }

    fn confirm_partial_check(
        &self,
        updated: &Snapshot,
        changed: &BTreeSet<&str>,
        arguments: &[String],
    ) -> bool {
        updated.configuration == self.current.configuration
            && self.can_record(updated, changed, true)
            && self
                .previous
                .as_ref()
                .is_some_and(|previous| previous.same_formatter_configuration(updated, arguments))
    }

    /// Selects verified direct leaves changed since the last clean invocation.
    fn changed_leaves(&self, changed_roots: &BTreeSet<&str>) -> Option<Vec<ChangedLeaf>> {
        Self::changed_leaves_between(self.previous.as_ref()?, &self.current, changed_roots)
    }

    /// Selects verified direct leaves with no alternate owners or source-graph changes.
    fn changed_leaves_between(
        previous: &Snapshot,
        current: &Snapshot,
        changed_roots: &BTreeSet<&str>,
    ) -> Option<Vec<ChangedLeaf>> {
        if changed_roots.len() != 1 {
            return None;
        }
        if previous.configuration != current.configuration {
            return None;
        }
        let root = (*changed_roots.iter().next()?).to_owned();
        let (package_path, current_package) = current
            .packages
            .iter()
            .find(|(_, package)| package.targets.contains_key(&root))?;
        let previous_package = previous.packages.get(package_path)?;
        let previous_sources = previous_package.targets.get(&root)?;
        let current_sources = current_package.targets.get(&root)?;
        if previous_sources.len() != current_sources.len()
            || previous_package.probes.get(&root) != current_package.probes.get(&root)
            || previous_package.leaves.get(&root) != current_package.leaves.get(&root)
            || previous_sources.get(&root) != current_sources.get(&root)
        {
            return None;
        }

        let changes = current_sources
            .iter()
            .filter(|(path, fingerprint)| previous_sources.get(*path) != Some(*fingerprint))
            .map(|(path, _)| {
                if path == &root {
                    return None;
                }
                let topology = previous_package.leaves.get(&root)?.get(path)?.clone();
                let owners = current
                    .packages
                    .values()
                    .flat_map(|package| package.targets.values())
                    .filter(|sources| sources.contains_key(path))
                    .count();
                (owners == 1).then(|| ChangedLeaf {
                    root: root.clone(),
                    path: path.clone(),
                    topology,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        // Every selected leaf still validates its crate-root context. Avoid
        // batching when too few untouched siblings remain to repay that work.
        if changes.is_empty()
            || (changes.len() > 1 && current_sources.len() < changes.len().saturating_mul(3))
        {
            return None;
        }
        env::join_paths(changes.iter().map(|leaf| Path::new(&leaf.path))).ok()?;
        Some(changes)
    }

    /// Allows a pending leaf write to change only its originally selected source.
    fn can_record_leaf_rewrite(
        &self,
        updated: &Snapshot,
        changed_roots: &BTreeSet<&str>,
        selected: &[ChangedLeaf],
    ) -> bool {
        selected.len() == 1
            && self.can_record(updated, changed_roots, false)
            && (updated == &self.current
                || Self::changed_leaves_between(&self.current, updated, changed_roots)
                    .is_some_and(|changes| changes.iter().all(|leaf| selected.contains(leaf))))
    }

    /// A newly discovered configuration can affect targets outside the initial formatting pass.
    fn verification_targets<'a>(
        &self,
        updated: &Snapshot,
        clean: bool,
        targets: &'a BTreeSet<Target>,
        changed: &'a BTreeSet<Target>,
    ) -> Option<&'a BTreeSet<Target>> {
        if self.current.configuration != updated.configuration {
            Some(targets)
        } else {
            (!clean).then_some(changed)
        }
    }

    /// Rejects concurrent source/configuration changes while allowing newly discovered configs.
    fn can_record(
        &self,
        updated: &Snapshot,
        changed_targets: &BTreeSet<&str>,
        check_only: bool,
    ) -> bool {
        if updated.version != CACHE_VERSION
            || updated.invocation != self.current.invocation
            || self
                .current
                .configuration
                .iter()
                .any(|(path, digest)| updated.configuration.get(path) != Some(digest))
            || updated.packages.len() != self.current.packages.len()
        {
            return false;
        }

        self.current.packages.iter().all(|(package_path, package)| {
            let Some(updated_package) = updated.packages.get(package_path) else {
                return false;
            };
            if package.targets.len() != updated_package.targets.len() {
                return false;
            }
            if package.probes.len() != updated_package.probes.len() {
                return false;
            }
            if package.leaves.len() != updated_package.leaves.len() {
                return false;
            }

            package.targets.iter().all(|(target_path, files)| {
                let Some(updated_files) = updated_package.targets.get(target_path) else {
                    return false;
                };
                if !changed_targets.contains(target_path.as_str()) {
                    return files == updated_files
                        && package.leaves.get(target_path)
                            == updated_package.leaves.get(target_path)
                        && package.probes.get(target_path)
                            == updated_package.probes.get(target_path);
                }
                !check_only
                    || files
                        .iter()
                        .all(|(path, digest)| updated_files.get(path) == Some(digest))
            })
        })
    }
}

/// Borrows one target's source ownership and resolution data during a fresh observation.
struct TargetGraph<'a, Paths> {
    paths: Option<Paths>,
    leaves: Option<&'a BTreeMap<String, String>>,
    probes: Option<&'a BTreeMap<String, ProbeObservation>>,
}

impl Snapshot {
    fn source_digest(
        sources: &BTreeMap<String, SourceFingerprint>,
        buffer: &mut [u8; 65_536],
    ) -> io::Result<String> {
        let mut digest = Sha256::new();
        for path in sources.keys() {
            let mut source = blake3::Hasher::new();
            // A regular module can be replaced after we capture its metadata.
            // Do not wait for a FIFO writer while holding the snapshot lock.
            let mut options = OpenOptions::new();
            options.read(true);
            #[cfg(unix)]
            options.custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32);
            let mut file = options.open(path)?;
            if !file.metadata()?.is_file() {
                return Err(unsupported("the module is no longer a regular file"));
            }
            // Keep the wide reads of Hasher::update_reader without zeroing
            // its 64 KiB buffer for every source. Only hash the bytes read.
            loop {
                match file.read(buffer) {
                    Ok(0) => break,
                    Ok(n) => {
                        source.update(&buffer[..n]);
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error),
                }
            }
            digest.update(source.finalize().as_bytes());
        }
        Ok(format!("{:x}", digest.finalize()))
    }

    #[cfg(test)]
    fn record_source_digests(&mut self) {
        let mut buffer = [0; 65_536];
        for package in self.packages.values() {
            for (root, sources) in &package.targets {
                if let Ok(digest) = Self::source_digest(sources, &mut buffer) {
                    self.source_digests.insert(root.clone(), digest);
                }
            }
        }
    }

    /// Cargo metadata is fresh and the invocation binds the effective targets and editions.
    /// For combined Cargo and source edits, skip a target only with proof of the original
    /// parser bytes. Never carry this proof forward from a partially checked snapshot.
    fn same_formatter_configuration(&self, other: &Self, arguments: &[String]) -> bool {
        if self.configuration == other.configuration {
            return true;
        }
        if self.source_digests.is_empty()
            || arguments != ["--check"]
            || self.invocation != other.invocation
            || self.configuration.len() != other.configuration.len()
        {
            return false;
        }

        for ((path, old), (other_path, new)) in self.configuration.iter().zip(&other.configuration)
        {
            if path != other_path {
                return false;
            }
            if old == new {
                continue;
            }
            if !matches!(
                Path::new(path).file_name().and_then(|name| name.to_str()),
                Some("Cargo.toml" | "Cargo.lock")
            ) || !matches!(
                (old.rsplit_once(':'), new.rsplit_once(':')),
                (Some((a, _)), Some((b, _))) if a == b
            ) {
                return false;
            }
        }
        if !other.packages.iter().any(|(name, package)| {
            self.packages
                .get(name)
                .is_some_and(|old| old.targets != package.targets)
        }) {
            return false;
        }
        let mut buffer = [0; 65_536];
        for (name, package) in &other.packages {
            for (root, sources) in &package.targets {
                let previous = self.packages.get(name).and_then(|p| p.targets.get(root));
                if previous == Some(sources)
                    && !Self::source_digest(sources, &mut buffer)
                        .is_ok_and(|digest| self.source_digests.get(root) == Some(&digest))
                {
                    return false;
                }
            }
        }
        true
    }

    /// Identifies the expected configuration for each file in rustfmt's argument
    /// order using the configuration files already captured in this snapshot.
    pub(super) fn configuration_digest(&self, files: &[&PathBuf], arguments: &[String]) -> String {
        use crate::path_utils::{CONFIG_FILE_NAMES, configuration_directories, hash_configuration};
        let identity = |path: &Path| self.configuration.get(path.to_str()?);
        let in_directory = |dir: &Path| {
            CONFIG_FILE_NAMES
                .iter()
                .find_map(|name| identity(&dir.join(name)))
        };
        let explicit = explicit_configuration_paths(arguments)
            .next()
            .and_then(|path| {
                let path = env::current_dir().ok()?.join(path);
                identity(&path).or_else(|| in_directory(&path))
            });
        let mut digest = Sha256::new();
        for file in files {
            let selected = explicit.or_else(|| {
                configuration_directories(file.parent()?).find_map(|dir| in_directory(&dir))
            });
            hash_configuration(&mut digest, selected.map_or("", String::as_str));
        }
        format!("{:x}", digest.finalize())
    }

    /// Replays cached ownership without copying its source, leaf, and probe graphs.
    fn capture_from_snapshot(
        previous: Option<&Self>,
        targets: &BTreeSet<Target>,
        arguments: &[String],
        manifest_path: Option<&Path>,
        invocation: Option<&str>,
    ) -> io::Result<Self> {
        Self::capture_with(
            targets,
            arguments,
            manifest_path,
            invocation,
            |package, target| {
                let package = previous.and_then(|snapshot| snapshot.packages.get(package));
                TargetGraph {
                    paths: package
                        .and_then(|package| package.targets.get(target))
                        .map(BTreeMap::keys),
                    leaves: package.and_then(|package| package.leaves.get(target)),
                    probes: package.and_then(|package| package.probes.get(target)),
                }
            },
        )
    }

    /// Observes newly discovered ownership alongside the unchanged target graphs.
    fn capture(
        targets: &BTreeSet<Target>,
        arguments: &[String],
        manifest_path: Option<&Path>,
        modules: &ModuleGraph,
        leaves: &LeafGraph,
        probes: &ProbeGraph,
        invocation: Option<&str>,
    ) -> io::Result<Self> {
        Self::capture_with(
            targets,
            arguments,
            manifest_path,
            invocation,
            |_, target| TargetGraph {
                paths: modules.get(target).map(BTreeMap::keys),
                leaves: leaves.get(target),
                probes: probes.get(target),
            },
        )
    }

    /// Observes authoritative sources once each and discovers all effective formatter settings.
    fn capture_with<'a, Paths: Iterator<Item = &'a String>>(
        targets: &'a BTreeSet<Target>,
        arguments: &[String],
        manifest_path: Option<&Path>,
        invocation: Option<&str>,
        graph: impl Fn(&str, &str) -> TargetGraph<'a, Paths>,
    ) -> io::Result<Self> {
        let mut packages = BTreeMap::new();
        let mut file_fingerprints = HashMap::new();
        let mut observed_probes = HashMap::new();
        let mut configuration_directories = HashSet::new();

        for target in targets {
            let package_path = path_string(&target.package_root)?;
            let target_path = target
                .path
                .to_str()
                .ok_or_else(|| unsupported("a formatter path is not valid UTF-8"))?;
            let graph = graph(&package_path, target_path);
            let root_only = graph.paths.is_none().then_some(target_path);
            let paths = graph
                .paths
                .into_iter()
                .flatten()
                .map(String::as_str)
                .chain(root_only);

            configuration_directories.insert(target.package_root.as_path());
            // Both graphs provide sorted keys. Collect the maps in bulk so we
            // don't search a growing tree for each path with a common prefix.
            let sources = paths
                .map(|path| {
                    let fingerprint = match file_fingerprints.entry(path) {
                        Entry::Occupied(entry) => *entry.get(),
                        Entry::Vacant(entry) => {
                            let (_, metadata) = canonical_module_file(path)?;
                            observed_probes
                                .entry(path)
                                .or_insert(ProbeObservation::File);
                            *entry.insert(SourceFingerprint::from_metadata(&metadata)?)
                        }
                    };
                    if let Some(parent) = Path::new(path).parent() {
                        configuration_directories.insert(parent);
                    }
                    Ok((path.to_owned(), fingerprint))
                })
                .collect::<io::Result<BTreeMap<_, _>>>()?;
            if !sources.contains_key(target_path) {
                return Err(unsupported(
                    "an authoritative module graph omits its target root",
                ));
            }
            if graph.leaves.is_some_and(|leaves| {
                leaves.contains_key(target_path)
                    || leaves.keys().any(|path| !sources.contains_key(path))
                    || leaves.values().any(|digest| !valid_topology_digest(digest))
            }) {
                return Err(unsupported(
                    "an authoritative leaf graph escapes its formatter target",
                ));
            }

            let target_probes = graph
                .probes
                .into_iter()
                .flat_map(BTreeMap::keys)
                .map(|path| {
                    let observation = match observed_probes.entry(path.as_str()) {
                        Entry::Occupied(entry) => entry.into_mut(),
                        Entry::Vacant(entry) => entry.insert(observe_module_probe(path)?),
                    };
                    Ok((path.to_owned(), observation.clone()))
                })
                .collect::<io::Result<BTreeMap<_, _>>>()?;

            let package = packages
                .entry(package_path)
                .or_insert_with(|| PackageSnapshot {
                    targets: BTreeMap::new(),
                    leaves: BTreeMap::new(),
                    probes: BTreeMap::new(),
                });
            package.targets.insert(target_path.to_owned(), sources);
            package.leaves.insert(
                target_path.to_owned(),
                graph.leaves.cloned().unwrap_or_default(),
            );
            package.probes.insert(target_path.to_owned(), target_probes);
        }

        let current_directory = env::current_dir()?.canonicalize()?;
        configuration_directories.insert(current_directory.as_path());
        // Keep filesystem probes and error reporting in deterministic path order.
        let mut configuration_directories: Vec<_> = configuration_directories.into_iter().collect();
        configuration_directories.sort_unstable();
        let mut configuration = BTreeMap::new();
        let mut visited_directories = HashSet::new();
        for directory in configuration_directories {
            collect_ancestor_configuration(
                directory,
                &mut visited_directories,
                &mut configuration,
            )?;
        }
        collect_global_configuration(&mut configuration)?;
        collect_explicit_configuration(arguments, &mut configuration)?;
        if let Some(path) = manifest_path {
            collect_configuration_file(path, &mut configuration)?;
        }

        Ok(Self {
            source_digests: BTreeMap::new(),
            version: CACHE_VERSION,
            invocation: match invocation {
                Some(invocation) => invocation.to_owned(),
                None => invocation_key(targets, arguments)?,
            },
            configuration,
            packages,
        })
    }

    /// Confirms the saved versions include exactly what rustfmt saw in newly discovered modules.
    fn matches_source_inputs(&self, modules: &ModuleGraph) -> bool {
        self.packages
            .values()
            .flat_map(|package| &package.targets)
            .all(|(target, sources)| modules.get(target) == Some(sources))
    }

    /// Checks skipped sources after a partial write, using the snapshot when available.
    fn skipped_source_changed(&self, selected: &BTreeSet<&str>, updated: Option<&Self>) -> bool {
        self.packages.iter().any(|(root, package)| {
            package.targets.iter().any(|(target, sources)| {
                if selected.contains(target.as_str()) {
                    return false;
                }
                if let Some(updated) = updated {
                    return updated
                        .packages
                        .get(root)
                        .and_then(|p| p.targets.get(target))
                        != Some(sources);
                }
                sources.iter().any(|(path, expected)| {
                    !fs::metadata(path)
                        .and_then(|metadata| SourceFingerprint::from_metadata(&metadata))
                        .is_ok_and(|actual| actual == *expected)
                })
            })
        })
    }

    fn module_graph(&self) -> ModuleGraph {
        self.packages
            .values()
            .flat_map(|package| &package.targets)
            .map(|(target, sources)| (target.clone(), sources.clone()))
            .collect()
    }

    /// Compares the complete probe graph without copying each target's observations.
    fn matches_probes(&self, probes: &ProbeGraph) -> bool {
        let observed: BTreeMap<_, _> = self
            .packages
            .values()
            .flat_map(|package| &package.probes)
            .collect();
        observed.into_iter().eq(probes)
    }

    fn probe_graph(&self) -> ProbeGraph {
        self.packages
            .values()
            .flat_map(|package| {
                package
                    .probes
                    .iter()
                    .map(|(target, probes)| (target.clone(), probes.clone()))
            })
            .collect()
    }

    fn leaf_graph(&self) -> LeafGraph {
        self.packages
            .values()
            .flat_map(|package| {
                package
                    .leaves
                    .iter()
                    .map(|(target, leaves)| (target.clone(), leaves.clone()))
            })
            .collect()
    }
}

/// Fingerprints targets, effective settings, the trusted formatter, and its real compiler driver.
fn invocation_key(targets: &BTreeSet<Target>, arguments: &[String]) -> io::Result<String> {
    let current_directory = env::current_dir()?.canonicalize()?;
    let (formatter_path, compiler_path) = trusted_formatter()?;
    let mut invocation = Sha256::new();
    hash_value(&mut invocation, env!("CARGO_PKG_VERSION"));
    hash_value(&mut invocation, &path_string(&current_directory)?);
    hash_formatter(&mut invocation, &formatter_path)?;
    let driver = hash_compiler_driver(&mut invocation, &compiler_path)?;
    hash_compiler_driver_search_paths(&mut invocation, &driver)?;

    for variable in [
        "APPDATA",
        "CARGO_HOME",
        "DYLD_FALLBACK_LIBRARY_PATH",
        "DYLD_LIBRARY_PATH",
        "HOME",
        "LD_LIBRARY_PATH",
        "RUSTC_BOOTSTRAP",
        "RUSTFMT_LOG",
        "RUSTUP_HOME",
        "RUSTUP_TOOLCHAIN",
        "USERPROFILE",
        "XDG_CONFIG_HOME",
    ] {
        hash_environment(&mut invocation, variable)?;
    }
    #[cfg(windows)]
    hash_environment(&mut invocation, "PATH")?;

    hash_formatter_arguments(&mut invocation, arguments);
    for target in targets {
        hash_value(&mut invocation, &path_string(&target.path)?);
        hash_value(&mut invocation, &path_string(&target.package_root)?);
        hash_value(&mut invocation, target.edition.as_str());
        hash_value(&mut invocation, &target.kind);
    }

    Ok(format!("{:x}", invocation.finalize()))
}

/// Shares successful read/write proofs without conflating any effective formatting options.
fn hash_formatter_arguments(invocation: &mut Sha256, arguments: &[String]) {
    let mut skipped_check = false;
    for (argument, values) in rustfmt_options(arguments) {
        if argument == "--check" && !skipped_check {
            skipped_check = true;
        } else {
            hash_value(invocation, argument);
        }
        for value in values {
            hash_value(invocation, value);
        }
    }
}

/// Consumes every edition manifest after validating roots, loaded sources, and native probes.
fn read_module_manifests(paths: &[PathBuf], targets: &BTreeSet<Target>) -> io::Result<Discovery> {
    if paths.is_empty() {
        return Err(unsupported("rustfmt did not provide a module manifest"));
    }

    let expected: BTreeSet<_> = targets
        .iter()
        .map(|target| path_string(&target.path))
        .collect::<io::Result<_>>()?;
    let mut roots = ModuleGraph::new();
    let mut leaf_roots = LeafGraph::new();
    let mut source_digests = BTreeMap::new();
    let mut probe_roots = ProbeGraph::new();
    let mut unchanged = true;
    for path in paths {
        let manifest = read_module_manifest(path);
        let removal = fs::remove_file(path);
        let manifest = manifest?;
        removal?;

        if manifest.schema != MODULE_MANIFEST_SCHEMA || manifest.version != MODULE_MANIFEST_VERSION
        {
            return Err(unsupported("rustfmt produced an unknown module manifest"));
        }
        unchanged &= manifest.unchanged;

        for root in manifest.roots {
            if !expected.contains(&root.path) || roots.contains_key(&root.path) {
                return Err(unsupported(
                    "the authoritative module manifest has an unexpected target",
                ));
            }
            canonical_module_path(&root.path)?;
            let mut files = BTreeSet::new();
            for path in root.files {
                if path != root.path {
                    canonical_module_path(&path)?;
                }
                if !files.insert(path) {
                    return Err(unsupported(
                        "the authoritative module manifest repeats a source file",
                    ));
                }
            }
            let mut dependencies = BTreeSet::new();
            for path in root.dependencies {
                if !files.contains(&path) {
                    canonical_module_path(&path)?;
                }
                if !dependencies.insert(path) {
                    return Err(unsupported(
                        "the authoritative module manifest repeats a parsed dependency",
                    ));
                }
            }
            if !files.contains(&root.path) || !dependencies.contains(&root.path) {
                return Err(unsupported(
                    "the authoritative module manifest omits its root source",
                ));
            }
            if !files.is_subset(&dependencies) {
                return Err(unsupported(
                    "the authoritative module manifest omits a formatted dependency",
                ));
            }
            let mut leaves = BTreeMap::new();
            for (path, topology) in root.leaves {
                if path == root.path
                    || !files.contains(&path)
                    || !valid_topology_digest(&topology)
                    || leaves.insert(path, topology).is_some()
                {
                    return Err(unsupported(
                        "the authoritative module manifest has an invalid leaf",
                    ));
                }
            }

            let mut observations = BTreeMap::new();
            let mut observed_dependencies = BTreeMap::new();
            for probe in root.probes {
                if probe.exists != probe.canonical.is_some()
                    || (!probe.exists && probe.is_directory)
                {
                    return Err(unsupported(
                        "an authoritative source probe has inconsistent existence",
                    ));
                }
                let observed = observe_module_probe(&probe.path)?;
                if observed.canonical(&probe.path) != probe.canonical.as_deref()
                    || observed.is_directory() != probe.is_directory
                {
                    return Err(unsupported(
                        "an authoritative source probe changed during formatting",
                    ));
                }
                if let Some(canonical) = probe
                    .canonical
                    .as_ref()
                    .filter(|path| dependencies.contains(*path))
                {
                    let fingerprint = probe.fingerprint.ok_or_else(|| {
                        unsupported("the authoritative module manifest lacks a source fingerprint")
                    })?;
                    if observed_dependencies
                        .insert(canonical.clone(), fingerprint)
                        .is_some_and(|previous| previous != fingerprint)
                    {
                        return Err(unsupported("a source changed between parser probes"));
                    }
                }
                if observations.insert(probe.path, observed).is_some() {
                    return Err(unsupported(
                        "the authoritative module manifest repeats a resolution probe",
                    ));
                }
            }
            if dependencies.len() != observed_dependencies.len() {
                return Err(unsupported(
                    "the authoritative module manifest omits a loaded source probe",
                ));
            }
            probe_roots.insert(root.path.clone(), observations);
            leaf_roots.insert(root.path.clone(), leaves);
            if let Some(digest) = root.source_digest {
                if !valid_topology_digest(&digest) {
                    return Err(unsupported("invalid source digest"));
                }
                source_digests.insert(root.path.clone(), digest);
            }
            roots.insert(root.path, observed_dependencies);
        }
    }

    if roots.keys().cloned().collect::<BTreeSet<_>>() != expected {
        return Err(unsupported(
            "the authoritative module manifest omits a formatter target",
        ));
    }

    Ok(Discovery {
        source_digests,
        modules: roots,
        leaves: leaf_roots,
        probes: probe_roots,
        unchanged,
    })
}

/// Rejects symlinked and non-regular producer manifests before parsing their contents.
fn read_module_manifest(path: &Path) -> io::Result<ModuleManifest> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() {
        return Err(unsupported("the module manifest is not a regular file"));
    }
    let mut file = File::open(path)?;
    let mut contents = Vec::new();
    file.read_to_end(&mut contents)?;
    serde_json::from_slice(&contents).map_err(io::Error::other)
}

fn canonical_module_path(path: &str) -> io::Result<PathBuf> {
    canonical_module_file(path).map(|(canonical, _)| canonical)
}

/// Requires an absolute canonical regular source file before trusting manifest ownership.
fn canonical_module_file(path: &str) -> io::Result<(PathBuf, fs::Metadata)> {
    let path = Path::new(path);
    if !path.is_absolute() {
        return Err(unsupported("an authoritative module path is not absolute"));
    }
    let (canonical, metadata) = canonicalize_with_metadata(path)?;
    if canonical != path || !metadata.is_file() {
        return Err(unsupported(
            "an authoritative module path is not a canonical source file",
        ));
    }
    Ok((canonical, metadata))
}

/// Replays native module lookup, preserving missing candidates, symlinks, and file kind.
fn observe_module_probe(key: &str) -> io::Result<ProbeObservation> {
    let path = Path::new(key);
    if !path.is_absolute() {
        return Err(unsupported("an authoritative source probe is not absolute"));
    }
    // Path::exists is exactly fs::metadata(path).is_ok().
    let Ok(metadata) = fs::metadata(path) else {
        return Ok(ProbeObservation::Missing);
    };
    let canonical = canonicalize(path)?;
    // Compare the spelling, not Path equality (which normalizes components).
    Ok(match (canonical.to_str() == Some(key), metadata.is_dir()) {
        (true, false) => ProbeObservation::File,
        (true, true) => ProbeObservation::Directory,
        (false, false) => ProbeObservation::FileAlias(path_string(&canonical)?),
        (false, true) => ProbeObservation::DirectoryAlias(path_string(&canonical)?),
    })
}

/// Discovers workspace, toolchain, Cargo, and formatter configuration in every ancestor.
fn collect_ancestor_configuration<'a>(
    directory: &'a Path,
    visited: &mut HashSet<&'a Path>,
    configuration: &mut BTreeMap<String, String>,
) -> io::Result<()> {
    let mut path = PathBuf::new();
    for ancestor in directory.ancestors() {
        if !visited.insert(ancestor) {
            break;
        }
        for name in [
            "rustfmt.toml",
            ".rustfmt.toml",
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain",
            "rust-toolchain.toml",
            ".cargo/config",
            ".cargo/config.toml",
        ] {
            ancestor.clone_into(&mut path);
            path.push(name);
            collect_configuration_file(&path, configuration)?;
        }
    }

    Ok(())
}

/// Includes the home and platform-specific formatter configuration search locations.
fn collect_global_configuration(configuration: &mut BTreeMap<String, String>) -> io::Result<()> {
    for directory in crate::path_utils::global_configuration_directories() {
        for name in crate::path_utils::CONFIG_FILE_NAMES {
            collect_configuration_file(&directory.join(name), configuration)?;
        }
    }

    Ok(())
}

/// Reads the config path operands in the order supplied to rustfmt.
fn explicit_configuration_paths(arguments: &[String]) -> impl Iterator<Item = &Path> {
    rustfmt_options(arguments).filter_map(|(argument, values)| {
        if argument == "--config-path" {
            values.first().map(Path::new)
        } else {
            argument.strip_prefix("--config-path=").map(Path::new)
        }
    })
}

/// Resolves explicit configuration files/directories without losing observable-mode checks.
fn collect_explicit_configuration(
    arguments: &[String],
    configuration: &mut BTreeMap<String, String>,
) -> io::Result<()> {
    for path in explicit_configuration_paths(arguments) {
        let recorded = if path.is_dir() {
            let visible = collect_configuration_file(&path.join("rustfmt.toml"), configuration)?;
            let hidden = collect_configuration_file(&path.join(".rustfmt.toml"), configuration)?;
            visible || hidden
        } else {
            reject_observable_formatter_configuration(path)?;
            collect_configuration_file(path, configuration)?
        };
        if !recorded {
            return Err(unsupported(
                "explicit configuration requires a regular file",
            ));
        }
    }

    Ok(())
}

/// Records settings under their logical names and reports whether the path is a regular file.
fn collect_configuration_file(
    path: &Path,
    configuration: &mut BTreeMap<String, String>,
) -> io::Result<bool> {
    match fs::metadata(path) {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => return Ok(false),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(false);
        }
        Err(error) => return Err(error),
    }

    if matches!(
        path.file_name().and_then(|name| name.to_str()),
        Some("rustfmt.toml" | ".rustfmt.toml")
    ) {
        reject_observable_formatter_configuration(path)?;
    }

    // Keep the searched name as well as its canonical destination: rustfmt
    // gives `.rustfmt.toml` precedence over `rustfmt.toml`, even when both are
    // symlinks to the same otherwise unchanged set of configuration files.
    let logical_path = if path.is_absolute() {
        path.to_owned()
    } else {
        env::current_dir()?.join(path)
    };
    let key = path_string(&logical_path)?;
    if !configuration.contains_key(&key) {
        let canonical_path = path.canonicalize()?;
        let canonical = path_string(&canonical_path)?;
        // Like source files, lockfiles can be large. Hash their full contents
        // with BLAKE3, keeping the SHA-256 identities shared with rustfmt for
        // formatter settings. The prefix invalidates older SHA-256 lock entries.
        let digest = if path.file_name().is_some_and(|name| name == "Cargo.lock") {
            let mut digest = blake3::Hasher::new();
            digest.update_reader(File::open(&canonical_path)?)?;
            format!("blake3-{}", digest.finalize())
        } else {
            hash_file_contents(&canonical_path)?
        };
        configuration.insert(key, format!("{canonical}:{digest}"));
    }
    Ok(true)
}

/// Refuses settings that could make a skipped formatter invocation externally observable.
fn reject_observable_formatter_configuration(path: &Path) -> io::Result<()> {
    if !path.is_file() {
        return Ok(());
    }

    let configuration = fs::read(path)?;
    if configuration.contains(&b'\\')
        || [
            b"emit_mode".as_slice(),
            b"file_lines".as_slice(),
            b"verbose".as_slice(),
            b"print_misformatted_file_names".as_slice(),
            b"make_backup".as_slice(),
        ]
        .iter()
        .any(|setting| {
            configuration
                .windows(setting.len())
                .any(|candidate| candidate == *setting)
        })
    {
        return Err(unsupported(
            "a rustfmt configuration may select observable formatting behavior",
        ));
    }

    Ok(())
}

/// Streams file contents so even large inputs contribute exact cache identity.
fn hash_file_contents(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut digest = Sha256::new();
    let mut buffer = [0; 16 * 1024];

    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
    }

    Ok(format!("{:x}", digest.finalize()))
}

/// Accepts only native formatter/compiler siblings of the running cargo-fmt executable.
fn trusted_formatter() -> io::Result<(PathBuf, PathBuf)> {
    if env::var_os("RUSTFMT_WRAPPER").is_some() {
        return Err(unsupported(
            "a custom rustfmt wrapper cannot be cached safely",
        ));
    }
    if env::vars_os().any(|(variable, _)| {
        variable
            .to_str()
            .is_some_and(is_unsafe_dynamic_loader_variable)
    }) {
        return Err(unsupported(
            "dynamic loader instrumentation cannot be cached safely",
        ));
    }

    let command = rustfmt_command();
    let program = Path::new(command.get_program());
    // A bare RUSTFMT name is looked up on PATH when spawning the child.
    // Canonicalizing it here would instead trust a file in the working directory.
    if !program.is_absolute() {
        return Err(unsupported(
            "a relative rustfmt executable cannot be cached safely",
        ));
    }
    let path = program.canonicalize()?;
    let expected_formatter = if cfg!(windows) {
        "rustfmt.exe"
    } else {
        "rustfmt"
    };
    let expected_compiler = if cfg!(windows) { "rustc.exe" } else { "rustc" };
    // The executing cargo-fmt and its sibling tools form one trusted bundle.
    // Other installed or linked toolchains may contain opaque native wrappers.
    let executable = env::current_exe()?.canonicalize()?;
    let directory = executable
        .parent()
        .ok_or_else(|| unsupported("the formatter toolchain has no binary directory"))?;
    if !is_sibling_formatter(&path, directory, expected_formatter) {
        return Err(unsupported(
            "a custom rustfmt executable cannot be cached safely",
        ));
    }

    let compiler = directory.join(expected_compiler);
    if !is_native_executable(&path)? || !is_native_executable(&compiler)? {
        return Err(unsupported(
            "a custom formatter toolchain cannot be cached safely",
        ));
    }

    Ok((path, compiler.canonicalize()?))
}

/// Locates the compiler implementation in the formatter's runtime directory.
fn compiler_driver(library_directory: &Path) -> io::Result<PathBuf> {
    let prefix = format!("{}rustc_driver-", env::consts::DLL_PREFIX);
    let suffix = env::consts::DLL_SUFFIX;
    let mut driver = None;

    for entry in fs::read_dir(library_directory)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !name.starts_with(&prefix)
            || !name.ends_with(suffix)
            || name.len() == prefix.len() + suffix.len()
        {
            continue;
        }
        if driver.is_some() {
            return Err(unsupported(
                "the formatter toolchain has multiple rustc driver libraries",
            ));
        }

        let path = entry.path().canonicalize()?;
        if !fs::metadata(&path)?.is_file() {
            return Err(unsupported(
                "the formatter toolchain's rustc driver is not a regular file",
            ));
        }
        File::open(&path)?;
        driver = Some(path);
    }

    driver.ok_or_else(|| unsupported("the formatter toolchain has no rustc driver library"))
}

/// Fingerprints the formatter even when a reinstall preserves its size and modification time.
fn hash_formatter(digest: &mut Sha256, path: &Path) -> io::Result<()> {
    hash_tool_metadata(digest, path)?;
    #[cfg(not(unix))]
    hash_value(digest, &hash_file_contents(path)?);
    Ok(())
}

/// Fingerprints the compiler driver and its bundled dependencies, following bootstrap symlinks.
fn hash_compiler_driver(digest: &mut Sha256, compiler: &Path) -> io::Result<PathBuf> {
    let compiler = compiler.canonicalize()?;
    let sysroot = compiler
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| unsupported("the formatter compiler has no runtime sysroot"))?;
    let directory = sysroot
        .join(if cfg!(windows) { "bin" } else { "lib" })
        .canonicalize()?;
    let driver = compiler_driver(&directory)?;
    hash_tool_metadata(digest, &driver)?;
    hash_runtime_libraries(digest, &directory)?;
    if let Some(parent) = driver.parent().filter(|&parent| parent != directory) {
        hash_runtime_libraries(digest, parent)?;
    }
    Ok(driver)
}

/// Records runtime entries in loader-independent order and defers nested loader layouts to rustfmt.
fn hash_runtime_libraries(digest: &mut Sha256, directory: &Path) -> io::Result<()> {
    let mut files = Vec::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            // rustlib contains target-specific compilation inputs. Cargo can also add a
            // directory inside it to the loader path, which we fingerprint separately.
            if entry.file_name() == "rustlib" {
                continue;
            }
            return Err(unsupported(
                "a nested directory can supply formatter libraries",
            ));
        }
        files.push(path);
    }
    files.sort_unstable();
    for path in files {
        hash_tool_metadata(digest, &path)?;
    }
    Ok(())
}

/// Includes Unix file identity and change time to detect replacements and in-place rewrites.
fn hash_tool_metadata(digest: &mut Sha256, path: &Path) -> io::Result<()> {
    let metadata = fs::metadata(path)?;
    let fingerprint = SourceFingerprint::from_metadata(&metadata)?;

    hash_value(digest, &path_string(path)?);
    digest.update(fingerprint.modified_seconds.to_le_bytes());
    digest.update(fingerprint.modified_nanoseconds.to_le_bytes());
    digest.update(fingerprint.permissions_mode.to_le_bytes());
    digest.update(metadata.len().to_le_bytes());

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        digest.update(metadata.dev().to_le_bytes());
        digest.update(metadata.ino().to_le_bytes());
        digest.update(metadata.ctime().to_le_bytes());
        digest.update(metadata.ctime_nsec().to_le_bytes());
    }

    Ok(())
}

/// Accounts for explicit loader paths that could replace a formatter dependency.
fn hash_compiler_driver_search_paths(digest: &mut Sha256, driver: &Path) -> io::Result<()> {
    for variable in [
        "DYLD_LIBRARY_PATH",
        "DYLD_FALLBACK_LIBRARY_PATH",
        "LD_LIBRARY_PATH",
    ] {
        if let Some(paths) = env::var_os(variable) {
            // The loader can expand tokens or use a separator that split_paths doesn't recognize.
            if paths.to_string_lossy().contains(['$', '@', ';']) {
                return Err(unsupported(
                    "a library search path requires loader expansion",
                ));
            }
            for directory in env::split_paths(&paths) {
                hash_compiler_driver_search_directory(digest, driver, &directory)?;
            }
        }
    }

    #[cfg(windows)]
    if let Some(paths) = env::var_os("PATH") {
        for directory in env::split_paths(&paths) {
            validate_driver_candidate(driver, &directory)?;
        }
    }

    Ok(())
}

/// Hashes toolchain search directories and checks external directories for competing libraries.
fn hash_compiler_driver_search_directory(
    digest: &mut Sha256,
    driver: &Path,
    directory: &Path,
) -> io::Result<()> {
    validate_driver_candidate(driver, directory)?;
    let directory = if directory.as_os_str().is_empty() {
        Path::new(".")
    } else {
        directory
    };
    let directory = match directory.canonicalize() {
        Ok(directory) => directory,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    if let Some(lib) = driver.parent().filter(|&lib| directory.starts_with(lib)) {
        if directory != lib {
            hash_runtime_libraries(digest, &directory)?;
        }
        return Ok(());
    }
    // A new LLVM, zlib, or other dependency can change whether rustfmt starts,
    // even when the formatter, compiler driver, and search-path string are unchanged.
    for entry in fs::read_dir(directory)? {
        if Some(entry?.file_name().as_os_str()) != driver.file_name() {
            return Err(unsupported(
                "a library search path can supply other formatter dependencies",
            ));
        }
    }
    Ok(())
}

/// Rejects a compiler driver other than the one in the formatter's toolchain.
fn validate_driver_candidate(driver: &Path, directory: &Path) -> io::Result<()> {
    let name = driver
        .file_name()
        .ok_or_else(|| unsupported("the formatter compiler driver has no filename"))?;
    // Empty search-path components denote the current directory. Joining a
    // relative filename preserves that native dynamic-loader behavior.
    let candidate = directory.join(name);
    match fs::metadata(&candidate) {
        Ok(metadata) if metadata.is_file() && candidate.canonicalize()? == driver => Ok(()),
        Ok(_) => Err(unsupported(
            "a dynamic library search path can replace the formatter compiler driver",
        )),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(())
        }
        Err(error) => Err(error),
    }
}

/// Rejects loader instrumentation while permitting explicitly verified library search paths.
fn is_unsafe_dynamic_loader_variable(variable: &str) -> bool {
    (variable.starts_with("LD_") && variable != "LD_LIBRARY_PATH")
        || (variable.starts_with("DYLD_")
            && variable != "DYLD_LIBRARY_PATH"
            && variable != "DYLD_FALLBACK_LIBRARY_PATH")
}

/// Confirms the resolved formatter is the canonical sibling of this cargo-fmt binary.
fn is_sibling_formatter(path: &Path, directory: &Path, expected_formatter: &str) -> bool {
    path.file_name().and_then(|name| name.to_str()) == Some(expected_formatter)
        && directory
            .join(expected_formatter)
            .canonicalize()
            .is_ok_and(|formatter| formatter == path)
}

/// Rejects shell-script wrappers by recognizing native ELF, Mach-O, and PE headers.
fn is_native_executable(path: &Path) -> io::Result<bool> {
    let mut file = File::open(path)?;
    let mut prefix = [0; 4];
    file.read_exact(&mut prefix)?;
    Ok(prefix == *b"\x7fELF"
        || prefix[..2] == *b"MZ"
        || matches!(
            prefix,
            [0xcf, 0xfa, 0xed, 0xfe]
                | [0xfe, 0xed, 0xfa, 0xcf]
                | [0xca, 0xfe, 0xba, 0xbe]
                | [0xbe, 0xba, 0xfe, 0xca]
                | [0xca, 0xfe, 0xba, 0xbf]
        ))
}

/// Length-prefixes values so adjacent invocation fields cannot collide by concatenation.
fn hash_value(digest: &mut Sha256, value: &str) {
    digest.update(value.len().to_le_bytes());
    digest.update(value.as_bytes());
}

/// Distinguishes missing environment values and rejects non-UTF-8 invocation identity.
fn hash_environment(digest: &mut Sha256, variable: &str) -> io::Result<()> {
    hash_value(digest, variable);
    let Some(value) = env::var_os(variable) else {
        hash_value(digest, "<unset>");
        return Ok(());
    };
    let Some(value) = value.to_str() else {
        return Err(unsupported(
            "a formatter environment value is not valid UTF-8",
        ));
    };
    hash_value(digest, value);
    Ok(())
}

fn path_string(path: &Path) -> io::Result<String> {
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| unsupported("a package path is not valid UTF-8"))
}

/// Honors the explicit cache override before Cargo's target directory and workspace defaults.
fn cache_directory(manifest_path: Option<&Path>) -> io::Result<PathBuf> {
    if let Some(path) = env::var_os(CACHE_ENVIRONMENT) {
        return Ok(PathBuf::from(path));
    }

    if let Some(path) = env::var_os("CARGO_TARGET_DIR") {
        return Ok(PathBuf::from(path).join("ohm-rustfmt"));
    }

    let directory = if let Some(path) = manifest_path {
        path.parent()
            .map(Path::to_owned)
            .unwrap_or(env::current_dir()?)
    } else {
        env::current_dir()?
    };

    Ok(directory.join("target").join("ohm-rustfmt"))
}

fn read_cache(path: &Path, invocation: &str) -> io::Result<Option<Snapshot>> {
    #[derive(Deserialize)]
    struct SnapshotHeader {
        version: u32,
        invocation: String,
    }

    let mut options = OpenOptions::new();
    options.read(true);
    // Opening a FIFO must not wait for a writer while we hold the cache lock.
    #[cfg(unix)]
    options.custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32);
    let mut file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !file.metadata()?.is_file() {
        return Ok(None);
    }
    let mut contents = Vec::new();
    file.read_to_end(&mut contents)?;
    // The writer emits the version and hex invocation first. Avoid a second JSON pass
    // on warm hits, and check other encodings without allocating their package maps.
    let prefix = format!(r#"{{"version":{CACHE_VERSION},"invocation":"{invocation}","#);
    if !contents.starts_with(prefix.as_bytes()) {
        let Ok(header) = serde_json::from_slice::<SnapshotHeader>(&contents) else {
            return Ok(None);
        };
        if header.version != CACHE_VERSION || header.invocation != invocation {
            return Ok(None);
        }
    }
    Ok(serde_json::from_slice(&contents).ok())
}

/// Publishes a fully serialized snapshot with an atomic same-directory rename.
fn write_cache(path: &Path, snapshot: &Snapshot) -> io::Result<()> {
    let Some(parent) = path.parent() else {
        return Err(unsupported("the cache path has no parent directory"));
    };

    fs::create_dir_all(parent)?;
    let contents = serde_json::to_vec(snapshot).map_err(io::Error::other)?;
    // Preserve normal cache-file permissions while exclusively creating the staging file.
    let mut temporary = tempfile::Builder::new().make_in(parent, |path| File::create_new(path))?;
    temporary.write_all(&contents)?;
    temporary.persist(path)?;
    Ok(())
}

/// Conservatively disables caching for explicit file operands, output modes and unaudited settings.
fn has_observable_emit_mode(arguments: &[String]) -> bool {
    let check_only = has_rustfmt_check(arguments);
    for (argument, values) in rustfmt_options(arguments) {
        if argument == "--" {
            // Rustfmt must visit any named files, even if every Cargo target is unchanged.
            return !values.is_empty();
        }
        if !argument.starts_with('-') || argument == "-" {
            // The snapshot only tracks files discovered from Cargo's targets.
            return true;
        }
        if matches!(
            argument,
            "--backup"
                | "--print-config"
                | "--config-help"
                | "--help"
                | "-h"
                | "--version"
                | "-V"
                | "--verbose"
                | "--v"
                | "--l"
                | "-v"
                | "--file-lines"
        ) || argument.starts_with("--print-config=")
            || argument.starts_with("--help=")
            || argument.starts_with("--file-lines=")
            || argument == "--files-with-diff"
            || (argument.starts_with('-')
                && !argument.starts_with("--")
                && argument
                    .chars()
                    .skip(1)
                    .any(|flag| matches!(flag, 'v' | 'V' | 'h' | 'l')))
        {
            return true;
        } else if matches!(
            argument,
            "--color" | "--config-path" | "--edition" | "--style-edition"
        ) {
            // A value named `--check` must not share the proof for the check option.
            if values.first().is_none_or(|value| value == "--check") {
                return true;
            }
        } else if argument == "--emit" {
            if check_only || values.first().is_none_or(|mode| mode != "files") {
                return true;
            }
        } else if argument
            .strip_prefix("--emit=")
            .is_some_and(|mode| check_only || mode != "files")
        {
            return true;
        } else if argument == "--config" {
            if values
                .first()
                .is_none_or(|configuration| !is_safe_inline_configuration(configuration))
            {
                return true;
            }
        } else if argument
            .strip_prefix("--config=")
            .is_some_and(|configuration| !is_safe_inline_configuration(configuration))
        {
            return true;
        }
    }

    false
}

/// Allows only formatting-only import-granularity values used by the normal Codex workflow.
fn is_safe_inline_configuration(configuration: &str) -> bool {
    matches!(
        configuration,
        "imports_granularity=Preserve"
            | "imports_granularity=Crate"
            | "imports_granularity=Module"
            | "imports_granularity=Item"
            | "imports_granularity=One"
    )
}

fn trace(message: &str) {
    if matches!(env::var(TRACE_ENVIRONMENT).as_deref(), Ok("1" | "true")) {
        eprintln!("ohm incremental fmt: {message}");
    }
}

fn unsupported(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cargo_metadata::Edition;

    fn fingerprint(value: &str) -> SourceFingerprint {
        SourceFingerprint {
            modified_seconds: value.bytes().fold(0_i64, |fingerprint, byte| {
                fingerprint.wrapping_mul(31).wrapping_add(i64::from(byte))
            }),
            modified_nanoseconds: 0,
            permissions_mode: 0o644,
            file_id: (0, 0),
            changed: None,
        }
    }

    fn snapshot(files: &[(&str, &[(&str, &str)])]) -> Snapshot {
        Snapshot {
            source_digests: BTreeMap::new(),
            version: CACHE_VERSION,
            invocation: String::from("formatter-and-arguments"),
            configuration: BTreeMap::from([(
                String::from("/workspace/rustfmt.toml"),
                String::from("original-config"),
            )]),
            packages: files
                .iter()
                .map(|(package, sources)| {
                    let root = format!("{package}/src/lib.rs");
                    let files = sources
                        .iter()
                        .map(|(path, identity)| {
                            let path = if Path::new(path).is_absolute() {
                                String::from(*path)
                            } else {
                                format!("{package}/{path}")
                            };
                            (path, fingerprint(identity))
                        })
                        .collect();
                    (
                        String::from(*package),
                        PackageSnapshot {
                            targets: BTreeMap::from([(root.clone(), files)]),
                            leaves: BTreeMap::from([(root.clone(), BTreeMap::new())]),
                            probes: BTreeMap::from([(root, BTreeMap::new())]),
                        },
                    )
                })
                .collect(),
        }
    }

    #[test]
    fn reads_only_snapshots_for_the_current_version_and_invocation() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("snapshot.json");
        let mut cached = snapshot(&[]);
        write_cache(&path, &cached)?;
        assert_eq!(
            read_cache(&path, &cached.invocation)?.as_ref(),
            Some(&cached)
        );
        fs::write(&path, serde_json::to_vec_pretty(&cached)?)?;
        assert_eq!(
            read_cache(&path, &cached.invocation)?.as_ref(),
            Some(&cached)
        );
        assert!(read_cache(&path, "different invocation")?.is_none());
        cached.version -= 1;
        write_cache(&path, &cached)?;
        assert!(read_cache(&path, &cached.invocation)?.is_none());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn rejects_linked_cache_locks() {
        let directory = tempfile::tempdir().unwrap();
        let lock = directory.path().join(".lock");
        let unrelated = directory.path().join("unrelated");
        std::os::unix::fs::symlink(&unrelated, &lock).unwrap();
        assert!(lock_cache_file(&lock).is_err());
        assert!(!unrelated.exists());

        fs::remove_file(&lock).unwrap();
        fs::write(&unrelated, "shared data").unwrap();
        fs::hard_link(&unrelated, &lock).unwrap();
        assert!(lock_cache_file(&lock).is_err());
    }

    #[test]
    fn source_digest_hashes_only_the_bytes_read_from_each_file() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let mut sources = BTreeMap::new();
        let mut expected = Sha256::new();
        for (index, size) in [65_536, 1, 131_073, 0, 65_535].into_iter().enumerate() {
            let path = directory.path().join(format!("{index}.rs"));
            let bytes = vec![index as u8 + 1; size];
            fs::write(&path, &bytes)?;
            sources.insert(
                path_string(&path)?,
                SourceFingerprint::from_metadata(&fs::metadata(path)?)?,
            );
            expected.update(blake3::hash(&bytes).as_bytes());
        }
        assert_eq!(
            Snapshot::source_digest(&sources, &mut [0xff; 65_536])?,
            format!("{:x}", expected.finalize()),
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn source_digest_rejects_a_module_replaced_by_a_fifo() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("child.rs");
        fs::write(&path, "")?;
        let fingerprint = SourceFingerprint::from_metadata(&fs::metadata(&path)?)?;
        let sources = BTreeMap::from([(path_string(&path)?, fingerprint)]);
        fs::remove_file(&path)?;
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&path)
                .status()?
                .success()
        );

        let (send, receive) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = send.send(Snapshot::source_digest(&sources, &mut [0; 65_536]));
        });
        let result = receive
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("source digest blocked without a FIFO writer");
        assert!(result.is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn reading_a_snapshot_does_not_wait_for_a_fifo_writer() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let fifo = directory.path().join("snapshot.json");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()?
                .success()
        );

        let (send, receive) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = send.send(read_cache(&fifo, "test"));
        });
        let snapshot = receive
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("reading the snapshot blocked without a FIFO writer")?;
        assert!(snapshot.is_none());
        Ok(())
    }

    #[test]
    fn publishing_a_snapshot_preserves_an_existing_temporary_file() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let cache = directory.path().join("snapshot.json");
        let source = directory.path().join("source.rs");
        fs::write(&source, b"fn main() {}\n")?;
        fs::hard_link(
            &source,
            cache.with_extension(format!("{}.tmp", std::process::id())),
        )?;

        let expected = snapshot(&[]);
        write_cache(&cache, &expected)?;
        assert_eq!(fs::read(&source)?, b"fn main() {}\n");
        assert_eq!(
            serde_json::from_slice::<Snapshot>(&fs::read(cache)?)?,
            expected
        );
        Ok(())
    }

    fn plan(previous: Option<Snapshot>, current: Snapshot) -> Plan {
        Plan {
            cache_path: PathBuf::from("unused-cache.json"),
            previous,
            current,
        }
    }

    fn authorize_leaf(snapshot: &mut Snapshot, package: &str, path: &str) {
        let root = format!("{package}/src/lib.rs");
        if let Some(package) = snapshot.packages.get_mut(package) {
            if let Some(leaves) = package.leaves.get_mut(&root) {
                leaves.insert(String::from(path), format!("{:064x}", 1));
            }
        }
    }

    fn target(root: &Path, package: &Path) -> Target {
        Target {
            path: root.to_owned(),
            package_root: package.to_owned(),
            kind: String::from("lib"),
            edition: Edition::E2021,
        }
    }

    fn write_manifest(path: &Path, manifest: &ModuleManifest) -> io::Result<()> {
        let file = File::create(path)?;
        serde_json::to_writer(file, manifest).map_err(io::Error::other)
    }

    fn probe(path: &Path) -> io::Result<ModuleProbe> {
        let path = path_string(path)?;
        let observation = observe_module_probe(&path)?;
        Ok(ModuleProbe {
            fingerprint: fs::metadata(&path)
                .ok()
                .map(|m| SourceFingerprint::from_metadata(&m))
                .transpose()?,
            canonical: observation.canonical(&path).map(str::to_owned),
            exists: observation != ProbeObservation::Missing,
            is_directory: observation.is_directory(),
            path,
        })
    }

    #[test]
    fn incremental_formatting_defaults_on_and_honors_explicit_opt_out() {
        assert!(incremental_formatting_enabled(Err(
            env::VarError::NotPresent
        )));

        for value in ["1", "true"] {
            assert!(
                incremental_formatting_enabled(Ok(String::from(value))),
                "{value:?} must preserve the existing explicit opt-in"
            );
        }

        for value in ["0", "false", "", "TRUE", "unexpected"] {
            assert!(
                !incremental_formatting_enabled(Ok(String::from(value))),
                "{value:?} must not enable incremental formatting"
            );
        }

        assert!(!incremental_formatting_enabled(Err(
            env::VarError::NotUnicode(std::ffi::OsString::from("invalid"))
        )));
    }

    #[test]
    fn source_fingerprints_follow_precise_modification_times() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("source.rs");
        fs::write(&path, "pub fn unchanged() {}\n")?;
        let file = OpenOptions::new().write(true).open(&path)?;
        let first_time = UNIX_EPOCH + std::time::Duration::new(1_700_000_000, 123_456_700);
        file.set_times(fs::FileTimes::new().set_modified(first_time))?;
        let before = SourceFingerprint::from_metadata(&fs::metadata(&path)?)?;

        let second_time = UNIX_EPOCH + std::time::Duration::new(1_700_000_002, 987_654_300);
        file.set_times(fs::FileTimes::new().set_modified(second_time))?;
        let metadata = fs::metadata(&path)?;
        let after = SourceFingerprint::from_metadata(&metadata)?;
        let actual = metadata
            .modified()?
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?;

        assert_ne!(before, after);
        assert_eq!(after.modified_seconds, actual.as_secs() as i64);
        assert_eq!(after.modified_nanoseconds, actual.subsec_nanos());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn source_fingerprints_include_permissions_without_reading_contents() -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir()?;
        let path = directory.path().join("source.rs");
        fs::write(&path, "pub fn unchanged() {}\n")?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        let before = SourceFingerprint::from_metadata(&fs::metadata(&path)?)?;

        fs::set_permissions(&path, fs::Permissions::from_mode(0o000))?;
        let after = SourceFingerprint::from_metadata(&fs::metadata(&path)?)?;

        assert_ne!(before.permissions_mode, after.permissions_mode);
        assert_eq!(before.modified_seconds, after.modified_seconds);
        assert_eq!(before.modified_nanoseconds, after.modified_nanoseconds);
        assert_eq!(after.permissions_mode & 0o777, 0);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn different_files_with_equal_timestamps_keep_distinct_cache_identities() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let identify = |name, code: &str| -> io::Result<_> {
            let path = directory.path().join(name);
            fs::write(&path, code)?;
            let mut source = SourceFingerprint::from_metadata(&fs::metadata(&path)?)?;
            // Simulate extraction with the same mtime in one filesystem clock tick.
            source.modified_seconds = 0;
            source.modified_nanoseconds = 0;
            source.changed = None;
            let stored = serde_json::to_vec(&source)?;
            let restored = serde_json::from_slice::<SourceFingerprint>(&stored)?;
            assert_eq!(source, restored);
            Ok(restored)
        };
        assert_ne!(identify("a", "fn x() {}")?, identify("b", "fn x( ){}")?);
        Ok(())
    }

    #[test]
    fn restoring_mtime_preserves_any_change_time_difference() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("source.rs");
        let timestamp = UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        fs::write(&path, "pub fn first() {}\n")?;
        OpenOptions::new()
            .write(true)
            .open(&path)?
            .set_times(fs::FileTimes::new().set_modified(timestamp))?;
        let before_meta = fs::metadata(&path)?;
        let before = SourceFingerprint::from_metadata(&before_meta)?;

        fs::write(&path, "pub fn other() {}\n")?;
        OpenOptions::new()
            .write(true)
            .open(&path)?
            .set_times(fs::FileTimes::new().set_modified(timestamp))?;
        let after_meta = fs::metadata(&path)?;
        let after = SourceFingerprint::from_metadata(&after_meta)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(
                before == after,
                (before_meta.ctime(), before_meta.ctime_nsec())
                    == (after_meta.ctime(), after_meta.ctime_nsec())
            );
        }
        #[cfg(not(unix))]
        assert_eq!(before, after);
        for value in [before, after] {
            let encoded = serde_json::to_vec(&value)?;
            assert_eq!(value, serde_json::from_slice(&encoded)?);
        }
        Ok(())
    }

    #[test]
    fn unchanged_sources_hit_the_successful_format_cache() {
        let current = snapshot(&[("/workspace/first", &[("src/lib.rs", "formatted")])]);
        let plan = plan(Some(current.clone()), current);

        assert!(plan.changed_targets(&[]).is_empty());
    }

    #[test]
    fn write_certificates_are_distinct_from_unchanged_and_reject_batches() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path().join("lib.rs");
        let first = directory.path().join("first.rs");
        let second = directory.path().join("second.rs");
        for path in [&root, &first, &second] {
            fs::write(path, "")?;
        }
        let root = path_string(&root.canonicalize()?)?;
        let selected = [first, second]
            .into_iter()
            .map(|path| {
                Ok(ChangedLeaf {
                    root: root.clone(),
                    path: path_string(&path.canonicalize()?)?,
                    topology: format!("{:064x}", 1),
                })
            })
            .collect::<io::Result<Vec<_>>>()?;
        let mut snapshot = snapshot(&[]);
        let mut sources = BTreeMap::from([(root.clone(), fingerprint("root"))]);
        for leaf in &selected {
            sources.insert(leaf.path.clone(), fingerprint("leaf"));
        }
        snapshot.packages.insert(
            path_string(directory.path())?,
            PackageSnapshot {
                targets: BTreeMap::from([(root.clone(), sources)]),
                leaves: LeafGraph::new(),
                probes: ProbeGraph::new(),
            },
        );
        let path = directory.path().join("certificate.json");
        for (version, count, expected) in [
            (
                LEAF_CERTIFICATE_VERSION,
                1,
                Some(LeafCertificateKind::Unchanged),
            ),
            (
                LEAF_WRITE_CERTIFICATE_VERSION,
                1,
                Some(LeafCertificateKind::Rewritten),
            ),
            (LEAF_WRITE_CERTIFICATE_VERSION, 2, None),
            (3, 1, None),
            (4, 1, None),
        ] {
            let certificate = LeafCertificate {
                schema: LEAF_CERTIFICATE_SCHEMA.to_owned(),
                version,
                root: root.clone(),
                leaves: selected[..count]
                    .iter()
                    .map(|leaf| CertifiedLeaf {
                        leaf: leaf.path.clone(),
                        topology: leaf.topology.clone(),
                        inputs: crate::path_utils::LeafInputs {
                            root: fingerprint("root"),
                            leaf: fingerprint("leaf"),
                        },
                    })
                    .collect(),
            };
            fs::write(&path, serde_json::to_vec(&certificate)?)?;
            let read = || {
                read_leaf_certificate(std::slice::from_ref(&path), &selected[..count], &snapshot)
                    .ok()
            };
            assert_eq!(read(), expected);
            if expected.is_some() {
                let mut other_root = certificate.clone();
                other_root.leaves[0].inputs.root = fingerprint("replacement");
                fs::write(&path, serde_json::to_vec(&other_root)?)?;
                assert!(read().is_none());

                let mut other_leaf = certificate;
                other_leaf.leaves[0].inputs.leaf = fingerprint("replacement");
                fs::write(&path, serde_json::to_vec(&other_leaf)?)?;
                assert!(read().is_none());
            }
        }
        Ok(())
    }

    #[test]
    fn pending_leaf_writes_reject_every_unselected_input_change() {
        let package = "/workspace/first";
        let root = "/workspace/first/src/lib.rs";
        let leaf = "/workspace/first/src/child.rs";
        let mut current = snapshot(&[
            (
                package,
                &[
                    ("src/lib.rs", "root"),
                    ("src/child.rs", "before"),
                    ("src/sibling.rs", "sibling"),
                ],
            ),
            ("/workspace/second", &[("src/lib.rs", "other")]),
        ]);
        authorize_leaf(&mut current, package, leaf);
        let plan = plan(None, current.clone());
        let selected = [ChangedLeaf {
            root: root.to_owned(),
            path: leaf.to_owned(),
            topology: format!("{:064x}", 1),
        }];
        let roots = BTreeSet::from([root]);
        let mut rewritten = current.clone();
        rewritten
            .packages
            .get_mut(package)
            .unwrap()
            .targets
            .get_mut(root)
            .unwrap()
            .insert(leaf.to_owned(), fingerprint("formatted"));
        assert!(plan.can_record_leaf_rewrite(&rewritten, &roots, &selected));
        assert!(plan.can_record_leaf_rewrite(&current, &roots, &selected));

        for change in [
            "root",
            "sibling",
            "other",
            "config",
            "probe",
            "topology",
            "owner",
            "invocation",
        ] {
            let mut concurrent = rewritten.clone();
            match change {
                "root" | "sibling" => {
                    let path = if change == "root" {
                        root
                    } else {
                        "/workspace/first/src/sibling.rs"
                    };
                    concurrent
                        .packages
                        .get_mut(package)
                        .unwrap()
                        .targets
                        .get_mut(root)
                        .unwrap()
                        .insert(path.to_owned(), fingerprint("concurrent"));
                }
                "other" => {
                    concurrent
                        .packages
                        .get_mut("/workspace/second")
                        .unwrap()
                        .targets
                        .get_mut("/workspace/second/src/lib.rs")
                        .unwrap()
                        .insert(
                            "/workspace/second/src/lib.rs".to_owned(),
                            fingerprint("concurrent"),
                        );
                }
                "config" => {
                    concurrent
                        .configuration
                        .insert("/new/rustfmt.toml".to_owned(), "new".to_owned());
                }
                "probe" => {
                    concurrent
                        .packages
                        .get_mut(package)
                        .unwrap()
                        .probes
                        .get_mut(root)
                        .unwrap()
                        .insert("/new/module.rs".to_owned(), ProbeObservation::Missing);
                }
                "topology" => {
                    concurrent
                        .packages
                        .get_mut(package)
                        .unwrap()
                        .leaves
                        .get_mut(root)
                        .unwrap()
                        .insert(leaf.to_owned(), format!("{:064x}", 2));
                }
                "owner" => {
                    concurrent
                        .packages
                        .get_mut("/workspace/second")
                        .unwrap()
                        .targets
                        .get_mut("/workspace/second/src/lib.rs")
                        .unwrap()
                        .insert(leaf.to_owned(), fingerprint("formatted"));
                }
                "invocation" => concurrent.invocation.push_str("-changed"),
                _ => unreachable!(),
            }
            assert!(
                !plan.can_record_leaf_rewrite(&concurrent, &roots, &selected),
                "{change}"
            );
        }
    }

    #[test]
    fn changed_source_only_invalidates_its_authoritative_target() {
        let previous = snapshot(&[
            ("/workspace/first", &[("src/lib.rs", "before")]),
            ("/workspace/second", &[("src/lib.rs", "unchanged")]),
        ]);
        let current = snapshot(&[
            ("/workspace/first", &[("src/lib.rs", "after")]),
            ("/workspace/second", &[("src/lib.rs", "unchanged")]),
        ]);
        let plan = plan(Some(previous), current);

        assert_eq!(
            plan.changed_targets(&[]),
            BTreeSet::from(["/workspace/first/src/lib.rs"])
        );
    }

    #[test]
    fn one_authoritative_direct_leaf_uses_its_real_unchanged_root() {
        let package = "/workspace/first";
        let leaf = "/workspace/first/src/child.rs";
        let mut previous = snapshot(&[(
            package,
            &[("src/lib.rs", "root"), ("src/child.rs", "before")],
        )]);
        let mut current = snapshot(&[(
            package,
            &[("src/lib.rs", "root"), ("src/child.rs", "after")],
        )]);
        authorize_leaf(&mut previous, package, leaf);
        authorize_leaf(&mut current, package, leaf);
        let plan = plan(Some(previous), current);

        assert_eq!(
            plan.changed_leaves(&plan.changed_targets(&[])),
            Some(vec![ChangedLeaf {
                root: String::from("/workspace/first/src/lib.rs"),
                path: String::from(leaf),
                topology: format!("{:064x}", 1),
            }])
        );
    }

    #[test]
    fn multiple_authoritative_direct_leaves_share_one_unchanged_root() {
        let package = "/workspace/first";
        let first = "/workspace/first/src/first.rs";
        let second = "/workspace/first/src/second.rs";
        let mut previous = snapshot(&[(
            package,
            &[
                ("src/lib.rs", "root"),
                ("src/first.rs", "before"),
                ("src/second.rs", "before"),
                ("src/unchanged_first.rs", "unchanged"),
                ("src/unchanged_second.rs", "unchanged"),
                ("src/unchanged_third.rs", "unchanged"),
            ],
        )]);
        let mut current = snapshot(&[(
            package,
            &[
                ("src/lib.rs", "root"),
                ("src/first.rs", "after"),
                ("src/second.rs", "after"),
                ("src/unchanged_first.rs", "unchanged"),
                ("src/unchanged_second.rs", "unchanged"),
                ("src/unchanged_third.rs", "unchanged"),
            ],
        )]);
        for leaf in [first, second] {
            authorize_leaf(&mut previous, package, leaf);
            authorize_leaf(&mut current, package, leaf);
        }
        let plan = plan(Some(previous), current);

        assert_eq!(
            plan.changed_leaves(&plan.changed_targets(&[])),
            Some(vec![
                ChangedLeaf {
                    root: String::from("/workspace/first/src/lib.rs"),
                    path: String::from(first),
                    topology: format!("{:064x}", 1),
                },
                ChangedLeaf {
                    root: String::from("/workspace/first/src/lib.rs"),
                    path: String::from(second),
                    topology: format!("{:064x}", 1),
                },
            ]),
        );
    }

    #[test]
    fn roots_nested_modules_and_uncertified_edits_never_use_leaf_formatting() {
        let package = "/workspace/first";
        let leaf = "/workspace/first/src/child.rs";
        let mut previous = snapshot(&[(
            package,
            &[
                ("src/lib.rs", "root"),
                ("src/child.rs", "before"),
                ("src/sibling.rs", "unchanged"),
            ],
        )]);
        let mut current = previous.clone();
        if let Some(files) = current
            .packages
            .get_mut(package)
            .and_then(|package| package.targets.get_mut("/workspace/first/src/lib.rs"))
        {
            files.insert(String::from(leaf), fingerprint("after"));
        }

        assert!(
            plan(Some(previous.clone()), current.clone())
                .changed_leaves(&BTreeSet::from(["/workspace/first/src/lib.rs"]))
                .is_none()
        );

        authorize_leaf(&mut previous, package, leaf);
        authorize_leaf(&mut current, package, leaf);
        if let Some(files) = current
            .packages
            .get_mut(package)
            .and_then(|package| package.targets.get_mut("/workspace/first/src/lib.rs"))
        {
            files.insert(
                String::from("/workspace/first/src/sibling.rs"),
                fingerprint("also-changed"),
            );
        }
        assert!(
            plan(Some(previous), current)
                .changed_leaves(&BTreeSet::from(["/workspace/first/src/lib.rs"]))
                .is_none()
        );
    }

    #[test]
    fn shared_leaf_ownership_and_resolution_changes_disable_leaf_formatting() {
        let leaf = "/workspace/shared.rs";
        let mut previous = snapshot(&[
            (
                "/workspace/first",
                &[("src/lib.rs", "root"), (leaf, "before")],
            ),
            (
                "/workspace/second",
                &[("src/lib.rs", "root"), (leaf, "before")],
            ),
        ]);
        let mut current = snapshot(&[
            (
                "/workspace/first",
                &[("src/lib.rs", "root"), (leaf, "after")],
            ),
            (
                "/workspace/second",
                &[("src/lib.rs", "root"), (leaf, "after")],
            ),
        ]);
        for package in ["/workspace/first", "/workspace/second"] {
            authorize_leaf(&mut previous, package, leaf);
            authorize_leaf(&mut current, package, leaf);
        }
        let plan = plan(Some(previous), current);
        assert!(plan.changed_leaves(&plan.changed_targets(&[])).is_none());
    }

    #[test]
    fn shared_external_modules_invalidate_every_owning_target() {
        let previous = snapshot(&[
            (
                "/workspace/first",
                &[("src/lib.rs", "root"), ("/workspace/shared.rs", "before")],
            ),
            (
                "/workspace/second",
                &[("src/lib.rs", "root"), ("/workspace/shared.rs", "before")],
            ),
            ("/workspace/third", &[("src/lib.rs", "unrelated")]),
        ]);
        let current = snapshot(&[
            (
                "/workspace/first",
                &[("src/lib.rs", "root"), ("/workspace/shared.rs", "after")],
            ),
            (
                "/workspace/second",
                &[("src/lib.rs", "root"), ("/workspace/shared.rs", "after")],
            ),
            ("/workspace/third", &[("src/lib.rs", "unrelated")]),
        ]);
        let plan = plan(Some(previous), current);

        assert_eq!(
            plan.changed_targets(&[]),
            BTreeSet::from([
                "/workspace/first/src/lib.rs",
                "/workspace/second/src/lib.rs"
            ])
        );
    }

    #[test]
    fn newly_available_resolution_candidate_invalidates_its_target() {
        let mut previous = snapshot(&[("/workspace/first", &[("src/lib.rs", "unchanged")])]);
        if let Some(package) = previous.packages.get_mut("/workspace/first") {
            if let Some(probes) = package.probes.get_mut("/workspace/first/src/lib.rs") {
                probes.insert(
                    String::from("/workspace/first/src/nested/mod.rs"),
                    ProbeObservation::Missing,
                );
            }
        }
        let mut current = previous.clone();
        if let Some(package) = current.packages.get_mut("/workspace/first") {
            if let Some(probes) = package.probes.get_mut("/workspace/first/src/lib.rs") {
                probes.insert(
                    String::from("/workspace/first/src/nested/mod.rs"),
                    ProbeObservation::File,
                );
            }
        }

        let plan = plan(Some(previous), current);
        assert_eq!(
            plan.changed_targets(&[]),
            BTreeSet::from(["/workspace/first/src/lib.rs"])
        );
    }

    #[test]
    fn retargeted_source_symlink_invalidates_its_target() {
        let mut previous = snapshot(&[("/workspace/first", &[("src/lib.rs", "unchanged")])]);
        if let Some(package) = previous.packages.get_mut("/workspace/first") {
            if let Some(probes) = package.probes.get_mut("/workspace/first/src/lib.rs") {
                probes.insert(
                    String::from("/workspace/first/src/linked.rs"),
                    ProbeObservation::FileAlias(String::from("/workspace/shared/old.rs")),
                );
            }
        }
        let mut current = previous.clone();
        if let Some(package) = current.packages.get_mut("/workspace/first") {
            if let Some(probes) = package.probes.get_mut("/workspace/first/src/lib.rs") {
                probes.insert(
                    String::from("/workspace/first/src/linked.rs"),
                    ProbeObservation::FileAlias(String::from("/workspace/shared/new.rs")),
                );
            }
        }

        let plan = plan(Some(previous), current);
        assert_eq!(
            plan.changed_targets(&[]),
            BTreeSet::from(["/workspace/first/src/lib.rs"])
        );
    }

    #[test]
    fn concurrent_resolution_change_does_not_match_producer_probe_graph() {
        let mut snapshot = snapshot(&[("/workspace/first", &[("src/lib.rs", "unchanged")])]);
        let root = String::from("/workspace/first/src/lib.rs");
        let logical = String::from("/workspace/first/src/nested/mod.rs");
        let expected = ProbeGraph::from([(
            root.clone(),
            BTreeMap::from([(logical.clone(), ProbeObservation::Missing)]),
        )]);
        if let Some(package) = snapshot.packages.get_mut("/workspace/first") {
            package.probes.insert(
                root,
                BTreeMap::from([(logical.clone(), ProbeObservation::File)]),
            );
        }

        assert!(!snapshot.matches_probes(&expected));
        assert!(!snapshot.matches_probes(&ProbeGraph::new()));
        let mut observed = snapshot.probe_graph();
        assert!(snapshot.matches_probes(&observed));
        observed.insert(String::from("/workspace/other.rs"), BTreeMap::new());
        assert!(!snapshot.matches_probes(&observed));
    }

    #[test]
    fn verification_rejects_concurrently_changed_module_and_probe_graphs() {
        let root = "/workspace/first/src/lib.rs";
        let module = "/workspace/first/src/nested.rs";
        let checked = snapshot(&[(
            "/workspace/first",
            &[("src/lib.rs", "root"), ("src/nested.rs", "module")],
        )]);
        let mut discovery = Discovery {
            source_digests: BTreeMap::new(),
            modules: checked.module_graph(),
            leaves: checked.leaf_graph(),
            probes: checked.probe_graph(),
            unchanged: true,
        };
        assert!(discovery_matches(&discovery, &checked));

        // Verification read a temporary replacement for a known module.
        let mut other_version = discovery.clone();
        other_version
            .modules
            .get_mut(root)
            .unwrap()
            .insert(module.to_owned(), fingerprint("replacement"));
        assert!(!discovery_matches(&other_version, &checked));

        let mut changed_modules = discovery.clone();
        changed_modules
            .modules
            .get_mut(root)
            .unwrap()
            .remove(module);
        assert!(!discovery_matches(&changed_modules, &checked));

        discovery.probes.get_mut(root).unwrap().insert(
            String::from("/workspace/first/src/replacement.rs"),
            ProbeObservation::Missing,
        );
        assert!(!discovery_matches(&discovery, &checked));
    }

    #[test]
    fn edited_root_also_reformats_every_transitively_shared_owner() {
        let previous = snapshot(&[
            (
                "/workspace/first",
                &[
                    ("src/lib.rs", "before"),
                    ("/workspace/first-shared.rs", "shared"),
                ],
            ),
            (
                "/workspace/second",
                &[
                    ("src/lib.rs", "unchanged"),
                    ("/workspace/first-shared.rs", "shared"),
                    ("/workspace/second-shared.rs", "shared"),
                ],
            ),
            (
                "/workspace/third",
                &[
                    ("src/lib.rs", "unchanged"),
                    ("/workspace/second-shared.rs", "shared"),
                ],
            ),
            ("/workspace/unrelated", &[("src/lib.rs", "unchanged")]),
        ]);
        let mut current = previous.clone();
        if let Some(package) = current.packages.get_mut("/workspace/first") {
            if let Some(files) = package.targets.get_mut("/workspace/first/src/lib.rs") {
                files.insert(
                    String::from("/workspace/first/src/lib.rs"),
                    fingerprint("after"),
                );
            }
        }

        let plan = plan(Some(previous), current);
        assert_eq!(
            plan.changed_targets(&[]),
            BTreeSet::from([
                "/workspace/first/src/lib.rs",
                "/workspace/second/src/lib.rs",
                "/workspace/third/src/lib.rs",
            ])
        );
    }

    #[test]
    fn newly_discovered_shared_owner_requires_a_complete_second_pass() {
        let previous = snapshot(&[
            ("/workspace/first", &[("src/lib.rs", "first")]),
            (
                "/workspace/second",
                &[("src/lib.rs", "second"), ("src/shared.rs", "shared")],
            ),
        ])
        .module_graph();
        let discovered = snapshot(&[(
            "/workspace/first",
            &[
                ("src/lib.rs", "first"),
                ("/workspace/second/src/shared.rs", "shared"),
            ],
        )])
        .module_graph();

        assert!(discovers_new_shared_owner(
            &previous,
            &discovered,
            &BTreeSet::from(["/workspace/first/src/lib.rs"]),
        ));
        // Equal counts alone do not establish that every old root is selected.
        assert!(discovers_new_shared_owner(
            &previous,
            &discovered,
            &BTreeSet::from(["/workspace/first/src/lib.rs", "/workspace/third/src/lib.rs",]),
        ));
        assert!(!discovers_new_shared_owner(
            &previous,
            &discovered,
            &BTreeSet::from([
                "/workspace/first/src/lib.rs",
                "/workspace/second/src/lib.rs",
            ]),
        ));
    }

    #[test]
    fn added_and_deleted_modules_invalidate_their_owner() {
        let previous = snapshot(&[("/workspace/first", &[("src/lib.rs", "unchanged")])]);
        let added = snapshot(&[(
            "/workspace/first",
            &[("src/lib.rs", "unchanged"), ("src/new.rs", "new")],
        )]);
        let addition = plan(Some(previous.clone()), added.clone());
        let deletion = plan(Some(added), previous);

        assert_eq!(
            addition.changed_targets(&[]),
            BTreeSet::from(["/workspace/first/src/lib.rs"])
        );
        assert_eq!(
            deletion.changed_targets(&[]),
            BTreeSet::from(["/workspace/first/src/lib.rs"])
        );
    }

    #[test]
    fn lock_fingerprints_distinguish_edits_and_older_snapshots() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let lock = dir.path().join("Cargo.lock");
        let identity = || -> io::Result<String> {
            let mut captured = BTreeMap::new();
            assert!(collect_configuration_file(&lock, &mut captured)?);
            Ok(captured.into_values().next().unwrap())
        };
        fs::write(&lock, "version = 3")?;
        let original = identity()?;
        let canonical = path_string(&lock.canonicalize()?)?;
        let old = format!("{canonical}:{}", hash_file_contents(&lock)?);
        assert_ne!(original, old);
        assert_eq!(original.rsplit_once(':').unwrap().0, canonical);
        fs::write(&lock, "version = 4")?;
        assert_ne!(identity()?, original);
        fs::write(&lock, "version = 3")?;
        assert_eq!(identity()?, original);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn cargo_input_edits_can_preserve_disjoint_read_only_formatter_targets() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().to_str().unwrap();
        let source = dir.path().join("lib.rs");
        fs::write(&source, "")?;
        let second = dir.path().join("second");
        fs::create_dir(&second)?;
        let other = second.to_str().unwrap();
        fs::write(second.join("lib.rs"), "")?;
        let mut old = snapshot(&[
            (root, &[("lib.rs", "unchanged")]),
            (other, &[("lib.rs", "unchanged")]),
        ]);
        let mut new = old.clone();
        for name in ["Cargo.lock", "Cargo.toml"] {
            let path = format!("{root}/{name}");
            fs::write(&path, "")?;
            old.configuration.insert(path.clone(), format!("{path}:1"));
            new.configuration.insert(path.clone(), format!("{path}:2"));
        }
        let check = [String::from("--check")];
        let mut plan = plan(Some(old), new);
        assert_eq!(plan.changed_targets(&check).len(), 2);
        plan.previous.as_mut().unwrap().record_source_digests();
        assert_eq!(plan.changed_targets(&check).len(), 2);
        let edited = plan.current.packages.get_mut(other).unwrap();
        *edited
            .targets
            .values_mut()
            .next()
            .unwrap()
            .values_mut()
            .next()
            .unwrap() = fingerprint("edited");
        assert_eq!(plan.changed_targets(&check).len(), 1);
        // Model a skipped input changed after selection without changing its
        // metadata fingerprint. Reject the entire partial result.
        let changed = plan.changed_targets(&check);
        assert!(plan.confirm_partial_check(&plan.current, &changed, &check));
        fs::write(&source, "fn f( ){}")?;
        assert!(!plan.confirm_partial_check(&plan.current, &changed, &check));
        fs::write(&source, "")?;
        assert_eq!(plan.changed_targets(&[]).len(), 2);
        assert_eq!(
            plan.changed_targets(&["--check".into(), "--config-path=Cargo.lock".into()])
                .len(),
            2
        );
        plan.current.invocation.push('!');
        assert_eq!(plan.changed_targets(&check).len(), 2);
        plan.current.invocation.pop();

        let lock = format!("{root}/Cargo.lock");
        plan.current
            .configuration
            .insert(lock.clone(), "other:2".into());
        assert_eq!(plan.changed_targets(&check).len(), 2);
        plan.current
            .configuration
            .insert(lock.clone(), format!("{lock}:2"));
        fs::remove_file(&lock)?;
        fs::hard_link(&source, &lock)?;
        fs::write(&lock, "fn f( ){}")?;
        assert_eq!(plan.changed_targets(&check).len(), 2);
        Ok(())
    }

    #[test]
    fn configuration_changes_invalidate_every_target() {
        let previous = snapshot(&[
            ("/workspace/first", &[("src/lib.rs", "unchanged")]),
            ("/workspace/second", &[("src/lib.rs", "unchanged")]),
        ]);
        let mut current = previous.clone();
        current.configuration.insert(
            String::from("/workspace/rustfmt.toml"),
            String::from("changed-config"),
        );
        let plan = plan(Some(previous), current);

        assert_eq!(
            plan.changed_targets(&[]),
            BTreeSet::from([
                "/workspace/first/src/lib.rs",
                "/workspace/second/src/lib.rs"
            ])
        );
    }

    #[test]
    fn ancestor_configuration_discovers_nested_and_newly_created_files() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path().canonicalize()?;
        let nested = root.join("package/src/nested");
        fs::create_dir_all(&nested)?;
        let workspace = root.join("rustfmt.toml");
        fs::write(&workspace, "max_width = 100\n")?;
        let cargo_directory = root.join(".cargo");
        fs::create_dir(&cargo_directory)?;
        let cargo = cargo_directory.join("config.toml");
        fs::write(&cargo, "[build]\njobs = 4\n")?;

        let mut before = BTreeMap::new();
        collect_ancestor_configuration(&nested, &mut HashSet::new(), &mut before)?;
        assert!(before.contains_key(&path_string(&workspace)?));
        assert!(before.contains_key(&path_string(&cargo)?));

        let local = nested.join(".rustfmt.toml");
        fs::write(&local, "max_width = 80\n")?;
        let mut after = BTreeMap::new();
        let sibling = root.join("package/src/sibling");
        fs::create_dir(&sibling)?;
        let sibling_config = sibling.join("rustfmt.toml");
        fs::write(&sibling_config, "max_width = 90\n")?;
        let mut visited = HashSet::new();
        collect_ancestor_configuration(&nested, &mut visited, &mut after)?;
        collect_ancestor_configuration(&sibling, &mut visited, &mut after)?;
        assert!(after.contains_key(&path_string(&sibling_config)?));

        assert!(after.contains_key(&path_string(&workspace)?));
        assert!(after.contains_key(&path_string(&cargo)?));
        assert!(after.contains_key(&path_string(&local)?));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn explicit_configuration_requires_a_regular_file() -> io::Result<()> {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir()?;
        let path = directory.path().join("override.toml");
        let arguments = [format!("--config-path={}", path.display())];
        let collect = || collect_explicit_configuration(&arguments, &mut BTreeMap::new());

        symlink("/dev/null", &path)?;
        assert!(collect().is_err());
        fs::remove_file(&path)?;
        assert!(collect().is_err());

        fs::create_dir(&path)?;
        assert!(collect().is_err());
        fs::write(path.join(".rustfmt.toml"), "tab_spaces = 2\n")?;
        collect()
    }

    #[cfg(unix)]
    #[test]
    fn configuration_aliases_preserve_precedence_when_swapped() -> io::Result<()> {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir()?;
        let first = directory.path().join("first.toml");
        let second = directory.path().join("second.toml");
        let preferred = directory.path().join(".rustfmt.toml");
        let fallback = directory.path().join("rustfmt.toml");
        fs::write(&first, "max_width = 80\n")?;
        fs::write(&second, "max_width = 120\n")?;
        symlink(&first, &preferred)?;
        symlink(&second, &fallback)?;

        let mut before = BTreeMap::new();
        collect_configuration_file(&preferred, &mut before)?;
        collect_configuration_file(&fallback, &mut before)?;

        fs::remove_file(&preferred)?;
        fs::remove_file(&fallback)?;
        symlink(&second, &preferred)?;
        symlink(&first, &fallback)?;

        let mut after = BTreeMap::new();
        collect_configuration_file(&preferred, &mut after)?;
        collect_configuration_file(&fallback, &mut after)?;

        assert_eq!(before.len(), 2);
        assert_eq!(after.len(), 2);
        assert_ne!(before, after);
        assert_ne!(
            before.get(&path_string(&preferred)?),
            after.get(&path_string(&preferred)?)
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn configuration_lookup_propagates_filesystem_errors() -> io::Result<()> {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir()?;
        let cycle = directory.path().join("rustfmt.toml");
        symlink(&cycle, &cycle)?;

        let error = collect_configuration_file(&cycle, &mut BTreeMap::new())
            .expect_err("a config symlink loop must not be mistaken for an absent file");
        assert!(!matches!(
            error.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
        ));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn inaccessible_configuration_directories_are_not_silently_ignored() -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir()?;
        let restricted = directory.path().join("configuration");
        fs::create_dir(&restricted)?;
        let configuration = restricted.join("rustfmt.toml");
        fs::write(&configuration, "max_width = 100\n")?;
        fs::set_permissions(&restricted, fs::Permissions::from_mode(0o000))?;
        let metadata_error = fs::metadata(&configuration).err();
        let result = collect_configuration_file(&configuration, &mut BTreeMap::new());
        fs::set_permissions(&restricted, fs::Permissions::from_mode(0o755))?;

        if metadata_error.is_some_and(|error| error.kind() == io::ErrorKind::PermissionDenied) {
            assert_eq!(
                result.map(|_| ()).err().map(|error| error.kind()),
                Some(io::ErrorKind::PermissionDenied)
            );
        }
        Ok(())
    }

    #[test]
    fn dynamic_loader_instrumentation_is_never_trusted() {
        for variable in [
            "DYLD_INSERT_LIBRARIES",
            "DYLD_FORCE_FLAT_NAMESPACE",
            "DYLD_IMAGE_SUFFIX",
            "LD_PRELOAD",
            "LD_AUDIT",
            "LD_PRELOAD_32",
        ] {
            assert!(is_unsafe_dynamic_loader_variable(variable));
        }
        assert!(!is_unsafe_dynamic_loader_variable("DYLD_LIBRARY_PATH"));
        assert!(!is_unsafe_dynamic_loader_variable(
            "DYLD_FALLBACK_LIBRARY_PATH"
        ));
        assert!(!is_unsafe_dynamic_loader_variable("LD_LIBRARY_PATH"));
        assert!(!is_unsafe_dynamic_loader_variable("RUSTFMT_LOG"));
    }

    #[test]
    fn only_the_executing_toolchains_sibling_formatter_is_trusted() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let current = directory.path().join("current/bin");
        let other = directory.path().join("registered/bin");
        fs::create_dir_all(&current)?;
        fs::create_dir_all(&other)?;
        let expected = if cfg!(windows) {
            "rustfmt.exe"
        } else {
            "rustfmt"
        };
        let sibling = current.join(expected);
        let registered = other.join(expected);
        fs::write(&sibling, "trusted toolchain sibling")?;
        fs::write(&registered, "opaque registered toolchain wrapper")?;

        assert!(is_sibling_formatter(
            &sibling.canonicalize()?,
            &current,
            expected
        ));
        assert!(!is_sibling_formatter(
            &registered.canonicalize()?,
            &current,
            expected
        ));
        Ok(())
    }

    fn compiler_driver_fixture() -> io::Result<(tempfile::TempDir, PathBuf, PathBuf)> {
        let directory = tempfile::tempdir()?;
        let binaries = directory.path().join("bin");
        let libraries = directory
            .path()
            .join(if cfg!(windows) { "bin" } else { "lib" });
        fs::create_dir_all(&binaries)?;
        fs::create_dir_all(&libraries)?;
        let compiler = binaries.join(if cfg!(windows) { "rustc.exe" } else { "rustc" });
        fs::write(&compiler, "compiler launcher")?;
        let driver = libraries.join(format!(
            "{}rustc_driver-fixture{}",
            env::consts::DLL_PREFIX,
            env::consts::DLL_SUFFIX
        ));
        Ok((directory, compiler, driver))
    }

    #[test]
    fn exactly_one_runtime_compiler_driver_is_required() -> io::Result<()> {
        let (_directory, compiler, driver) = compiler_driver_fixture()?;
        assert_eq!(
            hash_compiler_driver(&mut Sha256::new(), &compiler)
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::Unsupported)
        );

        fs::write(&driver, "compiler implementation")?;
        assert_eq!(
            hash_compiler_driver(&mut Sha256::new(), &compiler)?,
            driver.canonicalize()?
        );

        let another = driver.with_file_name(format!(
            "{}rustc_driver-another{}",
            env::consts::DLL_PREFIX,
            env::consts::DLL_SUFFIX
        ));
        fs::write(&another, "ambiguous compiler implementation")?;
        assert_eq!(
            hash_compiler_driver(&mut Sha256::new(), &compiler)
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::Unsupported)
        );

        fs::remove_file(&another)?;
        fs::remove_file(&driver)?;
        fs::create_dir(&driver)?;
        assert_eq!(
            hash_compiler_driver(&mut Sha256::new(), &compiler)
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::Unsupported)
        );
        Ok(())
    }

    #[test]
    fn bundled_library_changes_invalidate_the_compiler_fingerprint() -> io::Result<()> {
        let (_directory, compiler, driver) = compiler_driver_fixture()?;
        fs::write(&driver, "compiler driver")?;
        let library = driver.with_file_name(format!(
            "{}LLVM{}",
            env::consts::DLL_PREFIX,
            env::consts::DLL_SUFFIX
        ));
        let fingerprint = || -> io::Result<_> {
            let mut digest = Sha256::new();
            hash_compiler_driver(&mut digest, &compiler)?;
            Ok(digest.finalize())
        };

        let missing = fingerprint()?;
        fs::write(&library, "complete runtime")?;
        let healthy = fingerprint()?;
        assert_ne!(missing, healthy);
        fs::write(&library, "partial")?;
        assert_ne!(healthy, fingerprint()?);
        fs::remove_file(library)?;
        assert_eq!(missing, fingerprint()?);
        Ok(())
    }

    #[test]
    fn a_new_formatter_dependency_in_a_loader_directory_prevents_cache_reuse() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let library = directory.path().join("lib");
        fs::create_dir(&library)?;
        let driver = library.join("driver");
        fs::write(&driver, "toolchain driver")?;
        let external = directory.path().join("external");
        fs::create_dir(&external)?;
        hash_compiler_driver_search_directory(&mut Sha256::new(), &driver, &external)?;

        let dependency = external.join("libz.so.1");
        fs::write(&dependency, "partial library update")?;
        assert!(
            hash_compiler_driver_search_directory(&mut Sha256::new(), &driver, &external).is_err()
        );
        fs::remove_file(dependency)?;
        hash_compiler_driver_search_directory(&mut Sha256::new(), &driver, &external)
    }

    #[test]
    fn dynamic_library_search_directories_cannot_replace_compiler_drivers() -> io::Result<()> {
        let (directory, compiler, driver) = compiler_driver_fixture()?;
        fs::write(&driver, "expected compiler implementation")?;
        let driver = hash_compiler_driver(&mut Sha256::new(), &compiler)?;
        let search_directory = directory.path().join("search-directory");
        fs::create_dir(&search_directory)?;

        hash_compiler_driver_search_directory(&mut Sha256::new(), &driver, &search_directory)?;
        hash_compiler_driver_search_directory(
            &mut Sha256::new(),
            &driver,
            driver
                .parent()
                .ok_or_else(|| io::Error::other("driver has no library directory"))?,
        )?;
        hash_compiler_driver_search_directory(
            &mut Sha256::new(),
            &driver,
            &directory.path().join("missing"),
        )?;

        let alternate = search_directory.join(
            driver
                .file_name()
                .ok_or_else(|| io::Error::other("driver has no filename"))?,
        );
        fs::write(&alternate, "substituted compiler implementation")?;
        assert_eq!(
            hash_compiler_driver_search_directory(&mut Sha256::new(), &driver, &search_directory)
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::Unsupported)
        );

        fs::remove_file(&alternate)?;
        fs::create_dir(&alternate)?;
        assert_eq!(
            hash_compiler_driver_search_directory(&mut Sha256::new(), &driver, &search_directory)
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::Unsupported)
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn dynamic_library_search_directories_can_link_the_trusted_compiler_driver() -> io::Result<()> {
        use std::os::unix::fs::symlink;

        let (directory, compiler, driver) = compiler_driver_fixture()?;
        fs::write(&driver, "expected compiler implementation")?;
        let driver = hash_compiler_driver(&mut Sha256::new(), &compiler)?;
        let search_directory = directory.path().join("search-directory");
        fs::create_dir(&search_directory)?;
        let alias = search_directory.join(
            driver
                .file_name()
                .ok_or_else(|| io::Error::other("driver has no filename"))?,
        );
        symlink(&driver, alias)?;

        hash_compiler_driver_search_directory(&mut Sha256::new(), &driver, &search_directory)
    }

    #[cfg(unix)]
    #[test]
    fn linked_compilers_resolve_their_actual_runtime_sysroot() -> io::Result<()> {
        use std::os::unix::fs::symlink;

        let (directory, compiler, driver) = compiler_driver_fixture()?;
        fs::write(&driver, "compiler implementation")?;
        let bundle = directory.path().join("optimized-bundle");
        fs::create_dir(&bundle)?;
        let linked_compiler = bundle.join("rustc");
        symlink(&compiler, &linked_compiler)?;

        assert_eq!(
            hash_compiler_driver(&mut Sha256::new(), &linked_compiler)?,
            driver.canonicalize()?
        );
        Ok(())
    }

    #[test]
    fn compiler_driver_metadata_changes_invalidate_formatter_identity() -> io::Result<()> {
        let (_directory, compiler, driver) = compiler_driver_fixture()?;
        fs::write(&driver, "original compiler")?;
        let mut before = Sha256::new();
        hash_compiler_driver(&mut before, &compiler)?;

        fs::write(&driver, "updated compiler implementation")?;
        let mut after = Sha256::new();
        hash_compiler_driver(&mut after, &compiler)?;

        assert_ne!(before.finalize(), after.finalize());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn replaced_compiler_driver_with_restored_mtime_changes_formatter_identity() -> io::Result<()> {
        let (_directory, compiler, driver) = compiler_driver_fixture()?;
        fs::write(&driver, "first-driver")?;
        let modified = fs::metadata(&driver)?.modified()?;
        let mut before = Sha256::new();
        hash_compiler_driver(&mut before, &compiler)?;

        let replacement = driver.with_extension("replacement");
        fs::write(&replacement, "other-driver")?;
        OpenOptions::new()
            .write(true)
            .open(&replacement)?
            .set_times(fs::FileTimes::new().set_modified(modified))?;
        fs::rename(&replacement, &driver)?;
        let mut after = Sha256::new();
        hash_compiler_driver(&mut after, &compiler)?;

        assert_ne!(before.finalize(), after.finalize());
        Ok(())
    }

    #[test]
    fn replacing_a_formatter_with_restored_mtime_changes_its_identity() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let formatter = directory.path().join("rustfmt");
        fs::write(&formatter, "old formatter")?;
        let modified = fs::metadata(&formatter)?.modified()?;
        let mut before = Sha256::new();
        hash_formatter(&mut before, &formatter)?;

        let replacement = directory.path().join("replacement");
        fs::write(&replacement, "new formatter")?;
        OpenOptions::new()
            .write(true)
            .open(&replacement)?
            .set_times(fs::FileTimes::new().set_modified(modified))?;
        fs::rename(replacement, &formatter)?;
        let mut after = Sha256::new();
        hash_formatter(&mut after, &formatter)?;

        assert_ne!(before.finalize(), after.finalize());
        Ok(())
    }

    #[test]
    fn concurrently_changed_unformatted_targets_are_not_cached() {
        let current = snapshot(&[
            ("/workspace/first", &[("src/lib.rs", "before-formatting")]),
            ("/workspace/second", &[("src/lib.rs", "unchanged")]),
        ]);
        let updated = snapshot(&[
            ("/workspace/first", &[("src/lib.rs", "formatted")]),
            (
                "/workspace/second",
                &[("src/lib.rs", "edited-concurrently")],
            ),
        ]);
        let plan = plan(None, current);

        assert!(!plan.can_record(
            &updated,
            &BTreeSet::from(["/workspace/first/src/lib.rs"]),
            false,
        ));
    }

    #[test]
    fn a_discovered_module_must_still_match_the_input_rustfmt_checked() {
        let checked = snapshot(&[(
            "/workspace",
            &[("src/lib.rs", "root"), ("src/child.rs", "checked")],
        )]);
        let edited = snapshot(&[(
            "/workspace",
            &[
                ("src/lib.rs", "root"),
                ("src/child.rs", "edited concurrently"),
            ],
        )]);
        let modules = checked.module_graph();
        assert!(checked.matches_source_inputs(&modules));
        assert!(!edited.matches_source_inputs(&modules));
    }

    #[test]
    fn concurrently_changed_selected_targets_are_not_cached_after_checking() {
        let current = snapshot(&[("/workspace/first", &[("src/lib.rs", "before-checking")])]);
        let updated = snapshot(&[("/workspace/first", &[("src/lib.rs", "edited-concurrently")])]);
        let plan = plan(None, current);

        assert!(!plan.can_record(
            &updated,
            &BTreeSet::from(["/workspace/first/src/lib.rs"]),
            true,
        ));
    }

    #[test]
    fn concurrently_changed_formatter_configuration_is_not_cached() {
        let current = snapshot(&[("/workspace/first", &[("src/lib.rs", "formatted")])]);
        let mut updated = current.clone();
        updated.configuration.insert(
            String::from("/workspace/rustfmt.toml"),
            String::from("changed-concurrently"),
        );
        let plan = plan(None, current);

        assert!(!plan.can_record(
            &updated,
            &BTreeSet::from(["/workspace/first/src/lib.rs"]),
            false,
        ));
        assert!(!plan.can_record(
            &updated,
            &BTreeSet::from(["/workspace/first/src/lib.rs"]),
            true,
        ));
    }

    #[test]
    fn newly_discovered_module_configuration_can_be_verified_and_cached() {
        let current = snapshot(&[("/workspace/first", &[("src/lib.rs", "formatted")])]);
        let mut updated = current.clone();
        updated.configuration.insert(
            String::from("/workspace/external/rustfmt.toml"),
            String::from("newly-discovered-config"),
        );
        let plan = plan(None, current);

        assert!(plan.can_record(
            &updated,
            &BTreeSet::from(["/workspace/first/src/lib.rs"]),
            false,
        ));
        assert!(plan.can_record(
            &updated,
            &BTreeSet::from(["/workspace/first/src/lib.rs"]),
            true,
        ));
    }

    #[test]
    fn added_configuration_requires_verifying_previously_clean_targets() {
        let current = snapshot(&[
            ("/first", &[("lib.rs", "clean")]),
            ("/second", &[("lib.rs", "changed")]),
        ]);
        let mut updated = current.clone();
        updated
            .configuration
            .insert("/first/rustfmt.toml".into(), "new indentation".into());
        let first = target(Path::new("/first/lib.rs"), Path::new("/first"));
        let second = target(Path::new("/second/lib.rs"), Path::new("/second"));
        let targets = BTreeSet::from([first, second.clone()]);
        let changed = BTreeSet::from([second]);
        let plan = plan(None, current);
        for clean in [true, false] {
            assert_eq!(
                plan.verification_targets(&updated, clean, &targets, &changed),
                Some(&targets),
            );
        }
    }

    #[test]
    fn manifest_records_cross_package_and_generated_module_ownership() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let package = directory.path().join("package");
        let generated = package.join("target");
        fs::create_dir_all(package.join("src"))?;
        fs::create_dir_all(&generated)?;
        fs::write(package.join("src/lib.rs"), "mod generated;")?;
        fs::write(generated.join("module.rs"), "pub fn generated() {}")?;
        fs::write(directory.path().join("shared.rs"), "pub fn shared() {}")?;

        let root = package.join("src/lib.rs").canonicalize()?;
        let generated = generated.join("module.rs").canonicalize()?;
        let shared = directory.path().join("shared.rs").canonicalize()?;
        let package = package.canonicalize()?;
        let manifest_path = directory.path().join("modules.json");
        write_manifest(
            &manifest_path,
            &ModuleManifest {
                schema: String::from(MODULE_MANIFEST_SCHEMA),
                version: MODULE_MANIFEST_VERSION,
                unchanged: true,
                roots: vec![ModuleRoot {
                    source_digest: None,
                    path: path_string(&root)?,
                    files: vec![path_string(&root)?, path_string(&generated)?],
                    leaves: BTreeMap::from([(path_string(&generated)?, format!("{:064x}", 1))]),
                    dependencies: vec![
                        path_string(&root)?,
                        path_string(&generated)?,
                        path_string(&shared)?,
                    ],
                    probes: vec![probe(&root)?, probe(&generated)?, probe(&shared)?],
                }],
            },
        )?;

        let graph = read_module_manifests(
            &[manifest_path.clone()],
            &BTreeSet::from([target(&root, &package)]),
        )?;
        assert_eq!(
            graph.modules[&path_string(&root)?]
                .keys()
                .cloned()
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([
                path_string(&root)?,
                path_string(&generated)?,
                path_string(&shared)?,
            ])
        );
        assert!(!manifest_path.exists());
        Ok(())
    }

    #[test]
    fn missing_and_incomplete_authoritative_manifests_fail_closed() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let package = directory.path().canonicalize()?;
        let root = package.join("lib.rs");
        fs::write(&root, "pub fn root() {}")?;
        let targets = BTreeSet::from([target(&root, &package)]);
        assert!(read_module_manifests(&[], &targets).is_err());

        let missing_root = package.join("missing-root.json");
        write_manifest(
            &missing_root,
            &ModuleManifest {
                schema: String::from(MODULE_MANIFEST_SCHEMA),
                version: MODULE_MANIFEST_VERSION,
                unchanged: true,
                roots: vec![],
            },
        )?;
        assert!(read_module_manifests(&[missing_root], &targets).is_err());

        let missing_file = package.join("missing-file.json");
        write_manifest(
            &missing_file,
            &ModuleManifest {
                schema: String::from(MODULE_MANIFEST_SCHEMA),
                version: MODULE_MANIFEST_VERSION,
                unchanged: true,
                roots: vec![ModuleRoot {
                    source_digest: None,
                    path: path_string(&root)?,
                    files: vec![],
                    leaves: BTreeMap::new(),
                    dependencies: vec![],
                    probes: vec![],
                }],
            },
        )?;
        assert!(read_module_manifests(&[missing_file], &targets).is_err());

        let wrong_version = package.join("wrong-version.json");
        write_manifest(
            &wrong_version,
            &ModuleManifest {
                schema: String::from(MODULE_MANIFEST_SCHEMA),
                version: MODULE_MANIFEST_VERSION + 1,
                unchanged: true,
                roots: vec![],
            },
        )?;
        assert!(read_module_manifests(&[wrong_version], &targets).is_err());
        Ok(())
    }

    #[test]
    fn legacy_manifests_never_claim_the_formatter_left_sources_unchanged() -> io::Result<()> {
        let manifest: ModuleManifest =
            serde_json::from_str(r#"{"schema":"ohm.rustfmt-files","version":3,"roots":[]}"#)
                .map_err(io::Error::other)?;

        assert!(!manifest.unchanged);
        Ok(())
    }

    #[test]
    fn duplicate_manifest_roots_and_files_fail_closed() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let package = directory.path().canonicalize()?;
        let root = package.join("lib.rs");
        fs::write(&root, "pub fn root() {}")?;
        let targets = BTreeSet::from([target(&root, &package)]);
        let root_path = path_string(&root)?;

        let duplicate_files = package.join("duplicate-files.json");
        write_manifest(
            &duplicate_files,
            &ModuleManifest {
                schema: String::from(MODULE_MANIFEST_SCHEMA),
                version: MODULE_MANIFEST_VERSION,
                unchanged: true,
                roots: vec![ModuleRoot {
                    source_digest: None,
                    path: root_path.clone(),
                    files: vec![root_path.clone(), root_path.clone()],
                    leaves: BTreeMap::new(),
                    dependencies: vec![root_path.clone()],
                    probes: vec![probe(&root)?],
                }],
            },
        )?;
        assert!(read_module_manifests(&[duplicate_files], &targets).is_err());

        let duplicate_dependencies = package.join("duplicate-dependencies.json");
        write_manifest(
            &duplicate_dependencies,
            &ModuleManifest {
                schema: String::from(MODULE_MANIFEST_SCHEMA),
                version: MODULE_MANIFEST_VERSION,
                unchanged: true,
                roots: vec![ModuleRoot {
                    source_digest: None,
                    path: root_path.clone(),
                    files: vec![root_path.clone()],
                    leaves: BTreeMap::new(),
                    dependencies: vec![root_path.clone(), root_path.clone()],
                    probes: vec![probe(&root)?],
                }],
            },
        )?;
        assert!(read_module_manifests(&[duplicate_dependencies], &targets).is_err());

        let duplicate_roots = package.join("duplicate-roots.json");
        let record = ModuleRoot {
            source_digest: None,
            path: root_path.clone(),
            files: vec![root_path.clone()],
            leaves: BTreeMap::new(),
            dependencies: vec![root_path],
            probes: vec![probe(&root)?],
        };
        write_manifest(
            &duplicate_roots,
            &ModuleManifest {
                schema: String::from(MODULE_MANIFEST_SCHEMA),
                version: MODULE_MANIFEST_VERSION,
                unchanged: true,
                roots: vec![record.clone(), record],
            },
        )?;
        assert!(read_module_manifests(&[duplicate_roots], &targets).is_err());

        let duplicate_probes = package.join("duplicate-probes.json");
        write_manifest(
            &duplicate_probes,
            &ModuleManifest {
                schema: String::from(MODULE_MANIFEST_SCHEMA),
                version: MODULE_MANIFEST_VERSION,
                unchanged: true,
                roots: vec![ModuleRoot {
                    source_digest: None,
                    path: path_string(&root)?,
                    files: vec![path_string(&root)?],
                    leaves: BTreeMap::new(),
                    dependencies: vec![path_string(&root)?],
                    probes: vec![probe(&root)?, probe(&root)?],
                }],
            },
        )?;
        assert!(read_module_manifests(&[duplicate_probes], &targets).is_err());
        Ok(())
    }

    #[test]
    fn formatter_manifest_paths_must_be_canonical() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let package = directory.path().canonicalize()?;
        let root = package.join("lib.rs");
        fs::write(&root, "pub fn root() {}")?;
        let targets = BTreeSet::from([target(&root, &package)]);
        let manifest = package.join("relative.json");
        write_manifest(
            &manifest,
            &ModuleManifest {
                schema: String::from(MODULE_MANIFEST_SCHEMA),
                version: MODULE_MANIFEST_VERSION,
                unchanged: true,
                roots: vec![ModuleRoot {
                    source_digest: None,
                    path: path_string(&root)?,
                    files: vec![String::from("lib.rs")],
                    leaves: BTreeMap::new(),
                    dependencies: vec![path_string(&root)?],
                    probes: vec![probe(&root)?],
                }],
            },
        )?;
        assert!(read_module_manifests(&[manifest], &targets).is_err());
        Ok(())
    }

    #[test]
    fn formatted_files_must_be_recorded_as_parsed_dependencies() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let package = directory.path().canonicalize()?;
        let root = package.join("lib.rs");
        let module = package.join("module.rs");
        fs::write(&root, "mod module;")?;
        fs::write(&module, "pub fn module() {}")?;
        let targets = BTreeSet::from([target(&root, &package)]);
        let manifest = package.join("missing-dependency.json");
        write_manifest(
            &manifest,
            &ModuleManifest {
                schema: String::from(MODULE_MANIFEST_SCHEMA),
                version: MODULE_MANIFEST_VERSION,
                unchanged: true,
                roots: vec![ModuleRoot {
                    source_digest: None,
                    path: path_string(&root)?,
                    files: vec![path_string(&root)?, path_string(&module)?],
                    leaves: BTreeMap::new(),
                    dependencies: vec![path_string(&root)?],
                    probes: vec![probe(&root)?],
                }],
            },
        )?;

        assert!(read_module_manifests(&[manifest], &targets).is_err());
        Ok(())
    }

    #[test]
    fn loaded_dependencies_require_matching_native_resolution_probes() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let package = directory.path().canonicalize()?;
        let root = package.join("lib.rs");
        fs::write(&root, "pub fn root() {}")?;
        let targets = BTreeSet::from([target(&root, &package)]);
        let manifest = package.join("missing-probe.json");
        write_manifest(
            &manifest,
            &ModuleManifest {
                schema: String::from(MODULE_MANIFEST_SCHEMA),
                version: MODULE_MANIFEST_VERSION,
                unchanged: true,
                roots: vec![ModuleRoot {
                    source_digest: None,
                    path: path_string(&root)?,
                    files: vec![path_string(&root)?],
                    leaves: BTreeMap::new(),
                    dependencies: vec![path_string(&root)?],
                    probes: vec![],
                }],
            },
        )?;

        assert!(read_module_manifests(&[manifest], &targets).is_err());
        Ok(())
    }

    #[test]
    fn snapshots_preserve_canonical_sources_and_distinct_resolution_probes() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let package = directory.path().canonicalize()?;
        let root = package.join("lib.rs");
        let module = package.join("module.rs");
        let missing = package.join("missing.rs");
        let nested = package.join("nested");
        fs::write(&root, "mod module;")?;
        fs::write(&module, "pub fn module() {}")?;
        fs::create_dir(&nested)?;

        let root_path = path_string(&root)?;
        let module_path = path_string(&module)?;
        let mut expected = [&root, &module, &missing]
            .into_iter()
            .map(|path| {
                let path = path_string(path)?;
                Ok((path.clone(), observe_module_probe(&path)?))
            })
            .collect::<io::Result<BTreeMap<_, _>>>()?;
        let logical = path_string(&nested.join("..").join("module.rs"))?;
        expected.insert(logical.clone(), observe_module_probe(&logical)?);

        #[cfg(unix)]
        {
            let alias = package.join("alias.rs");
            std::os::unix::fs::symlink(&module, &alias)?;
            let alias = path_string(&alias)?;
            expected.insert(alias.clone(), observe_module_probe(&alias)?);
        }

        let targets = BTreeSet::from([target(&root, &package), target(&module, &package)]);
        let snapshot = Snapshot::capture(
            &targets,
            &[],
            None,
            &ModuleGraph::from([
                (
                    root_path.clone(),
                    BTreeMap::from([
                        (root_path.clone(), fingerprint("root")),
                        (module_path.clone(), fingerprint("module")),
                    ]),
                ),
                (
                    module_path.clone(),
                    BTreeMap::from([(module_path.clone(), fingerprint("module"))]),
                ),
            ]),
            &LeafGraph::new(),
            &ProbeGraph::from([
                (root_path.clone(), expected.clone()),
                (module_path.clone(), expected.clone()),
            ]),
            Some("canonical-source-probes"),
        )?;

        assert_eq!(
            snapshot
                .packages
                .get(&path_string(&package)?)
                .and_then(|package| package.probes.get(&root_path)),
            Some(&expected),
        );
        assert_eq!(
            Snapshot::capture_from_snapshot(
                Some(&snapshot),
                &targets,
                &[],
                None,
                Some("canonical-source-probes"),
            )?,
            snapshot,
        );

        OpenOptions::new()
            .write(true)
            .open(&module)?
            .set_modified(UNIX_EPOCH)?;
        fs::write(&missing, "pub fn missing() {}")?;
        let refreshed = Snapshot::capture_from_snapshot(
            Some(&snapshot),
            &targets,
            &[],
            None,
            Some("canonical-source-probes"),
        )?;
        let package_path = path_string(&package)?;
        assert_ne!(
            refreshed.packages[&package_path].targets[&root_path][&module_path],
            snapshot.packages[&package_path].targets[&root_path][&module_path],
        );
        assert!(
            refreshed.packages[&package_path].probes[&root_path][&path_string(&missing)?]
                != ProbeObservation::Missing
        );
        for captured in [&snapshot, &refreshed] {
            let package = &captured.packages[&package_path];
            assert_eq!(package.probes[&root_path], package.probes[&module_path]);
            assert_eq!(
                package.targets[&root_path][&module_path],
                package.targets[&module_path][&module_path]
            );
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn noncanonical_spelling_survives_probe_round_trip() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().canonicalize()?;
        fs::write(path.join("leaf.rs"), "")?;
        for suffix in ["/.", "/./leaf.rs", "/leaf.rs", "", "/missing"] {
            let key = format!("{}{suffix}", path_string(&path)?);
            let observed = observe_module_probe(&key)?;
            let json = serde_json::to_vec(&observed)?;
            let stored: ProbeObservation = serde_json::from_slice(&json)?;
            let destination = Path::new(&key).canonicalize().ok();
            assert_eq!(
                stored.canonical(&key),
                destination.as_ref().and_then(|p| p.to_str())
            );
            assert_eq!(stored.is_directory(), Path::new(&key).is_dir());
            assert_eq!(observed, stored);
        }
        Ok(())
    }

    #[test]
    fn resolution_probes_track_existing_and_missing_directories() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let existing = directory.path().canonicalize()?;
        let missing = existing.join("missing");

        assert_eq!(
            observe_module_probe(&path_string(&existing)?)?,
            ProbeObservation::Directory
        );
        assert_eq!(
            observe_module_probe(&path_string(&missing)?)?,
            ProbeObservation::Missing
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn native_resolution_probe_observes_symlink_retargeting() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let directory = directory.path().canonicalize()?;
        let original = directory.join("original.rs");
        let replacement = directory.join("replacement.rs");
        let logical = directory.join("linked.rs");
        fs::write(&original, "pub fn original() {}")?;
        fs::write(&replacement, "pub fn replacement() {}")?;
        std::os::unix::fs::symlink(&original, &logical)?;

        let first = observe_module_probe(&path_string(&logical)?)?;
        fs::remove_file(&logical)?;
        std::os::unix::fs::symlink(&replacement, &logical)?;
        let second = observe_module_probe(&path_string(&logical)?)?;

        assert_ne!(first, second);
        assert_eq!(first, ProbeObservation::FileAlias(path_string(&original)?));
        assert_eq!(
            second,
            ProbeObservation::FileAlias(path_string(&replacement)?)
        );
        Ok(())
    }

    #[test]
    fn native_resolution_probe_observes_new_module_candidates() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let directory = directory.path().canonicalize()?;
        let candidate = directory.join("nested").join("mod.rs");
        let first = observe_module_probe(&path_string(&candidate)?)?;

        fs::create_dir_all(directory.join("nested"))?;
        fs::write(&candidate, "pub fn nested() {}")?;
        let second = observe_module_probe(&path_string(&candidate)?)?;

        assert_eq!(first, ProbeObservation::Missing);
        assert_eq!(second, ProbeObservation::File);
        Ok(())
    }

    #[test]
    fn native_resolution_probe_observes_file_replaced_by_directory() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let directory = directory.path().canonicalize()?;
        let candidate = directory.join("nested");
        fs::write(&candidate, "a file")?;
        let first = observe_module_probe(&path_string(&candidate)?)?;

        fs::remove_file(&candidate)?;
        fs::create_dir(&candidate)?;
        let second = observe_module_probe(&path_string(&candidate)?)?;

        assert_eq!(first, ProbeObservation::File);
        assert_eq!(second, ProbeObservation::Directory);
        Ok(())
    }

    #[test]
    fn bare_file_operands_require_full_formatting() {
        assert!(has_observable_emit_mode(
            &["--check", "extra.rs"].map(String::from)
        ));
        assert!(has_observable_emit_mode(
            &["extra.rs", "--color", "never"].map(String::from)
        ));
        assert!(has_observable_emit_mode(&["-"].map(String::from)));
        assert!(!has_observable_emit_mode(
            &["--check", "--color", "never"].map(String::from)
        ));
    }

    #[test]
    fn check_used_as_an_option_value_requires_full_formatting() {
        for (option, value) in [
            ("--color", "always"),
            ("--style-edition", "2024"),
            ("--edition", "2024"),
            ("--config-path", "rustfmt.toml"),
        ] {
            assert!(!has_observable_emit_mode(
                &[option, value, "--check"].map(String::from)
            ));
            assert!(has_observable_emit_mode(
                &[option, "--check", value].map(String::from)
            ));
        }
    }

    #[test]
    fn file_operands_after_the_option_terminator_require_full_formatting() {
        assert!(has_observable_emit_mode(&["--".into(), "--check".into()]));
        assert!(!has_observable_emit_mode(&["--check".into(), "--".into()]));
    }

    #[test]
    fn stdout_and_json_emit_modes_bypass_the_cache() {
        assert!(has_observable_emit_mode(&[
            String::from("--emit"),
            String::from("stdout"),
        ]));
        assert!(has_observable_emit_mode(&[String::from("--emit=json")]));
        assert!(has_observable_emit_mode(&[String::from("--backup")]));
        assert!(has_observable_emit_mode(&[String::from("-v")]));
        assert!(has_observable_emit_mode(&[String::from("--v")]));
        assert!(has_observable_emit_mode(&[String::from("--l")]));
        assert!(has_observable_emit_mode(&[String::from("-lv")]));
        assert!(has_observable_emit_mode(&[String::from("-lV")]));
        assert!(has_observable_emit_mode(&[String::from("-qh")]));
        assert!(has_observable_emit_mode(&[String::from("-l")]));
        assert!(has_observable_emit_mode(&[String::from(
            "--files-with-diff"
        )]));
        assert!(has_observable_emit_mode(&[String::from("--config-help")]));
        assert!(has_observable_emit_mode(&[String::from("--file-lines=[]")]));
        assert!(has_observable_emit_mode(&[
            String::from("--config"),
            String::from("emit_mode=Stdout"),
        ]));
        assert!(has_observable_emit_mode(&[String::from(
            "--config=emit_mode=Stdout"
        )]));
        assert!(has_observable_emit_mode(&[
            String::from("--config"),
            String::from("max_width=100,emit_mode=Stdout"),
        ]));
        assert!(has_observable_emit_mode(&[
            String::from("--config"),
            String::from("verbose=Verbose"),
        ]));
        assert!(has_observable_emit_mode(&[String::from(
            "--config=file_lines=[]"
        )]));
        assert!(!has_observable_emit_mode(&[
            String::from("--emit"),
            String::from("files"),
        ]));
        assert!(has_observable_emit_mode(&[
            String::from("--config"),
            String::from("max_width=100"),
        ]));
        assert!(!has_observable_emit_mode(&[String::from("-q")]));
    }

    #[test]
    fn checks_with_explicit_file_emission_bypass_the_cache() {
        assert!(has_observable_emit_mode(&[
            String::from("--check"),
            String::from("--emit"),
            String::from("files"),
        ]));
        assert!(has_observable_emit_mode(&[
            String::from("--emit"),
            String::from("files"),
            String::from("--check"),
        ]));
        assert!(has_observable_emit_mode(&[
            String::from("--check"),
            String::from("--emit=files"),
        ]));
        assert!(!has_observable_emit_mode(&[
            String::from("--emit"),
            String::from("files"),
        ]));
        assert!(!has_observable_emit_mode(&[String::from("--check")]));
    }

    #[test]
    fn formatting_only_import_granularity_configuration_can_use_the_cache() {
        for granularity in ["Preserve", "Crate", "Module", "Item", "One"] {
            assert!(!has_observable_emit_mode(&[
                String::from("--config"),
                format!("imports_granularity={granularity}"),
                String::from("--check"),
            ]));
            assert!(!has_observable_emit_mode(&[format!(
                "--config=imports_granularity={granularity}"
            )]));
        }

        for configuration in [
            "imports_granularity=Invalid",
            "imports_granularity=Item,emit_mode=Stdout",
            "imports_granularity=Item,verbose=Verbose",
            "imports_granularity=Item,file_lines=[]",
            " imports_granularity=Item",
            "imports_granularity=Item ",
        ] {
            assert!(has_observable_emit_mode(&[
                String::from("--config"),
                String::from(configuration),
            ]));
            assert!(has_observable_emit_mode(&[format!(
                "--config={configuration}"
            )]));
        }

        assert!(has_observable_emit_mode(&[String::from("--config")]));
    }

    #[test]
    fn verification_removes_explicit_file_emission_before_checking() {
        assert_eq!(
            verification_arguments(&[String::from("--emit=files"), String::from("--")]),
            ["--check", "--"]
        );
        assert_eq!(
            verification_arguments(&[String::from("--emit"), String::from("files")]),
            vec![String::from("--check")]
        );
        assert_eq!(
            verification_arguments(&[String::from("--emit=files")]),
            vec![String::from("--check")]
        );
        assert_eq!(
            verification_arguments(&[String::from("--check")]),
            vec![String::from("--check")]
        );
    }

    #[test]
    fn clean_checks_and_writes_share_only_equivalent_formatter_options() {
        let identity = |arguments: &[&str]| {
            let arguments = arguments
                .iter()
                .map(|argument| String::from(*argument))
                .collect::<Vec<_>>();
            let mut digest = Sha256::new();
            hash_formatter_arguments(&mut digest, &arguments);
            digest.finalize()
        };

        assert_ne!(
            identity(&["--config-path", "--check"]),
            identity(&["--config-path"]),
        );
        assert_eq!(identity(&[]), identity(&["--check"]));
        assert_ne!(identity(&["--check"]), identity(&["--check", "--check"]));
        assert_eq!(
            identity(&["--config", "imports_granularity=Item"]),
            identity(&["--config", "imports_granularity=Item", "--check"]),
        );
        assert_ne!(
            identity(&["--config", "imports_granularity=Item"]),
            identity(&["--config", "imports_granularity=Crate"]),
        );
        assert_ne!(identity(&["--emit=files"]), identity(&[]));
    }
}
