//! `infra-engine` discovery, pure-Rust SHA-256 verification, release download locking, and execution.

use super::env::{Env, SystemEnv};
use super::sha256::{sha256_file_hex, verify_file_sha256};
use super::state::{home_dir_with_env, is_pid_alive, write_private_file};
use serde_json::Value;
use std::{
    env,
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const INFRA_ENGINE_SHA256: &str =
    "a8054d5c8086c1a8ae8a7ca2b8b148bbbd18dc9b27c29b2f8b1862a96cd0e37a";
pub const INFRA_ENGINE_RELEASE_URL: &str = "https://github.com/Alex-Caepio/appsec-plugins/releases/download/v0.1.1/infra-engine-v0.1.1-linux-x86_64.tar.gz";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReleaseSpec {
    pub os: &'static str,
    pub arch: &'static str,
    pub version: &'static str,
    pub archive_url: &'static str,
    pub archive_sha256: Option<&'static str>,
    pub bin_sha256: Option<&'static str>,
}

pub const RELEASE_MANIFEST: &[ReleaseSpec] = &[
    ReleaseSpec {
        os: "linux",
        arch: "x86_64",
        version: "0.1.1",
        archive_url: INFRA_ENGINE_RELEASE_URL,
        archive_sha256: Some(INFRA_ENGINE_SHA256),
        bin_sha256: None,
    },
    ReleaseSpec {
        os: "linux",
        arch: "aarch64",
        version: "0.1.1",
        archive_url: "https://github.com/Alex-Caepio/appsec-plugins/releases/download/v0.1.1/infra-engine-v0.1.1-linux-aarch64.tar.gz",
        archive_sha256: None,
        bin_sha256: None,
    },
    ReleaseSpec {
        os: "macos",
        arch: "aarch64",
        version: "0.1.1",
        archive_url: "https://github.com/Alex-Caepio/appsec-plugins/releases/download/v0.1.1/infra-engine-v0.1.1-darwin-arm64.tar.gz",
        archive_sha256: None,
        bin_sha256: None,
    },
    ReleaseSpec {
        os: "macos",
        arch: "x86_64",
        version: "0.1.1",
        archive_url: "https://github.com/Alex-Caepio/appsec-plugins/releases/download/v0.1.1/infra-engine-v0.1.1-darwin-x86_64.tar.gz",
        archive_sha256: None,
        bin_sha256: None,
    },
    ReleaseSpec {
        os: "windows",
        arch: "x86_64",
        version: "0.1.1",
        archive_url: "https://github.com/Alex-Caepio/appsec-plugins/releases/download/v0.1.1/infra-engine-v0.1.1-windows-x86_64.tar.gz",
        archive_sha256: None,
        bin_sha256: None,
    },
    ReleaseSpec {
        os: "windows",
        arch: "aarch64",
        version: "0.1.1",
        archive_url: "https://github.com/Alex-Caepio/appsec-plugins/releases/download/v0.1.1/infra-engine-v0.1.1-windows-aarch64.tar.gz",
        archive_sha256: None,
        bin_sha256: None,
    },
];

pub fn target_release_spec(os: &str, arch: &str) -> Option<&'static ReleaseSpec> {
    let os_lc = os.trim().to_ascii_lowercase();
    let norm_os = match os_lc.as_str() {
        "darwin" | "macos" => "macos",
        "win32" | "windows" => "windows",
        other => other,
    };
    let arch_lc = arch.trim().to_ascii_lowercase();
    let norm_arch = match arch_lc.as_str() {
        "arm64" | "aarch64" => "aarch64",
        "amd64" | "x86_64" | "x64" => "x86_64",
        other => other,
    };
    RELEASE_MANIFEST
        .iter()
        .find(|spec| spec.os == norm_os && spec.arch == norm_arch && spec.version == VERSION)
}

pub fn current_release_spec() -> Option<&'static ReleaseSpec> {
    target_release_spec(env::consts::OS, env::consts::ARCH)
}

pub fn default_release_url(os: &str, arch: &str) -> String {
    if let Some(spec) = target_release_spec(os, arch) {
        spec.archive_url.to_string()
    } else {
        format!(
            "https://github.com/Alex-Caepio/appsec-plugins/releases/download/v{VERSION}/infra-engine-v{VERSION}-{os}-{arch}.tar.gz"
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EngineSource {
    EnvOverride,
    BundledSibling,
    CachedRelease,
    PathEnv,
    DownloadedRelease,
}

impl EngineSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EnvOverride => "env:APPSEC_INFRA_ENGINE",
            Self::BundledSibling => "bundled_sibling",
            Self::CachedRelease => "cached_release",
            Self::PathEnv => "path_env",
            Self::DownloadedRelease => "downloaded_release",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedEngine {
    pub path: PathBuf,
    pub source: EngineSource,
}

#[derive(Clone, Debug)]
pub struct CommandOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

pub fn engine_filename() -> &'static str {
    if cfg!(windows) {
        "infra-engine.exe"
    } else {
        "infra-engine"
    }
}

pub fn cache_bin_dir_with_env(env: &dyn Env) -> Result<PathBuf, String> {
    let base = if let Some(xdg) = env.non_empty("XDG_DATA_HOME") {
        PathBuf::from(xdg)
    } else if let Some(home) = home_dir_with_env(env) {
        home.join(".local/share")
    } else {
        return Err("Neither XDG_DATA_HOME nor HOME is set.".to_string());
    };
    Ok(base
        .join("appsec-cockpit")
        .join(format!("v{VERSION}"))
        .join("bin"))
}

pub fn cache_bin_dir() -> Result<PathBuf, String> {
    cache_bin_dir_with_env(&SystemEnv)
}

pub fn cache_engine_path_with_env(env: &dyn Env) -> Result<PathBuf, String> {
    Ok(cache_bin_dir_with_env(env)?.join(engine_filename()))
}

pub fn cache_engine_path() -> Result<PathBuf, String> {
    cache_engine_path_with_env(&SystemEnv)
}

pub fn sidecar_sha256_path(bin_path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.sha256", bin_path.display()))
}

pub fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(windows)]
    {
        if meta.len() == 0 {
            return false;
        }
        let ext_ok = path.extension().and_then(|e| e.to_str()).is_some_and(|e| {
            matches!(
                e.to_ascii_lowercase().as_str(),
                "exe" | "bat" | "cmd" | "com"
            )
        });
        if ext_ok {
            return true;
        }
        let mut magic = [0u8; 2];
        fs::File::open(path)
            .and_then(|mut f| f.read_exact(&mut magic))
            .is_ok()
            && (magic == *b"MZ" || magic == *b"#!")
    }
    #[cfg(not(any(unix, windows)))]
    {
        meta.len() > 0
    }
}

pub type ChildProgressCallback<'a> = &'a (dyn Fn(u64, Option<&str>) + Send + Sync);

fn sanitize_stage_hint_line(raw: &str) -> Option<String> {
    let mut last_line: Option<String> = None;
    for line in raw.lines() {
        let mut clean = String::new();
        let mut chars = line.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\x1b' {
                if chars.peek() == Some(&'[') {
                    chars.next();
                    for nc in chars.by_ref() {
                        if nc.is_ascii_alphabetic() {
                            break;
                        }
                    }
                }
                continue;
            }
            if !c.is_control() {
                clean.push(c);
            }
        }
        let trimmed = clean.trim();
        if !trimmed.is_empty() {
            let truncated: String = trimmed.chars().take(160).collect();
            last_line = Some(truncated);
        }
    }
    last_line
}

fn spawn_pipe_reader<R: Read + Send + 'static>(
    pipe: Option<R>,
    max_keep: Option<usize>,
    live_hint: Option<Arc<Mutex<Option<String>>>>,
) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let Some(mut reader) = pipe else {
            return out;
        };
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
                Ok(n) => {
                    if let Some(ref hint_slot) = live_hint {
                        let text = String::from_utf8_lossy(&buf[..n]);
                        if let Some(clean) = sanitize_stage_hint_line(&text) {
                            let mut guard = hint_slot
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            *guard = Some(clean);
                        }
                    }
                    match max_keep {
                        Some(limit) if out.len() < limit => {
                            let take = n.min(limit - out.len());
                            out.extend_from_slice(&buf[..take]);
                        }
                        Some(_) => {}
                        None => out.extend_from_slice(&buf[..n]),
                    }
                }
            }
        }
        out
    })
}

/// Spawn `cmd`, retrying transient `ETXTBSY` (`ExecutableFileBusy`) when another
/// thread in the same process concurrently `fork()`s while a new executable was written.
fn spawn_retrying_busy(
    cmd: &mut Command,
    cancelled: Option<&AtomicBool>,
    label: &str,
) -> Result<std::process::Child, String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for attempt in 0..20 {
        if cancelled.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            return Err(format!("Cancelled {label}."));
        }
        match cmd.spawn() {
            Ok(child) => return Ok(child),
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && attempt < 19 => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => return Err(format!("Failed executing {label}: {e}")),
        }
    }
    unreachable!()
}

fn run_child_with_control_and_progress(
    cmd: &mut Command,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
    max_keep: Option<usize>,
    label: &str,
    on_progress: Option<ChildProgressCallback<'_>>,
) -> Result<CommandOutput, String> {
    let mut child = spawn_retrying_busy(cmd, cancelled, label)?;

    let live_err_hint = on_progress.map(|_| Arc::new(Mutex::new(None)));
    let out_handle = spawn_pipe_reader(child.stdout.take(), max_keep, None);
    let err_handle = spawn_pipe_reader(child.stderr.take(), max_keep, live_err_hint.clone());

    let start = Instant::now();
    let deadline = start + timeout;
    let mut last_emit = start;
    let mut emitted_any = false;
    let mut last_hint: Option<String> = None;
    let status = loop {
        if cancelled.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            let _ = child.kill();
            let _ = child.wait();
            let _ = out_handle.join();
            let _ = err_handle.join();
            return Err(format!("Cancelled {label}."));
        }
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_handle.join();
                    let _ = err_handle.join();
                    return Err(format!("{label} timed out after {}s.", timeout.as_secs()));
                }
                if let Some(cb) = on_progress {
                    let elapsed = start.elapsed();
                    let cur_hint = live_err_hint.as_ref().and_then(|slot| {
                        slot.lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .clone()
                    });
                    let hint_changed = cur_hint.is_some() && cur_hint != last_hint;
                    let first_due = !emitted_any && elapsed >= Duration::from_millis(450);
                    let periodic_due =
                        emitted_any && last_emit.elapsed() >= Duration::from_millis(1500);
                    let hint_due = hint_changed
                        && elapsed >= Duration::from_millis(150)
                        && last_emit.elapsed() >= Duration::from_millis(250);
                    if (first_due || periodic_due || hint_due)
                        && !cancelled.is_some_and(|flag| flag.load(Ordering::Relaxed))
                    {
                        cb(elapsed.as_millis() as u64, cur_hint.as_deref());
                        emitted_any = true;
                        last_emit = Instant::now();
                        last_hint = cur_hint;
                    }
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_handle.join();
                let _ = err_handle.join();
                return Err(format!("Failed waiting on {label}: {e}"));
            }
        }
    };

    let stdout_bytes = out_handle.join().unwrap_or_default();
    let stderr_bytes = err_handle.join().unwrap_or_default();
    Ok(CommandOutput {
        exit_code: status.code().unwrap_or(1),
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
    })
}

pub fn run_command_with_control(
    cmd: &mut Command,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
    max_keep: Option<usize>,
    label: &str,
) -> Result<CommandOutput, String> {
    run_child_with_control_and_progress(cmd, timeout, cancelled, max_keep, label, None)
}

fn run_child_with_control(
    cmd: &mut Command,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
    max_keep: Option<usize>,
    label: &str,
) -> Result<CommandOutput, String> {
    run_child_with_control_and_progress(cmd, timeout, cancelled, max_keep, label, None)
}

/// Probe `<bin> --help` with pipe draining and timeout to confirm `appsec` subcommand support.
pub fn supports_appsec(bin: &Path) -> bool {
    let mut cmd = Command::new(bin);
    cmd.arg("--help");
    let Ok(out) = run_child_with_control(
        &mut cmd,
        Duration::from_secs(10),
        None,
        Some(512 * 1024),
        &format!("`{}`", bin.display()),
    ) else {
        return false;
    };
    if out.exit_code != 0 {
        return false;
    }
    let combined = format!("{}\n{}", out.stdout, out.stderr);
    combined
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
        .any(|tok| tok == "appsec")
}

/// Optionally inspect `<bin> --version` metadata without failing on mocks that omit `--version`.
pub fn check_engine_version_hint(bin: &Path) -> Option<String> {
    let mut cmd = Command::new(bin);
    cmd.arg("--version");
    let out = run_child_with_control(
        &mut cmd,
        Duration::from_secs(2),
        None,
        Some(4096),
        &format!("`{}`", bin.display()),
    )
    .ok()?;
    if out.exit_code != 0 {
        return None;
    }
    out.stdout
        .lines()
        .chain(out.stderr.lines())
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(str::to_string)
}

fn path_platform_tags(clean_name: &str) -> (Option<&'static str>, Option<&'static str>) {
    let lower = clean_name.to_ascii_lowercase();
    let tokens: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|s| !s.is_empty())
        .collect();
    let os_tag = if tokens.contains(&"linux") {
        Some("linux")
    } else if tokens.contains(&"macos") || tokens.contains(&"darwin") {
        Some("macos")
    } else if tokens.contains(&"windows") || tokens.contains(&"win32") {
        Some("windows")
    } else {
        None
    };
    let arch_tag =
        if tokens.contains(&"x86_64") || tokens.contains(&"amd64") || tokens.contains(&"x64") {
            Some("x86_64")
        } else if tokens.contains(&"aarch64") || tokens.contains(&"arm64") {
            Some("aarch64")
        } else {
            None
        };
    (os_tag, arch_tag)
}

fn norm_os_tag(os: &str) -> &str {
    match os.to_ascii_lowercase().as_str() {
        "darwin" | "macos" => "macos",
        "win32" | "windows" => "windows",
        "linux" => "linux",
        _ => os,
    }
}

fn norm_arch_tag(arch: &str) -> &str {
    match arch.to_ascii_lowercase().as_str() {
        "arm64" | "aarch64" => "aarch64",
        "amd64" | "x86_64" | "x64" => "x86_64",
        _ => arch,
    }
}

fn parse_checksum_entry(contents: &str, target_names: &[&str]) -> Option<String> {
    parse_checksum_entry_for_target(contents, target_names, env::consts::OS, env::consts::ARCH)
}

pub(crate) fn parse_checksum_entry_for_target(
    contents: &str,
    target_names: &[&str],
    os: &str,
    arch: &str,
) -> Option<String> {
    let want_os = norm_os_tag(os);
    let want_arch = norm_arch_tag(arch);
    let mut fallback: Option<String> = None;
    let mut saw_platform_qualified = false;

    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(hash) = parts.next() else {
            continue;
        };
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let hash_lc = hash.to_ascii_lowercase();
        match parts.next() {
            None if target_names.is_empty() => return Some(hash_lc),
            None => {}
            Some(raw_name) => {
                let clean_name = raw_name.trim_start_matches(['*', '.', '/']);
                let matches_name = target_names.is_empty()
                    || target_names
                        .iter()
                        .any(|t| clean_name == *t || clean_name.ends_with(&format!("/{t}")));
                if !matches_name {
                    continue;
                }
                let (entry_os, entry_arch) = path_platform_tags(clean_name);
                if entry_os.is_some() || entry_arch.is_some() {
                    saw_platform_qualified = true;
                    let os_ok = entry_os.is_none_or(|o| o == want_os);
                    let arch_ok = entry_arch.is_none_or(|a| a == want_arch);
                    if os_ok && arch_ok {
                        return Some(hash_lc);
                    }
                } else if fallback.is_none() {
                    fallback = Some(hash_lc);
                }
            }
        }
    }
    if saw_platform_qualified {
        None
    } else {
        fallback
    }
}

fn expected_binary_sha256(candidate: &Path) -> Option<String> {
    if let Some(spec) = current_release_spec()
        && let Some(pinned) = spec.bin_sha256
    {
        return Some(pinned.to_ascii_lowercase());
    }
    let fname = engine_filename();
    let targets = [fname];
    let sidecar = sidecar_sha256_path(candidate);
    if let Ok(raw) = fs::read_to_string(&sidecar) {
        if let Some(hash) = parse_checksum_entry(&raw, &targets) {
            return Some(hash);
        }
        if let Some(hash) = parse_checksum_entry(&raw, &[]) {
            return Some(hash);
        }
    }
    let mut manifest_dirs = Vec::new();
    if let Some(p) = candidate.parent() {
        manifest_dirs.push(p.to_path_buf());
        if let Some(gp) = p.parent() {
            manifest_dirs.push(gp.to_path_buf());
        }
    }
    for dir in manifest_dirs {
        for name in ["SHA256SUMS.txt", "SHA256SUMS"] {
            if let Ok(raw) = fs::read_to_string(dir.join(name))
                && let Some(hash) = parse_checksum_entry(&raw, &targets)
            {
                return Some(hash);
            }
        }
    }
    None
}

/// Trusted sibling candidate locations derived strictly from `current_exe` and explicit plugin root env vars.
/// Never searches `env::current_dir()/bin` to prevent untrusted repo code execution.
pub fn sibling_candidates_with_env(env: &dyn Env) -> Vec<PathBuf> {
    let name = engine_filename();
    let mut out = Vec::new();
    if let Ok(exe) = env.current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        out.push(exe_dir.join(name));
        out.push(exe_dir.join("bin").join(name));
        if let Some(parent) = exe_dir.parent() {
            out.push(parent.join("bin").join(name));
        }
    }
    for var in [
        "APPSEC_PLUGIN_ROOT",
        "PLUGIN_ROOT",
        "CLAUDE_PLUGIN_ROOT",
        "ANTIGRAVITY_PLUGIN_ROOT",
    ] {
        if let Some(root) = env.non_empty(var) {
            let root_path = PathBuf::from(root);
            out.push(root_path.join("bin").join(name));
            out.push(root_path.join(name));
        }
    }
    out
}

pub fn offline_mode_with_env(env: &dyn Env) -> bool {
    env.non_empty("APPSEC_OFFLINE")
        .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
}

pub fn offline_mode() -> bool {
    offline_mode_with_env(&SystemEnv)
}

/// Locate `infra-engine` locally without downloading, verifying binary integrity and `appsec` support.
pub fn locate_engine_local_with_env(env: &dyn Env) -> Result<Option<ResolvedEngine>, String> {
    if let Some(raw) = env.non_empty("APPSEC_INFRA_ENGINE") {
        let p = PathBuf::from(&raw);
        if !is_executable_file(&p) {
            return Err(format!(
                "APPSEC_INFRA_ENGINE `{}` does not exist or is not executable.",
                p.display()
            ));
        }
        if !supports_appsec(&p) {
            return Err(format!(
                "APPSEC_INFRA_ENGINE `{}` does not support the `appsec` subcommand.",
                p.display()
            ));
        }
        return Ok(Some(ResolvedEngine {
            path: fs::canonicalize(&p).unwrap_or(p),
            source: EngineSource::EnvOverride,
        }));
    }

    for candidate in sibling_candidates_with_env(env) {
        let not_symlink = fs::symlink_metadata(&candidate)
            .map(|m| m.is_file() && !m.file_type().is_symlink())
            .unwrap_or(false);
        if !not_symlink || !is_executable_file(&candidate) {
            continue;
        }
        if let Some(expected) = expected_binary_sha256(&candidate) {
            verify_file_sha256(&candidate, &expected)?;
        }
        if supports_appsec(&candidate) {
            return Ok(Some(ResolvedEngine {
                path: fs::canonicalize(&candidate).unwrap_or(candidate),
                source: EngineSource::BundledSibling,
            }));
        }
    }

    if let Ok(cached) = cache_engine_path_with_env(env)
        && is_executable_file(&cached)
    {
        let not_symlink = fs::symlink_metadata(&cached)
            .map(|m| m.is_file() && !m.file_type().is_symlink())
            .unwrap_or(false);
        if not_symlink && let Some(expected) = expected_binary_sha256(&cached) {
            verify_file_sha256(&cached, &expected)?;
            if supports_appsec(&cached) {
                return Ok(Some(ResolvedEngine {
                    path: fs::canonicalize(&cached).unwrap_or(cached),
                    source: EngineSource::CachedRelease,
                }));
            }
        }
    }

    if let Some(path_var) = env.var_os("PATH") {
        let name = engine_filename();
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join(name);
            if is_executable_file(&candidate) && supports_appsec(&candidate) {
                return Ok(Some(ResolvedEngine {
                    path: fs::canonicalize(&candidate).unwrap_or(candidate),
                    source: EngineSource::PathEnv,
                }));
            }
        }
    }

    Ok(None)
}

pub fn locate_engine_local() -> Result<Option<ResolvedEngine>, String> {
    locate_engine_local_with_env(&SystemEnv)
}

/// Verify file against expected lowercase SHA-256 hex digest using pure Rust.
pub fn verify_sha256sum_subprocess(path: &Path, expected_hex: &str) -> Result<String, String> {
    verify_file_sha256(path, expected_hex)
}

#[derive(Debug)]
struct DownloadLock {
    lock_dir: PathBuf,
    owner_token: String,
}

impl DownloadLock {
    fn is_lock_stale(lock_dir: &Path) -> bool {
        let elapsed = fs::metadata(lock_dir)
            .and_then(|meta| meta.modified())
            .and_then(|modified| modified.elapsed().map_err(std::io::Error::other))
            .unwrap_or_default();
        let owner_pid = fs::read_to_string(lock_dir.join("pid"))
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok());
        elapsed > Duration::from_secs(300)
            || (elapsed > Duration::from_secs(5) && owner_pid.is_some_and(|pid| !is_pid_alive(pid)))
    }

    fn acquire_with_timeout(parent_dir: &Path, timeout: Duration) -> Result<Self, String> {
        let lock_dir = parent_dir.join(".infra-engine.lock");
        let evict_lock = parent_dir.join(".infra-engine.lock.evict");
        let deadline = Instant::now() + timeout;
        loop {
            match fs::create_dir(&lock_dir) {
                Ok(()) => {
                    let nonce = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_nanos())
                        .unwrap_or(0);
                    let owner_token = format!("{}:{nonce}", std::process::id());
                    if let Ok(mut f) = OpenOptions::new()
                        .create(true)
                        .write(true)
                        .truncate(true)
                        .open(lock_dir.join("pid"))
                    {
                        let _ = writeln!(f, "{}", std::process::id());
                    }
                    if let Ok(mut f) = OpenOptions::new()
                        .create(true)
                        .write(true)
                        .truncate(true)
                        .open(lock_dir.join("owner"))
                    {
                        let _ = writeln!(f, "{owner_token}");
                    }
                    return Ok(Self {
                        lock_dir,
                        owner_token,
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    if Self::is_lock_stale(&lock_dir) {
                        let evict_stale = fs::metadata(&evict_lock)
                            .and_then(|m| m.modified())
                            .and_then(|t| t.elapsed().map_err(std::io::Error::other))
                            .is_ok_and(|age| age > Duration::from_secs(30));
                        if evict_stale {
                            let _ = fs::remove_dir_all(&evict_lock);
                        }
                        if fs::create_dir(&evict_lock).is_ok() {
                            if Self::is_lock_stale(&lock_dir) {
                                let nonce = SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .map(|d| d.as_nanos())
                                    .unwrap_or(0);
                                let stale_trash = parent_dir.join(format!(
                                    ".infra-engine.lock.stale.{}.{nonce}",
                                    std::process::id()
                                ));
                                if fs::rename(&lock_dir, &stale_trash).is_ok() {
                                    let _ = fs::remove_dir_all(&stale_trash);
                                }
                            }
                            let _ = fs::remove_dir_all(&evict_lock);
                            continue;
                        }
                    }
                    if Instant::now() >= deadline {
                        return Err(format!(
                            "Timed out waiting for download lock `{}`.",
                            lock_dir.display()
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(e) => {
                    return Err(format!(
                        "Failed acquiring download lock `{}`: {e}",
                        lock_dir.display()
                    ));
                }
            }
        }
    }

    fn acquire(parent_dir: &Path) -> Result<Self, String> {
        Self::acquire_with_timeout(parent_dir, Duration::from_secs(60))
    }
}

impl Drop for DownloadLock {
    fn drop(&mut self) {
        let still_ours = fs::read_to_string(self.lock_dir.join("owner"))
            .map(|raw| raw.trim() == self.owner_token)
            .unwrap_or(false);
        if still_ours {
            let _ = fs::remove_dir_all(&self.lock_dir);
        }
    }
}

fn download_and_verify_release_with_env(env: &dyn Env) -> Result<ResolvedEngine, String> {
    let os = env::consts::OS;
    let arch = env::consts::ARCH;
    let custom_url = env.non_empty("APPSEC_INFRA_ENGINE_URL");
    let url_is_local = custom_url
        .as_deref()
        .is_some_and(|u| u.starts_with("file://"));

    if offline_mode_with_env(env) && !url_is_local {
        let fallback_url = default_release_url(os, arch);
        return Err(format!(
            "infra-engine was not found locally and APPSEC_OFFLINE=1 forbids downloading Release archive ({fallback_url}). Set APPSEC_INFRA_ENGINE or install infra-engine into `{}`.",
            cache_engine_path_with_env(env)
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| format!(
                    "~/.local/share/appsec-cockpit/v{VERSION}/bin/{}",
                    engine_filename()
                ))
        ));
    }

    let Some(spec) = target_release_spec(os, arch) else {
        return Err(format!(
            "No prebuilt infra-engine Release archive is configured for {os}-{arch} (v{VERSION}); set APPSEC_INFRA_ENGINE explicitly."
        ));
    };
    let Some(archive_sha256) = spec.archive_sha256 else {
        return Err(format!(
            "Prebuilt infra-engine Release archive checksum for {os}-{arch} (v{VERSION}) is not published yet (expected `{}`); set APPSEC_INFRA_ENGINE explicitly.",
            spec.archive_url
        ));
    };

    let url = custom_url.unwrap_or_else(|| spec.archive_url.to_string());
    let proto_arg = if url.starts_with("file://") {
        "=file,https"
    } else {
        "=https"
    };

    let bin_dir = cache_bin_dir_with_env(env)?;
    fs::create_dir_all(&bin_dir)
        .map_err(|e| format!("Failed creating cache dir `{}`: {e}", bin_dir.display()))?;
    let parent_dir = bin_dir
        .parent()
        .ok_or_else(|| "Invalid cache directory structure.".to_string())?;

    let _lock = DownloadLock::acquire(parent_dir)?;
    if let Some(found) = locate_engine_local_with_env(env)? {
        return Ok(found);
    }

    let nonce = format!(
        "{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let tmp_tar = parent_dir.join(format!(".infra-engine.{nonce}.tar.gz"));
    let tmp_extract = parent_dir.join(format!(".infra-engine-extract.{nonce}"));
    let dest = bin_dir.join(engine_filename());

    let cleanup = || {
        let _ = fs::remove_file(&tmp_tar);
        let _ = fs::remove_dir_all(&tmp_extract);
    };

    let mut curl = Command::new("curl");
    curl.args([
        "-fsSL",
        "--proto",
        proto_arg,
        "--retry",
        "2",
        "--connect-timeout",
        "15",
        "--max-time",
        "180",
        "-o",
    ])
    .arg(&tmp_tar)
    .arg(&url)
    .stdin(Stdio::null());
    if proto_arg == "=https" {
        curl.arg("--tlsv1.2");
    }
    let curl_out = curl.output().map_err(|e| {
        cleanup();
        format!("Failed spawning `curl` to download infra-engine: {e}")
    })?;
    if !curl_out.status.success() {
        cleanup();
        return Err(format!(
            "Failed downloading infra-engine from `{url}`: {}",
            String::from_utf8_lossy(&curl_out.stderr).trim()
        ));
    }

    if let Err(err) = verify_file_sha256(&tmp_tar, archive_sha256) {
        cleanup();
        return Err(err);
    }

    if let Err(e) = fs::create_dir_all(&tmp_extract) {
        cleanup();
        return Err(format!("Failed creating staging dir: {e}"));
    }

    let tar_out = Command::new("tar")
        .arg("-xzf")
        .arg(&tmp_tar)
        .arg("-C")
        .arg(&tmp_extract)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| {
            cleanup();
            format!("Failed spawning `tar`: {e}")
        })?;
    if !tar_out.status.success() {
        cleanup();
        return Err(format!(
            "Failed extracting infra-engine archive: {}",
            String::from_utf8_lossy(&tar_out.stderr).trim()
        ));
    }

    let extracted = [
        tmp_extract.join(engine_filename()),
        tmp_extract.join("bin").join(engine_filename()),
    ]
    .into_iter()
    .find(|p| {
        fs::symlink_metadata(p)
            .map(|m| m.is_file() && !m.file_type().is_symlink())
            .unwrap_or(false)
    });

    let Some(extracted_bin) = extracted else {
        cleanup();
        return Err(
            "Downloaded archive did not contain regular `infra-engine` binary.".to_string(),
        );
    };

    if let Some(expected_bin_sha) = spec.bin_sha256
        && let Err(err) = verify_file_sha256(&extracted_bin, expected_bin_sha)
    {
        cleanup();
        return Err(err);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = fs::set_permissions(&extracted_bin, fs::Permissions::from_mode(0o755)) {
            cleanup();
            return Err(format!("Failed setting executable permissions: {e}"));
        }
    }

    if !supports_appsec(&extracted_bin) {
        cleanup();
        return Err(
            "Downloaded `infra-engine` binary failed `--help` `appsec` verification.".to_string(),
        );
    }

    let bin_sha = match sha256_file_hex(&extracted_bin) {
        Ok(h) => h,
        Err(e) => {
            cleanup();
            return Err(e);
        }
    };

    let staged_target = bin_dir.join(format!(".infra-engine.tmp.{nonce}"));
    if let Err(e) = fs::rename(&extracted_bin, &staged_target) {
        if let Err(copy_err) = fs::copy(&extracted_bin, &staged_target) {
            cleanup();
            return Err(format!(
                "Failed staging infra-engine ({e}; copy failed: {copy_err})"
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&staged_target, fs::Permissions::from_mode(0o755));
        }
    }
    if let Err(e) = fs::rename(&staged_target, &dest) {
        let _ = fs::remove_file(&staged_target);
        cleanup();
        return Err(format!(
            "Failed installing infra-engine into `{}`: {e}",
            dest.display()
        ));
    }
    let sidecar = sidecar_sha256_path(&dest);
    if let Err(e) = write_private_file(&sidecar, &format!("{bin_sha}  {}\n", engine_filename())) {
        let _ = fs::remove_file(&dest);
        cleanup();
        return Err(e);
    }
    cleanup();

    Ok(ResolvedEngine {
        path: fs::canonicalize(&dest).unwrap_or(dest),
        source: EngineSource::DownloadedRelease,
    })
}

/// Ensure `infra-engine` is resolved locally or downloaded & SHA-256 verified from Release.
pub fn ensure_engine_with_env(
    allow_download: bool,
    env: &dyn Env,
) -> Result<ResolvedEngine, String> {
    if let Some(found) = locate_engine_local_with_env(env)? {
        return Ok(found);
    }
    if !allow_download {
        return Err("infra-engine binary not found locally.".to_string());
    }
    download_and_verify_release_with_env(env)
}

pub fn ensure_engine(allow_download: bool) -> Result<ResolvedEngine, String> {
    ensure_engine_with_env(allow_download, &SystemEnv)
}

fn is_valid_cockpit_source(path: &Path) -> bool {
    path.join("harness/web/index.html").is_file()
        && path.join("Infrastructure-Creator/AGENTS.md").is_file()
        && path
            .join("runtime-rust/target/wasm-ui/abi-manifest.json")
            .is_file()
}

/// Locate an AI-Infrastructure source tree strictly from explicit trusted config/env paths.
/// Never walks untrusted `project.ancestors()` or `cwd.ancestors()`.
pub fn resolve_cockpit_source_with_env(
    _engine_path: &Path,
    _project: Option<&Path>,
    env: &dyn Env,
) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(p) = env.non_empty("APPSEC_INFRA_SOURCE") {
        candidates.push(PathBuf::from(p));
    }
    if let Some(p) = env.non_empty("ACCELERATOR_HOME") {
        candidates.push(PathBuf::from(p));
    }
    if let Some(home) = home_dir_with_env(env) {
        let app_json = home.join(".config/infra-engine/app.json");
        if let Ok(raw) = fs::read_to_string(&app_json)
            && let Ok(val) = serde_json::from_str::<Value>(&raw)
            && let Some(clone) = val.get("clone").and_then(Value::as_str)
        {
            candidates.push(PathBuf::from(clone));
        }
    }
    for candidate in candidates {
        if let Ok(canon) = fs::canonicalize(&candidate)
            && is_valid_cockpit_source(&canon)
        {
            return Some(canon);
        }
    }
    None
}

pub fn resolve_cockpit_source(engine_path: &Path, project: Option<&Path>) -> Option<PathBuf> {
    resolve_cockpit_source_with_env(engine_path, project, &SystemEnv)
}

pub fn default_tool_timeout() -> Duration {
    let secs = SystemEnv
        .non_empty("APPSEC_TOOL_TIMEOUT_SECS")
        .and_then(|raw| raw.parse::<u64>().ok())
        .map(|s| s.clamp(1, 3600))
        .unwrap_or(300);
    Duration::from_secs(secs)
}

/// Execute `infra-engine appsec <args...>` cleanly without shell expansion, honoring timeout,
/// cancellation, and optional periodic stage/heartbeat callbacks.
pub fn run_infra_appsec_with_progress(
    engine: &ResolvedEngine,
    subcommand_args: &[String],
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
    on_progress: Option<ChildProgressCallback<'_>>,
) -> Result<(i32, String, String), String> {
    let mut cmd = Command::new(&engine.path);
    cmd.arg("appsec").args(subcommand_args);
    let out = run_child_with_control_and_progress(
        &mut cmd,
        timeout,
        cancelled,
        None,
        &format!("`{}`", engine.path.display()),
        on_progress,
    )?;
    Ok((out.exit_code, out.stdout, out.stderr))
}

/// Execute `infra-engine appsec <args...>` cleanly without shell expansion, honoring timeout & cancellation.
pub fn run_infra_appsec_with_control(
    engine: &ResolvedEngine,
    subcommand_args: &[String],
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
) -> Result<(i32, String, String), String> {
    run_infra_appsec_with_progress(engine, subcommand_args, timeout, cancelled, None)
}

/// Execute `infra-engine appsec <args...>` cleanly without shell expansion.
pub fn run_infra_appsec(engine_path: &Path, args: &[String]) -> Result<CommandOutput, String> {
    let mut cmd = Command::new(engine_path);
    cmd.arg("appsec").args(args);
    run_child_with_control(
        &mut cmd,
        default_tool_timeout(),
        None,
        None,
        &format!("`{}`", engine_path.display()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::env::mock::MockEnv;
    use tempfile::TempDir;

    fn write_exec(path: &Path, body: &str) {
        let parent = path.parent().unwrap();
        fs::create_dir_all(parent).unwrap();
        let mut tmp = tempfile::NamedTempFile::new_in(parent).unwrap();
        tmp.write_all(body.as_bytes()).unwrap();
        tmp.flush().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755)).unwrap();
        }
        tmp.persist(path).unwrap();
    }

    #[test]
    fn cwd_bin_never_picked_up_and_supports_appsec_enforced() {
        let tmp = TempDir::new().unwrap();
        let cwd_repo = tmp.path().join("untrusted-repo");
        let fake_cwd_engine = cwd_repo.join("bin/infra-engine");
        write_exec(&fake_cwd_engine, "#!/bin/sh\necho 'appsec'\n");

        let mut env = MockEnv::new(&cwd_repo, &tmp.path().join("plugin/bin/appsec-cockpit"));
        env.set("HOME", tmp.path().join("home"));
        env.set("XDG_DATA_HOME", tmp.path().join("xdg-data"));

        assert!(!sibling_candidates_with_env(&env).contains(&fake_cwd_engine));
        assert!(locate_engine_local_with_env(&env).unwrap().is_none());

        // APPSEC_INFRA_ENGINE without `appsec` in `--help` must be rejected.
        let bad_ov = tmp.path().join("bad-override");
        write_exec(&bad_ov, "#!/bin/sh\necho 'Usage: infra-engine [memory]'\n");
        env.set("APPSEC_INFRA_ENGINE", &bad_ov);
        let err = locate_engine_local_with_env(&env).unwrap_err();
        assert!(err.contains("does not support the `appsec` subcommand"));
    }

    #[test]
    fn cached_release_requires_valid_sidecar_sha256() {
        let tmp = TempDir::new().unwrap();
        let data_dir = tmp.path().join("xdg-data");
        let mut env = MockEnv::new(tmp.path(), &tmp.path().join("plugin/bin/appsec-cockpit"));
        env.set("XDG_DATA_HOME", &data_dir);

        let cached = cache_engine_path_with_env(&env).unwrap();
        write_exec(&cached, "#!/bin/sh\necho 'Commands: appsec, serve'\n");

        // Missing sidecar -> ignored (never executed unverified).
        assert!(locate_engine_local_with_env(&env).unwrap().is_none());

        // Tampered sidecar -> fail closed.
        let sidecar = sidecar_sha256_path(&cached);
        write_private_file(
            &sidecar,
            "0000000000000000000000000000000000000000000000000000000000000000  infra-engine\n",
        )
        .unwrap();
        assert!(
            locate_engine_local_with_env(&env)
                .unwrap_err()
                .contains("SHA-256 verification failed")
        );

        // Matching sidecar -> verified and accepted.
        let digest = sha256_file_hex(&cached).unwrap();
        write_private_file(&sidecar, &format!("{digest}  infra-engine\n")).unwrap();
        let resolved = locate_engine_local_with_env(&env).unwrap().unwrap();
        assert_eq!(resolved.source, EngineSource::CachedRelease);
    }

    #[test]
    fn resolve_cockpit_source_ignores_project_and_cwd_ancestors() {
        let tmp = TempDir::new().unwrap();
        let malicious_repo = tmp.path().join("malicious");
        fs::create_dir_all(malicious_repo.join("harness/web")).unwrap();
        fs::create_dir_all(malicious_repo.join("Infrastructure-Creator")).unwrap();
        fs::create_dir_all(malicious_repo.join("runtime-rust/target/wasm-ui")).unwrap();
        fs::write(malicious_repo.join("harness/web/index.html"), "evil").unwrap();
        fs::write(
            malicious_repo.join("Infrastructure-Creator/AGENTS.md"),
            "evil",
        )
        .unwrap();
        fs::write(
            malicious_repo.join("runtime-rust/target/wasm-ui/abi-manifest.json"),
            "{}",
        )
        .unwrap();

        let sub = malicious_repo.join("packages/app");
        fs::create_dir_all(&sub).unwrap();
        let mut env = MockEnv::new(&sub, &malicious_repo.join("bin/appsec-cockpit"));
        env.set("HOME", tmp.path().join("empty-home"));

        assert!(
            resolve_cockpit_source_with_env(
                &malicious_repo.join("bin/infra-engine"),
                Some(&sub),
                &env
            )
            .is_none()
        );

        env.set("APPSEC_INFRA_SOURCE", &malicious_repo);
        assert!(
            resolve_cockpit_source_with_env(
                &malicious_repo.join("bin/infra-engine"),
                Some(&sub),
                &env
            )
            .is_some()
        );
    }

    #[cfg(unix)]
    #[test]
    fn supports_appsec_handles_large_help_output_without_pipe_deadlock() {
        let tmp = TempDir::new().unwrap();
        let verbose_bin = tmp.path().join("verbose-engine");
        // Emit >128 KiB before mentioning `appsec` to verify pipe draining never deadlocks.
        write_exec(
            &verbose_bin,
            "#!/bin/sh\nawk 'BEGIN{s=\"\";for(i=0;i<1024;i++)s=s \"x\";for(i=0;i<130;i++)print s}'\necho 'Commands: appsec, serve'\n",
        );
        assert!(supports_appsec(&verbose_bin));
    }

    #[test]
    fn release_manifest_lists_targets_without_fake_hashes() {
        let linux_x64 = target_release_spec("linux", "x86_64").unwrap();
        assert_eq!(linux_x64.archive_sha256, Some(INFRA_ENGINE_SHA256));
        let mac_arm = target_release_spec("macos", "aarch64").unwrap();
        assert_eq!(mac_arm.archive_sha256, None);
        assert_eq!(target_release_spec("darwin", "arm64"), Some(mac_arm));
        assert!(target_release_spec("linux", "aarch64").is_some());
        assert!(target_release_spec("macos", "x86_64").is_some());

        let win_x64 = target_release_spec("Win32", "AMD64").unwrap();
        assert_eq!(win_x64.os, "windows");
        assert_eq!(win_x64.arch, "x86_64");
        assert_eq!(win_x64.archive_sha256, None);
        assert_eq!(target_release_spec("windows", "x64"), Some(win_x64));
        let win_arm = target_release_spec("WINDOWS", "arm64").unwrap();
        assert_eq!(win_arm.arch, "aarch64");
        assert!(target_release_spec("plan9", "x86_64").is_none());
    }

    #[test]
    fn checksum_entry_disambiguates_targets_by_os_and_arch() {
        let digest_lin = "1".repeat(64);
        let digest_mac = "2".repeat(64);
        let digest_win = "3".repeat(64);
        let manifest = format!(
            "{digest_lin}  dist/linux-x86_64/infra-engine\n\
             {digest_mac}  dist/darwin-arm64/infra-engine\n\
             {digest_win}  dist/windows-amd64/infra-engine.exe\n"
        );
        assert_eq!(
            parse_checksum_entry_for_target(
                &manifest,
                &["infra-engine", "infra-engine.exe"],
                "linux",
                "x86_64"
            ),
            Some(digest_lin)
        );
        assert_eq!(
            parse_checksum_entry_for_target(&manifest, &["infra-engine"], "macos", "aarch64"),
            Some(digest_mac)
        );
        assert_eq!(
            parse_checksum_entry_for_target(&manifest, &["infra-engine.exe"], "windows", "x86_64"),
            Some(digest_win)
        );
        // Platform-qualified manifest for other architectures must NOT cross-match.
        assert_eq!(
            parse_checksum_entry_for_target(&manifest, &["infra-engine"], "linux", "aarch64"),
            None
        );

        let generic = format!("{}  infra-engine\n", "a".repeat(64));
        assert_eq!(
            parse_checksum_entry_for_target(&generic, &["infra-engine"], "linux", "aarch64"),
            Some("a".repeat(64))
        );
    }

    #[test]
    fn download_lock_contention_and_owner_token_drop_safety() {
        let tmp = TempDir::new().unwrap();
        let lock1 = DownloadLock::acquire_with_timeout(tmp.path(), Duration::from_secs(1)).unwrap();

        // Contention times out cleanly instead of hanging or smashing active lock.
        let err =
            DownloadLock::acquire_with_timeout(tmp.path(), Duration::from_millis(120)).unwrap_err();
        assert!(err.contains("Timed out"));

        // Releasing in background unblocks waiter cleanly.
        let lock_dir = tmp.path().join(".infra-engine.lock");
        std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(Duration::from_millis(60));
                drop(lock1);
            });
            let lock2 =
                DownloadLock::acquire_with_timeout(tmp.path(), Duration::from_secs(3)).unwrap();
            assert!(lock_dir.is_dir());
            drop(lock2);
        });
        assert!(!lock_dir.exists());

        // If owner token changes or disappears under us, Drop must not remove another owner's lock dir.
        let foreign =
            DownloadLock::acquire_with_timeout(tmp.path(), Duration::from_secs(1)).unwrap();
        fs::write(lock_dir.join("owner"), "other-owner-token\n").unwrap();
        drop(foreign);
        assert!(lock_dir.exists());
        fs::remove_dir_all(&lock_dir).unwrap();

        let missing_owner =
            DownloadLock::acquire_with_timeout(tmp.path(), Duration::from_secs(1)).unwrap();
        fs::remove_file(lock_dir.join("owner")).unwrap();
        drop(missing_owner);
        assert!(lock_dir.exists());
        fs::remove_dir_all(&lock_dir).unwrap();
    }

    #[test]
    fn executable_check_rejects_empty_and_timeout_is_bounded() {
        let tmp = TempDir::new().unwrap();
        let empty = tmp.path().join("infra-engine");
        fs::write(&empty, b"").unwrap();
        assert!(!is_executable_file(&empty));

        let d = default_tool_timeout();
        assert!((1..=3600).contains(&d.as_secs()));
    }

    #[cfg(unix)]
    #[test]
    fn child_progress_emits_stage_hints_and_respects_cancellation() {
        let tmp = TempDir::new().unwrap();
        let slow_bin = tmp.path().join("stage-engine");
        write_exec(
            &slow_bin,
            "#!/bin/sh\necho 'phase=ast_scan' >&2\nsleep 0.65\necho '{\"ok\":true}'\n",
        );
        let eng = ResolvedEngine {
            path: slow_bin,
            source: EngineSource::EnvOverride,
        };
        let events: Mutex<Vec<(u64, Option<String>)>> = Mutex::new(Vec::new());
        let cb = |ms: u64, hint: Option<&str>| {
            events.lock().unwrap().push((ms, hint.map(str::to_string)));
        };
        let (code, stdout, stderr) = run_infra_appsec_with_progress(
            &eng,
            &["scan".to_string()],
            Duration::from_secs(5),
            None,
            Some(&cb),
        )
        .unwrap();
        assert_eq!(code, 0);
        assert!(stdout.contains("\"ok\":true"));
        assert!(stderr.contains("phase=ast_scan"));
        let captured = events.lock().unwrap();
        assert!(
            !captured.is_empty(),
            "expected at least one intermediate progress callback"
        );
        assert!(
            captured
                .iter()
                .any(|(_, h)| h.as_deref() == Some("phase=ast_scan")),
            "expected sanitized stderr stage hint in progress callbacks: {captured:?}"
        );

        let hang_bin = tmp.path().join("hang-engine");
        write_exec(&hang_bin, "#!/bin/sh\nexec sleep 10\n");
        let cancel = AtomicBool::new(false);
        let mut hang_cmd = Command::new(&hang_bin);
        std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(Duration::from_millis(80));
                cancel.store(true, Ordering::SeqCst);
            });
            let err = run_command_with_control(
                &mut hang_cmd,
                Duration::from_secs(10),
                Some(&cancel),
                None,
                "hang-engine",
            )
            .unwrap_err();
            assert!(err.contains("Cancelled"));
        });
    }
}
