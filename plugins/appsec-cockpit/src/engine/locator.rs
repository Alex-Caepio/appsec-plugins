//! `infra-engine` discovery, pure-Rust SHA-256 verification, release download locking, and execution.

use super::env::{Env, SystemEnv};
use super::sha256::{sha256_file_hex, verify_file_sha256};
use super::state::{
    create_private_single_dir, create_private_state_dir, home_dir_with_env, is_pid_alive,
    verify_safe_existing_private_dir, write_private_file,
};
use std::{
    env,
    fs::{self, OpenOptions},
    io::Read,
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc,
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
    let base = if let Some(xdg) = env.non_empty_os("XDG_DATA_HOME") {
        let p = PathBuf::from(xdg);
        if !p.is_absolute() {
            return Err("XDG_DATA_HOME must be an absolute path.".to_string());
        }
        p
    } else if let Some(home) = home_dir_with_env(env) {
        if !home.is_absolute() {
            return Err("HOME / USERPROFILE must be an absolute path.".to_string());
        }
        home.join(".local/share")
    } else {
        #[cfg(windows)]
        if let Some(local_app_data) = env.non_empty_os("LOCALAPPDATA") {
            let p = PathBuf::from(local_app_data);
            if !p.is_absolute() {
                return Err("LOCALAPPDATA must be an absolute path.".to_string());
            }
            p
        } else {
            return Err("Neither XDG_DATA_HOME, HOME, nor LOCALAPPDATA is set.".to_string());
        }
        #[cfg(not(windows))]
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
    let mut os = bin_path.as_os_str().to_os_string();
    os.push(".sha256");
    PathBuf::from(os)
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
            && magic == *b"MZ"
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
                match chars.peek().copied() {
                    Some('[') => {
                        chars.next();
                        for nc in chars.by_ref() {
                            if ('@'..='~').contains(&nc) {
                                break;
                            }
                        }
                    }
                    Some(']') => {
                        chars.next();
                        while let Some(nc) = chars.next() {
                            if nc == '\x07' {
                                break;
                            }
                            if nc == '\x1b' && chars.peek() == Some(&'\\') {
                                chars.next();
                                break;
                            }
                        }
                    }
                    Some(_) => {
                        chars.next();
                    }
                    None => {}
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
) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut out = Vec::new();
        if let Some(mut reader) = pipe {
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
        }
        let _ = tx.send(out);
    });
    rx
}

fn kill_process_group(pid: u32) {
    if pid == 0 {
        return;
    }
    #[cfg(unix)]
    {
        let pgid_arg = format!("-{pid}");
        for bin in ["/bin/kill", "/usr/bin/kill", "kill"] {
            match Command::new(bin)
                .args(["-9", &pgid_arg])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
            {
                Ok(_) => break,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => break,
            }
        }
    }
    #[cfg(windows)]
    {
        let pid_str = pid.to_string();
        let _ = Command::new("taskkill")
            .args(["/PID", &pid_str, "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// RAII child guard ensuring process-group termination and reaping even on callback panics.
struct ChildGuard {
    child: Option<std::process::Child>,
}

impl ChildGuard {
    fn new(child: std::process::Child) -> Self {
        Self { child: Some(child) }
    }

    fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(std::process::Child::id)
    }

    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        match self.child.as_mut() {
            Some(c) => c.try_wait(),
            None => Ok(None),
        }
    }

    fn disarm(&mut self) {
        self.child = None;
    }

    fn terminate_and_wait(&mut self) {
        if let Some(mut c) = self.child.take() {
            let pid = c.id();
            kill_process_group(pid);
            let _ = c.kill();
            loop {
                match c.wait() {
                    Ok(_) => break,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.terminate_and_wait();
    }
}

fn recv_pipe_bounded(rx: &mpsc::Receiver<Vec<u8>>, deadline: Instant) -> Vec<u8> {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        rx.try_recv().unwrap_or_default()
    } else {
        rx.recv_timeout(rem).unwrap_or_default()
    }
}

/// Spawn `cmd`, retrying transient `ETXTBSY` (`ExecutableFileBusy`) and `EINTR` (`Interrupted`).
fn spawn_retrying_busy(
    cmd: &mut Command,
    cancelled: Option<&AtomicBool>,
    label: &str,
) -> Result<std::process::Child, String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        cmd.creation_flags(CREATE_NEW_PROCESS_GROUP);
    }
    for attempt in 0..20 {
        if cancelled.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            return Err(format!("Cancelled {label}."));
        }
        match cmd.spawn() {
            Ok(child) => return Ok(child),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ExecutableFileBusy | std::io::ErrorKind::Interrupted
                ) && attempt < 19 =>
            {
                if e.kind() == std::io::ErrorKind::ExecutableFileBusy {
                    std::thread::sleep(Duration::from_millis(25));
                }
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
    let out_rx = spawn_pipe_reader(child.stdout.take(), max_keep, None);
    let live_err_hint = on_progress.map(|_| Arc::new(Mutex::new(None)));
    let err_rx = spawn_pipe_reader(child.stderr.take(), max_keep, live_err_hint.clone());
    let mut guard = ChildGuard::new(child);

    let start = Instant::now();
    let deadline = start.checked_add(timeout);
    let mut last_emit = start;
    let mut emitted_any = false;
    let mut last_hint: Option<String> = None;
    let (status, child_pid) = loop {
        if cancelled.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            guard.terminate_and_wait();
            let drain_until = Instant::now() + Duration::from_millis(250);
            let _ = recv_pipe_bounded(&out_rx, drain_until);
            let _ = recv_pipe_bounded(&err_rx, drain_until);
            return Err(format!("Cancelled {label}."));
        }
        match guard.try_wait() {
            Ok(Some(st)) => {
                let pid = guard.pid().unwrap_or(0);
                guard.disarm();
                break (st, pid);
            }
            Ok(None) => {
                if deadline.is_some_and(|d| Instant::now() >= d) {
                    guard.terminate_and_wait();
                    let drain_until = Instant::now() + Duration::from_millis(250);
                    let _ = recv_pipe_bounded(&out_rx, drain_until);
                    let _ = recv_pipe_bounded(&err_rx, drain_until);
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
                guard.terminate_and_wait();
                let drain_until = Instant::now() + Duration::from_millis(250);
                let _ = recv_pipe_bounded(&out_rx, drain_until);
                let _ = recv_pipe_bounded(&err_rx, drain_until);
                return Err(format!("Failed waiting on {label}: {e}"));
            }
        }
    };

    // Wait boundedly for pipe readers; if a background grandchild holds pipes past the grace window,
    // terminate the child's process group so callers never hang indefinitely.
    let drain_deadline = Instant::now() + Duration::from_secs(2);
    let stdout_bytes = match out_rx.recv_timeout(Duration::from_secs(2)) {
        Ok(bytes) => bytes,
        Err(_) => {
            kill_process_group(child_pid);
            recv_pipe_bounded(&out_rx, Instant::now() + Duration::from_millis(200))
        }
    };
    let stderr_bytes =
        match err_rx.recv_timeout(drain_deadline.saturating_duration_since(Instant::now())) {
            Ok(bytes) => bytes,
            Err(_) => {
                kill_process_group(child_pid);
                recv_pipe_bounded(&err_rx, Instant::now() + Duration::from_millis(200))
            }
        };
    #[cfg(unix)]
    let exit_code = {
        use std::os::unix::process::ExitStatusExt;
        status
            .code()
            .or_else(|| status.signal().map(|sig| 128 + sig))
            .unwrap_or(1)
    };
    #[cfg(not(unix))]
    let exit_code = status.code().unwrap_or(1);

    Ok(CommandOutput {
        exit_code,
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

/// Probe `<bin> --help` with pipe draining, timeout, and optional cancellation.
pub fn supports_appsec_with_control(bin: &Path, cancelled: Option<&AtomicBool>) -> bool {
    if cancelled.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
        return false;
    }
    let mut cmd = Command::new(bin);
    cmd.arg("--help");
    let Ok(out) = run_child_with_control(
        &mut cmd,
        Duration::from_secs(10),
        cancelled,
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

/// Probe `<bin> --help` with pipe draining and timeout to confirm `appsec` subcommand support.
pub fn supports_appsec(bin: &Path) -> bool {
    supports_appsec_with_control(bin, None)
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

fn normalize_checksum_filename(raw_name: &str) -> String {
    let replaced = raw_name.replace('\\', "/");
    let mut clean = replaced.trim_start_matches('*');
    while let Some(rest) = clean.strip_prefix("./") {
        clean = rest;
    }
    clean.trim_start_matches('/').to_string()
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
                let clean_name = normalize_checksum_filename(raw_name);
                let matches_name = target_names.is_empty()
                    || target_names
                        .iter()
                        .any(|t| clean_name == *t || clean_name.ends_with(&format!("/{t}")));
                if !matches_name {
                    continue;
                }
                let (entry_os, entry_arch) = path_platform_tags(&clean_name);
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

/// Accept a bare 64-hex sidecar ONLY when no filename tokens are present on any non-comment line.
fn parse_bare_checksum_entry(contents: &str) -> Option<String> {
    let mut found: Option<String> = None;
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let hash = parts.next()?;
        if parts.next().is_some() {
            return None;
        }
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let hash_lc = hash.to_ascii_lowercase();
        if let Some(ref prev) = found
            && prev != &hash_lc
        {
            return None;
        }
        found = Some(hash_lc);
    }
    found
}

fn read_regular_checksum_file(path: &Path) -> Result<Option<String>, String> {
    const MAX_CHECKSUM_BYTES: u64 = 256 * 1024;
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "Failed inspecting checksum file `{}`: {e}",
                path.display()
            ));
        }
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "Refusing symlinked or non-regular checksum file `{}`.",
            path.display()
        ));
    }
    if meta.len() > MAX_CHECKSUM_BYTES {
        return Err(format!(
            "Refusing oversized checksum file `{}`.",
            path.display()
        ));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    let nofollow = super::state::unix_o_nofollow();
    #[cfg(unix)]
    if nofollow != 0 {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(nofollow);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("Failed opening checksum file `{}`: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("Failed inspecting checksum file `{}`: {e}", path.display()))?;
    if !fmeta.is_file() {
        return Err(format!(
            "Refusing non-regular checksum file `{}`.",
            path.display()
        ));
    }
    #[cfg(unix)]
    if nofollow == 0 {
        use std::os::unix::fs::MetadataExt;
        if meta.dev() != fmeta.dev() || meta.ino() != fmeta.ino() {
            return Err(format!(
                "Refusing checksum file `{}` replaced during open.",
                path.display()
            ));
        }
    }
    let mut buf = Vec::new();
    file.take(MAX_CHECKSUM_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed reading checksum file `{}`: {e}", path.display()))?;
    if buf.len() as u64 > MAX_CHECKSUM_BYTES {
        return Err(format!(
            "Refusing oversized checksum file `{}`.",
            path.display()
        ));
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|e| format!("Invalid UTF-8 in checksum file `{}`: {e}", path.display()))
}

fn expected_binary_sha256(candidate: &Path) -> Result<Option<String>, String> {
    if let Some(spec) = current_release_spec()
        && let Some(pinned) = spec.bin_sha256
    {
        return Ok(Some(pinned.to_ascii_lowercase()));
    }
    let fname = engine_filename();
    let targets = [fname];
    let sidecar = sidecar_sha256_path(candidate);
    if let Some(raw) = read_regular_checksum_file(&sidecar)? {
        if let Some(hash) = parse_checksum_entry(&raw, &targets) {
            return Ok(Some(hash));
        }
        if let Some(hash) = parse_bare_checksum_entry(&raw) {
            return Ok(Some(hash));
        }
        return Err(format!(
            "Checksum sidecar `{}` is malformed or missing an entry for `{fname}`.",
            sidecar.display()
        ));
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
            let manifest_path = dir.join(name);
            if let Some(raw) = read_regular_checksum_file(&manifest_path)? {
                if let Some(hash) = parse_checksum_entry(&raw, &targets) {
                    return Ok(Some(hash));
                }
                return Err(format!(
                    "Checksum manifest `{}` does not contain a valid SHA-256 entry for `{fname}`.",
                    manifest_path.display()
                ));
            }
        }
    }
    Ok(None)
}

fn manifest_is_appsec_cockpit_root(manifest: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(manifest) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return false;
    }
    let Ok(raw) = fs::read_to_string(manifest) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return false;
    };
    val.get("name").and_then(serde_json::Value::as_str) == Some("appsec-cockpit")
}

fn has_appsec_plugin_root_markers(dir: &Path) -> bool {
    let launcher = dir.join("scripts/run-appsec-cockpit");
    let launcher_ok = fs::symlink_metadata(&launcher)
        .map(|m| m.is_file() && !m.file_type().is_symlink())
        .unwrap_or(false);
    launcher_ok
        || manifest_is_appsec_cockpit_root(&dir.join(".claude-plugin/plugin.json"))
        || manifest_is_appsec_cockpit_root(&dir.join(".codex-plugin/plugin.json"))
        || manifest_is_appsec_cockpit_root(&dir.join("plugin.json"))
}

/// Trusted sibling candidate locations derived strictly from `current_exe` and explicit plugin root env vars.
/// Never searches `env::current_dir()/bin` or relative `PLUGIN_ROOT` paths to prevent untrusted repo code execution.
pub fn sibling_candidates_with_env(env: &dyn Env) -> Vec<PathBuf> {
    let name = engine_filename();
    let mut out = Vec::new();
    if let Ok(exe) = env.current_exe()
        && exe.is_absolute()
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
        if let Some(root) = env.non_empty_os(var) {
            let root_path = PathBuf::from(root);
            if !root_path.is_absolute() {
                continue;
            }
            if var == "PLUGIN_ROOT" && !has_appsec_plugin_root_markers(&root_path) {
                continue;
            }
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

fn check_locator_cancelled(cancelled: Option<&AtomicBool>) -> Result<(), String> {
    if cancelled.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
        return Err("Cancelled locating infra-engine.".to_string());
    }
    Ok(())
}

/// Locate `infra-engine` locally without downloading, verifying binary integrity and `appsec` support,
/// honoring optional cancellation during candidate probes.
pub fn locate_engine_local_with_env_and_control(
    env: &dyn Env,
    cancelled: Option<&AtomicBool>,
) -> Result<Option<ResolvedEngine>, String> {
    check_locator_cancelled(cancelled)?;
    if let Some(raw) = env.non_empty_os("APPSEC_INFRA_ENGINE") {
        let p = PathBuf::from(&raw);
        if !is_executable_file(&p) {
            return Err(format!(
                "APPSEC_INFRA_ENGINE `{}` does not exist or is not executable.",
                p.display()
            ));
        }
        if !supports_appsec_with_control(&p, cancelled) {
            check_locator_cancelled(cancelled)?;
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
        check_locator_cancelled(cancelled)?;
        let not_symlink = fs::symlink_metadata(&candidate)
            .map(|m| m.is_file() && !m.file_type().is_symlink())
            .unwrap_or(false);
        if !not_symlink || !is_executable_file(&candidate) {
            continue;
        }
        if let Some(expected) = expected_binary_sha256(&candidate)? {
            verify_file_sha256(&candidate, &expected)?;
        }
        if supports_appsec_with_control(&candidate, cancelled) {
            return Ok(Some(ResolvedEngine {
                path: fs::canonicalize(&candidate).unwrap_or(candidate),
                source: EngineSource::BundledSibling,
            }));
        }
        check_locator_cancelled(cancelled)?;
    }

    if let Ok(cached) = cache_engine_path_with_env(env) {
        check_locator_cancelled(cancelled)?;
        let not_symlink = fs::symlink_metadata(&cached)
            .map(|m| m.is_file() && !m.file_type().is_symlink())
            .unwrap_or(false);
        let cache_dirs_safe = cached.parent().is_some_and(|bin_dir| {
            verify_safe_existing_private_dir(bin_dir, "cache bin directory", false).is_ok()
                && bin_dir.parent().is_none_or(|ver_dir| {
                    verify_safe_existing_private_dir(ver_dir, "cache version directory", false)
                        .is_ok()
                })
        });
        if not_symlink
            && cache_dirs_safe
            && is_executable_file(&cached)
            && let Some(expected) = expected_binary_sha256(&cached)?
        {
            verify_file_sha256(&cached, &expected)?;
            if supports_appsec_with_control(&cached, cancelled) {
                return Ok(Some(ResolvedEngine {
                    path: fs::canonicalize(&cached).unwrap_or(cached),
                    source: EngineSource::CachedRelease,
                }));
            }
            check_locator_cancelled(cancelled)?;
        }
    }

    if let Some(path_var) = env.var_os("PATH") {
        #[cfg(windows)]
        let names = ["infra-engine.exe", "infra-engine.cmd", "infra-engine.bat"];
        #[cfg(not(windows))]
        let names = [engine_filename()];
        for dir in env::split_paths(&path_var) {
            if dir.as_os_str().is_empty() || !dir.is_absolute() {
                continue;
            }
            for name in names {
                check_locator_cancelled(cancelled)?;
                let candidate = dir.join(name);
                if is_executable_file(&candidate)
                    && supports_appsec_with_control(&candidate, cancelled)
                {
                    return Ok(Some(ResolvedEngine {
                        path: fs::canonicalize(&candidate).unwrap_or(candidate),
                        source: EngineSource::PathEnv,
                    }));
                }
                check_locator_cancelled(cancelled)?;
            }
        }
    }

    Ok(None)
}

/// Locate `infra-engine` locally without downloading, verifying binary integrity and `appsec` support.
pub fn locate_engine_local_with_env(env: &dyn Env) -> Result<Option<ResolvedEngine>, String> {
    locate_engine_local_with_env_and_control(env, None)
}

pub fn locate_engine_local() -> Result<Option<ResolvedEngine>, String> {
    locate_engine_local_with_env(&SystemEnv)
}

/// Verify file against expected lowercase SHA-256 hex digest using pure Rust.
pub fn verify_sha256sum_subprocess(path: &Path, expected_hex: &str) -> Result<String, String> {
    verify_file_sha256(path, expected_hex)
}

const CURL_MAX_TIME_SECS: u64 = 180;
const DOWNLOAD_LOCK_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(240);
const LIVE_LOCK_STALE_TIMEOUT: Duration = Duration::from_secs(600);
const ORPHAN_LOCK_STALE_TIMEOUT: Duration = Duration::from_secs(10);
const EVICT_LOCK_STALE_TIMEOUT: Duration = Duration::from_secs(30);

static LOCK_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_lock_owner_token() -> String {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = LOCK_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{}:{nonce}:{seq}", std::process::id())
}

fn read_regular_lock_text(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 4096 {
        return None;
    }
    fs::read_to_string(path).ok()
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct LockIdentity {
    owner: Option<String>,
    pid: Option<u32>,
    modified: Option<SystemTime>,
}

fn read_lock_identity(dir: &Path) -> Result<Option<LockIdentity>, String> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "Failed inspecting lock directory `{}`: {e}",
                dir.display()
            ));
        }
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "Refusing symlinked or non-directory lock `{}`.",
            dir.display()
        ));
    }
    let owner = read_regular_lock_text(&dir.join("owner"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let pid = read_regular_lock_text(&dir.join("pid")).and_then(|s| s.trim().parse::<u32>().ok());
    Ok(Some(LockIdentity {
        owner,
        pid,
        modified: meta.modified().ok(),
    }))
}

fn is_identity_stale(id: &LockIdentity, live_timeout: Duration, orphan_timeout: Duration) -> bool {
    let elapsed = id
        .modified
        .and_then(|m| m.elapsed().ok())
        .unwrap_or_default();
    match id.pid {
        Some(pid) if !is_pid_alive(pid) => true,
        Some(_) => elapsed > live_timeout,
        None => elapsed > orphan_timeout,
    }
}

fn write_lock_metadata(dir: &Path, owner_token: &str) -> Result<(), String> {
    let pid_body = format!("{}\n", std::process::id());
    let owner_body = format!("{owner_token}\n");
    write_private_file(&dir.join("pid"), &pid_body)?;
    write_private_file(&dir.join("owner"), &owner_body)?;
    Ok(())
}

struct EvictLockGuard {
    evict_lock: PathBuf,
    owner_token: String,
}

impl EvictLockGuard {
    fn try_acquire(evict_lock: &Path) -> Result<Option<Self>, String> {
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(evict_lock) {
            Ok(()) => {
                let owner_token = next_lock_owner_token();
                if let Err(err) = write_lock_metadata(evict_lock, &owner_token) {
                    let _ = fs::remove_dir_all(evict_lock);
                    return Err(err);
                }
                Ok(Some(Self {
                    evict_lock: evict_lock.to_path_buf(),
                    owner_token,
                }))
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let Some(stale_snap) = read_lock_identity(evict_lock)? else {
                    return Ok(None);
                };
                if is_identity_stale(
                    &stale_snap,
                    EVICT_LOCK_STALE_TIMEOUT,
                    Duration::from_secs(5),
                ) {
                    let Some(parent) = evict_lock.parent() else {
                        return Ok(None);
                    };
                    let trash = parent.join(format!(
                        ".infra-engine.lock.evict.stale.{}",
                        next_lock_owner_token().replace(':', "-")
                    ));
                    if fs::rename(evict_lock, &trash).is_ok() {
                        let moved_snap = read_lock_identity(&trash).ok().flatten();
                        let same_identity = moved_snap.as_ref().is_some_and(|m| {
                            m.owner == stale_snap.owner && m.pid == stale_snap.pid
                        });
                        if same_identity {
                            let _ = fs::remove_dir_all(&trash);
                        } else {
                            let _ = fs::rename(&trash, evict_lock);
                        }
                    }
                }
                Ok(None)
            }
            Err(e) => Err(format!(
                "Failed acquiring eviction lock `{}`: {e}",
                evict_lock.display()
            )),
        }
    }

    fn still_owns(&self) -> bool {
        read_regular_lock_text(&self.evict_lock.join("owner"))
            .is_some_and(|raw| raw.trim() == self.owner_token)
    }
}

impl Drop for EvictLockGuard {
    fn drop(&mut self) {
        if self.still_owns() {
            let _ = fs::remove_dir_all(&self.evict_lock);
        }
    }
}

#[derive(Debug)]
struct DownloadLock {
    lock_dir: PathBuf,
    owner_token: String,
}

impl DownloadLock {
    #[cfg(test)]
    fn is_lock_stale(lock_dir: &Path) -> bool {
        read_lock_identity(lock_dir)
            .ok()
            .flatten()
            .is_some_and(|id| {
                is_identity_stale(&id, LIVE_LOCK_STALE_TIMEOUT, ORPHAN_LOCK_STALE_TIMEOUT)
            })
    }

    fn acquire_with_timeout_and_control(
        parent_dir: &Path,
        timeout: Duration,
        cancelled: Option<&AtomicBool>,
    ) -> Result<Self, String> {
        verify_safe_existing_private_dir(parent_dir, "download lock parent directory", false)?;
        let lock_dir = parent_dir.join(".infra-engine.lock");
        let evict_lock = parent_dir.join(".infra-engine.lock.evict");
        let deadline = Instant::now().checked_add(timeout);
        loop {
            if cancelled.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
                return Err(format!(
                    "Cancelled waiting for download lock `{}`.",
                    lock_dir.display()
                ));
            }
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&lock_dir) {
                Ok(()) => {
                    let owner_token = next_lock_owner_token();
                    if let Err(err) = write_lock_metadata(&lock_dir, &owner_token) {
                        let _ = fs::remove_dir_all(&lock_dir);
                        return Err(format!(
                            "Failed writing download lock metadata `{}`: {err}",
                            lock_dir.display()
                        ));
                    }
                    return Ok(Self {
                        lock_dir,
                        owner_token,
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    if let Some(before_snap) = read_lock_identity(&lock_dir)?
                        && is_identity_stale(
                            &before_snap,
                            LIVE_LOCK_STALE_TIMEOUT,
                            ORPHAN_LOCK_STALE_TIMEOUT,
                        )
                        && let Some(evict_guard) = EvictLockGuard::try_acquire(&evict_lock)?
                    {
                        let inside_snap = read_lock_identity(&lock_dir)?;
                        let same_lock = inside_snap.as_ref().is_some_and(|cur| {
                            cur.owner == before_snap.owner
                                && cur.pid == before_snap.pid
                                && cur.modified == before_snap.modified
                                && is_identity_stale(
                                    cur,
                                    LIVE_LOCK_STALE_TIMEOUT,
                                    ORPHAN_LOCK_STALE_TIMEOUT,
                                )
                        });
                        if same_lock && evict_guard.still_owns() {
                            let stale_trash = parent_dir.join(format!(
                                ".infra-engine.lock.stale.{}",
                                next_lock_owner_token().replace(':', "-")
                            ));
                            if fs::rename(&lock_dir, &stale_trash).is_ok() {
                                let moved_snap = read_lock_identity(&stale_trash).ok().flatten();
                                let moved_same = moved_snap.as_ref().is_some_and(|m| {
                                    m.owner == before_snap.owner && m.pid == before_snap.pid
                                });
                                if moved_same {
                                    let _ = fs::remove_dir_all(&stale_trash);
                                } else {
                                    let _ = fs::rename(&stale_trash, &lock_dir);
                                }
                            }
                        }
                        drop(evict_guard);
                        continue;
                    }
                    if deadline.is_some_and(|d| Instant::now() >= d) {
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

    #[cfg(test)]
    fn acquire_with_timeout(parent_dir: &Path, timeout: Duration) -> Result<Self, String> {
        Self::acquire_with_timeout_and_control(parent_dir, timeout, None)
    }

    fn acquire(parent_dir: &Path, cancelled: Option<&AtomicBool>) -> Result<Self, String> {
        Self::acquire_with_timeout_and_control(parent_dir, DOWNLOAD_LOCK_ACQUIRE_TIMEOUT, cancelled)
    }
}

impl Drop for DownloadLock {
    fn drop(&mut self) {
        let still_ours = read_regular_lock_text(&self.lock_dir.join("owner"))
            .is_some_and(|raw| raw.trim() == self.owner_token);
        if still_ours {
            let _ = fs::remove_dir_all(&self.lock_dir);
        }
    }
}

fn validate_release_download_url(env: &dyn Env) -> Result<Option<String>, String> {
    let Some(raw_os) = env.non_empty_os("APPSEC_INFRA_ENGINE_URL") else {
        return Ok(None);
    };
    let raw = raw_os
        .into_string()
        .map_err(|_| "APPSEC_INFRA_ENGINE_URL must be valid UTF-8.".to_string())?;
    let trimmed = raw.trim();
    if trimmed.starts_with('-') || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(
            "Invalid APPSEC_INFRA_ENGINE_URL: must not start with `-` or contain whitespace/control characters."
                .to_string(),
        );
    }
    let valid = if let Some(rest) = trimmed.strip_prefix("https://") {
        !rest.is_empty()
    } else if let Some(rest) = trimmed.strip_prefix("file://") {
        !rest.is_empty()
    } else {
        false
    };
    if !valid {
        return Err(
            "Invalid APPSEC_INFRA_ENGINE_URL: scheme must be `https://` or `file://`.".to_string(),
        );
    }
    Ok(Some(trimmed.to_string()))
}

fn validate_tar_archive_entries(
    tmp_tar: &Path,
    cancelled: Option<&AtomicBool>,
) -> Result<(), String> {
    let mut list_cmd = Command::new("tar");
    list_cmd.arg("-tzf").arg(tmp_tar);
    let out = run_command_with_control(
        &mut list_cmd,
        Duration::from_secs(30),
        cancelled,
        Some(512 * 1024),
        "tar -tzf",
    )?;
    if out.exit_code != 0 {
        return Err(format!(
            "Failed listing infra-engine archive: {}",
            out.stderr.trim()
        ));
    }
    for entry in out.stdout.lines() {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('-') || trimmed.starts_with('/') || trimmed.contains('\0') {
            return Err(format!(
                "Refusing unsafe archive entry `{trimmed}` in infra-engine tarball."
            ));
        }
        if Path::new(trimmed).components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        }) {
            return Err(format!(
                "Refusing path-traversal archive entry `{trimmed}` in infra-engine tarball."
            ));
        }
    }
    Ok(())
}

fn download_and_verify_release_with_env_and_control(
    env: &dyn Env,
    cancelled: Option<&AtomicBool>,
) -> Result<ResolvedEngine, String> {
    check_locator_cancelled(cancelled)?;
    let os = env::consts::OS;
    let arch = env::consts::ARCH;
    let custom_url = validate_release_download_url(env)?;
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
        "=file"
    } else {
        "=https"
    };

    let bin_dir = cache_bin_dir_with_env(env)?;
    create_private_state_dir(&bin_dir, "cache bin directory")?;
    let parent_dir = bin_dir
        .parent()
        .ok_or_else(|| "Invalid cache directory structure.".to_string())?;
    verify_safe_existing_private_dir(parent_dir, "cache version directory", false)?;

    let _lock = DownloadLock::acquire(parent_dir, cancelled)?;
    if let Some(found) = locate_engine_local_with_env_and_control(env, cancelled)? {
        return Ok(found);
    }

    let nonce = next_lock_owner_token().replace(':', "-");
    let tmp_tar = parent_dir.join(format!(".infra-engine.{nonce}.tar.gz"));
    let tmp_extract = parent_dir.join(format!(".infra-engine-extract.{nonce}"));
    let dest = bin_dir.join(engine_filename());

    let cleanup = || {
        let _ = fs::remove_file(&tmp_tar);
        let _ = fs::remove_dir_all(&tmp_extract);
    };

    let max_time_str = CURL_MAX_TIME_SECS.to_string();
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
        &max_time_str,
    ]);
    if proto_arg == "=https" {
        curl.arg("--tlsv1.2");
    }
    curl.arg("-o").arg(&tmp_tar).arg("--").arg(&url);

    let curl_out = run_command_with_control(
        &mut curl,
        Duration::from_secs(CURL_MAX_TIME_SECS + 15),
        cancelled,
        Some(64 * 1024),
        "curl",
    )
    .inspect_err(|_| cleanup())?;
    if curl_out.exit_code != 0 {
        cleanup();
        return Err(format!(
            "Failed downloading infra-engine from `{url}`: {}",
            curl_out.stderr.trim()
        ));
    }

    if let Err(err) = verify_file_sha256(&tmp_tar, archive_sha256) {
        cleanup();
        return Err(err);
    }

    if let Err(err) = validate_tar_archive_entries(&tmp_tar, cancelled) {
        cleanup();
        return Err(err);
    }

    if let Err(e) = create_private_single_dir(&tmp_extract, "extract staging dir") {
        cleanup();
        return Err(e);
    }

    let mut tar_cmd = Command::new("tar");
    tar_cmd
        .arg("-xzf")
        .arg(&tmp_tar)
        .arg("-C")
        .arg(&tmp_extract);
    let tar_out = run_command_with_control(
        &mut tar_cmd,
        Duration::from_secs(60),
        cancelled,
        Some(64 * 1024),
        "tar",
    )
    .inspect_err(|_| cleanup())?;
    if tar_out.exit_code != 0 {
        cleanup();
        return Err(format!(
            "Failed extracting infra-engine archive: {}",
            tar_out.stderr.trim()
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

    if !supports_appsec_with_control(&extracted_bin, cancelled) {
        cleanup();
        check_locator_cancelled(cancelled)?;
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
pub fn ensure_engine_with_env_and_control(
    allow_download: bool,
    env: &dyn Env,
    cancelled: Option<&AtomicBool>,
) -> Result<ResolvedEngine, String> {
    if let Some(found) = locate_engine_local_with_env_and_control(env, cancelled)? {
        return Ok(found);
    }
    if !allow_download {
        return Err("infra-engine binary not found locally.".to_string());
    }
    download_and_verify_release_with_env_and_control(env, cancelled)
}

/// Ensure `infra-engine` is resolved locally or downloaded & SHA-256 verified from Release.
pub fn ensure_engine_with_env(
    allow_download: bool,
    env: &dyn Env,
) -> Result<ResolvedEngine, String> {
    ensure_engine_with_env_and_control(allow_download, env, None)
}

pub fn ensure_engine(allow_download: bool) -> Result<ResolvedEngine, String> {
    ensure_engine_with_env(allow_download, &SystemEnv)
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
    use std::io::Write;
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

    #[test]
    fn download_lock_live_pid_not_stale_at_301s_and_dead_pid_evicted_with_evict_guard() {
        let tmp = TempDir::new().unwrap();
        let lock_dir = tmp.path().join(".infra-engine.lock");
        let evict_lock = tmp.path().join(".infra-engine.lock.evict");

        let live_id = LockIdentity {
            owner: Some("123:1:1".to_string()),
            pid: Some(std::process::id()),
            modified: SystemTime::now().checked_sub(Duration::from_secs(301)),
        };
        assert!(
            !is_identity_stale(&live_id, LIVE_LOCK_STALE_TIMEOUT, ORPHAN_LOCK_STALE_TIMEOUT),
            "live PID must remain valid past 300s while aligned with curl --max-time"
        );

        let expired_live_id = LockIdentity {
            owner: Some("123:1:1".to_string()),
            pid: Some(std::process::id()),
            modified: SystemTime::now().checked_sub(Duration::from_secs(601)),
        };
        assert!(is_identity_stale(
            &expired_live_id,
            LIVE_LOCK_STALE_TIMEOUT,
            ORPHAN_LOCK_STALE_TIMEOUT
        ));

        // Dead PID lock is evicted cleanly and evict_lock guard cleans up after itself.
        fs::create_dir_all(&lock_dir).unwrap();
        fs::write(lock_dir.join("pid"), "999999\n").unwrap();
        fs::write(lock_dir.join("owner"), "999999:1:1\n").unwrap();
        assert!(DownloadLock::is_lock_stale(&lock_dir));

        let lock = DownloadLock::acquire_with_timeout(tmp.path(), Duration::from_secs(2)).unwrap();
        assert!(
            !evict_lock.exists(),
            "evict_lock must be released after eviction"
        );
        drop(lock);
        assert!(!lock_dir.exists());

        // EvictLockGuard Drop removes evict_lock even on panic when still owner.
        let res = std::panic::catch_unwind(|| {
            let guard = EvictLockGuard::try_acquire(&evict_lock).unwrap().unwrap();
            assert!(guard.still_owns());
            panic!("simulated panic during eviction");
        });
        assert!(res.is_err());
        assert!(!evict_lock.exists());
    }

    #[cfg(unix)]
    #[test]
    fn bundled_sibling_sidecar_integrity_and_relative_path_plugin_root_rejected() {
        let tmp = TempDir::new().unwrap();
        let cwd = tmp.path().join("cwd");
        fs::create_dir_all(cwd.join("bin")).unwrap();
        let cwd_engine = cwd.join("bin/infra-engine");
        write_exec(&cwd_engine, "#!/bin/sh\necho 'Commands: appsec'\n");

        // Relative PATH (".", "", "bin") and relative PLUGIN_ROOT (".") must NOT execute cwd/bin/infra-engine.
        let mut env = MockEnv::new(&cwd, &tmp.path().join("missing-plugin/bin/appsec-cockpit"));
        env.set("PATH", ":.:bin");
        env.set("PLUGIN_ROOT", ".");
        let cands = sibling_candidates_with_env(&env);
        assert!(!cands.contains(&cwd_engine));
        assert!(!cands.contains(&cwd.join("infra-engine")));
        assert!(locate_engine_local_with_env(&env).unwrap().is_none());

        // Generic PLUGIN_ROOT without appsec-cockpit markers must NOT be trusted.
        let foreign_root = tmp.path().join("other-plugin");
        let foreign_engine = foreign_root.join("bin/infra-engine");
        write_exec(&foreign_engine, "#!/bin/sh\necho 'Commands: appsec'\n");
        env.set("PLUGIN_ROOT", &foreign_root);
        assert!(!sibling_candidates_with_env(&env).contains(&foreign_engine));

        // Marked APPSEC/PLUGIN_ROOT with malformed or symlinked SHA256SUMS.txt or wrong-name .sha256 must fail closed.
        let marked_root = tmp.path().join("appsec-plugin");
        fs::create_dir_all(marked_root.join(".claude-plugin")).unwrap();
        fs::write(
            marked_root.join(".claude-plugin/plugin.json"),
            r#"{"name":"appsec-cockpit"}"#,
        )
        .unwrap();
        let sibling_bin = marked_root.join("bin/infra-engine");
        write_exec(&sibling_bin, "#!/bin/sh\necho 'Commands: appsec'\n");
        env.set("PLUGIN_ROOT", &marked_root);
        assert!(sibling_candidates_with_env(&env).contains(&sibling_bin));

        // Wrong-filename sidecar must fail closed instead of falling back.
        let sidecar = sidecar_sha256_path(&sibling_bin);
        let digest = sha256_file_hex(&sibling_bin).unwrap();
        write_private_file(&sidecar, &format!("{digest}  other-binary\n")).unwrap();
        assert!(locate_engine_local_with_env(&env).is_err());

        // Symlinked sidecar must fail closed.
        fs::remove_file(&sidecar).unwrap();
        let target_sum = tmp.path().join("real.sha256");
        fs::write(&target_sum, format!("{digest}  infra-engine\n")).unwrap();
        std::os::unix::fs::symlink(&target_sum, &sidecar).unwrap();
        assert!(locate_engine_local_with_env(&env).is_err());
        fs::remove_file(&sidecar).unwrap();

        // Malformed bin/SHA256SUMS.txt must fail closed for BundledSibling.
        let sums = marked_root.join("bin/SHA256SUMS.txt");
        fs::write(&sums, "# comment only\nnot-a-valid-checksum\n").unwrap();
        assert!(locate_engine_local_with_env(&env).is_err());

        // Valid bare hash in .sha256 works cleanly when SHA256SUMS.txt is absent.
        fs::remove_file(&sums).unwrap();
        write_private_file(&sidecar, &format!("{digest}\n")).unwrap();
        let ok = locate_engine_local_with_env(&env).unwrap().unwrap();
        assert_eq!(ok.source, EngineSource::BundledSibling);
    }

    #[test]
    fn windows_backslash_checksum_and_url_validation_and_hint_sanitization() {
        let digest = "4".repeat(64);
        let win_sums = format!("{digest}  dist\\windows-amd64\\infra-engine.exe\r\n");
        assert_eq!(
            parse_checksum_entry_for_target(&win_sums, &["infra-engine.exe"], "windows", "x86_64"),
            Some(digest)
        );

        let mut env = MockEnv::new(Path::new("/tmp"), Path::new("/tmp/appsec-cockpit"));
        env.set("APPSEC_INFRA_ENGINE_URL", "--upload-file=/etc/passwd");
        assert!(validate_release_download_url(&env).is_err());

        env.set("APPSEC_INFRA_ENGINE_URL", "http://example.com/a.tar.gz");
        assert!(validate_release_download_url(&env).is_err());

        env.set("APPSEC_INFRA_ENGINE_URL", "https://example.com/a.tar.gz");
        assert_eq!(
            validate_release_download_url(&env).unwrap().as_deref(),
            Some("https://example.com/a.tar.gz")
        );

        let dirty = "\x1b]0;evil-title\x07\x1b[31mphase=scan\x1b[0m\x1b]8;;https://bad\x1b\\ok\x1b]8;;\x1b\\";
        assert_eq!(
            sanitize_stage_hint_line(dirty).as_deref(),
            Some("phase=scanok")
        );
    }

    #[cfg(unix)]
    #[test]
    fn grandchild_pipe_hold_does_not_hang_and_probe_respects_cancellation() {
        let tmp = TempDir::new().unwrap();

        // Spawn a child that forks a grandchild holding stdout/stderr open via sleep 20.
        let tree_bin = tmp.path().join("tree-hang");
        write_exec(&tree_bin, "#!/bin/sh\n(sleep 20) &\nwait\n");
        let mut cmd = Command::new(&tree_bin);
        let started = Instant::now();
        let err = run_command_with_control(
            &mut cmd,
            Duration::from_millis(120),
            None,
            None,
            "tree-hang",
        )
        .unwrap_err();
        assert!(err.contains("timed out"));
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "grandchild pipe hold hung past timeout: {:?}",
            started.elapsed()
        );

        // Duration::MAX timeout must not panic on Instant::checked_add.
        let fast_bin = tmp.path().join("fast-bin");
        write_exec(&fast_bin, "#!/bin/sh\necho 'Commands: appsec'\n");
        let mut fast_cmd = Command::new(&fast_bin);
        let out =
            run_command_with_control(&mut fast_cmd, Duration::MAX, None, None, "fast-bin").unwrap();
        assert_eq!(out.exit_code, 0);

        // Cancelled probe aborts promptly instead of waiting 10s.
        let slow_probe = tmp.path().join("slow-probe");
        write_exec(&slow_probe, "#!/bin/sh\nsleep 10\necho 'appsec'\n");
        let cancel = AtomicBool::new(false);
        let started_probe = Instant::now();
        std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(Duration::from_millis(80));
                cancel.store(true, Ordering::SeqCst);
            });
            assert!(!supports_appsec_with_control(&slow_probe, Some(&cancel)));
        });
        assert!(started_probe.elapsed() < Duration::from_secs(3));
    }
}
