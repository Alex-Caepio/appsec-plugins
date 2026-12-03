//! `infra-engine` discovery, pure-Rust SHA-256 verification, release download locking, and execution.

use super::env::{Env, SystemEnv};
use super::sha256::{sha256_file_hex, verify_file_sha256};
use super::state::{home_dir_with_env, write_private_file};
use serde_json::Value;
use std::{
    env,
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const INFRA_ENGINE_SHA256: &str =
    "a8054d5c8086c1a8ae8a7ca2b8b148bbbd18dc9b27c29b2f8b1862a96cd0e37a";
pub const INFRA_ENGINE_RELEASE_URL: &str =
    "https://github.com/Alex-Caepio/appsec-plugins/releases/download/v0.1.1/infra-engine-v0.1.1-linux-x86_64.tar.gz";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReleaseSpec {
    pub os: &'static str,
    pub arch: &'static str,
    pub version: &'static str,
    pub archive_url: &'static str,
    pub archive_sha256: &'static str,
    pub bin_sha256: Option<&'static str>,
}

pub const RELEASE_MANIFEST: &[ReleaseSpec] = &[ReleaseSpec {
    os: "linux",
    arch: "x86_64",
    version: "0.1.1",
    archive_url: INFRA_ENGINE_RELEASE_URL,
    archive_sha256: INFRA_ENGINE_SHA256,
    bin_sha256: None,
}];

pub fn target_release_spec(os: &str, arch: &str) -> Option<&'static ReleaseSpec> {
    RELEASE_MANIFEST
        .iter()
        .find(|spec| spec.os == os && spec.arch == arch && spec.version == VERSION)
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
    #[cfg(not(unix))]
    {
        true
    }
}

/// Probe `<bin> --help` with a short timeout to confirm `appsec` subcommand support.
pub fn supports_appsec(bin: &Path) -> bool {
    let Ok(mut child) = Command::new(bin)
        .arg("--help")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    else {
        return false;
    };

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return false;
                }
                let mut combined = String::new();
                if let Some(mut out) = child.stdout.take() {
                    let mut buf = Vec::new();
                    let _ = out.by_ref().take(64 * 1024).read_to_end(&mut buf);
                    combined.push_str(&String::from_utf8_lossy(&buf));
                    combined.push('\n');
                }
                if let Some(mut err) = child.stderr.take() {
                    let mut buf = Vec::new();
                    let _ = err.by_ref().take(64 * 1024).read_to_end(&mut buf);
                    combined.push_str(&String::from_utf8_lossy(&buf));
                }
                return combined
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
                    .any(|tok| tok == "appsec");
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

fn parse_checksum_entry(contents: &str, target_names: &[&str]) -> Option<String> {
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
        match parts.next() {
            None if target_names.is_empty() => return Some(hash.to_ascii_lowercase()),
            None => {}
            Some(raw_name) => {
                let clean_name = raw_name.trim_start_matches(['*', '.', '/']);
                if target_names.is_empty()
                    || target_names
                        .iter()
                        .any(|t| clean_name == *t || clean_name.ends_with(&format!("/{t}")))
                {
                    return Some(hash.to_ascii_lowercase());
                }
            }
        }
    }
    None
}

fn expected_binary_sha256(candidate: &Path) -> Option<String> {
    if let Some(spec) = target_release_spec(env::consts::OS, env::consts::ARCH)
        && let Some(pinned) = spec.bin_sha256
    {
        return Some(pinned.to_ascii_lowercase());
    }
    let sidecar = sidecar_sha256_path(candidate);
    if let Ok(raw) = fs::read_to_string(&sidecar)
        && let Some(hash) = parse_checksum_entry(&raw, &[])
    {
        return Some(hash);
    }
    let fname = engine_filename();
    let targets = [fname];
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
    env.non_empty("APPSEC_OFFLINE").is_some_and(|v| {
        matches!(
            v.to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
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
        if !is_executable_file(&candidate) {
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

struct DownloadLock {
    lock_dir: PathBuf,
}

impl DownloadLock {
    fn acquire(parent_dir: &Path) -> Result<Self, String> {
        let lock_dir = parent_dir.join(".infra-engine.lock");
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            match fs::create_dir(&lock_dir) {
                Ok(()) => {
                    let owner = lock_dir.join("pid");
                    if let Ok(mut f) = OpenOptions::new().create(true).write(true).truncate(true).open(&owner) {
                        let _ = writeln!(f, "{}", std::process::id());
                    }
                    return Ok(Self { lock_dir });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    if let Ok(meta) = fs::metadata(&lock_dir)
                        && let Ok(modified) = meta.modified()
                        && modified.elapsed().unwrap_or_default() > Duration::from_secs(300)
                    {
                        let _ = fs::remove_dir_all(&lock_dir);
                        continue;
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
}

impl Drop for DownloadLock {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.lock_dir);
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
                .unwrap_or_else(|_| format!("~/.local/share/appsec-cockpit/v{VERSION}/bin/{}", engine_filename()))
        ));
    }

    let Some(spec) = target_release_spec(os, arch) else {
        return Err(format!(
            "No prebuilt infra-engine Release archive is configured for {os}-{arch} (v{VERSION}); set APPSEC_INFRA_ENGINE explicitly."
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

    if let Err(err) = verify_file_sha256(&tmp_tar, spec.archive_sha256) {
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
        return Err("Downloaded archive did not contain regular `infra-engine` binary.".to_string());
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
        return Err("Downloaded `infra-engine` binary failed `--help` `appsec` verification.".to_string());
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
pub fn ensure_engine_with_env(allow_download: bool, env: &dyn Env) -> Result<ResolvedEngine, String> {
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
        && path.join("runtime-rust/target/wasm-ui/abi-manifest.json").is_file()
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

/// Execute `infra-engine appsec <args...>` cleanly without shell expansion.
pub fn run_infra_appsec(engine_path: &Path, args: &[String]) -> Result<CommandOutput, String> {
    let mut cmd = Command::new(engine_path);
    cmd.arg("appsec")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let output = cmd
        .output()
        .map_err(|e| format!("Failed executing `{}`: {e}", engine_path.display()))?;
    Ok(CommandOutput {
        exit_code: output.status.code().unwrap_or(1),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::env::mock::MockEnv;
    use tempfile::TempDir;

    fn write_exec(path: &Path, body: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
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
        fs::write(malicious_repo.join("Infrastructure-Creator/AGENTS.md"), "evil").unwrap();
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
            resolve_cockpit_source_with_env(&malicious_repo.join("bin/infra-engine"), Some(&sub), &env)
                .is_none()
        );

        env.set("APPSEC_INFRA_SOURCE", &malicious_repo);
        assert!(
            resolve_cockpit_source_with_env(&malicious_repo.join("bin/infra-engine"), Some(&sub), &env)
                .is_some()
        );
    }
}
