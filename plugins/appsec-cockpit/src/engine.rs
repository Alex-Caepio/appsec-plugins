//! Engine locator, verified Release auto-provisioning, and external state isolation.

use std::{
    env,
    fs::{self, OpenOptions},
    io::Write,
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const INFRA_ENGINE_SHA256: &str =
    "a8054d5c8086c1a8ae8a7ca2b8b148bbbd18dc9b27c29b2f8b1862a96cd0e37a";
pub const INFRA_ENGINE_RELEASE_URL: &str =
    "https://github.com/Alex-Caepio/appsec-plugins/releases/download/v0.1.0/infra-engine-v0.1.0-linux-x86_64.tar.gz";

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

/// Pure-Rust FIPS 180-4 SHA-256 hex digest (lowercase).
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let (chunks, _) = padded.as_chunks::<64>();
    for chunk in chunks {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write as _;
        let _ = write!(out, "{word:08x}");
    }
    out
}

pub fn sha256_prefix16(text: &str) -> String {
    sha256_hex(text.as_bytes())[..16].to_string()
}

pub fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !matches!(
                    out.components().next_back(),
                    None | Some(Component::RootDir) | Some(Component::ParentDir)
                ) {
                    out.pop();
                } else if !out.has_root() {
                    out.push(comp.as_os_str());
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

pub fn canonical_or_missing(path: &Path) -> Result<PathBuf, String> {
    let raw = path.to_string_lossy();
    if raw.is_empty() || raw.contains('\0') {
        return Err("Invalid empty or NUL path.".to_string());
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()
            .map_err(|e| format!("Failed reading working directory: {e}"))?
            .join(path)
    };
    if let Ok(canon) = fs::canonicalize(&abs) {
        return Ok(canon);
    }
    let mut tail_rev = Vec::new();
    let mut cur = abs.as_path();
    let mut existing: Option<&Path> = None;
    loop {
        if fs::symlink_metadata(cur).is_ok() {
            existing = Some(cur);
            break;
        }
        match (cur.parent(), cur.components().next_back()) {
            (Some(parent), Some(comp)) => {
                tail_rev.push(comp);
                cur = parent;
            }
            _ => break,
        }
    }
    let mut resolved = match existing {
        Some(anc) => fs::canonicalize(anc)
            .map_err(|e| format!("Failed canonicalizing `{}`: {e}", anc.display()))?,
        None => PathBuf::from(Component::RootDir.as_os_str()),
    };
    for comp in tail_rev.into_iter().rev() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !resolved.pop() {
                    return Err("Path traversal escapes filesystem root.".to_string());
                }
            }
            Component::Normal(seg) => resolved.push(seg),
            Component::RootDir | Component::Prefix(_) => {}
        }
    }
    Ok(resolved)
}

pub fn is_plugin_dir(path: &Path) -> bool {
    if path.join(".claude-plugin/plugin.json").is_file()
        || path.join(".codex-plugin/plugin.json").is_file()
        || (path.join("plugin.json").is_file() && path.join("mcp_config.json").is_file())
        || (path.join(".mcp.json").is_file() && path.join("scripts/run-appsec-cockpit").is_file())
    {
        return true;
    }
    let norm = path.to_string_lossy().replace('\\', "/");
    norm.contains(".codex/plugins/cache")
        || norm.contains(".claude/plugins/cache")
        || norm.contains(".gemini/config/plugins")
        || norm.contains(".antigravity/plugins")
}

pub fn inside_dir(candidate: &Path, parent: &Path) -> bool {
    let c_lex = normalize_lexical(candidate);
    let p_lex = normalize_lexical(parent);
    if c_lex == p_lex || c_lex.starts_with(&p_lex) {
        return true;
    }
    if let (Ok(c_can), Ok(p_can)) = (canonical_or_missing(candidate), canonical_or_missing(parent)) {
        return c_can == p_can || c_can.starts_with(&p_can);
    }
    false
}

pub fn validate_project_dir(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("Project path cannot be empty or contain NUL bytes.".to_string());
    }
    let abs = if Path::new(trimmed).is_absolute() {
        PathBuf::from(trimmed)
    } else {
        let cwd = env::current_dir()
            .map_err(|e| format!("Failed reading working directory: {e}"))?;
        if (trimmed == "." || trimmed == "./") && is_plugin_dir(&cwd) {
            return Err(
                "Refusing plugin directory as target `project`; pass an explicit target repository path."
                    .to_string(),
            );
        }
        cwd.join(trimmed)
    };
    let meta = fs::symlink_metadata(&abs)
        .map_err(|e| format!("Target project `{}` does not exist: {e}", abs.display()))?;
    if !meta.is_dir() && !meta.file_type().is_symlink() {
        return Err(format!(
            "Target project `{}` is not a directory.",
            abs.display()
        ));
    }
    let canon = fs::canonicalize(&abs)
        .map_err(|e| format!("Failed canonicalizing target project `{}`: {e}", abs.display()))?;
    if !canon.is_dir() {
        return Err(format!(
            "Target project `{}` is not a directory.",
            canon.display()
        ));
    }
    if is_plugin_dir(&canon) {
        return Err(
            "Refusing plugin directory as target `project`; pass an explicit target repository path."
                .to_string(),
        );
    }
    Ok(canon)
}

fn non_empty_env(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

pub fn home_dir() -> Option<PathBuf> {
    non_empty_env("HOME")
        .or_else(|| non_empty_env("USERPROFILE"))
        .map(PathBuf::from)
}

fn default_state_candidate_for_hash(hash16: &str, subdir: &str) -> PathBuf {
    if let Some(xdg_state) = non_empty_env("XDG_STATE_HOME") {
        PathBuf::from(xdg_state)
            .join("appsec-cockpit")
            .join(subdir)
            .join(hash16)
    } else if let Some(home) = home_dir() {
        let leaf = if subdir == "projects" { "state" } else { subdir };
        home.join(".local/share/appsec-cockpit")
            .join(leaf)
            .join(hash16)
    } else {
        env::temp_dir()
            .join("appsec-cockpit")
            .join(subdir)
            .join(hash16)
    }
}

fn validate_external_state_candidate(
    raw_candidate: &Path,
    projects: &[&Path],
) -> Result<PathBuf, String> {
    let abs = if raw_candidate.is_absolute() {
        raw_candidate.to_path_buf()
    } else {
        env::current_dir()
            .map_err(|e| format!("Failed reading working directory: {e}"))?
            .join(raw_candidate)
    };
    if let Ok(meta) = fs::symlink_metadata(&abs) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Refusing symlinked AppSec state directory `{}`.",
                abs.display()
            ));
        }
        if !meta.is_dir() {
            return Err(format!(
                "AppSec state path `{}` exists and is not a directory.",
                abs.display()
            ));
        }
    }
    let lex_state = normalize_lexical(&abs);
    let canon_state = canonical_or_missing(&abs)?;

    for proj in projects {
        let lex_proj = normalize_lexical(proj);
        let canon_proj = canonical_or_missing(proj)?;
        if lex_state == lex_proj
            || lex_state.starts_with(&lex_proj)
            || canon_state == canon_proj
            || canon_state.starts_with(&canon_proj)
        {
            return Err(format!(
                "Refusing state_dir `{}` inside target project `{}`; AppSec state must stay strictly outside the target repository.",
                canon_state.display(),
                canon_proj.display()
            ));
        }
    }
    Ok(canon_state)
}

/// Resolve an external AppSec state directory outside `project`, creating it cleanly.
pub fn resolve_state_dir(
    project: &Path,
    explicit_state_dir: Option<&str>,
) -> Result<PathBuf, String> {
    let canon_project = canonical_or_missing(project)?;
    let candidate = if let Some(explicit) = explicit_state_dir.map(str::trim).filter(|s| !s.is_empty())
    {
        if explicit.contains('\0') {
            return Err("Invalid NUL byte in state_dir.".to_string());
        }
        PathBuf::from(explicit)
    } else if let Some(env_state) = non_empty_env("APPSEC_STATE_DIR") {
        PathBuf::from(env_state)
    } else {
        let hash16 = sha256_prefix16(&canon_project.to_string_lossy());
        default_state_candidate_for_hash(&hash16, "projects")
    };

    let validated = validate_external_state_candidate(&candidate, &[&canon_project])?;
    fs::create_dir_all(&validated).map_err(|e| {
        format!(
            "Failed creating external AppSec state directory `{}`: {e}",
            validated.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&validated, fs::Permissions::from_mode(0o700));
    }
    Ok(validated)
}

/// Compute the default external state path for `project` WITHOUT creating directories on disk.
pub fn peek_existing_state_dir(project: &Path) -> Option<PathBuf> {
    let canon_project = canonical_or_missing(project).ok()?;
    let candidate = if let Some(env_state) = non_empty_env("APPSEC_STATE_DIR") {
        PathBuf::from(env_state)
    } else {
        let hash16 = sha256_prefix16(&canon_project.to_string_lossy());
        default_state_candidate_for_hash(&hash16, "projects")
    };
    let validated = validate_external_state_candidate(&candidate, &[&canon_project]).ok()?;
    if validated.is_dir() {
        Some(validated)
    } else {
        None
    }
}

/// Resolve external state dir for portfolio across zero or more projects.
pub fn resolve_portfolio_state_dir(
    projects: &[PathBuf],
    explicit_state_dir: Option<&str>,
) -> Result<PathBuf, String> {
    if projects.len() == 1 && explicit_state_dir.is_none_or(|s| s.trim().is_empty()) {
        return resolve_state_dir(&projects[0], None);
    }
    let mut canons = Vec::with_capacity(projects.len());
    for p in projects {
        canons.push(canonical_or_missing(p)?);
    }
    let refs: Vec<&Path> = canons.iter().map(PathBuf::as_path).collect();
    let candidate = if let Some(explicit) = explicit_state_dir.map(str::trim).filter(|s| !s.is_empty())
    {
        if explicit.contains('\0') {
            return Err("Invalid NUL byte in state_dir.".to_string());
        }
        PathBuf::from(explicit)
    } else if let Some(env_state) = non_empty_env("APPSEC_STATE_DIR") {
        PathBuf::from(env_state)
    } else {
        let mut sorted: Vec<String> = canons
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        sorted.sort();
        let key = if sorted.is_empty() {
            "portfolio-global".to_string()
        } else {
            sorted.join("\n")
        };
        let hash16 = sha256_prefix16(&key);
        default_state_candidate_for_hash(&hash16, "portfolio")
    };
    let validated = validate_external_state_candidate(&candidate, &refs)?;
    fs::create_dir_all(&validated).map_err(|e| {
        format!(
            "Failed creating external portfolio state directory `{}`: {e}",
            validated.display()
        )
    })?;
    Ok(validated)
}

/// Resolve an external state dir for threat-intel sync when no `--project` is specified.
pub fn resolve_threat_intel_state_dir(
    project: Option<&Path>,
    explicit_state_dir: Option<&str>,
) -> Result<PathBuf, String> {
    if let Some(proj) = project {
        return resolve_state_dir(proj, explicit_state_dir);
    }
    let candidate = if let Some(explicit) = explicit_state_dir.map(str::trim).filter(|s| !s.is_empty())
    {
        if explicit.contains('\0') {
            return Err("Invalid NUL byte in state_dir.".to_string());
        }
        PathBuf::from(explicit)
    } else if let Some(env_state) = non_empty_env("APPSEC_STATE_DIR") {
        PathBuf::from(env_state)
    } else if let Some(xdg_state) = non_empty_env("XDG_STATE_HOME") {
        PathBuf::from(xdg_state).join("appsec-cockpit/threat-intel")
    } else if let Some(home) = home_dir() {
        home.join(".local/share/appsec-cockpit/threat-intel")
    } else {
        env::temp_dir().join("appsec-cockpit/threat-intel")
    };
    let validated = validate_external_state_candidate(&candidate, &[])?;
    fs::create_dir_all(&validated).map_err(|e| {
        format!(
            "Failed creating threat-intel state directory `{}`: {e}",
            validated.display()
        )
    })?;
    Ok(validated)
}

pub fn cache_bin_dir() -> Result<PathBuf, String> {
    let base = if let Some(xdg) = non_empty_env("XDG_DATA_HOME") {
        PathBuf::from(xdg)
    } else if let Some(home) = home_dir() {
        home.join(".local/share")
    } else {
        return Err("Neither XDG_DATA_HOME nor HOME is set.".to_string());
    };
    Ok(base
        .join("appsec-cockpit")
        .join(format!("v{VERSION}"))
        .join("bin"))
}

pub fn cache_engine_path() -> Result<PathBuf, String> {
    Ok(cache_bin_dir()?.join(engine_filename()))
}

fn engine_filename() -> &'static str {
    if cfg!(windows) {
        "infra-engine.exe"
    } else {
        "infra-engine"
    }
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

pub fn supports_appsec(bin: &Path) -> bool {
    let Ok(out) = Command::new(bin)
        .arg("--help")
        .stdin(Stdio::null())
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
        .any(|tok| tok == "appsec")
}

fn sibling_candidates() -> Vec<PathBuf> {
    let name = engine_filename();
    let mut out = Vec::new();
    if let Ok(exe) = env::current_exe()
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
        if let Some(root) = non_empty_env(var) {
            let root_path = PathBuf::from(root);
            out.push(root_path.join("bin").join(name));
            out.push(root_path.join(name));
        }
    }
    if let Ok(cwd) = env::current_dir() {
        out.push(cwd.join("bin").join(name));
    }
    out
}

pub fn offline_mode() -> bool {
    non_empty_env("APPSEC_OFFLINE").is_some_and(|v| {
        matches!(
            v.to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

/// Locate `infra-engine` locally without downloading.
pub fn locate_engine_local() -> Result<Option<ResolvedEngine>, String> {
    if let Some(raw) = non_empty_env("APPSEC_INFRA_ENGINE") {
        let p = PathBuf::from(&raw);
        if !is_executable_file(&p) {
            return Err(format!(
                "APPSEC_INFRA_ENGINE `{}` does not exist or is not executable.",
                p.display()
            ));
        }
        return Ok(Some(ResolvedEngine {
            path: fs::canonicalize(&p).unwrap_or(p),
            source: EngineSource::EnvOverride,
        }));
    }

    for candidate in sibling_candidates() {
        if is_executable_file(&candidate) {
            return Ok(Some(ResolvedEngine {
                path: fs::canonicalize(&candidate).unwrap_or(candidate),
                source: EngineSource::BundledSibling,
            }));
        }
    }

    if let Ok(cached) = cache_engine_path()
        && is_executable_file(&cached)
    {
        return Ok(Some(ResolvedEngine {
            path: fs::canonicalize(&cached).unwrap_or(cached),
            source: EngineSource::CachedRelease,
        }));
    }

    if let Some(path_var) = env::var_os("PATH") {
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

pub fn verify_sha256sum_subprocess(path: &Path, expected_hex: &str) -> Result<String, String> {
    let out = Command::new("sha256sum")
        .arg(path)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("Failed executing `sha256sum`: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "`sha256sum` failed for `{}`: {}",
            path.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let actual = stdout
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let expected = expected_hex.trim().to_ascii_lowercase();
    if actual.len() != 64 || actual != expected {
        return Err(format!(
            "SHA-256 verification failed for `{}`: expected `{expected}`, got `{actual}`.",
            path.display()
        ));
    }
    Ok(actual)
}

fn download_and_verify_release() -> Result<ResolvedEngine, String> {
    if offline_mode() {
        return Err(format!(
            "infra-engine was not found locally and APPSEC_OFFLINE=1 forbids downloading Release archive ({INFRA_ENGINE_RELEASE_URL}). Set APPSEC_INFRA_ENGINE or install infra-engine into `{}`.",
            cache_engine_path()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| "~/.local/share/appsec-cockpit/v0.1.0/bin/infra-engine".into())
        ));
    }
    if !(cfg!(target_os = "linux") && cfg!(target_arch = "x86_64")) {
        return Err(format!(
            "No prebuilt infra-engine Release archive is configured for {}-{}; set APPSEC_INFRA_ENGINE explicitly.",
            env::consts::OS,
            env::consts::ARCH
        ));
    }

    let url = non_empty_env("APPSEC_INFRA_ENGINE_URL")
        .unwrap_or_else(|| INFRA_ENGINE_RELEASE_URL.to_string());
    let proto_arg = if url.starts_with("file://") {
        "=file,https"
    } else {
        "=https"
    };

    let bin_dir = cache_bin_dir()?;
    fs::create_dir_all(&bin_dir)
        .map_err(|e| format!("Failed creating cache dir `{}`: {e}", bin_dir.display()))?;
    let parent_dir = bin_dir
        .parent()
        .ok_or_else(|| "Invalid cache directory structure.".to_string())?;

    let nonce = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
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

    if let Err(err) = verify_sha256sum_subprocess(&tmp_tar, INFRA_ENGINE_SHA256) {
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
    .find(|p| p.is_file());

    let Some(extracted_bin) = extracted else {
        cleanup();
        return Err("Downloaded archive did not contain `infra-engine` binary.".to_string());
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = fs::set_permissions(&extracted_bin, fs::Permissions::from_mode(0o755)) {
            cleanup();
            return Err(format!("Failed setting executable permissions: {e}"));
        }
    }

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
    cleanup();

    Ok(ResolvedEngine {
        path: fs::canonicalize(&dest).unwrap_or(dest),
        source: EngineSource::DownloadedRelease,
    })
}

/// Ensure `infra-engine` is resolved locally or downloaded & SHA-256 verified from Release.
pub fn ensure_engine(allow_download: bool) -> Result<ResolvedEngine, String> {
    if let Some(found) = locate_engine_local()? {
        return Ok(found);
    }
    if !allow_download {
        return Err("infra-engine binary not found locally.".to_string());
    }
    download_and_verify_release()
}

fn is_valid_cockpit_source(path: &Path) -> bool {
    path.join("harness/web/index.html").is_file()
        && path.join("Infrastructure-Creator/AGENTS.md").is_file()
        && path.join("runtime-rust/target/wasm-ui/abi-manifest.json").is_file()
}

/// Locate an AI-Infrastructure source tree for `infra-engine serve` UI assets, if present.
pub fn resolve_cockpit_source(engine_path: &Path, project: Option<&Path>) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(p) = non_empty_env("APPSEC_INFRA_SOURCE") {
        candidates.push(PathBuf::from(p));
    }
    if let Some(p) = non_empty_env("ACCELERATOR_HOME") {
        let pb = PathBuf::from(p);
        candidates.extend(pb.ancestors().map(Path::to_path_buf));
    }
    if let Some(home) = home_dir() {
        let app_json = home.join(".config/infra-engine/app.json");
        if let Ok(raw) = fs::read_to_string(&app_json)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
            && let Some(clone) = val.get("clone").and_then(serde_json::Value::as_str)
        {
            candidates.push(PathBuf::from(clone));
        }
    }
    candidates.extend(engine_path.ancestors().map(Path::to_path_buf));
    if let Some(proj) = project {
        candidates.extend(proj.ancestors().map(Path::to_path_buf));
    }
    if let Ok(cwd) = env::current_dir() {
        candidates.extend(cwd.ancestors().map(Path::to_path_buf));
    }
    for var in ["APPSEC_PLUGIN_ROOT", "PLUGIN_ROOT", "CLAUDE_PLUGIN_ROOT"] {
        if let Some(root) = non_empty_env(var) {
            candidates.extend(PathBuf::from(root).ancestors().map(Path::to_path_buf));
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

pub fn create_private_log_file(path: &Path) -> Result<fs::File, String> {
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("Failed opening log file `{}`: {e}", path.display()))?;
    if let Ok(meta) = file.metadata()
        && meta.len() > 256 * 1024
    {
        let _ = file.set_len(0);
    }
    Ok(file)
}

pub fn write_private_file(path: &Path, contents: &str) -> Result<(), String> {
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("Failed writing `{}`: {e}", path.display()))?;
    file.write_all(contents.as_bytes())
        .map_err(|e| format!("Failed writing `{}`: {e}", path.display()))?;
    Ok(())
}
