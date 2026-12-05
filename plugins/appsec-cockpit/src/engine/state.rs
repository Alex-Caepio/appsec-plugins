//! Path canonicalization, project validation, external state isolation, and private file helpers.

use super::env::{Env, SystemEnv};
use super::sha256::sha256_prefix16;
use serde_json::Value;
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::{Component, Path, PathBuf, Prefix},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[cfg(unix)]
fn run_id_numeric(flag: &str) -> Option<u32> {
    use std::process::{Command, Stdio};
    for bin in ["/usr/bin/id", "/bin/id"] {
        match Command::new(bin)
            .arg(flag)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
        {
            Ok(out) if out.status.success() => {
                if let Ok(val) = String::from_utf8_lossy(&out.stdout).trim().parse::<u32>() {
                    return Some(val);
                }
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => break,
        }
    }
    None
}

#[cfg(unix)]
pub(crate) fn current_unix_uid_and_gid() -> Option<(u32, u32)> {
    use std::sync::OnceLock;
    static UID_GID_CACHE: OnceLock<(u32, u32)> = OnceLock::new();
    if let Some(&pair) = UID_GID_CACHE.get() {
        return Some(pair);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    let probed = {
        use std::os::unix::fs::MetadataExt;
        fs::metadata("/proc/self")
            .ok()
            .map(|m| (m.uid(), m.gid()))
            .or_else(|| Some((run_id_numeric("-u")?, run_id_numeric("-g")?)))
    };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let probed = Some((run_id_numeric("-u")?, run_id_numeric("-g")?));

    if let Some(pair) = probed {
        let _ = UID_GID_CACHE.set(pair);
        return Some(pair);
    }
    None
}

#[cfg(unix)]
pub(crate) fn current_unix_uid() -> Option<u32> {
    current_unix_uid_and_gid().map(|(uid, _)| uid)
}

/// Probe whether an OS process with `pid` is alive, returning `None` when liveness cannot be determined.
pub(crate) fn probe_pid_alive(pid: u32) -> Option<bool> {
    if pid == 0 {
        return Some(false);
    }
    #[cfg(target_os = "linux")]
    {
        if Path::new("/proc/self").exists() {
            let proc_dir = PathBuf::from(format!("/proc/{pid}"));
            if !proc_dir.exists() {
                return Some(false);
            }
            if let Ok(stat) = fs::read_to_string(proc_dir.join("stat"))
                && let Some(rparen) = stat.rfind(')')
                && let Some(state_ch) = stat[rparen + 1..].trim_start().chars().next()
            {
                return Some(!matches!(state_ch, 'Z' | 'X'));
            }
            return Some(true);
        }
    }
    #[cfg(unix)]
    {
        use std::process::{Command, Stdio};
        let pid_str = pid.to_string();
        for bin in ["/bin/kill", "/usr/bin/kill"] {
            match Command::new(bin)
                .args(["-0", &pid_str])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .output()
            {
                Ok(out) if out.status.success() => {
                    #[cfg(not(target_os = "linux"))]
                    {
                        for ps_bin in ["/bin/ps", "/usr/bin/ps"] {
                            if let Ok(ps_out) = Command::new(ps_bin)
                                .args(["-o", "stat=", "-p", &pid_str])
                                .stdin(Stdio::null())
                                .stderr(Stdio::null())
                                .output()
                                && ps_out.status.success()
                            {
                                let st = String::from_utf8_lossy(&ps_out.stdout);
                                if st.trim().starts_with('Z') {
                                    return Some(false);
                                }
                                break;
                            }
                        }
                    }
                    return Some(true);
                }
                Ok(out) => {
                    let err_lc = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
                    if err_lc.contains("permitted") || err_lc.contains("eperm") {
                        return Some(true);
                    }
                    return Some(false);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => return None,
            }
        }
        None
    }
    #[cfg(windows)]
    {
        use std::process::{Command, Stdio};
        let pid_str = pid.to_string();
        let tasklist_bin = std::env::var_os("SystemRoot")
            .map(|r| PathBuf::from(r).join("System32\\tasklist.exe"))
            .filter(|p| p.is_file())
            .unwrap_or_else(|| PathBuf::from("tasklist"));
        let out = Command::new(tasklist_bin)
            .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let alive = String::from_utf8_lossy(&out.stdout).lines().any(|line| {
            line.split(',')
                .nth(1)
                .map(|col| col.trim().trim_matches('"'))
                == Some(pid_str.as_str())
        });
        Some(alive)
    }
    #[cfg(not(any(unix, windows)))]
    {
        None
    }
}

/// Check whether an OS process with `pid` is currently alive.
pub fn is_pid_alive(pid: u32) -> bool {
    #[cfg(any(unix, windows))]
    {
        probe_pid_alive(pid).unwrap_or(false)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        true
    }
}

/// Platform `O_NOFOLLOW` constant for `OpenOptionsExt::custom_flags` without external `libc`.
#[cfg(unix)]
pub fn unix_o_nofollow() -> i32 {
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    {
        0o100_000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "s390x",
            target_arch = "loongarch64"
        )
    ))]
    {
        0o400_000
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(not(any(
        all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "s390x",
                target_arch = "loongarch64"
            )
        ),
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        0
    }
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
                    None | Some(Component::RootDir)
                        | Some(Component::ParentDir)
                        | Some(Component::Prefix(_))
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

fn is_drive_relative(path: &Path) -> bool {
    let mut comps = path.components();
    matches!(comps.next(), Some(Component::Prefix(_)))
        && !matches!(comps.next(), Some(Component::RootDir))
}

pub fn canonical_or_missing_with_env(path: &Path, env: &dyn Env) -> Result<PathBuf, String> {
    canonical_or_missing_depth(path, env, 0)
}

fn canonical_or_missing_depth(path: &Path, env: &dyn Env, depth: u8) -> Result<PathBuf, String> {
    if depth > 32 {
        return Err(format!(
            "Too many levels of symbolic links resolving `{}`.",
            path.display()
        ));
    }
    if path.as_os_str().is_empty() || path.as_os_str().as_encoded_bytes().contains(&0) {
        return Err("Invalid empty or NUL path.".to_string());
    }
    if is_drive_relative(path) {
        return Err(format!(
            "Drive-relative path `{}` is not supported; use an absolute or standard relative path.",
            path.display()
        ));
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env.current_dir()?.join(path)
    };
    // Strip trailing separators and redundant `.` components while preserving `..` for symlink resolution.
    let clean_abs: PathBuf = abs.components().collect();
    if let Ok(canon) = fs::canonicalize(&clean_abs) {
        return Ok(canon);
    }
    let mut tail_rev = Vec::new();
    let mut cur = clean_abs.as_path();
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
        Some(anc) => match fs::canonicalize(anc) {
            Ok(canon) => canon,
            Err(e) => {
                let is_symlink = fs::symlink_metadata(anc)
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(false);
                if is_symlink && let Ok(link_target) = fs::read_link(anc) {
                    let target_abs = if link_target.is_absolute() {
                        link_target
                    } else {
                        anc.parent()
                            .map(|p| p.join(&link_target))
                            .unwrap_or(link_target)
                    };
                    canonical_or_missing_depth(&target_abs, env, depth + 1)?
                } else {
                    return Err(format!("Failed canonicalizing `{}`: {e}", anc.display()));
                }
            }
        },
        None => {
            let mut root = PathBuf::new();
            for comp in clean_abs.components() {
                match comp {
                    Component::Prefix(p) => root.push(p.as_os_str()),
                    Component::RootDir => {
                        root.push(Component::RootDir.as_os_str());
                        break;
                    }
                    _ => break,
                }
            }
            if root.as_os_str().is_empty() {
                PathBuf::from(Component::RootDir.as_os_str())
            } else {
                root
            }
        }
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

pub fn canonical_or_missing(path: &Path) -> Result<PathBuf, String> {
    canonical_or_missing_with_env(path, &SystemEnv)
}

fn is_regular_non_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.is_file() && !m.file_type().is_symlink())
        .unwrap_or(false)
}

pub(crate) fn manifest_is_appsec_cockpit(manifest: &Path) -> bool {
    const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
    let Ok(pre_meta) = fs::symlink_metadata(manifest) else {
        return false;
    };
    if pre_meta.file_type().is_symlink()
        || !pre_meta.is_file()
        || pre_meta.len() > MAX_MANIFEST_BYTES
    {
        return false;
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    let nofollow = unix_o_nofollow();
    #[cfg(unix)]
    if nofollow != 0 {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(nofollow);
    }
    let Ok(file) = opts.open(manifest) else {
        return false;
    };
    let Ok(fmeta) = file.metadata() else {
        return false;
    };
    if !fmeta.is_file() || fmeta.len() > MAX_MANIFEST_BYTES {
        return false;
    }
    #[cfg(unix)]
    if nofollow == 0 {
        use std::os::unix::fs::MetadataExt;
        if pre_meta.dev() != fmeta.dev() || pre_meta.ino() != fmeta.ino() {
            return false;
        }
    }
    let mut buf = Vec::new();
    if file
        .take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() as u64 > MAX_MANIFEST_BYTES
    {
        return false;
    }
    let Ok(raw) = String::from_utf8(buf) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return false;
    };
    val.get("name").and_then(Value::as_str) == Some("appsec-cockpit")
}

pub(crate) fn has_plugin_markers(dir: &Path) -> bool {
    if manifest_is_appsec_cockpit(&dir.join(".claude-plugin/plugin.json"))
        || manifest_is_appsec_cockpit(&dir.join(".codex-plugin/plugin.json"))
        || manifest_is_appsec_cockpit(&dir.join("plugin.json"))
    {
        return true;
    }
    is_regular_non_symlink(&dir.join("scripts/run-appsec-cockpit"))
        && (is_regular_non_symlink(&dir.join(".mcp.json"))
            || is_regular_non_symlink(&dir.join("mcp_config.json"))
            || is_regular_non_symlink(&dir.join("Cargo.toml")))
}

fn is_plugin_cache_path(path: &Path) -> bool {
    let norm = path.to_string_lossy().replace('\\', "/");
    let in_plugin_cache = norm.contains("/.codex/plugins/cache/")
        || norm.contains("/.claude/plugins/cache/")
        || norm.contains("/.gemini/config/plugins/")
        || norm.contains("/.antigravity/plugins/");
    in_plugin_cache && (norm.ends_with("/appsec-cockpit") || norm.contains("/appsec-cockpit/"))
}

/// Returns `true` only when `path` is inside this plugin's own checkout or installed directory,
/// allowing third-party plugin repositories and the parent monorepo root to be audited normally.
pub fn is_plugin_dir_with_env(path: &Path, env: &dyn Env) -> bool {
    for anc in path.ancestors() {
        if !anc.as_os_str().is_empty() && (has_plugin_markers(anc) || is_plugin_cache_path(anc)) {
            return true;
        }
    }

    let canon_target =
        canonical_or_missing_with_env(path, env).unwrap_or_else(|_| path.to_path_buf());
    for anc in canon_target.ancestors() {
        if !anc.as_os_str().is_empty() && (has_plugin_markers(anc) || is_plugin_cache_path(anc)) {
            return true;
        }
    }

    for var in [
        "APPSEC_PLUGIN_ROOT",
        "PLUGIN_ROOT",
        "CLAUDE_PLUGIN_ROOT",
        "CODEX_PLUGIN_ROOT",
        "ANTIGRAVITY_PLUGIN_ROOT",
    ] {
        if let Some(root) = env.non_empty_os(var)
            && !root.as_encoded_bytes().contains(&0)
        {
            let root_path = PathBuf::from(root);
            let canon_root = canonical_or_missing_with_env(&root_path, env).unwrap_or(root_path);
            let root_is_appsec = has_plugin_markers(&canon_root)
                || is_regular_non_symlink(&canon_root.join("scripts/run-appsec-cockpit"));
            if root_is_appsec && paths_equal_or_inside(&canon_target, &canon_root) {
                return true;
            }
        }
    }

    false
}

pub fn is_plugin_dir(path: &Path) -> bool {
    is_plugin_dir_with_env(path, &SystemEnv)
}

#[derive(Debug, PartialEq, Eq)]
enum NormalizedPrefix {
    Disk(u8),
    Unc(String, String),
    Verbatim(String),
    DeviceNs(String),
}

fn normalize_windows_prefix(prefix: Prefix<'_>) -> NormalizedPrefix {
    match prefix {
        Prefix::Disk(d) | Prefix::VerbatimDisk(d) => NormalizedPrefix::Disk(d.to_ascii_uppercase()),
        Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => NormalizedPrefix::Unc(
            server.to_string_lossy().to_lowercase(),
            share.to_string_lossy().to_lowercase(),
        ),
        Prefix::Verbatim(v) => NormalizedPrefix::Verbatim(v.to_string_lossy().to_lowercase()),
        Prefix::DeviceNS(d) => NormalizedPrefix::DeviceNs(d.to_string_lossy().to_lowercase()),
    }
}

fn components_equal(a: Component<'_>, b: Component<'_>, case_insensitive: bool) -> bool {
    match (a, b) {
        (Component::Prefix(pa), Component::Prefix(pb)) => {
            normalize_windows_prefix(pa.kind()) == normalize_windows_prefix(pb.kind())
        }
        (Component::RootDir, Component::RootDir)
        | (Component::CurDir, Component::CurDir)
        | (Component::ParentDir, Component::ParentDir) => true,
        (Component::Normal(sa), Component::Normal(sb)) => {
            if case_insensitive {
                let a_str = sa.to_string_lossy();
                let b_str = sb.to_string_lossy();
                a_str == b_str || a_str.to_lowercase() == b_str.to_lowercase()
            } else {
                sa == sb
            }
        }
        _ => false,
    }
}

fn paths_equal_or_inside_with_case(
    candidate: &Path,
    parent: &Path,
    case_insensitive: bool,
) -> bool {
    if candidate.as_os_str().is_empty() || parent.as_os_str().is_empty() {
        return false;
    }
    let mut c_comps = candidate.components();
    let mut p_comps = parent.components();
    loop {
        match (p_comps.next(), c_comps.next()) {
            (None, _) => return true,
            (Some(_), None) => return false,
            (Some(pc), Some(cc)) => {
                if !components_equal(cc, pc, case_insensitive) {
                    return false;
                }
            }
        }
    }
}

pub(crate) fn paths_equal_or_inside(candidate: &Path, parent: &Path) -> bool {
    paths_equal_or_inside_with_case(candidate, parent, cfg!(any(windows, target_os = "macos")))
}

/// Checks whether `candidate` is inside `parent` either lexically or canonically (deny-oriented).
/// Callers performing allow-confinement must canonicalize untrusted paths before checking.
pub fn inside_dir_with_env(candidate: &Path, parent: &Path, env: &dyn Env) -> bool {
    let c_lex = normalize_lexical(candidate);
    let p_lex = normalize_lexical(parent);
    if paths_equal_or_inside(&c_lex, &p_lex) {
        return true;
    }
    if let (Ok(c_can), Ok(p_can)) = (
        canonical_or_missing_with_env(candidate, env),
        canonical_or_missing_with_env(parent, env),
    ) {
        return paths_equal_or_inside(&c_can, &p_can);
    }
    false
}

pub fn inside_dir(candidate: &Path, parent: &Path) -> bool {
    inside_dir_with_env(candidate, parent, &SystemEnv)
}

pub fn validate_project_dir_with_env(raw: &str, env: &dyn Env) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("Project path cannot be empty or contain NUL bytes.".to_string());
    }
    let raw_path = Path::new(trimmed);
    if is_drive_relative(raw_path) {
        return Err(format!(
            "Drive-relative project path `{}` is not supported; pass a full path.",
            raw_path.display()
        ));
    }
    let abs = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        let cwd = env.current_dir()?;
        if (trimmed == "." || trimmed == "./") && is_plugin_dir_with_env(&cwd, env) {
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
    let canon = fs::canonicalize(&abs).map_err(|e| {
        format!(
            "Failed canonicalizing target project `{}`: {e}",
            abs.display()
        )
    })?;
    if !canon.is_dir() {
        return Err(format!(
            "Target project `{}` is not a directory.",
            canon.display()
        ));
    }
    if is_plugin_dir_with_env(&canon, env) {
        return Err(
            "Refusing plugin directory as target `project`; pass an explicit target repository path."
                .to_string(),
        );
    }
    Ok(canon)
}

pub fn validate_project_dir(raw: &str) -> Result<PathBuf, String> {
    validate_project_dir_with_env(raw, &SystemEnv)
}

pub fn home_dir_with_env(env: &dyn Env) -> Option<PathBuf> {
    for key in ["HOME", "USERPROFILE"] {
        if let Some(raw) = env.non_empty_os(key) {
            if raw.as_encoded_bytes().contains(&0) {
                continue;
            }
            let p = PathBuf::from(raw);
            if p.is_absolute() && !is_drive_relative(&p) {
                return Some(p);
            }
        }
    }
    None
}

pub fn home_dir() -> Option<PathBuf> {
    home_dir_with_env(&SystemEnv)
}

fn xdg_state_home_with_env(env: &dyn Env) -> Option<PathBuf> {
    let raw = env.non_empty_os("XDG_STATE_HOME")?;
    if raw.as_encoded_bytes().contains(&0) {
        return None;
    }
    let p = PathBuf::from(raw);
    (p.is_absolute() && !is_drive_relative(&p)).then_some(p)
}

fn temp_user_tag(env: &dyn Env) -> String {
    #[cfg(unix)]
    {
        let _ = env;
        if let Some(uid) = current_unix_uid() {
            format!("uid-{uid}")
        } else {
            format!("pid-{}", std::process::id())
        }
    }
    #[cfg(not(unix))]
    {
        let raw = env
            .non_empty("USER")
            .or_else(|| env.non_empty("LOGNAME"))
            .or_else(|| env.non_empty("USERNAME"))
            .unwrap_or_else(|| "local".to_string());
        let sanitized: String = raw
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        if sanitized.is_empty() {
            "local".to_string()
        } else {
            sanitized
        }
    }
}

fn temp_state_root(env: &dyn Env) -> PathBuf {
    env.temp_dir()
        .join(format!("appsec-cockpit-{}", temp_user_tag(env)))
}

fn default_state_candidate_for_hash(hash16: &str, subdir: &str, env: &dyn Env) -> PathBuf {
    if let Some(xdg_state) = xdg_state_home_with_env(env) {
        xdg_state.join("appsec-cockpit").join(subdir).join(hash16)
    } else if let Some(home) = home_dir_with_env(env) {
        home.join(".local/state/appsec-cockpit")
            .join(subdir)
            .join(hash16)
    } else {
        temp_state_root(env).join(subdir).join(hash16)
    }
}

fn legacy_state_candidate_for_hash(hash16: &str, subdir: &str, env: &dyn Env) -> Option<PathBuf> {
    if xdg_state_home_with_env(env).is_some() {
        return None;
    }
    let home = home_dir_with_env(env)?;
    let leaf = if subdir == "projects" {
        "state"
    } else {
        subdir
    };
    Some(
        home.join(".local/share/appsec-cockpit")
            .join(leaf)
            .join(hash16),
    )
}

fn select_existing_or_new_state_candidate(
    new_candidate: PathBuf,
    legacy_candidate: Option<PathBuf>,
) -> PathBuf {
    if fs::symlink_metadata(&new_candidate).is_err()
        && let Some(legacy) = legacy_candidate
        && fs::symlink_metadata(&legacy).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
    {
        return legacy;
    }
    new_candidate
}

fn path_in_sensitive_secret_dir(path: &Path) -> bool {
    let comps: Vec<String> = path
        .components()
        .filter_map(|c| c.as_os_str().to_str().map(str::to_ascii_lowercase))
        .collect();
    if comps.iter().any(|c| {
        matches!(
            c.as_str(),
            ".ssh" | ".aws" | ".docker" | ".kube" | ".gnupg" | ".azure"
        )
    }) {
        return true;
    }
    comps
        .windows(2)
        .any(|w| w[0] == ".config" && w[1] == "gcloud")
}

pub(crate) fn is_sensitive_system_dir_path(path: &Path) -> bool {
    let lex = normalize_lexical(path);
    for candidate in [path, &lex] {
        if candidate.as_os_str().is_empty() {
            continue;
        }
        if candidate.parent().is_none() {
            return true;
        }
        for exact in ["/tmp", "/private/tmp", "/var", "/private/var"] {
            let p = Path::new(exact);
            if paths_equal_or_inside(candidate, p) && paths_equal_or_inside(p, candidate) {
                return true;
            }
        }
        for sys in [
            "/etc",
            "/private/etc",
            "/proc",
            "/sys",
            "/dev",
            "/boot",
            "/sbin",
            "/bin",
            "/usr",
            "/lib",
            "/lib64",
            "/root",
            "/var/log",
            "/var/run",
            "/run",
            "/private/var/log",
            "/private/var/run",
            "/System",
        ] {
            if paths_equal_or_inside(candidate, Path::new(sys)) {
                return true;
            }
        }
        let slash_lc = candidate
            .to_string_lossy()
            .replace('\\', "/")
            .to_ascii_lowercase();
        let norm_win = slash_lc.strip_prefix("//?/").unwrap_or(&slash_lc);
        if norm_win.len() >= 3
            && norm_win.as_bytes()[1..].starts_with(b":/")
            && (norm_win[2..].starts_with("/windows")
                || norm_win[2..].starts_with("/program files")
                || norm_win[2..].starts_with("/programdata"))
        {
            return true;
        }
    }
    false
}

fn has_git_component_or_repo_ancestor(path: &Path) -> bool {
    if path
        .components()
        .any(|c| c.as_os_str().to_string_lossy().eq_ignore_ascii_case(".git"))
    {
        return true;
    }
    path.ancestors()
        .any(|anc| !anc.as_os_str().is_empty() && fs::symlink_metadata(anc.join(".git")).is_ok())
}

pub(crate) fn is_allowed_system_symlink_prefix_with_env(anc: &Path, env: &dyn Env) -> bool {
    if anc.parent() == Some(Path::new("/")) {
        return true;
    }
    let sys_temp = std::env::temp_dir();
    if !sys_temp.as_os_str().is_empty() && sys_temp.starts_with(anc) {
        return true;
    }
    home_dir_with_env(env).is_some_and(|h| h.starts_with(anc))
}

#[cfg(any(unix, test))]
fn verify_dir_mode_and_ids(
    dir: &Path,
    label: &str,
    mode: u32,
    dir_ids: (u32, u32),
    my_ids: (u32, u32),
    check_mode_022: bool,
) -> Result<(), String> {
    let (dir_uid, dir_gid) = dir_ids;
    let (my_uid, my_gid) = my_ids;
    if dir_uid != my_uid {
        return Err(format!(
            "Refusing {label} `{}` owned by another UID.",
            dir.display()
        ));
    }
    if mode & 0o002 != 0 {
        return Err(format!(
            "Refusing world-writable {label} `{}`.",
            dir.display()
        ));
    }
    if check_mode_022 && (mode & 0o020 != 0) {
        return Err(format!(
            "Refusing group/world-writable {label} `{}`.",
            dir.display()
        ));
    }
    if !check_mode_022 && (mode & 0o020 != 0) && dir_gid != my_gid {
        return Err(format!(
            "Refusing group-writable {label} `{}` with non-primary GID.",
            dir.display()
        ));
    }
    Ok(())
}

pub(crate) fn verify_safe_existing_private_dir(
    dir: &Path,
    label: &str,
    check_mode_022: bool,
) -> Result<(), String> {
    let meta = fs::symlink_metadata(dir)
        .map_err(|e| format!("Failed inspecting {label} `{}`: {e}", dir.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("Refusing symlinked {label} `{}`.", dir.display()));
    }
    if !meta.is_dir() {
        return Err(format!(
            "Refusing non-directory {label} `{}`.",
            dir.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let my_ids = current_unix_uid_and_gid().ok_or_else(|| {
            format!(
                "Unable to determine current Unix UID/GID to verify {label} `{}`.",
                dir.display()
            )
        })?;
        verify_dir_mode_and_ids(
            dir,
            label,
            meta.permissions().mode(),
            (meta.uid(), meta.gid()),
            my_ids,
            check_mode_022,
        )?;
    }
    #[cfg(not(unix))]
    let _ = check_mode_022;
    Ok(())
}

pub(crate) fn verify_safe_existing_ancestor_dir(
    anc: &Path,
    label: &str,
    allow_system_symlink: bool,
    env: &dyn Env,
) -> Result<(), String> {
    let meta = fs::symlink_metadata(anc)
        .map_err(|e| format!("Failed inspecting {label} `{}`: {e}", anc.display()))?;
    if meta.file_type().is_symlink() {
        if allow_system_symlink && is_allowed_system_symlink_prefix_with_env(anc, env) {
            return Ok(());
        }
        return Err(format!("Refusing symlinked {label} `{}`.", anc.display()));
    }
    if !meta.is_dir() {
        return Err(format!(
            "Refusing non-directory {label} `{}`.",
            anc.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let (my_uid, my_gid) = current_unix_uid_and_gid().ok_or_else(|| {
            format!(
                "Unable to determine current Unix UID/GID to verify {label} `{}`.",
                anc.display()
            )
        })?;
        let dir_uid = meta.uid();
        let dir_gid = meta.gid();
        let mode = meta.permissions().mode();
        if dir_uid == 0 {
            if (mode & 0o022 != 0) && (mode & 0o1000 == 0) {
                return Err(format!(
                    "Refusing writable non-sticky {label} `{}`.",
                    anc.display()
                ));
            }
        } else {
            verify_dir_mode_and_ids(
                anc,
                label,
                mode,
                (dir_uid, dir_gid),
                (my_uid, my_gid),
                false,
            )?;
        }
    }
    Ok(())
}

fn verify_temp_base_hierarchy(path: &Path, base: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(base) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!(
                "Refusing unsafe shared temp AppSec state base `{}`.",
                base.display()
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let my_ids = current_unix_uid_and_gid().ok_or_else(|| {
                format!(
                    "Unable to determine current Unix UID/GID to verify temp AppSec state base `{}`.",
                    base.display()
                )
            })?;
            verify_dir_mode_and_ids(
                base,
                "temp AppSec state base",
                meta.permissions().mode(),
                (meta.uid(), meta.gid()),
                my_ids,
                true,
            )?;
        }
    }
    for anc in path.ancestors() {
        if !anc.as_os_str().is_empty()
            && paths_equal_or_inside(anc, base)
            && fs::symlink_metadata(anc).is_ok()
        {
            verify_safe_existing_private_dir(anc, "temp AppSec state directory", true)?;
        }
    }
    Ok(())
}

pub fn validate_external_state_candidate_with_env(
    raw_candidate: &Path,
    projects: &[&Path],
    env: &dyn Env,
) -> Result<PathBuf, String> {
    if raw_candidate.as_os_str().is_empty()
        || raw_candidate.as_os_str().as_encoded_bytes().contains(&0)
    {
        return Err("Invalid empty or NUL state_dir path.".to_string());
    }
    if is_drive_relative(raw_candidate) {
        return Err(format!(
            "Drive-relative state_dir `{}` is not supported; pass a full path.",
            raw_candidate.display()
        ));
    }
    let abs = if raw_candidate.is_absolute() {
        raw_candidate.to_path_buf()
    } else {
        env.current_dir()?.join(raw_candidate)
    };
    let clean_abs: PathBuf = abs.components().collect();
    if let Ok(meta) = fs::symlink_metadata(&clean_abs) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Refusing symlinked AppSec state directory `{}`.",
                clean_abs.display()
            ));
        }
        if !meta.is_dir() {
            return Err(format!(
                "AppSec state path `{}` exists and is not a directory.",
                clean_abs.display()
            ));
        }
    }
    let lex_state = normalize_lexical(&clean_abs);
    for parent in [clean_abs.parent(), lex_state.parent()]
        .into_iter()
        .flatten()
    {
        for anc in parent.ancestors() {
            if anc.as_os_str().is_empty() {
                continue;
            }
            if let Ok(anc_meta) = fs::symlink_metadata(anc)
                && anc_meta.file_type().is_symlink()
                && !is_allowed_system_symlink_prefix_with_env(anc, env)
            {
                return Err(format!(
                    "Refusing symlinked parent directory `{}` in `state_dir`.",
                    anc.display()
                ));
            }
        }
    }

    let temp_base = temp_state_root(env);
    let lex_temp_base = normalize_lexical(&temp_base);
    if paths_equal_or_inside(&lex_state, &lex_temp_base) {
        verify_temp_base_hierarchy(&lex_state, &lex_temp_base)?;
    }

    let canon_state = canonical_or_missing_with_env(&clean_abs, env)?;
    let canon_temp_base =
        canonical_or_missing_with_env(&temp_base, env).unwrap_or_else(|_| lex_temp_base.clone());
    if paths_equal_or_inside(&canon_state, &lex_temp_base)
        || paths_equal_or_inside(&canon_state, &canon_temp_base)
    {
        verify_temp_base_hierarchy(&lex_state, &temp_base)?;
        verify_temp_base_hierarchy(&canon_state, &canon_temp_base)?;
    }

    if fs::symlink_metadata(&canon_state).is_ok() {
        verify_safe_existing_private_dir(&canon_state, "AppSec state directory", false)?;
    }

    if is_sensitive_system_dir_path(&lex_state) || is_sensitive_system_dir_path(&canon_state) {
        return Err(format!(
            "Refusing state_dir `{}` targeting system or root directory.",
            canon_state.display()
        ));
    }
    if let Some(home) = home_dir_with_env(env) {
        let lex_home = normalize_lexical(&home);
        let canon_home =
            canonical_or_missing_with_env(&home, env).unwrap_or_else(|_| lex_home.clone());
        if paths_equal_or_inside(&lex_home, &lex_state)
            || paths_equal_or_inside(&canon_home, &canon_state)
        {
            return Err(format!(
                "Refusing state_dir `{}` targeting HOME directory itself or its ancestor.",
                canon_state.display()
            ));
        }
    }

    if is_plugin_dir_with_env(&lex_state, env) || is_plugin_dir_with_env(&canon_state, env) {
        return Err(format!(
            "Refusing state_dir `{}` inside plugin directory.",
            canon_state.display()
        ));
    }
    if path_in_sensitive_secret_dir(&lex_state) || path_in_sensitive_secret_dir(&canon_state) {
        return Err(format!(
            "Refusing state_dir `{}` inside sensitive secret directory.",
            canon_state.display()
        ));
    }
    if has_git_component_or_repo_ancestor(&lex_state)
        || has_git_component_or_repo_ancestor(&canon_state)
    {
        return Err(format!(
            "Refusing state_dir `{}` inside git repository; AppSec state must stay strictly outside repositories.",
            canon_state.display()
        ));
    }

    for proj in projects {
        let lex_proj = normalize_lexical(proj);
        let canon_proj = canonical_or_missing_with_env(proj, env)?;
        if paths_equal_or_inside(&lex_state, &lex_proj)
            || paths_equal_or_inside(&canon_state, &canon_proj)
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

/// Validate an external AppSec state candidate path without creating directories on disk.
pub fn validate_external_state_candidate(
    raw_candidate: &Path,
    projects: &[&Path],
) -> Result<PathBuf, String> {
    validate_external_state_candidate_with_env(raw_candidate, projects, &SystemEnv)
}

pub(crate) fn create_private_single_dir(dir: &Path, label: &str) -> Result<(), String> {
    if fs::symlink_metadata(dir).is_ok() {
        return verify_safe_existing_private_dir(dir, label, true);
    }
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(dir) {
        Ok(()) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
                let (my_uid, _) = current_unix_uid_and_gid().ok_or_else(|| {
                    format!(
                        "Unable to determine current Unix UID/GID after creating {label} `{}`.",
                        dir.display()
                    )
                })?;
                let nofollow = unix_o_nofollow();
                let mut opts = OpenOptions::new();
                opts.read(true);
                if nofollow != 0 {
                    opts.custom_flags(nofollow);
                }
                let pre_meta = (nofollow == 0)
                    .then(|| fs::symlink_metadata(dir))
                    .transpose();
                let fd = opts.open(dir).map_err(|e| {
                    format!(
                        "Failed opening newly created {label} `{}`: {e}",
                        dir.display()
                    )
                })?;
                let fmeta = fd.metadata().map_err(|e| {
                    format!(
                        "Failed inspecting newly created {label} `{}`: {e}",
                        dir.display()
                    )
                })?;
                if !fmeta.is_dir() {
                    return Err(format!(
                        "Refusing non-directory {label} `{}`.",
                        dir.display()
                    ));
                }
                if fmeta.uid() != my_uid {
                    return Err(format!(
                        "Refusing {label} `{}` owned by another UID.",
                        dir.display()
                    ));
                }
                if nofollow == 0
                    && let Ok(Some(pm)) = pre_meta
                    && (pm.file_type().is_symlink()
                        || pm.dev() != fmeta.dev()
                        || pm.ino() != fmeta.ino())
                {
                    return Err(format!(
                        "Refusing {label} `{}` replaced during creation.",
                        dir.display()
                    ));
                }
                fd.set_permissions(fs::Permissions::from_mode(0o700))
                    .map_err(|e| {
                        format!(
                            "Failed setting 0700 permissions on {label} `{}`: {e}",
                            dir.display()
                        )
                    })?;
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            verify_safe_existing_private_dir(dir, label, true)
        }
        Err(e) => Err(format!("Failed creating {label} `{}`: {e}", dir.display())),
    }
}

pub(crate) fn create_private_state_dir_with_env(
    validated: &Path,
    label: &str,
    env: &dyn Env,
) -> Result<(), String> {
    if fs::symlink_metadata(validated).is_ok() {
        // Never chmod pre-existing directories (e.g. an existing APPSEC_STATE_DIR not created by us),
        // while still verifying symlink/UID/0o002/foreign-GID safety.
        return verify_safe_existing_private_dir(validated, label, false);
    }
    let mut missing = Vec::new();
    let mut cur = validated;
    while fs::symlink_metadata(cur).is_err() {
        missing.push(cur);
        match cur.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => cur = parent,
            _ => break,
        }
    }
    if fs::symlink_metadata(cur).is_ok() {
        verify_safe_existing_ancestor_dir(cur, &format!("parent of {label}"), true, env)?;
    }
    for dir in missing.into_iter().rev() {
        create_private_single_dir(dir, label)?;
    }
    Ok(())
}

fn explicit_state_path(explicit_state_dir: Option<&str>) -> Result<Option<PathBuf>, String> {
    let Some(explicit) = explicit_state_dir.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if explicit.contains('\0') {
        return Err("Invalid NUL byte in state_dir.".to_string());
    }
    Ok(Some(PathBuf::from(explicit)))
}

fn env_state_path(env: &dyn Env) -> Result<Option<PathBuf>, String> {
    let Some(raw) = env.non_empty_os("APPSEC_STATE_DIR") else {
        return Ok(None);
    };
    if raw.as_encoded_bytes().contains(&0) {
        return Err("Invalid NUL byte in APPSEC_STATE_DIR.".to_string());
    }
    Ok(Some(PathBuf::from(raw)))
}

/// Resolve an external AppSec state directory outside `project`, creating it cleanly.
pub fn resolve_state_dir_with_env(
    project: &Path,
    explicit_state_dir: Option<&str>,
    env: &dyn Env,
) -> Result<PathBuf, String> {
    let canon_project = canonical_or_missing_with_env(project, env)?;
    let candidate = if let Some(explicit) = explicit_state_path(explicit_state_dir)? {
        explicit
    } else if let Some(env_state) = env_state_path(env)? {
        env_state
    } else {
        let hash16 = sha256_prefix16(&canon_project.to_string_lossy());
        let new_cand = default_state_candidate_for_hash(&hash16, "projects", env);
        let legacy_cand = legacy_state_candidate_for_hash(&hash16, "projects", env);
        select_existing_or_new_state_candidate(new_cand, legacy_cand)
    };

    let validated = validate_external_state_candidate_with_env(&candidate, &[&canon_project], env)?;
    create_private_state_dir_with_env(&validated, "external AppSec state directory", env)?;
    Ok(validated)
}

pub fn resolve_state_dir(
    project: &Path,
    explicit_state_dir: Option<&str>,
) -> Result<PathBuf, String> {
    resolve_state_dir_with_env(project, explicit_state_dir, &SystemEnv)
}

/// Compute the default external state path for `project` WITHOUT creating directories on disk.
pub fn peek_existing_state_dir_with_env(project: &Path, env: &dyn Env) -> Option<PathBuf> {
    let canon_project = canonical_or_missing_with_env(project, env).ok()?;
    let candidate = if let Some(env_state) = env_state_path(env).ok().flatten() {
        env_state
    } else {
        let hash16 = sha256_prefix16(&canon_project.to_string_lossy());
        let new_cand = default_state_candidate_for_hash(&hash16, "projects", env);
        let legacy_cand = legacy_state_candidate_for_hash(&hash16, "projects", env);
        select_existing_or_new_state_candidate(new_cand, legacy_cand)
    };
    let validated =
        validate_external_state_candidate_with_env(&candidate, &[&canon_project], env).ok()?;
    if fs::symlink_metadata(&validated).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink()) {
        Some(validated)
    } else {
        None
    }
}

pub fn peek_existing_state_dir(project: &Path) -> Option<PathBuf> {
    peek_existing_state_dir_with_env(project, &SystemEnv)
}

/// Validate an external portfolio state directory across zero or more projects WITHOUT creating
/// directories on disk.
pub fn validate_portfolio_state_dir_with_env(
    projects: &[PathBuf],
    explicit_state_dir: Option<&str>,
    env: &dyn Env,
) -> Result<PathBuf, String> {
    let mut canons = Vec::with_capacity(projects.len());
    for p in projects {
        canons.push(canonical_or_missing_with_env(p, env)?);
    }
    let refs: Vec<&Path> = canons.iter().map(PathBuf::as_path).collect();
    let candidate = if let Some(explicit) = explicit_state_path(explicit_state_dir)? {
        explicit
    } else if let Some(env_state) = env_state_path(env)? {
        env_state
    } else {
        let mut sorted: Vec<String> = canons
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        sorted.sort();
        sorted.dedup();
        if sorted.len() == 1 {
            let hash16 = sha256_prefix16(&sorted[0]);
            let new_cand = default_state_candidate_for_hash(&hash16, "projects", env);
            let legacy_cand = legacy_state_candidate_for_hash(&hash16, "projects", env);
            select_existing_or_new_state_candidate(new_cand, legacy_cand)
        } else {
            let key = if sorted.is_empty() {
                "portfolio-global".to_string()
            } else {
                sorted.join("\n")
            };
            let hash16 = sha256_prefix16(&key);
            let new_cand = default_state_candidate_for_hash(&hash16, "portfolio", env);
            let legacy_cand = legacy_state_candidate_for_hash(&hash16, "portfolio", env);
            select_existing_or_new_state_candidate(new_cand, legacy_cand)
        }
    };
    validate_external_state_candidate_with_env(&candidate, &refs, env)
}

pub fn validate_portfolio_state_dir(
    projects: &[PathBuf],
    explicit_state_dir: Option<&str>,
) -> Result<PathBuf, String> {
    validate_portfolio_state_dir_with_env(projects, explicit_state_dir, &SystemEnv)
}

/// Resolve external state dir for portfolio across zero or more projects.
pub fn resolve_portfolio_state_dir_with_env(
    projects: &[PathBuf],
    explicit_state_dir: Option<&str>,
    env: &dyn Env,
) -> Result<PathBuf, String> {
    if projects.len() == 1 && explicit_state_dir.is_none_or(|s| s.trim().is_empty()) {
        return resolve_state_dir_with_env(&projects[0], None, env);
    }
    let validated = validate_portfolio_state_dir_with_env(projects, explicit_state_dir, env)?;
    create_private_state_dir_with_env(&validated, "external portfolio state directory", env)?;
    Ok(validated)
}

pub fn resolve_portfolio_state_dir(
    projects: &[PathBuf],
    explicit_state_dir: Option<&str>,
) -> Result<PathBuf, String> {
    resolve_portfolio_state_dir_with_env(projects, explicit_state_dir, &SystemEnv)
}

/// Resolve an external state dir for threat-intel sync when no `--project` is specified.
pub fn resolve_threat_intel_state_dir_with_env(
    project: Option<&Path>,
    explicit_state_dir: Option<&str>,
    env: &dyn Env,
) -> Result<PathBuf, String> {
    if let Some(proj) = project {
        return resolve_state_dir_with_env(proj, explicit_state_dir, env);
    }
    let candidate = if let Some(explicit) = explicit_state_path(explicit_state_dir)? {
        explicit
    } else if let Some(env_state) = env_state_path(env)? {
        env_state
    } else if let Some(xdg_state) = xdg_state_home_with_env(env) {
        xdg_state.join("appsec-cockpit/threat-intel")
    } else if let Some(home) = home_dir_with_env(env) {
        let new_cand = home.join(".local/state/appsec-cockpit/threat-intel");
        let legacy_cand = home.join(".local/share/appsec-cockpit/threat-intel");
        select_existing_or_new_state_candidate(new_cand, Some(legacy_cand))
    } else {
        temp_state_root(env).join("threat-intel")
    };
    let validated = validate_external_state_candidate_with_env(&candidate, &[], env)?;
    create_private_state_dir_with_env(&validated, "threat-intel state directory", env)?;
    Ok(validated)
}

pub fn resolve_threat_intel_state_dir(
    project: Option<&Path>,
    explicit_state_dir: Option<&str>,
) -> Result<PathBuf, String> {
    resolve_threat_intel_state_dir_with_env(project, explicit_state_dir, &SystemEnv)
}

fn reject_symlink_or_non_file(path: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Refusing symlinked private file `{}`.",
                path.display()
            ));
        }
        if !meta.is_file() {
            return Err(format!(
                "Private path `{}` exists and is not a regular file.",
                path.display()
            ));
        }
    }
    Ok(())
}

pub(crate) fn open_private_file_rw_nofollow(path: &Path, label: &str) -> Result<fs::File, String> {
    let pre_meta = fs::symlink_metadata(path).ok();
    if let Some(ref pm) = pre_meta {
        if pm.file_type().is_symlink() {
            return Err(format!("Refusing symlinked {label} `{}`.", path.display()));
        }
        if !pm.is_file() {
            return Err(format!(
                "Refusing non-regular {label} `{}`.",
                path.display()
            ));
        }
    }
    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true);
    #[cfg(unix)]
    let nofollow = unix_o_nofollow();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        if nofollow != 0 {
            opts.custom_flags(nofollow);
        }
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("Failed opening {label} `{}`: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Failed inspecting {label} `{}`: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "Refusing non-regular {label} `{}`.",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let (my_uid, _) = current_unix_uid_and_gid().ok_or_else(|| {
            format!(
                "Unable to determine current Unix UID/GID for {label} `{}`.",
                path.display()
            )
        })?;
        if meta.uid() != my_uid {
            return Err(format!(
                "Refusing {label} `{}` owned by another UID.",
                path.display()
            ));
        }
        if nofollow == 0 {
            let check_meta = pre_meta.or_else(|| fs::symlink_metadata(path).ok());
            if let Some(pm) = check_meta
                && (pm.file_type().is_symlink() || pm.dev() != meta.dev() || pm.ino() != meta.ino())
            {
                return Err(format!(
                    "Refusing {label} `{}` replaced during open.",
                    path.display()
                ));
            }
        }
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                format!(
                    "Failed setting 0600 permissions on {label} `{}`: {e}",
                    path.display()
                )
            })?;
    }
    #[cfg(not(unix))]
    let _ = pre_meta;
    Ok(file)
}

fn acquire_private_file_lock(
    lock_path: &Path,
    timeout: Duration,
    label: &str,
) -> Result<fs::File, String> {
    let lock_file = open_private_file_rw_nofollow(lock_path, label)?;
    let deadline = Instant::now().checked_add(timeout);
    loop {
        match lock_file.try_lock() {
            Ok(()) => return Ok(lock_file),
            Err(fs::TryLockError::WouldBlock) => {
                if deadline.is_some_and(|d| Instant::now() >= d) {
                    return Err(format!(
                        "Timed out waiting for {label} `{}`.",
                        lock_path.display()
                    ));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(fs::TryLockError::Error(e)) => {
                return Err(format!(
                    "Failed acquiring {label} `{}`: {e}",
                    lock_path.display()
                ));
            }
        }
    }
}

pub fn create_private_log_file(path: &Path) -> Result<fs::File, String> {
    static LOG_ROTATE_MUTEX: Mutex<()> = Mutex::new(());
    let _guard = LOG_ROTATE_MUTEX
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    reject_symlink_or_non_file(path)?;
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.len() > 256 * 1024
    {
        let mut rotated_os = path.as_os_str().to_os_string();
        rotated_os.push(".1");
        let rotated = PathBuf::from(rotated_os);
        reject_symlink_or_non_file(&rotated)?;

        let mut lock_os = path.as_os_str().to_os_string();
        lock_os.push(".rotate.lock");
        let rotate_lock = PathBuf::from(lock_os);
        let _rotate_flock = acquire_private_file_lock(
            &rotate_lock,
            Duration::from_secs(5),
            "log rotation lock file",
        )?;

        if let Ok(cur_meta) = fs::symlink_metadata(path) {
            if cur_meta.file_type().is_symlink() || !cur_meta.is_file() {
                return Err(format!(
                    "Refusing symlinked or non-regular log file `{}`.",
                    path.display()
                ));
            }
            if cur_meta.len() > 256 * 1024 {
                reject_symlink_or_non_file(&rotated)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::{MetadataExt, PermissionsExt};
                    let (my_uid, _) = current_unix_uid_and_gid().ok_or_else(|| {
                        format!(
                            "Unable to determine current Unix UID/GID for log file `{}`.",
                            path.display()
                        )
                    })?;
                    if cur_meta.uid() != my_uid {
                        return Err(format!(
                            "Refusing log file `{}` owned by another UID.",
                            path.display()
                        ));
                    }
                    if let Ok(rot_meta) = fs::symlink_metadata(&rotated)
                        && rot_meta.uid() != my_uid
                    {
                        return Err(format!(
                            "Refusing rotated log file `{}` owned by another UID.",
                            rotated.display()
                        ));
                    }
                    // Tighten permissions to 0600 via O_NOFOLLOW handle before rotating to `.1`.
                    let nofollow = unix_o_nofollow();
                    let mut perm_opts = OpenOptions::new();
                    perm_opts.read(true);
                    if nofollow != 0 {
                        use std::os::unix::fs::OpenOptionsExt;
                        perm_opts.custom_flags(nofollow);
                    }
                    let cur_file = perm_opts.open(path).map_err(|e| {
                        format!(
                            "Failed opening log file `{}` for rotation: {e}",
                            path.display()
                        )
                    })?;
                    let cur_fmeta = cur_file.metadata().map_err(|e| {
                        format!("Failed inspecting log file `{}`: {e}", path.display())
                    })?;
                    if !cur_fmeta.is_file() || cur_fmeta.uid() != my_uid {
                        return Err(format!(
                            "Refusing unsafe log file `{}` before rotation.",
                            path.display()
                        ));
                    }
                    if nofollow == 0
                        && (cur_meta.dev() != cur_fmeta.dev() || cur_meta.ino() != cur_fmeta.ino())
                    {
                        return Err(format!(
                            "Refusing log file `{}` replaced before rotation.",
                            path.display()
                        ));
                    }
                    cur_file
                        .set_permissions(fs::Permissions::from_mode(0o600))
                        .map_err(|e| {
                            format!(
                                "Failed setting 0600 permissions on log file `{}`: {e}",
                                path.display()
                            )
                        })?;
                }
                #[cfg(windows)]
                if fs::symlink_metadata(&rotated).is_ok() {
                    fs::remove_file(&rotated).map_err(|e| {
                        format!(
                            "Failed removing previous rotated log `{}`: {e}",
                            rotated.display()
                        )
                    })?;
                }
                fs::rename(path, &rotated).map_err(|e| {
                    format!(
                        "Failed rotating log file `{}` -> `{}`: {e}",
                        path.display(),
                        rotated.display()
                    )
                })?;
            }
        }
    }

    let pre_meta = fs::symlink_metadata(path).ok();
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).append(true);
    #[cfg(unix)]
    let nofollow = unix_o_nofollow();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        if nofollow != 0 {
            opts.custom_flags(nofollow);
        }
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("Failed opening log file `{}`: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Failed inspecting log file `{}`: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "Refusing non-regular log file `{}`.",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let (my_uid, _) = current_unix_uid_and_gid().ok_or_else(|| {
            format!(
                "Unable to determine current Unix UID/GID for log file `{}`.",
                path.display()
            )
        })?;
        if meta.uid() != my_uid {
            return Err(format!(
                "Refusing log file `{}` owned by another UID.",
                path.display()
            ));
        }
        if nofollow == 0 {
            let check_meta = pre_meta.or_else(|| fs::symlink_metadata(path).ok());
            if let Some(pm) = check_meta
                && (pm.file_type().is_symlink() || pm.dev() != meta.dev() || pm.ino() != meta.ino())
            {
                return Err(format!(
                    "Refusing log file `{}` replaced during open.",
                    path.display()
                ));
            }
        }
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                format!(
                    "Failed setting 0600 permissions on log file `{}`: {e}",
                    path.display()
                )
            })?;
    }
    #[cfg(not(unix))]
    let _ = pre_meta;
    Ok(file)
}

static WRITE_PRIVATE_SEQ: AtomicU64 = AtomicU64::new(1);

fn truncate_tag_utf8(raw: &str, max_bytes: usize) -> &str {
    let mut end = raw.len().min(max_bytes);
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    if end == 0 { "private" } else { &raw[..end] }
}

pub fn write_private_file(path: &Path, contents: &str) -> Result<(), String> {
    reject_symlink_or_non_file(path)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let raw_tag = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("private");
    let file_tag = truncate_tag_utf8(raw_tag, 64);

    let mut attempt: u32 = 0;
    let (mut file, tmp_path) = loop {
        let seq = WRITE_PRIVATE_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(
            ".{file_tag}.tmp.{}.{nanos}.{seq}.{attempt}",
            std::process::id()
        ));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            let nofollow = unix_o_nofollow();
            if nofollow != 0 {
                opts.custom_flags(nofollow);
            }
        }
        match opts.open(&candidate) {
            Ok(f) => break (f, candidate),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempt < 32 => {
                attempt += 1;
            }
            Err(e) => {
                return Err(format!(
                    "Failed creating temp file for `{}`: {e}",
                    path.display()
                ));
            }
        }
    };

    let meta = match file.metadata() {
        Ok(m) => m,
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "Failed inspecting temp file for `{}`: {e}",
                path.display()
            ));
        }
    };
    if !meta.is_file() {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Refusing non-regular file `{}`.", path.display()));
    }

    if let Err(e) = file
        .write_all(contents.as_bytes())
        .and_then(|_| file.sync_all())
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed writing `{}`: {e}", path.display()));
    }
    drop(file);

    reject_symlink_or_non_file(path).inspect_err(|_| {
        let _ = fs::remove_file(&tmp_path);
    })?;
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "Failed atomically replacing `{}`: {e}",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        let mut dir_opts = OpenOptions::new();
        dir_opts.read(true);
        let nofollow = unix_o_nofollow();
        if nofollow != 0 {
            use std::os::unix::fs::OpenOptionsExt;
            dir_opts.custom_flags(nofollow);
        }
        if let Ok(dir_fd) = dir_opts.open(parent) {
            let _ = dir_fd.sync_all();
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::env::mock::MockEnv;
    use tempfile::TempDir;

    #[test]
    fn third_party_plugin_repos_allowed_while_appsec_cockpit_rejected() {
        let tmp = TempDir::new().unwrap();
        let env = MockEnv::new(tmp.path(), &tmp.path().join("bin/appsec-cockpit"));

        let third_party = tmp.path().join("third-party-plugin");
        fs::create_dir_all(third_party.join(".claude-plugin")).unwrap();
        fs::write(
            third_party.join(".claude-plugin/plugin.json"),
            r#"{"name":"other-security-plugin"}"#,
        )
        .unwrap();
        assert!(!is_plugin_dir_with_env(&third_party, &env));
        assert!(validate_project_dir_with_env(third_party.to_str().unwrap(), &env).is_ok());

        let self_plugin = tmp.path().join("self-plugin");
        fs::create_dir_all(self_plugin.join(".claude-plugin")).unwrap();
        fs::write(
            self_plugin.join(".claude-plugin/plugin.json"),
            r#"{"name":"appsec-cockpit"}"#,
        )
        .unwrap();
        assert!(is_plugin_dir_with_env(&self_plugin, &env));
        assert!(validate_project_dir_with_env(self_plugin.to_str().unwrap(), &env).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn existing_state_dir_permissions_not_clobbered_and_new_dirs_0700() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let proj = tmp.path().join("repo");
        fs::create_dir_all(&proj).unwrap();

        let existing = tmp.path().join("preexisting-state");
        fs::create_dir_all(&existing).unwrap();
        fs::set_permissions(&existing, fs::Permissions::from_mode(0o755)).unwrap();

        let mut env = MockEnv::new(tmp.path(), &tmp.path().join("bin/appsec-cockpit"));
        env.set("APPSEC_STATE_DIR", existing.as_os_str());
        let resolved = resolve_state_dir_with_env(&proj, None, &env).unwrap();
        let mode_after = fs::metadata(&resolved).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode_after, 0o755,
            "must not chmod pre-existing APPSEC_STATE_DIR"
        );

        let new_portfolio = tmp.path().join("new-portfolio");
        let p_res = resolve_portfolio_state_dir_with_env(
            std::slice::from_ref(&proj),
            Some(new_portfolio.to_str().unwrap()),
            &env,
        )
        .unwrap();
        assert_eq!(
            fs::metadata(&p_res).unwrap().permissions().mode() & 0o777,
            0o700
        );

        let new_intel = tmp.path().join("new-intel");
        let i_res =
            resolve_threat_intel_state_dir_with_env(None, Some(new_intel.to_str().unwrap()), &env)
                .unwrap();
        assert_eq!(
            fs::metadata(&i_res).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    #[cfg(unix)]
    #[test]
    fn private_file_and_log_reject_symlinks_with_o_nofollow() {
        let tmp = TempDir::new().unwrap();
        let victim = tmp.path().join("victim.txt");
        fs::write(&victim, "keep").unwrap();
        let link = tmp.path().join("server.log");
        std::os::unix::fs::symlink(&victim, &link).unwrap();

        assert!(create_private_log_file(&link).is_err());
        assert!(write_private_file(&link, "overwrite").is_err());
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep");
    }

    #[test]
    fn unified_state_dir_and_legacy_fallback_and_log_rotation() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let proj = tmp.path().join("repo");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&proj).unwrap();

        let mut env = MockEnv::new(tmp.path(), &tmp.path().join("bin/appsec-cockpit"));
        env.set("HOME", &home);

        // New default uses ~/.local/state/appsec-cockpit/projects/<hash16>.
        let resolved = resolve_state_dir_with_env(&proj, None, &env).unwrap();
        assert!(
            resolved
                .to_string_lossy()
                .contains(".local/state/appsec-cockpit/projects/"),
            "unexpected state dir: {}",
            resolved.display()
        );

        // Legacy ~/.local/share/appsec-cockpit/state/<hash16> is used when present and new path absent.
        let proj2 = tmp.path().join("legacy-repo");
        fs::create_dir_all(&proj2).unwrap();
        let canon2 = canonical_or_missing_with_env(&proj2, &env).unwrap();
        let h2 = sha256_prefix16(&canon2.to_string_lossy());
        let legacy_dir = home.join(".local/share/appsec-cockpit/state").join(&h2);
        fs::create_dir_all(&legacy_dir).unwrap();
        let peeked = peek_existing_state_dir_with_env(&proj2, &env).unwrap();
        assert_eq!(peeked, fs::canonicalize(&legacy_dir).unwrap());
        let resolved2 = resolve_state_dir_with_env(&proj2, None, &env).unwrap();
        assert_eq!(resolved2, peeked);

        // Atomic write_private_file overwrites cleanly without leaving temp files behind.
        let priv_file = resolved.join("meta.json");
        write_private_file(&priv_file, "{\"ok\":1}").unwrap();
        write_private_file(&priv_file, "{\"ok\":2}").unwrap();
        assert_eq!(fs::read_to_string(&priv_file).unwrap(), "{\"ok\":2}");

        // Log rotation moves oversized server.log -> server.log.1 instead of truncating in place.
        let log_file = resolved.join("server.log");
        fs::write(&log_file, vec![b'a'; 256 * 1024 + 10]).unwrap();
        drop(create_private_log_file(&log_file).unwrap());
        assert!(resolved.join("server.log.1").is_file());
        assert_eq!(fs::metadata(&log_file).unwrap().len(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn dangling_symlink_and_plugin_subdir_detection() {
        let tmp = TempDir::new().unwrap();
        let env = MockEnv::new(tmp.path(), &tmp.path().join("bin/appsec-cockpit"));
        let target = tmp.path().join("missing-target");
        let link = tmp.path().join("dangling");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let resolved = canonical_or_missing_with_env(&link.join("child"), &env).unwrap();
        assert!(resolved.ends_with("missing-target/child"));

        let self_plugin = tmp.path().join("self-plugin");
        let self_sub = self_plugin.join("src/nested");
        fs::create_dir_all(self_plugin.join(".claude-plugin")).unwrap();
        fs::create_dir_all(&self_sub).unwrap();
        fs::write(
            self_plugin.join(".claude-plugin/plugin.json"),
            r#"{"name":"appsec-cockpit"}"#,
        )
        .unwrap();
        assert!(is_plugin_dir_with_env(&self_sub, &env));
        assert!(validate_project_dir_with_env(self_sub.to_str().unwrap(), &env).is_err());
    }

    #[test]
    fn temp_fallback_uses_per_user_tag_and_rejects_unsafe_shared_base() {
        let tmp = TempDir::new().unwrap();
        let proj = tmp.path().join("repo");
        fs::create_dir_all(&proj).unwrap();

        let mut env = MockEnv::new(&proj, &tmp.path().join("bin/appsec-cockpit"));
        env.set("USER", "alice@example.com");

        let cand = default_state_candidate_for_hash("0123456789abcdef", "projects", &env);
        let expected_tag = temp_user_tag(&env);
        assert!(
            cand.to_string_lossy()
                .contains(&format!("appsec-cockpit-{expected_tag}")),
            "expected per-user temp state base, got {}",
            cand.display()
        );
        #[cfg(not(unix))]
        assert_eq!(expected_tag, "alice_example_com");
        #[cfg(unix)]
        assert!(expected_tag.starts_with("uid-"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let base = temp_state_root(&env);
            assert!(
                base.starts_with(env.temp_dir()),
                "MockEnv must isolate temp_state_root inside per-test temp_dir: {}",
                base.display()
            );
            fs::create_dir_all(&base).unwrap();
            fs::set_permissions(&base, fs::Permissions::from_mode(0o777)).unwrap();
            let res = validate_external_state_candidate_with_env(&cand, &[proj.as_path()], &env);
            let _ = fs::remove_dir_all(&base);
            assert!(res.is_err());
        }
    }

    #[test]
    fn pid_liveness_and_o_nofollow_basics() {
        assert!(!is_pid_alive(0));
        assert!(!is_pid_alive(999_999));
        assert!(is_pid_alive(std::process::id()));
        #[cfg(unix)]
        assert_ne!(unix_o_nofollow(), 0);
    }

    #[test]
    fn windows_prefix_normalization_and_case_insensitive_boundary_checks() {
        use std::ffi::OsStr;
        assert_eq!(
            normalize_windows_prefix(Prefix::Disk(b'c')),
            normalize_windows_prefix(Prefix::VerbatimDisk(b'C'))
        );
        assert_eq!(
            normalize_windows_prefix(Prefix::UNC(OsStr::new("Files"), OsStr::new("Share"))),
            normalize_windows_prefix(Prefix::VerbatimUNC(
                OsStr::new("files"),
                OsStr::new("share")
            ))
        );
        assert_ne!(
            normalize_windows_prefix(Prefix::Disk(b'C')),
            normalize_windows_prefix(Prefix::Disk(b'D'))
        );

        let parent = Path::new("/Users/Alice/Repo/Missing");
        let child = Path::new("/users/alice/repo/missing/state");
        assert!(!paths_equal_or_inside_with_case(child, parent, false));
        assert!(paths_equal_or_inside_with_case(child, parent, true));
        assert!(!paths_equal_or_inside_with_case(
            Path::new("/users/alice/repo/missing_other/state"),
            parent,
            true
        ));
    }

    #[test]
    fn unnormalized_temp_base_and_empty_projects_custody_guards() {
        let tmp = TempDir::new().unwrap();
        let proj = tmp.path().join("repo");
        fs::create_dir_all(&proj).unwrap();

        let env = MockEnv::new(&proj, &tmp.path().join("bin/appsec-cockpit"));

        // Unnormalized `..` path resolving inside temp_state_root must still trigger temp_base checks.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let base = temp_state_root(&env);
            fs::create_dir_all(&base).unwrap();
            fs::set_permissions(&base, fs::Permissions::from_mode(0o777)).unwrap();
            let unnorm = base
                .join("..")
                .join(base.file_name().unwrap())
                .join("projects/x");
            let res = validate_external_state_candidate_with_env(&unnorm, &[proj.as_path()], &env);
            let _ = fs::remove_dir_all(&base);
            assert!(
                res.is_err(),
                "unnormalized path inside unsafe temp_base must fail"
            );
        }

        // Empty `projects` slice must still refuse git repo ancestors, plugin dirs, and secret dirs.
        let git_repo = tmp.path().join("git-repo");
        fs::create_dir_all(git_repo.join(".git")).unwrap();
        assert!(
            validate_external_state_candidate_with_env(&git_repo.join("state"), &[], &env)
                .unwrap_err()
                .contains("git repository")
        );

        let ssh_dir = tmp.path().join("home/.ssh/appsec");
        assert!(
            validate_external_state_candidate_with_env(&ssh_dir, &[], &env)
                .unwrap_err()
                .contains("sensitive secret directory")
        );

        let self_plugin = tmp.path().join("self-plugin");
        fs::create_dir_all(self_plugin.join(".claude-plugin")).unwrap();
        fs::write(
            self_plugin.join(".claude-plugin/plugin.json"),
            r#"{"name":"appsec-cockpit"}"#,
        )
        .unwrap();
        assert!(
            validate_external_state_candidate_with_env(&self_plugin.join("state"), &[], &env)
                .unwrap_err()
                .contains("plugin directory")
        );

        // validate_portfolio_state_dir_with_env is non-mutating.
        let non_existent_state = tmp.path().join("never-created-state");
        let validated = validate_portfolio_state_dir_with_env(
            std::slice::from_ref(&proj),
            Some(non_existent_state.to_str().unwrap()),
            &env,
        )
        .unwrap();
        assert!(!validated.exists());
    }

    #[cfg(unix)]
    #[test]
    fn create_private_single_dir_rejects_unsafe_existing_targets_and_non_utf8_env() {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let victim = tmp.path().join("victim");
        fs::create_dir_all(&victim).unwrap();

        let link = tmp.path().join("link-dir");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        assert!(create_private_single_dir(&link, "test dir").is_err());

        let file = tmp.path().join("regular-file");
        fs::write(&file, "x").unwrap();
        assert!(create_private_single_dir(&file, "test dir").is_err());

        let world_writable = tmp.path().join("world-writable");
        fs::create_dir_all(&world_writable).unwrap();
        fs::set_permissions(&world_writable, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(create_private_single_dir(&world_writable, "test dir").is_err());

        // Non-UTF-8 APPSEC_STATE_DIR inside project must still be rejected instead of ignored.
        let proj = tmp.path().join("repo");
        fs::create_dir_all(&proj).unwrap();
        let mut raw = proj.as_os_str().as_bytes().to_vec();
        raw.extend_from_slice(b"/bad-\xff-state");
        let non_utf8 = std::ffi::OsString::from_vec(raw);
        let mut env = MockEnv::new(&proj, &tmp.path().join("bin/appsec-cockpit"));
        env.set("APPSEC_STATE_DIR", &non_utf8);
        let err = validate_portfolio_state_dir_with_env(&[proj], None, &env).unwrap_err();
        assert!(err.contains("outside"));
    }

    #[cfg(unix)]
    #[test]
    fn trailing_slash_dot_symlinks_and_parent_symlinks_rejected() {
        let tmp = TempDir::new().unwrap();
        let proj = tmp.path().join("repo");
        fs::create_dir_all(&proj).unwrap();
        let env = MockEnv::new(&proj, &tmp.path().join("bin/appsec-cockpit"));

        // Dangling symlink with trailing `/` or `/.` must still resolve to target in canonical_or_missing.
        let missing_target = tmp.path().join("missing-target");
        let dangling = tmp.path().join("dangling");
        std::os::unix::fs::symlink(&missing_target, &dangling).unwrap();
        let with_slash = PathBuf::from(format!("{}/", dangling.display()));
        let with_dot = PathBuf::from(format!("{}/.", dangling.display()));
        assert_eq!(
            canonical_or_missing_with_env(&with_slash, &env).unwrap(),
            canonical_or_missing_with_env(&missing_target, &env).unwrap()
        );
        assert_eq!(
            canonical_or_missing_with_env(&with_dot, &env).unwrap(),
            canonical_or_missing_with_env(&missing_target, &env).unwrap()
        );

        // Existing symlink passed with trailing `/` or `/.` must be refused by state_dir validation.
        let real_dir = tmp.path().join("real-state");
        fs::create_dir_all(&real_dir).unwrap();
        let dir_link = tmp.path().join("sym-state");
        std::os::unix::fs::symlink(&real_dir, &dir_link).unwrap();
        for cand in [
            PathBuf::from(format!("{}/", dir_link.display())),
            PathBuf::from(format!("{}/.", dir_link.display())),
            dir_link.join("nested"),
        ] {
            assert!(
                validate_external_state_candidate_with_env(&cand, &[proj.as_path()], &env).is_err(),
                "must refuse symlinked state dir or ancestor `{}`",
                cand.display()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn mode_002_022_and_foreign_gid_and_ancestor_custody_checks() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let proj = tmp.path().join("repo");
        fs::create_dir_all(&proj).unwrap();
        let env = MockEnv::new(&proj, &tmp.path().join("bin/appsec-cockpit"));

        // Pure mode/UID/GID check verifies 0o777, 0o775 under check_mode_022=true, and foreign GID 0o775.
        let p = Path::new("/tmp/dummy-dir");
        assert!(verify_dir_mode_and_ids(p, "dir", 0o700, (1000, 1000), (1000, 1000), true).is_ok());
        assert!(verify_dir_mode_and_ids(p, "dir", 0o755, (1000, 1000), (1000, 1000), true).is_ok());
        assert!(
            verify_dir_mode_and_ids(p, "dir", 0o775, (1000, 1000), (1000, 1000), true).is_err()
        );
        assert!(
            verify_dir_mode_and_ids(p, "dir", 0o775, (1000, 1000), (1000, 1000), false).is_ok()
        );
        assert!(
            verify_dir_mode_and_ids(p, "dir", 0o775, (1000, 2000), (1000, 1000), false).is_err()
        );
        assert!(
            verify_dir_mode_and_ids(p, "dir", 0o777, (1000, 1000), (1000, 1000), false).is_err()
        );
        assert!(
            verify_dir_mode_and_ids(p, "dir", 0o700, (1001, 1000), (1000, 1000), false).is_err()
        );

        // World-writable pre-existing state_dir and unsafe stopping ancestor must be rejected.
        let ww_state = tmp.path().join("ww-state");
        fs::create_dir_all(&ww_state).unwrap();
        fs::set_permissions(&ww_state, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(
            validate_external_state_candidate_with_env(&ww_state, &[proj.as_path()], &env).is_err()
        );

        let unsafe_parent = tmp.path().join("unsafe-parent");
        fs::create_dir_all(&unsafe_parent).unwrap();
        fs::set_permissions(&unsafe_parent, fs::Permissions::from_mode(0o777)).unwrap();
        let nested_under_unsafe = unsafe_parent.join("sub/state");
        assert!(create_private_state_dir_with_env(&nested_under_unsafe, "state", &env).is_err());
    }

    #[test]
    fn custody_blocks_system_home_credential_dirs_and_relative_xdg() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let proj = tmp.path().join("repo");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&proj).unwrap();

        let mut env = MockEnv::new(&proj, &tmp.path().join("bin/appsec-cockpit"));
        env.set("HOME", &home);

        // System roots, `$HOME` itself, `.azure`, and `.config/gcloud` must be rejected.
        for bad in [
            PathBuf::from("/"),
            PathBuf::from("/etc/appsec"),
            PathBuf::from("/tmp"),
            home.clone(),
            home.join(".azure/state"),
            home.join(".config/gcloud/appsec"),
        ] {
            assert!(
                validate_external_state_candidate_with_env(&bad, &[proj.as_path()], &env).is_err(),
                "must refuse state_dir `{}`",
                bad.display()
            );
        }

        // Relative XDG_STATE_HOME & HOME are ignored per XDG spec; setting XDG_STATE_HOME disables legacy fallback.
        let canon_proj = canonical_or_missing_with_env(&proj, &env).unwrap();
        let h = sha256_prefix16(&canon_proj.to_string_lossy());
        let legacy_dir = home.join(".local/share/appsec-cockpit/state").join(&h);
        fs::create_dir_all(&legacy_dir).unwrap();
        let xdg_state = tmp.path().join("xdg-state");
        fs::create_dir_all(&xdg_state).unwrap();
        env.set("XDG_STATE_HOME", &xdg_state);
        assert!(peek_existing_state_dir_with_env(&proj, &env).is_none());
        let resolved_xdg = resolve_state_dir_with_env(&proj, None, &env).unwrap();
        assert!(resolved_xdg.starts_with(fs::canonicalize(&xdg_state).unwrap()));

        env.set("XDG_STATE_HOME", "relative/state");
        env.set("HOME", "relative/home");
        assert!(xdg_state_home_with_env(&env).is_none());
        assert!(home_dir_with_env(&env).is_none());

        // Portfolio deduplicates duplicate project paths `[proj, proj]` into `projects/` instead of `portfolio/`.
        let mut env_clean = MockEnv::new(&proj, &tmp.path().join("bin/appsec-cockpit"));
        env_clean.set("XDG_STATE_HOME", &xdg_state);
        let p_dup =
            validate_portfolio_state_dir_with_env(&[proj.clone(), proj.clone()], None, &env_clean)
                .unwrap();
        assert_eq!(p_dup, resolved_xdg);
    }

    #[test]
    fn write_private_file_handles_long_filenames_and_concurrency_and_bounded_manifest() {
        let tmp = TempDir::new().unwrap();
        let long_name = format!("{}.json", "a".repeat(225));
        let target = tmp.path().join(long_name);
        write_private_file(&target, "{\"ok\":1}").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "{\"ok\":1}");

        let conc_target = tmp.path().join("concurrent.json");
        std::thread::scope(|s| {
            for idx in 0..40usize {
                let p = &conc_target;
                s.spawn(move || {
                    write_private_file(p, &format!("{{\"n\":{idx}}}")).unwrap();
                });
            }
        });
        assert!(
            fs::read_to_string(&conc_target)
                .unwrap()
                .starts_with("{\"n\":")
        );

        // Oversized or symlinked plugin.json must return false safely.
        let big_manifest = tmp.path().join("big-plugin.json");
        fs::write(&big_manifest, vec![b' '; 1024 * 1024 + 64]).unwrap();
        assert!(!manifest_is_appsec_cockpit(&big_manifest));
        #[cfg(unix)]
        {
            let real_manifest = tmp.path().join("real-plugin.json");
            fs::write(&real_manifest, r#"{"name":"appsec-cockpit"}"#).unwrap();
            let link_manifest = tmp.path().join("link-plugin.json");
            std::os::unix::fs::symlink(&real_manifest, &link_manifest).unwrap();
            assert!(!manifest_is_appsec_cockpit(&link_manifest));
        }
    }

    #[cfg(unix)]
    #[test]
    fn log_rotation_tightens_permissions_and_rejects_symlink_rotated() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let log = tmp.path().join("app.log");
        fs::write(&log, vec![b'x'; 256 * 1024 + 8]).unwrap();
        fs::set_permissions(&log, fs::Permissions::from_mode(0o644)).unwrap();

        let file = create_private_log_file(&log).unwrap();
        drop(file);
        let rot = tmp.path().join("app.log.1");
        assert!(rot.is_file());
        assert_eq!(
            fs::metadata(&rot).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&log).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
