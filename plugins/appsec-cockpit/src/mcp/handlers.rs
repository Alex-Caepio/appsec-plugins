//! Tool dispatch handlers, path/CLI validation, session pagination cache, CI templates, and Cockpit lifecycle.

#[cfg(test)]
use super::budget::cache_payload;
use super::budget::{
    CacheKind, MAX_STRUCTURED_BYTES, build_compact_gate_summary, cache_tool_payload,
    cache_tool_payload_scoped, cap_sarif_budget, compute_severity_counts,
    current_utc_iso_timestamp, enforce_payload_budget, filter_findings_payload,
    filter_named_array_payload, format_unix_secs_utc, lookup_rule_and_file_from_cache,
    severity_rank, value_contains_icase, with_cached_entry_for_ui_scoped,
};
use super::cockpit::{handle_ci_init, handle_ensure_engine};
use super::schema::{
    UI_HISTORY_TOOL_NAME, UI_PAGE_TOOL_NAME, UI_STATE_GET_TOOL_NAME, UI_STATE_SET_TOOL_NAME,
    canonical_tool_name, reject_flag_injection, tools_list, validate_args,
};
use crate::engine::{self, ChildProgressCallback, ResolvedEngine, VERSION, canonical_or_missing};
use crate::hooks::paths::is_sensitive_secret_path;
use crate::hooks::policy::{is_sensitive_secret_dir, is_sensitive_secret_path_with_roots};
use serde_json::{Map, Value, json};
use std::{
    cmp::Ordering as CmpOrdering,
    collections::HashMap,
    fs::{self, OpenOptions},
    io::Read,
    path::{Component, Path, PathBuf, Prefix},
    process::Command,
    sync::{
        Arc, LazyLock, Mutex, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, UNIX_EPOCH},
};

const MAX_INPUT_FILE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_UI_STATE_BYTES: usize = 64 * 1024;
const MAX_THREAT_MODEL_FILE_BYTES: u64 = 512 * 1024;
const MAX_STDERR_WARNINGS: usize = 16;
const MAX_STDERR_WARNING_BYTES: usize = 512;
const MAX_STDERR_WARNINGS_TOTAL_BYTES: usize = 4096;
const MAX_ENGINE_ERROR_BYTES: usize = 2048;
const UI_STATE_FILENAME: &str = "cockpit-ui-state.json";
const UI_STATE_LOCK_FILENAME: &str = "cockpit-ui-state.json.lock";
const UI_STATE_LOCK_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_UI_STATE_LOCK_ENTRIES: usize = 128;

static UI_STATE_LOCKS: LazyLock<Mutex<HashMap<PathBuf, Weak<Mutex<()>>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn ui_state_mutex_for(state_dir: &Path) -> Arc<Mutex<()>> {
    let key = fs::canonicalize(state_dir).unwrap_or_else(|_| state_dir.to_path_buf());
    let mut map = UI_STATE_LOCKS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(existing) = map.get(&key).and_then(Weak::upgrade) {
        return existing;
    }
    if map.len() >= MAX_UI_STATE_LOCK_ENTRIES {
        map.retain(|_, weak| weak.strong_count() > 0);
    }
    let mtx = Arc::new(Mutex::new(()));
    map.insert(key, Arc::downgrade(&mtx));
    mtx
}

pub struct ToolExecution {
    pub payload: Value,
    pub summary_note: Option<String>,
}

pub fn default_tool_timeout() -> Duration {
    engine::default_tool_timeout()
}

pub fn tool_timeout_for(args: &Value) -> Duration {
    let base = default_tool_timeout();
    if let Some(req_secs) = args.get("timeout").and_then(Value::as_u64) {
        base.max(Duration::from_secs(req_secs.saturating_add(15)))
    } else {
        base
    }
}

pub(super) fn opt_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

pub(super) fn opt_bool(args: &Value, key: &str) -> Option<bool> {
    args.get(key).and_then(Value::as_bool)
}

pub(super) fn opt_string_list(args: &Value, key: &str) -> Result<Vec<String>, String> {
    let Some(val) = args.get(key) else {
        return Ok(Vec::new());
    };
    let arr = val
        .as_array()
        .ok_or_else(|| format!("Argument `{key}` must be an array of strings."))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .ok_or_else(|| format!("Argument `{key}` items must be non-empty strings."))?;
        out.push(reject_flag_injection(key, s)?);
    }
    Ok(out)
}

struct CliArgs(Vec<String>);

impl CliArgs {
    fn new(subcommand: &str) -> Self {
        Self(vec![subcommand.to_string()])
    }

    fn push_raw(&mut self, arg: impl Into<String>) {
        self.0.push(arg.into());
    }

    fn push_path(&mut self, flag: &str, path: &Path) {
        self.0.push(flag.to_string());
        self.0.push(path.display().to_string());
    }

    fn push_safe_str(&mut self, args: &Value, key: &str, flag: &str) -> Result<(), String> {
        if let Some(raw) = opt_str(args, key) {
            let safe = reject_flag_injection(key, raw)?;
            self.0.push(flag.to_string());
            self.0.push(safe);
        }
        Ok(())
    }

    fn push_bool_flag(&mut self, args: &Value, key: &str, flag: &str) {
        if opt_bool(args, key) == Some(true) {
            self.0.push(flag.to_string());
        }
    }

    fn push_repeated_list(&mut self, args: &Value, key: &str, flag: &str) -> Result<(), String> {
        for item in opt_string_list(args, key)? {
            self.0.push(flag.to_string());
            self.0.push(item);
        }
        Ok(())
    }

    fn push_joined_list(&mut self, args: &Value, key: &str, flag: &str) -> Result<(), String> {
        let items = opt_string_list(args, key)?;
        if !items.is_empty() {
            self.0.push(flag.to_string());
            self.0.push(items.join(","));
        }
        Ok(())
    }
}

pub(super) fn path_inside_sensitive_dir(path: &Path) -> bool {
    let comps: Vec<String> = path
        .components()
        .filter_map(|c| c.as_os_str().to_str().map(str::to_ascii_lowercase))
        .collect();
    if comps.iter().any(|c| {
        matches!(
            c.as_str(),
            ".ssh" | ".aws" | ".docker" | ".kube" | ".gnupg" | ".azure"
        )
    }) || comps
        .windows(2)
        .any(|w| w[0] == ".config" && w[1] == "gcloud")
    {
        return true;
    }
    path.ancestors()
        .any(|anc| !anc.as_os_str().is_empty() && is_sensitive_secret_dir(&anc.to_string_lossy()))
}

pub(super) fn is_sensitive_system_dir_path(path: &Path) -> bool {
    engine::state::is_sensitive_system_dir_path(path)
}

pub(super) fn path_has_git_component(path: &Path) -> bool {
    path.components()
        .any(|c| c.as_os_str().to_string_lossy().eq_ignore_ascii_case(".git"))
}

pub(super) fn find_git_repo_ancestor(path: &Path) -> Option<PathBuf> {
    path.ancestors()
        .find(|anc| !anc.as_os_str().is_empty() && fs::symlink_metadata(anc.join(".git")).is_ok())
        .map(Path::to_path_buf)
}

fn is_drive_relative(path: &Path) -> bool {
    let mut comps = path.components();
    matches!(comps.next(), Some(Component::Prefix(_)))
        && !matches!(comps.next(), Some(Component::RootDir))
}

fn absolute_env_dir_with_env(env: &dyn engine::env::Env, key: &str) -> Option<PathBuf> {
    let raw = env.non_empty_os(key)?;
    if raw.as_encoded_bytes().contains(&0) {
        return None;
    }
    let p = PathBuf::from(raw);
    (p.is_absolute() && !is_drive_relative(&p)).then_some(p)
}

fn temp_user_tag_with_env(env: &dyn engine::env::Env) -> String {
    #[cfg(unix)]
    {
        let _ = env;
        if let Some(uid) = engine::state::current_unix_uid() {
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

fn temp_state_root_with_env(env: &dyn engine::env::Env) -> PathBuf {
    env.temp_dir()
        .join(format!("appsec-cockpit-{}", temp_user_tag_with_env(env)))
}

#[derive(Debug, PartialEq, Eq)]
enum NormalizedWinPrefix {
    Disk(u8),
    Unc(String, String),
    Verbatim(String),
    DeviceNs(String),
}

fn normalize_windows_prefix(prefix: Prefix<'_>) -> NormalizedWinPrefix {
    match prefix {
        Prefix::Disk(d) | Prefix::VerbatimDisk(d) => {
            NormalizedWinPrefix::Disk(d.to_ascii_uppercase())
        }
        Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => {
            NormalizedWinPrefix::Unc(
                server.to_string_lossy().to_lowercase(),
                share.to_string_lossy().to_lowercase(),
            )
        }
        Prefix::Verbatim(v) => NormalizedWinPrefix::Verbatim(v.to_string_lossy().to_lowercase()),
        Prefix::DeviceNS(d) => NormalizedWinPrefix::DeviceNs(d.to_string_lossy().to_lowercase()),
    }
}

fn components_equal_with_case(a: Component<'_>, b: Component<'_>, case_insensitive: bool) -> bool {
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

fn strip_prefix_components_with_case(
    candidate: &Path,
    prefix: &Path,
    case_insensitive: bool,
) -> Option<Vec<String>> {
    let c_lex = engine::normalize_lexical(candidate);
    let p_lex = engine::normalize_lexical(prefix);
    if c_lex.as_os_str().is_empty() || p_lex.as_os_str().is_empty() {
        return None;
    }
    let mut c_comps = c_lex.components();
    let mut p_comps = p_lex.components();
    loop {
        match p_comps.next() {
            None => break,
            Some(pc) => {
                let cc = c_comps.next()?;
                if !components_equal_with_case(cc, pc, case_insensitive) {
                    return None;
                }
            }
        }
    }
    let mut rest = Vec::new();
    for comp in c_comps {
        match comp {
            Component::Normal(os) => rest.push(os.to_string_lossy().into_owned()),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(rest)
}

fn is_blocked_cockpit_internal_component(comp: &str) -> bool {
    let lc = comp.to_ascii_lowercase();
    lc.starts_with("cockpit-ui-state.json")
        || lc == "cockpit.pid"
        || lc.ends_with(".pid")
        || lc.starts_with("sessions.sqlite")
        || lc.ends_with(".sqlite")
        || lc.ends_with(".sqlite3")
        || lc.ends_with(".sqlite3-wal")
        || lc.ends_with(".sqlite3-shm")
        || lc.ends_with(".sqlite3-journal")
        || lc.ends_with(".db")
        || lc == "server.json"
        || lc == "logs"
        || lc.ends_with(".log")
        || lc == "cache"
        || lc.starts_with(".infra-engine")
        || lc == "infra-engine"
        || lc == "infra-engine.exe"
        || lc.ends_with(".sha256")
        || lc == ".git"
}

fn is_valid_cockpit_artifacts_subpath(target: &Path, rest: &[String]) -> bool {
    if rest.is_empty() {
        // Allow `<state_dir>/artifacts` itself only when it already exists as a non-symlink
        // directory (e.g. `cockpit.rs` validating `canon_parent` for `<state_dir>/artifacts/ci.yml`),
        // never when targeting `<state_dir>/artifacts` as an output file.
        return fs::symlink_metadata(target)
            .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink());
    }
    !rest
        .iter()
        .any(|c| is_blocked_cockpit_internal_component(c))
}

fn base_root_artifacts_subpath(rel: &[String]) -> Option<&[String]> {
    if rel.len() >= 3
        && matches!(rel[0].as_str(), "projects" | "state" | "portfolio")
        && !rel[1].is_empty()
        && !rel[1].starts_with('.')
        && !is_blocked_cockpit_internal_component(&rel[1])
        && rel[2] == "artifacts"
    {
        return Some(&rel[3..]);
    }
    if rel.len() >= 2 && rel[0] == "threat-intel" && rel[1] == "artifacts" {
        return Some(&rel[2..]);
    }
    None
}

fn path_has_no_symlink_from_root(root: &Path, target: &Path, case_insensitive: bool) -> bool {
    let Some(rel) = strip_prefix_components_with_case(target, root, case_insensitive) else {
        return true;
    };
    let mut cur = engine::normalize_lexical(root);
    for part in rel {
        cur.push(part);
        if fs::symlink_metadata(&cur).is_ok_and(|m| m.file_type().is_symlink()) {
            return false;
        }
    }
    true
}

fn is_allowed_artifacts_target(
    raw_root: &Path,
    canon_root: &Path,
    canon: &Path,
    canon_resolved: &Path,
    case_insensitive: bool,
    env: &dyn engine::env::Env,
    extract_rest: fn(&[String]) -> Option<&[String]>,
) -> (bool, bool) {
    let lexical_rel = strip_prefix_components_with_case(canon, canon_root, case_insensitive)
        .or_else(|| strip_prefix_components_with_case(canon, raw_root, case_insensitive));
    let resolved_rel =
        strip_prefix_components_with_case(canon_resolved, canon_root, case_insensitive);
    let inside_any = lexical_rel.is_some()
        || resolved_rel.is_some()
        || engine::state::inside_dir_with_env(canon, canon_root, env)
        || engine::state::inside_dir_with_env(canon_resolved, canon_root, env)
        || engine::state::inside_dir_with_env(canon, raw_root, env);
    if !inside_any {
        return (false, false);
    }
    if fs::symlink_metadata(canon).is_ok_and(|m| m.file_type().is_symlink())
        || !path_has_no_symlink_from_root(raw_root, canon, case_insensitive)
        || !path_has_no_symlink_from_root(canon_root, canon_resolved, case_insensitive)
    {
        return (true, false);
    }
    let Some(r_rel) = resolved_rel else {
        return (true, false);
    };
    if let Some(l_rel) = lexical_rel.as_deref()
        && extract_rest(l_rel).is_none()
    {
        return (true, false);
    }
    let allowed =
        extract_rest(&r_rel).is_some_and(|rest| is_valid_cockpit_artifacts_subpath(canon, rest));
    (true, allowed)
}

fn is_cockpit_internal_out_path_with_state_and_env(
    canon: &Path,
    state_dir: Option<&Path>,
    env: &dyn engine::env::Env,
) -> bool {
    if let Some(name_lc) = canon
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_ascii_lowercase)
        && (name_lc.starts_with("cockpit-ui-state.json")
            || name_lc == "cockpit.pid"
            || name_lc.starts_with("sessions.sqlite3"))
    {
        return true;
    }

    let case_insensitive = cfg!(any(windows, target_os = "macos"));
    let canon_resolved = engine::state::canonical_or_missing_with_env(canon, env)
        .unwrap_or_else(|_| canon.to_path_buf());

    let mut state_base_roots: Vec<PathBuf> = Vec::new();
    if let Some(xdg_state) = absolute_env_dir_with_env(env, "XDG_STATE_HOME") {
        state_base_roots.push(xdg_state.join("appsec-cockpit"));
    }
    if let Some(home) = engine::state::home_dir_with_env(env) {
        state_base_roots.push(home.join(".local/state/appsec-cockpit"));
        state_base_roots.push(home.join(".local/share/appsec-cockpit"));
    }
    state_base_roots.push(temp_state_root_with_env(env));

    let canon_state_bases: Vec<(PathBuf, PathBuf)> = state_base_roots
        .into_iter()
        .filter_map(|r| {
            engine::state::canonical_or_missing_with_env(&r, env)
                .ok()
                .map(|c| (r, c))
        })
        .collect();

    if let Some(xdg_data) = absolute_env_dir_with_env(env, "XDG_DATA_HOME")
        && let Ok(canon_xdg_data) =
            engine::state::canonical_or_missing_with_env(&xdg_data.join("appsec-cockpit"), env)
    {
        let shares_state_base = canon_state_bases.iter().any(|(_, b)| {
            engine::state::inside_dir_with_env(&canon_xdg_data, b, env)
                && engine::state::inside_dir_with_env(b, &canon_xdg_data, env)
        });
        if !shares_state_base
            && (engine::state::inside_dir_with_env(canon, &canon_xdg_data, env)
                || engine::state::inside_dir_with_env(&canon_resolved, &canon_xdg_data, env))
        {
            return true;
        }
    }

    let mut matched_any = false;
    let mut allowed_by_some = false;

    for (raw_root, canon_root) in &canon_state_bases {
        let (matched, allowed) = is_allowed_artifacts_target(
            raw_root,
            canon_root,
            canon,
            &canon_resolved,
            case_insensitive,
            env,
            base_root_artifacts_subpath,
        );
        matched_any |= matched;
        allowed_by_some |= allowed;
    }

    let mut direct_state_roots: Vec<PathBuf> = Vec::new();
    if let Some(appsec_sd) = env.non_empty_os("APPSEC_STATE_DIR")
        && !appsec_sd.as_encoded_bytes().contains(&0)
    {
        let p = PathBuf::from(appsec_sd);
        if !is_drive_relative(&p) {
            if p.is_absolute() {
                direct_state_roots.push(p);
            } else if let Ok(cwd) = env.current_dir() {
                direct_state_roots.push(cwd.join(p));
            }
        }
    }
    if let Some(sd) = state_dir {
        if sd.is_absolute() {
            direct_state_roots.push(sd.to_path_buf());
        } else if let Ok(cwd) = env.current_dir() {
            direct_state_roots.push(cwd.join(sd));
        }
    }

    fn direct_extract(rel: &[String]) -> Option<&[String]> {
        (rel.first().map(String::as_str) == Some("artifacts")).then(|| &rel[1..])
    }
    for raw_root in direct_state_roots {
        if let Ok(canon_root) = engine::state::canonical_or_missing_with_env(&raw_root, env) {
            let (matched, allowed) = is_allowed_artifacts_target(
                &raw_root,
                &canon_root,
                canon,
                &canon_resolved,
                case_insensitive,
                env,
                direct_extract,
            );
            matched_any |= matched;
            allowed_by_some |= allowed;
        }
    }

    matched_any && !allowed_by_some
}

pub(super) fn is_cockpit_internal_out_path_with_env(
    canon: &Path,
    env: &dyn engine::env::Env,
) -> bool {
    is_cockpit_internal_out_path_with_state_and_env(canon, None, env)
}

/// Validate external write target: checks `symlink_metadata(&abs)` BEFORE canonicalizing
/// so dangling or target-escaping symlinks cannot bypass overwrite checks, and blocks
/// sensitive secret targets, plugin directories, Cockpit internal state/cache paths, and git repositories.
fn validate_external_out_path_with_state_and_env(
    raw_out: &str,
    project: Option<&Path>,
    state_dir: Option<&Path>,
    env: &dyn engine::env::Env,
) -> Result<PathBuf, String> {
    let trimmed = raw_out.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains('\n')
        || trimmed.contains('\r')
    {
        return Err("Invalid empty or control-character `out` path.".to_string());
    }
    if trimmed.starts_with('-') {
        return Err("Invalid `out` path: must not start with `-`.".to_string());
    }
    let raw_pb = PathBuf::from(trimmed);
    if is_drive_relative(&raw_pb) {
        return Err(format!(
            "Drive-relative `out` path `{trimmed}` is not supported; pass a full path."
        ));
    }
    let roots: Vec<PathBuf> = project.map(|p| vec![p.to_path_buf()]).unwrap_or_default();
    if is_sensitive_secret_path_with_roots(trimmed, &roots, true)
        || is_sensitive_secret_dir(trimmed)
        || path_inside_sensitive_dir(Path::new(trimmed))
    {
        return Err("Refusing sensitive secret path in `out`.".to_string());
    }

    let abs = if raw_pb.is_absolute() {
        raw_pb
    } else if let Some(proj) = project {
        proj.join(raw_pb)
    } else {
        return Err(
            "`out` path must be an explicit absolute path outside target repositories and plugin directories."
                .to_string(),
        );
    };

    if is_sensitive_secret_path_with_roots(&abs.to_string_lossy(), &roots, true)
        || path_inside_sensitive_dir(&abs)
        || is_sensitive_system_dir_path(&abs)
        || path_has_git_component(&abs)
    {
        return Err(format!(
            "Refusing `out` path `{}` targeting sensitive secret or `.git` path.",
            abs.display()
        ));
    }
    if abs
        .ancestors()
        .any(|anc| engine::state::is_plugin_dir_with_env(anc, env))
    {
        return Err(format!(
            "Refusing `out` path `{}` inside plugin directory.",
            abs.display()
        ));
    }

    if let Ok(meta) = fs::symlink_metadata(&abs)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err("`out` path must not be a symlink, directory, or special file.".to_string());
    }
    if let Some(parent) = abs.parent() {
        for anc in parent.ancestors() {
            if anc.as_os_str().is_empty() {
                continue;
            }
            if let Ok(anc_meta) = fs::symlink_metadata(anc)
                && anc_meta.file_type().is_symlink()
                && !is_allowed_system_symlink_prefix_with_env(anc, env)
            {
                return Err(format!(
                    "Refusing symlinked parent directory `{}` in `out`.",
                    anc.display()
                ));
            }
        }
    }

    let canon = engine::state::canonical_or_missing_with_env(&abs, env)?;
    if is_sensitive_secret_path_with_roots(&canon.to_string_lossy(), &roots, true)
        || path_inside_sensitive_dir(&canon)
        || is_sensitive_system_dir_path(&canon)
        || path_has_git_component(&canon)
    {
        return Err(format!(
            "Refusing `out` path `{}` targeting sensitive secret or `.git` path.",
            canon.display()
        ));
    }
    if is_cockpit_internal_out_path_with_state_and_env(&canon, state_dir, env) {
        return Err(format!(
            "Refusing `out` path `{}` targeting Cockpit internal state or cache files.",
            canon.display()
        ));
    }
    if let Some(proj) = project
        && (engine::state::inside_dir_with_env(&abs, proj, env)
            || engine::state::inside_dir_with_env(&canon, proj, env))
    {
        return Err(format!(
            "Refusing `out` path `{}` inside target repository `{}`; write exports outside the repository.",
            canon.display(),
            proj.display()
        ));
    }
    if canon
        .ancestors()
        .any(|anc| engine::state::is_plugin_dir_with_env(anc, env))
    {
        return Err(format!(
            "Refusing `out` path `{}` inside plugin directory.",
            canon.display()
        ));
    }
    if let Some(git_root) = find_git_repo_ancestor(&canon) {
        return Err(format!(
            "Refusing `out` path `{}` inside target repository `{}`; write exports outside the repository.",
            canon.display(),
            git_root.display()
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(&canon)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err("`out` path must not be a symlink, directory, or special file.".to_string());
    }
    Ok(canon)
}

pub(super) fn validate_external_out_path_with_env(
    raw_out: &str,
    project: Option<&Path>,
    env: &dyn engine::env::Env,
) -> Result<PathBuf, String> {
    validate_external_out_path_with_state_and_env(raw_out, project, None, env)
}

#[cfg(test)]
pub(super) fn validate_external_out_path(
    raw_out: &str,
    project: Option<&Path>,
) -> Result<PathBuf, String> {
    validate_external_out_path_with_env(raw_out, project, &engine::env::SystemEnv)
}

fn validate_external_out_path_with_state(
    raw_out: &str,
    project: Option<&Path>,
    state_dir: Option<&Path>,
) -> Result<PathBuf, String> {
    validate_external_out_path_with_state_and_env(
        raw_out,
        project,
        state_dir,
        &engine::env::SystemEnv,
    )
}

fn is_allowed_system_symlink_prefix_with_env(anc: &Path, env: &dyn engine::env::Env) -> bool {
    if anc.parent() == Some(Path::new("/")) {
        return true;
    }
    let temp_dir = std::env::temp_dir();
    if !temp_dir.as_os_str().is_empty() && temp_dir.starts_with(anc) {
        return true;
    }
    let env_temp = env.temp_dir();
    if !env_temp.as_os_str().is_empty() && env_temp.starts_with(anc) {
        return true;
    }
    engine::state::home_dir_with_env(env).is_some_and(|h| h.starts_with(anc))
}

#[cfg(any(windows, test))]
fn windows_normalize_slash_lc(path: &Path) -> String {
    let mut s = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    if let Some(rest) = s.strip_prefix("//?/unc/") {
        s = format!("//{rest}");
    } else if let Some(rest) = s.strip_prefix("//?/") {
        s = rest.to_string();
    }
    if s.len() > 3 || (s.len() > 1 && !s.as_bytes()[1..].starts_with(b":/")) {
        while s.len() > 1 && s.ends_with('/') {
            s.pop();
        }
    }
    s
}

#[cfg(any(windows, test))]
fn windows_slash_starts_with(c_lex: &Path, p_lex: &Path) -> bool {
    let c = windows_normalize_slash_lc(c_lex);
    let p = windows_normalize_slash_lc(p_lex);
    if p.is_empty() {
        return false;
    }
    if p.ends_with('/') {
        c.starts_with(&p)
    } else {
        c == p || c.starts_with(&format!("{p}/"))
    }
}

fn path_starts_with_lexical(candidate: &Path, parent: &Path) -> bool {
    strip_prefix_components_with_case(candidate, parent, cfg!(any(windows, target_os = "macos")))
        .is_some()
}

fn validate_input_file_path_with_state_and_env(
    raw: &str,
    field: &str,
    project: Option<&Path>,
    state_dir: Option<&Path>,
    env: &dyn engine::env::Env,
) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains('\n')
        || trimmed.contains('\r')
    {
        return Err(format!(
            "Invalid empty or control-character `{field}` path."
        ));
    }
    if trimmed.starts_with('-') {
        return Err(format!("Argument `{field}` must not start with `-`."));
    }
    if trimmed == "~" || trimmed.starts_with("~/") || trimmed.starts_with("~\\") {
        return Err(format!(
            "Argument `{field}` must not be a home-relative `~` path."
        ));
    }

    let raw_pb = PathBuf::from(trimmed);
    if is_drive_relative(&raw_pb) {
        return Err(format!(
            "Drive-relative `{field}` path `{trimmed}` is not supported; pass a full path."
        ));
    }

    let roots: Vec<PathBuf> = project.map(|p| vec![p.to_path_buf()]).unwrap_or_default();
    if is_sensitive_secret_path_with_roots(trimmed, &roots, true)
        || is_sensitive_secret_dir(trimmed)
        || path_inside_sensitive_dir(&raw_pb)
        || path_has_git_component(&raw_pb)
    {
        return Err(format!(
            "Refusing sensitive secret or `.git` path in `{field}`."
        ));
    }

    let abs = if raw_pb.is_absolute() {
        raw_pb
    } else if let Some(proj) = project {
        proj.join(raw_pb)
    } else {
        let cwd = env.current_dir()?;
        if engine::state::is_plugin_dir_with_env(&cwd, env) {
            return Err(format!(
                "Relative `{field}` path is not permitted from plugin directory."
            ));
        }
        cwd.join(raw_pb)
    };

    if is_sensitive_secret_path_with_roots(&abs.to_string_lossy(), &roots, true)
        || is_sensitive_secret_dir(&abs.to_string_lossy())
        || path_inside_sensitive_dir(&abs)
        || is_sensitive_system_dir_path(&abs)
        || path_has_git_component(&abs)
    {
        return Err(format!(
            "Refusing restricted system, sensitive secret, or `.git` path in `{field}`."
        ));
    }
    if abs
        .ancestors()
        .any(|anc| engine::state::is_plugin_dir_with_env(anc, env))
    {
        return Err(format!(
            "Refusing `{field}` path `{}` inside plugin directory.",
            abs.display()
        ));
    }

    let sym_meta = fs::symlink_metadata(&abs).map_err(|e| {
        format!(
            "Input file `{field}` (`{}`) is unreadable: {e}",
            abs.display()
        )
    })?;
    if sym_meta.file_type().is_symlink() {
        return Err(format!(
            "Refusing symlinked input file `{field}` (`{}`).",
            abs.display()
        ));
    }
    if !sym_meta.is_file() {
        return Err(format!(
            "Argument `{field}` (`{}`) must be a regular file.",
            abs.display()
        ));
    }

    if let Some(parent) = abs.parent() {
        for anc in parent.ancestors() {
            if anc.as_os_str().is_empty() {
                continue;
            }
            if let Ok(anc_meta) = fs::symlink_metadata(anc)
                && anc_meta.file_type().is_symlink()
                && !is_allowed_system_symlink_prefix_with_env(anc, env)
            {
                return Err(format!(
                    "Refusing symlinked parent directory `{}` in `{field}`.",
                    anc.display()
                ));
            }
        }
    }

    let canon = fs::canonicalize(&abs).map_err(|e| {
        format!(
            "Input file `{field}` (`{}`) is unreadable: {e}",
            abs.display()
        )
    })?;
    if let Some(proj) = project
        && path_starts_with_lexical(&abs, proj)
        && !engine::state::inside_dir_with_env(&canon, proj, env)
    {
        return Err(format!(
            "Refusing `{field}` symlink parent escape outside repository `{}`.",
            proj.display()
        ));
    }
    if is_sensitive_secret_path_with_roots(&canon.to_string_lossy(), &roots, true)
        || is_sensitive_secret_dir(&canon.to_string_lossy())
        || path_inside_sensitive_dir(&canon)
        || is_sensitive_system_dir_path(&canon)
        || path_has_git_component(&canon)
    {
        return Err(format!(
            "Refusing restricted system, sensitive secret, or `.git` path in `{field}`."
        ));
    }
    if canon
        .ancestors()
        .any(|anc| engine::state::is_plugin_dir_with_env(anc, env))
    {
        return Err(format!(
            "Refusing `{field}` path `{}` inside plugin directory.",
            canon.display()
        ));
    }
    if is_cockpit_internal_out_path_with_state_and_env(&canon, state_dir, env) {
        return Err(format!(
            "Refusing `{field}` path `{}` targeting Cockpit internal state or cache files.",
            canon.display()
        ));
    }
    let meta = fs::metadata(&canon).map_err(|e| {
        format!(
            "Failed inspecting `{field}` file `{}`: {e}",
            canon.display()
        )
    })?;
    if !meta.is_file() {
        return Err(format!(
            "Argument `{field}` (`{}`) must be a regular file.",
            canon.display()
        ));
    }
    if meta.len() > MAX_INPUT_FILE_BYTES {
        return Err(format!(
            "Input file `{field}` (`{}`) exceeds maximum allowed size of {MAX_INPUT_FILE_BYTES} bytes.",
            canon.display()
        ));
    }
    Ok(canon)
}

#[cfg_attr(not(test), allow(dead_code))]
fn validate_input_file_path(
    raw: &str,
    field: &str,
    project: Option<&Path>,
) -> Result<PathBuf, String> {
    validate_input_file_path_with_state_and_env(raw, field, project, None, &engine::env::SystemEnv)
}

fn validate_input_file_path_with_state(
    raw: &str,
    field: &str,
    project: Option<&Path>,
    state_dir: Option<&Path>,
) -> Result<PathBuf, String> {
    validate_input_file_path_with_state_and_env(
        raw,
        field,
        project,
        state_dir,
        &engine::env::SystemEnv,
    )
}

pub(super) fn check_cancelled(cancelled: Option<&AtomicBool>) -> Result<(), String> {
    if cancelled.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
        Err("Tool execution cancelled.".to_string())
    } else {
        Ok(())
    }
}

fn sanitize_diagnostic_text(raw: &str) -> String {
    redact_sensitive_diagnostics(&strip_ansi_and_control(raw, false))
        .trim()
        .to_string()
}

fn ensure_engine_checked_with_env(
    allow_download: bool,
    env: &dyn engine::env::Env,
    cancelled: Option<&AtomicBool>,
) -> Result<ResolvedEngine, String> {
    check_cancelled(cancelled)?;
    engine::ensure_engine_with_env_and_control(allow_download, env, cancelled)
        .map_err(|e| sanitize_diagnostic_text(&e))
}

fn parse_json_or_wrap(raw: &str) -> Value {
    let trimmed = raw.trim();
    serde_json::from_str::<Value>(trimmed)
        .unwrap_or_else(|_| json!({ "raw_output": sanitize_diagnostic_text(trimmed) }))
}

fn strip_ansi_and_control(raw: &str, preserve_newlines: bool) -> String {
    let mut clean = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    // CSI final byte is any ASCII byte in 0x40..=0x7E ('@'..='~').
                    for nc in chars.by_ref() {
                        if ('@'..='~').contains(&nc) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    // OSC terminated by BEL (\x07) or ST (\x1b\\).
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
                Some('P' | '^' | '_' | 'X') => {
                    chars.next();
                    while let Some(nc) = chars.next() {
                        if nc == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(next) if ('\x20'..='\x7e').contains(&next) => {
                    chars.next();
                }
                _ => {}
            }
            continue;
        }
        if !c.is_control() {
            clean.push(c);
        } else if preserve_newlines && c == '\n' {
            clean.push('\n');
        } else if (!preserve_newlines && matches!(c, '\t' | '\n' | '\r')) || c == '\t' {
            clean.push(' ');
        }
    }
    clean
}

fn redact_credentialed_urls(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(scheme_pos) = rest.find("://") {
        let after_scheme_idx = scheme_pos + 3;
        let after_scheme = &rest[after_scheme_idx..];
        let auth_end = after_scheme
            .find(['/', '?', '#', '\\', ' ', '\t', '\r', '\n', '"', '\''])
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..auth_end];
        if let Some(at_rel) = authority.rfind('@') {
            out.push_str(&rest[..after_scheme_idx]);
            out.push_str("[REDACTED]@");
            rest = &after_scheme[at_rel + 1..];
        } else {
            out.push_str(&rest[..after_scheme_idx]);
            rest = after_scheme;
        }
    }
    out.push_str(rest);
    out
}

fn strip_token_wrappers(token: &str) -> &str {
    token.trim_matches(|c: char| {
        matches!(
            c,
            '"' | '\'' | '`' | ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>'
        )
    })
}

fn redact_known_token_prefixes(token: &str) -> Option<&'static str> {
    let core = strip_token_wrappers(token);
    if core.len() >= 12
        && (core.starts_with("ghp_")
            || core.starts_with("gho_")
            || core.starts_with("ghu_")
            || core.starts_with("ghs_")
            || core.starts_with("ghr_")
            || core.starts_with("github_pat_")
            || core.starts_with("glpat-")
            || core.starts_with("sk_live_")
            || core.starts_with("sk_test_")
            || core.starts_with("xoxb-")
            || core.starts_with("xoxp-")
            || core.starts_with("xoxa-")
            || core.starts_with("xoxr-")
            || core.starts_with("xoxs-")
            || core.starts_with("AIza")
            || core.starts_with("npm_")
            || core.starts_with("pypi-")
            || (core.starts_with("sk-") && core.len() >= 20)
            || ((core.starts_with("AKIA") || core.starts_with("ASIA")) && core.len() >= 20))
    {
        return Some("[REDACTED]");
    }
    None
}

fn is_sensitive_diagnostic_path_token(token: &str) -> bool {
    let trimmed = strip_token_wrappers(token);
    if trimmed.is_empty() {
        return false;
    }
    let check_candidate = |raw_cand: &str| -> bool {
        let cand = strip_token_wrappers(raw_cand);
        if cand.is_empty() {
            return false;
        }
        let norm_lc = cand.replace('\\', "/").to_ascii_lowercase();
        let comps: Vec<&str> = norm_lc
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        let in_secret_dir = comps.iter().any(|part| {
            matches!(
                *part,
                ".ssh" | ".aws" | ".docker" | ".kube" | ".gnupg" | ".azure"
            )
        }) || comps
            .windows(2)
            .any(|w| w[0] == ".config" && w[1] == "gcloud");
        in_secret_dir || is_sensitive_secret_path(cand, true)
    };
    if check_candidate(trimmed) {
        return true;
    }
    if !trimmed.contains("://")
        && let Some((_, rhs)) = trimmed.split_once('=')
    {
        return check_candidate(rhs);
    }
    false
}

fn is_diagnostic_secret_key(key_lc: &str) -> bool {
    matches!(
        key_lc,
        "password"
            | "passwd"
            | "secret"
            | "api_key"
            | "apikey"
            | "x-api-key"
            | "x_api_key"
            | "access_token"
            | "auth_token"
            | "bearer_token"
            | "refresh_token"
            | "private_key"
            | "client_secret"
            | "token"
            | "authorization"
    )
}

fn redact_kv_secret_token(token: &str) -> Option<String> {
    if token.contains("://") {
        return None;
    }
    let (sep_idx, sep_ch) = token
        .find('=')
        .map(|i| (i, '='))
        .or_else(|| token.find(':').map(|i| (i, ':')))?;
    let key = &token[..sep_idx];
    let val = &token[sep_idx + 1..];
    let key_lc = key
        .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
        .to_ascii_lowercase();
    let val_core = strip_token_wrappers(val);
    if val_core.trim().is_empty() {
        return None;
    }
    if is_diagnostic_secret_key(&key_lc)
        || matches!(key_lc.as_str(), "bearer" | "basic")
        || redact_known_token_prefixes(val).is_some()
    {
        return Some(format!("{key}{sep_ch}[REDACTED]"));
    }
    None
}

fn redact_sensitive_diagnostics_with_state(raw: &str, redact_next: &mut bool) -> String {
    let url_redacted = redact_credentialed_urls(raw);
    let mut out_words: Vec<String> = Vec::new();

    for w in url_redacted.split_whitespace() {
        let core_lc = strip_token_wrappers(w.trim_end_matches(':')).to_ascii_lowercase();
        let trimmed_end = w.trim_end_matches(['"', '\'', '`', ',', ';']);
        if *redact_next {
            if matches!(core_lc.as_str(), "bearer" | "basic") {
                out_words.push(w.to_string());
                continue;
            }
            *redact_next = false;
            out_words.push("[REDACTED]".to_string());
            continue;
        }
        if matches!(core_lc.as_str(), "bearer" | "basic") {
            out_words.push(w.to_string());
            *redact_next = true;
            continue;
        }
        if trimmed_end.ends_with(':') && is_diagnostic_secret_key(&core_lc) {
            out_words.push(w.to_string());
            *redact_next = true;
            continue;
        }
        if let Some(repl) = redact_known_token_prefixes(w) {
            out_words.push(repl.to_string());
        } else if let Some(kv_redacted) = redact_kv_secret_token(w) {
            out_words.push(kv_redacted);
        } else if is_sensitive_diagnostic_path_token(w) {
            out_words.push("[REDACTED_PATH]".to_string());
        } else {
            out_words.push(w.to_string());
        }
    }
    out_words.join(" ")
}

fn redact_sensitive_diagnostics(raw: &str) -> String {
    let mut redact_next = false;
    redact_sensitive_diagnostics_with_state(raw, &mut redact_next)
}

fn sanitize_stderr_warnings(stderr: &str) -> Vec<String> {
    let mut warnings = Vec::new();
    let mut total_bytes = 0usize;
    let mut redact_next = false;
    for raw_line in stderr.lines() {
        if warnings.len() >= MAX_STDERR_WARNINGS {
            break;
        }
        let clean = strip_ansi_and_control(raw_line, false);
        let redacted = redact_sensitive_diagnostics_with_state(clean.trim(), &mut redact_next);
        let trimmed = redacted.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut end = trimmed.len().min(MAX_STDERR_WARNING_BYTES);
        while end > 0 && !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        let bounded = &trimmed[..end];
        if warnings.iter().any(|existing: &String| existing == bounded) {
            continue;
        }
        if total_bytes.saturating_add(bounded.len()) > MAX_STDERR_WARNINGS_TOTAL_BYTES {
            break;
        }
        total_bytes += bounded.len();
        warnings.push(bounded.to_string());
    }
    warnings
}

fn attach_stderr_warnings(val: &mut Value, warnings: &[String]) {
    if warnings.is_empty() {
        return;
    }
    let Some(obj) = val.as_object_mut() else {
        return;
    };
    let warning_vals: Vec<Value> = warnings.iter().cloned().map(Value::String).collect();
    match obj.get_mut("warnings") {
        None => {
            obj.insert("warnings".to_string(), Value::Array(warning_vals));
        }
        Some(Value::Array(arr)) => {
            for w in warnings {
                if arr.len() >= MAX_STDERR_WARNINGS * 2 {
                    break;
                }
                if !arr.iter().any(|item| item.as_str() == Some(w.as_str())) {
                    arr.push(Value::String(w.clone()));
                }
            }
        }
        Some(_) => {
            obj.insert("_warnings".to_string(), Value::Array(warning_vals));
        }
    }
}

pub(super) fn format_engine_status_error(exit_code: i32, stdout: &str, stderr: &str) -> String {
    let raw = if !stderr.trim().is_empty() {
        stderr.trim()
    } else if !stdout.trim().is_empty() {
        stdout.trim()
    } else {
        return format!("infra-engine appsec exited with status {exit_code}");
    };
    let mut redact_next = false;
    let clean_lines: Vec<String> = raw
        .lines()
        .map(|l| {
            redact_sensitive_diagnostics_with_state(
                strip_ansi_and_control(l, false).trim(),
                &mut redact_next,
            )
        })
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let joined = clean_lines.join("\n");
    if joined.is_empty() {
        return format!("infra-engine appsec exited with status {exit_code}");
    }
    if joined.len() <= MAX_ENGINE_ERROR_BYTES {
        return joined;
    }
    let suffix = "... [truncated]";
    let keep = MAX_ENGINE_ERROR_BYTES.saturating_sub(suffix.len());
    let mut end = keep.min(joined.len());
    while end > 0 && !joined.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{suffix}", &joined[..end])
}

fn run_appsec_raw_with_progress(
    engine: &ResolvedEngine,
    cli_args: &[String],
    allow_exit2: bool,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
    on_progress: Option<ChildProgressCallback<'_>>,
) -> Result<(i32, String, Vec<String>), String> {
    check_cancelled(cancelled)?;
    let (exit_code, stdout, stderr) =
        engine::run_infra_appsec_with_progress(engine, cli_args, timeout, cancelled, on_progress)?;
    let exit_ok = exit_code == 0 || (allow_exit2 && exit_code == 2);
    if !exit_ok {
        return Err(format_engine_status_error(exit_code, &stdout, &stderr));
    }
    let warnings = sanitize_stderr_warnings(&stderr);
    Ok((exit_code, stdout, warnings))
}

fn run_appsec_json_with_progress(
    engine: &ResolvedEngine,
    cli_args: &[String],
    allow_exit2: bool,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
    on_progress: Option<ChildProgressCallback<'_>>,
) -> Result<(i32, Value, Vec<String>), String> {
    let (exit_code, stdout, warnings) = run_appsec_raw_with_progress(
        engine,
        cli_args,
        allow_exit2,
        timeout,
        cancelled,
        on_progress,
    )?;
    let val = parse_json_or_wrap(&stdout);
    Ok((exit_code, val, warnings))
}

#[cfg(all(test, unix))]
fn run_appsec_json_with_control(
    engine: &ResolvedEngine,
    cli_args: &[String],
    allow_exit2: bool,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
) -> Result<(i32, Value), String> {
    let (exit_code, mut val, warnings) =
        run_appsec_json_with_progress(engine, cli_args, allow_exit2, timeout, cancelled, None)?;
    attach_stderr_warnings(&mut val, &warnings);
    Ok((exit_code, val))
}

fn attach_state_metadata(
    mut val: Value,
    state_dir: &Path,
    project: Option<&Path>,
    exit_code: Option<i32>,
) -> Value {
    if let Some(obj) = val.as_object_mut() {
        obj.entry("state_dir")
            .or_insert_with(|| json!(state_dir.display().to_string()));
        if let Some(proj) = project {
            obj.entry("project")
                .or_insert_with(|| json!(proj.display().to_string()));
        }
        if let Some(code) = exit_code {
            obj.insert("exit_code".to_string(), json!(code));
        }
    }
    val
}

fn validate_state_dir_arg(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.contains('\0') || trimmed.contains('\n') || trimmed.contains('\r') {
        return Err("Invalid control-character `state_dir` path.".to_string());
    }
    if trimmed.starts_with('-') {
        return Err("Argument `state_dir` must not start with `-`.".to_string());
    }
    if trimmed == "~" || trimmed.starts_with("~/") || trimmed.starts_with("~\\") {
        return Err("Argument `state_dir` must not be a home-relative `~` path.".to_string());
    }
    Ok(trimmed.to_string())
}

fn validate_state_dir_os_arg(raw: &std::ffi::OsStr) -> Result<PathBuf, String> {
    let bytes = raw.as_encoded_bytes();
    if bytes.is_empty() || bytes.contains(&0) || bytes.contains(&b'\n') || bytes.contains(&b'\r') {
        return Err("Invalid empty or control-character `APPSEC_STATE_DIR` path.".to_string());
    }
    if let Some(s) = raw.to_str() {
        return validate_state_dir_arg(s).map(PathBuf::from);
    }
    if bytes.starts_with(b"-") {
        return Err("Argument `APPSEC_STATE_DIR` must not start with `-`.".to_string());
    }
    if bytes == b"~" || bytes.starts_with(b"~/") || bytes.starts_with(b"~\\") {
        return Err(
            "Argument `APPSEC_STATE_DIR` must not be a home-relative `~` path.".to_string(),
        );
    }
    Ok(PathBuf::from(raw))
}

fn verify_temp_base_hierarchy_handlers(path: &Path, base: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(base) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!(
                "Refusing unsafe shared temp AppSec state base `{}`.",
                base.display()
            ));
        }
        engine::state::verify_safe_existing_private_dir(base, "temp AppSec state base", true)?;
    }
    for anc in path.ancestors() {
        if !anc.as_os_str().is_empty()
            && engine::state::inside_dir(anc, base)
            && fs::symlink_metadata(anc).is_ok()
        {
            engine::state::verify_safe_existing_private_dir(
                anc,
                "temp AppSec state directory",
                true,
            )?;
        }
    }
    Ok(())
}

fn validate_state_dir_custody_for_candidate_with_env(
    raw_candidate: &Path,
    projects: &[PathBuf],
    env: &dyn engine::env::Env,
) -> Result<PathBuf, String> {
    if raw_candidate.as_os_str().is_empty()
        || raw_candidate.as_os_str().as_encoded_bytes().contains(&0)
    {
        return Err("Invalid empty or NUL `state_dir` path.".to_string());
    }
    if is_drive_relative(raw_candidate) {
        return Err(format!(
            "Drive-relative `state_dir` `{}` is not supported; pass a full path.",
            raw_candidate.display()
        ));
    }
    let abs = if raw_candidate.is_absolute() {
        raw_candidate.to_path_buf()
    } else {
        env.current_dir()?.join(raw_candidate)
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
    if let Some(parent) = abs.parent() {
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

    let temp_base = temp_state_root_with_env(env);
    let canon_temp_base = engine::state::canonical_or_missing_with_env(&temp_base, env)
        .unwrap_or_else(|_| engine::normalize_lexical(&temp_base));
    if engine::state::inside_dir_with_env(&abs, &temp_base, env) {
        verify_temp_base_hierarchy_handlers(&abs, &temp_base)?;
    }

    let canon = engine::state::canonical_or_missing_with_env(&abs, env)?;
    if engine::state::inside_dir_with_env(&canon, &temp_base, env)
        || engine::state::inside_dir_with_env(&canon, &canon_temp_base, env)
    {
        verify_temp_base_hierarchy_handlers(&abs, &temp_base)?;
        verify_temp_base_hierarchy_handlers(&canon, &canon_temp_base)?;
    }
    if fs::symlink_metadata(&canon).is_ok() {
        engine::state::verify_safe_existing_private_dir(&canon, "AppSec state directory", false)?;
    } else {
        let mut cur = canon.as_path();
        while fs::symlink_metadata(cur).is_err() {
            match cur.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => cur = parent,
                _ => break,
            }
        }
        if fs::symlink_metadata(cur).is_ok() {
            engine::state::verify_safe_existing_ancestor_dir(
                cur,
                "parent of AppSec state directory",
                true,
                env,
            )?;
        }
    }

    let raw_str = raw_candidate.to_string_lossy();
    let canon_str = canon.to_string_lossy();
    if is_sensitive_secret_path_with_roots(&raw_str, projects, true)
        || is_sensitive_secret_dir(&raw_str)
        || path_inside_sensitive_dir(&abs)
        || is_sensitive_system_dir_path(&abs)
        || path_has_git_component(&abs)
        || is_sensitive_secret_path_with_roots(&canon_str, projects, true)
        || is_sensitive_secret_dir(&canon_str)
        || path_inside_sensitive_dir(&canon)
        || is_sensitive_system_dir_path(&canon)
        || path_has_git_component(&canon)
    {
        return Err(format!(
            "Refusing `state_dir` `{}` targeting sensitive secret or `.git` path.",
            canon.display()
        ));
    }
    if abs
        .ancestors()
        .any(|anc| engine::state::is_plugin_dir_with_env(anc, env))
        || canon
            .ancestors()
            .any(|anc| engine::state::is_plugin_dir_with_env(anc, env))
    {
        return Err(format!(
            "Refusing `state_dir` `{}` inside plugin directory.",
            canon.display()
        ));
    }
    if let Some(git_root) = find_git_repo_ancestor(&canon) {
        return Err(format!(
            "Refusing `state_dir` `{}` inside git repository `{}`; AppSec state must stay strictly outside repositories.",
            canon.display(),
            git_root.display()
        ));
    }
    for proj in projects {
        let canon_proj = engine::state::canonical_or_missing_with_env(proj, env)?;
        if engine::state::inside_dir_with_env(&abs, proj, env)
            || engine::state::inside_dir_with_env(&canon, &canon_proj, env)
        {
            return Err(format!(
                "Refusing state_dir `{}` inside target project `{}`; AppSec state must stay strictly outside the target repository.",
                canon.display(),
                canon_proj.display()
            ));
        }
    }
    Ok(canon)
}

fn validate_explicit_or_env_state_dir_custody_with_env(
    projects: &[PathBuf],
    explicit_state_dir: Option<&str>,
    env: &dyn engine::env::Env,
) -> Result<Option<String>, String> {
    if let Some(raw) = explicit_state_dir.map(str::trim).filter(|s| !s.is_empty()) {
        let clean = validate_state_dir_arg(raw)?;
        validate_state_dir_custody_for_candidate_with_env(Path::new(&clean), projects, env)?;
        return Ok(Some(clean));
    }
    if let Some(env_state) = env.non_empty_os("APPSEC_STATE_DIR") {
        let clean = validate_state_dir_os_arg(&env_state)?;
        validate_state_dir_custody_for_candidate_with_env(&clean, projects, env)?;
    }
    Ok(None)
}

fn resolve_state_dir_checked_with_env(
    project: &Path,
    explicit_state_dir: Option<&str>,
    env: &dyn engine::env::Env,
) -> Result<PathBuf, String> {
    let projects = [project.to_path_buf()];
    let clean =
        validate_explicit_or_env_state_dir_custody_with_env(&projects, explicit_state_dir, env)?;
    let sd = engine::state::resolve_state_dir_with_env(project, clean.as_deref(), env)?;
    validate_state_dir_custody_for_candidate_with_env(&sd, &projects, env)?;
    Ok(sd)
}

fn resolve_state_dir_checked(
    project: &Path,
    explicit_state_dir: Option<&str>,
) -> Result<PathBuf, String> {
    resolve_state_dir_checked_with_env(project, explicit_state_dir, &engine::env::SystemEnv)
}

fn resolve_threat_intel_state_dir_checked_with_custody_and_env(
    project: Option<&Path>,
    custody_projects: &[PathBuf],
    explicit_state_dir: Option<&str>,
    env: &dyn engine::env::Env,
) -> Result<PathBuf, String> {
    if let Some(proj) = project {
        return resolve_state_dir_checked_with_env(proj, explicit_state_dir, env);
    }
    let clean = validate_explicit_or_env_state_dir_custody_with_env(
        custody_projects,
        explicit_state_dir,
        env,
    )?;
    let sd = engine::state::resolve_threat_intel_state_dir_with_env(None, clean.as_deref(), env)?;
    validate_state_dir_custody_for_candidate_with_env(&sd, custody_projects, env)?;
    Ok(sd)
}

#[cfg(test)]
fn resolve_threat_intel_state_dir_checked_with_env(
    project: Option<&Path>,
    explicit_state_dir: Option<&str>,
    env: &dyn engine::env::Env,
) -> Result<PathBuf, String> {
    resolve_threat_intel_state_dir_checked_with_custody_and_env(
        project,
        &[],
        explicit_state_dir,
        env,
    )
}

fn validate_portfolio_state_dir_checked_with_custody(
    projects: &[PathBuf],
    custody_projects: &[PathBuf],
    explicit_state_dir: Option<&str>,
) -> Result<PathBuf, String> {
    let env = &engine::env::SystemEnv;
    let clean = validate_explicit_or_env_state_dir_custody_with_env(
        custody_projects,
        explicit_state_dir,
        env,
    )?;
    let sd = engine::validate_portfolio_state_dir_with_env(projects, clean.as_deref(), env)?;
    validate_state_dir_custody_for_candidate_with_env(&sd, custody_projects, env)?;
    Ok(sd)
}

fn resolve_portfolio_state_dir_checked_with_custody(
    projects: &[PathBuf],
    custody_projects: &[PathBuf],
    explicit_state_dir: Option<&str>,
) -> Result<PathBuf, String> {
    let env = &engine::env::SystemEnv;
    let clean = validate_explicit_or_env_state_dir_custody_with_env(
        custody_projects,
        explicit_state_dir,
        env,
    )?;
    let sd = engine::resolve_portfolio_state_dir(projects, clean.as_deref())?;
    validate_state_dir_custody_for_candidate_with_env(&sd, custody_projects, env)?;
    Ok(sd)
}

fn default_threat_intel_candidate_no_create_with_env(
    env: &dyn engine::env::Env,
) -> Option<PathBuf> {
    if let Some(env_state) = env.non_empty_os("APPSEC_STATE_DIR")
        && !env_state.as_encoded_bytes().contains(&0)
    {
        return Some(PathBuf::from(env_state));
    }
    if let Some(xdg_state) = absolute_env_dir_with_env(env, "XDG_STATE_HOME") {
        return Some(xdg_state.join("appsec-cockpit/threat-intel"));
    }
    if let Some(home) = engine::state::home_dir_with_env(env) {
        let new_cand = home.join(".local/state/appsec-cockpit/threat-intel");
        if fs::symlink_metadata(&new_cand).is_ok() {
            return Some(new_cand);
        }
        let legacy_cand = home.join(".local/share/appsec-cockpit/threat-intel");
        if fs::symlink_metadata(&legacy_cand)
            .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
        {
            return Some(legacy_cand);
        }
        return Some(new_cand);
    }
    let tmp_cand = temp_state_root_with_env(env).join("threat-intel");
    Some(tmp_cand)
}

fn peek_state_dir_no_create_with_custody_and_env(
    project: Option<&Path>,
    custody_projects: &[PathBuf],
    explicit_state_dir: Option<&str>,
    allow_nonexistent: bool,
    env: &dyn engine::env::Env,
) -> Result<Option<PathBuf>, String> {
    let effective_custody: Vec<PathBuf> = if custody_projects.is_empty() {
        project.map(|p| vec![p.to_path_buf()]).unwrap_or_default()
    } else {
        custody_projects.to_vec()
    };
    if let Some(raw) = explicit_state_dir.map(str::trim).filter(|s| !s.is_empty()) {
        let clean = validate_state_dir_arg(raw)?;
        let canon = validate_state_dir_custody_for_candidate_with_env(
            Path::new(&clean),
            &effective_custody,
            env,
        )?;
        return if allow_nonexistent
            || fs::symlink_metadata(&canon).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
        {
            Ok(Some(canon))
        } else {
            Ok(None)
        };
    }
    if let Some(env_state) = env.non_empty_os("APPSEC_STATE_DIR") {
        let clean = validate_state_dir_os_arg(&env_state)?;
        validate_state_dir_custody_for_candidate_with_env(&clean, &effective_custody, env)?;
    }
    if let Some(proj) = project {
        if let Some(sd) = engine::state::peek_existing_state_dir_with_env(proj, env) {
            let canon =
                validate_state_dir_custody_for_candidate_with_env(&sd, &effective_custody, env)?;
            return Ok(Some(canon));
        }
        return Ok(None);
    }
    let Some(cand) = default_threat_intel_candidate_no_create_with_env(env) else {
        return Ok(None);
    };
    if fs::symlink_metadata(&cand).is_err() {
        return Ok(None);
    }
    let canon = validate_state_dir_custody_for_candidate_with_env(&cand, &effective_custody, env)?;
    Ok(Some(canon))
}

#[cfg_attr(not(test), allow(dead_code))]
fn peek_state_dir_no_create_with_env(
    project: Option<&Path>,
    explicit_state_dir: Option<&str>,
    allow_nonexistent: bool,
    env: &dyn engine::env::Env,
) -> Result<Option<PathBuf>, String> {
    peek_state_dir_no_create_with_custody_and_env(
        project,
        &[],
        explicit_state_dir,
        allow_nonexistent,
        env,
    )
}

fn peek_state_dir_no_create_with_custody(
    project: Option<&Path>,
    custody_projects: &[PathBuf],
    explicit_state_dir: Option<&str>,
    allow_nonexistent: bool,
) -> Result<Option<PathBuf>, String> {
    peek_state_dir_no_create_with_custody_and_env(
        project,
        custody_projects,
        explicit_state_dir,
        allow_nonexistent,
        &engine::env::SystemEnv,
    )
}

fn sorted_opt_list_for_scope(args: &Value, key: &str) -> Vec<String> {
    let mut vals: Vec<String> = args
        .get(key)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
        .map(str::to_string)
        .collect();
    vals.sort();
    vals.dedup();
    vals
}

fn scan_cache_scope(args: &Value) -> String {
    let mut parts = Vec::new();
    for key in ["base", "target", "baseline", "vex", "standard"] {
        if let Some(val) = opt_str(args, key) {
            parts.push(format!("{key}={val}"));
        }
    }
    let presets = sorted_opt_list_for_scope(args, "presets");
    if !presets.is_empty() {
        parts.push(format!("presets={}", presets.join(",")));
    }
    if opt_bool(args, "new_only") == Some(true) {
        parts.push("new_only=true".to_string());
    }
    if opt_bool(args, "ignore_vex_not_affected") == Some(true) {
        parts.push("ignore_vex_not_affected=true".to_string());
    }
    parts.join("|")
}

fn domain_audit_cache_scope(args: &Value) -> String {
    opt_str(args, "mode")
        .filter(|m| !m.eq_ignore_ascii_case("all"))
        .map(|m| format!("mode={}", m.to_ascii_lowercase()))
        .unwrap_or_default()
}

fn redteam_cache_scope(args: &Value) -> String {
    let mut parts = Vec::new();
    let families = sorted_opt_list_for_scope(args, "families");
    if !families.is_empty() {
        parts.push(format!("families={}", families.join(",")));
    }
    let servers = sorted_opt_list_for_scope(args, "target_servers");
    if !servers.is_empty() {
        parts.push(format!("target_servers={}", servers.join(",")));
    }
    if opt_bool(args, "probe_live") == Some(true) {
        parts.push("probe_live=true".to_string());
        let allowlist = sorted_opt_list_for_scope(args, "stdio_allowlist");
        if !allowlist.is_empty() {
            parts.push(format!("stdio_allowlist={}", allowlist.join(",")));
        }
    }
    if opt_bool(args, "no_sandbox") == Some(true) {
        parts.push("no_sandbox=true".to_string());
    }
    parts.join("|")
}

fn crosswalk_cache_scope(args: &Value) -> String {
    opt_str(args, "framework")
        .filter(|fw| !fw.eq_ignore_ascii_case("all"))
        .map(|fw| format!("crosswalk:framework={}", fw.to_ascii_lowercase()))
        .unwrap_or_default()
}

fn portfolio_cache_scope(projects: &[PathBuf], args: &Value) -> String {
    let mut parts = Vec::new();
    if projects.len() > 1 {
        let mut p_strs: Vec<String> = projects.iter().map(|p| p.display().to_string()).collect();
        p_strs.sort();
        p_strs.dedup();
        parts.push(format!("projects={}", p_strs.join(",")));
    }
    for key in ["cve", "package", "search", "sort"] {
        if let Some(val) = opt_str(args, key) {
            parts.push(format!("{key}={val}"));
        }
    }
    let deny = sorted_opt_list_for_scope(args, "deny_license");
    if !deny.is_empty() {
        parts.push(format!("deny_license={}", deny.join(",")));
    }
    if opt_bool(args, "dsse") == Some(true) {
        parts.push("dsse=true".to_string());
    }
    parts.join("|")
}

fn validated_active_root(
    active_root: Option<&Path>,
    env: &dyn engine::env::Env,
) -> Option<PathBuf> {
    let r = active_root?;
    if !r.is_dir() || engine::state::is_plugin_dir_with_env(r, env) {
        return None;
    }
    Some(engine::state::canonical_or_missing_with_env(r, env).unwrap_or_else(|_| r.to_path_buf()))
}

fn ensure_within_structured_budget(mut out: Value) -> Value {
    if serde_json::to_vec(&out).is_ok_and(|v| v.len() > MAX_STRUCTURED_BYTES) {
        out = enforce_payload_budget(out);
    }
    out
}

fn handle_status_with_env_and_progress(
    args: &Value,
    active_root: Option<&Path>,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
    env: &dyn engine::env::Env,
    on_progress: Option<ChildProgressCallback<'_>>,
) -> Result<Value, String> {
    check_cancelled(cancelled)?;
    let explicit_project = opt_str(args, "project");
    let explicit_state = opt_str(args, "state_dir");
    let project = match explicit_project {
        Some(p) => Some(engine::state::validate_project_dir_with_env(p, env)?),
        None if explicit_state.is_none() => active_root
            .filter(|r| !engine::state::is_plugin_dir_with_env(r, env) && r.is_dir())
            .map(Path::to_path_buf),
        None => None,
    };
    let custody_projects: Vec<PathBuf> = project
        .clone()
        .or_else(|| validated_active_root(active_root, env))
        .into_iter()
        .collect();
    let state_dir = match (&project, explicit_state) {
        (Some(p), s) => Some(resolve_state_dir_checked_with_env(p, s, env)?),
        (None, Some(s)) => Some(resolve_threat_intel_state_dir_checked_with_custody_and_env(
            None,
            &custody_projects,
            Some(s),
            env,
        )?),
        (None, None) => None,
    };

    let locate_res = engine::locator::locate_engine_local_with_env_and_control(env, cancelled);
    check_cancelled(cancelled)?;
    let (engine_res, engine_error) = match locate_res {
        Ok(res) => (res, None),
        Err(err) => (None, Some(sanitize_diagnostic_text(&err))),
    };

    let mut portfolio_cached = false;
    let portfolio = match (&engine_res, &project, &state_dir) {
        (Some(eng), Some(proj), Some(sd)) => {
            let mut cli = CliArgs::new("portfolio");
            cli.push_path("--project", proj);
            cli.push_path("--state-dir", sd);
            let port_res =
                run_appsec_json_with_progress(eng, &cli.0, false, timeout, cancelled, on_progress);
            check_cancelled(cancelled)?;
            match port_res {
                Ok((code, mut v, warnings)) => {
                    attach_stderr_warnings(&mut v, &warnings);
                    let enriched = attach_state_metadata(v, sd, Some(proj), Some(code));
                    if enriched.get("ok").and_then(Value::as_bool) != Some(false) {
                        cache_tool_payload(sd, Some(proj), CacheKind::Portfolio, &enriched);
                        portfolio_cached = true;
                    }
                    Some(enriched)
                }
                Err(e) => Some(json!({
                    "ok": false,
                    "error": sanitize_diagnostic_text(&e)
                })),
            }
        }
        _ => None,
    };

    let mut out = enforce_payload_budget(json!({
        "ok": true,
        "plugin": "appsec-cockpit",
        "version": VERSION,
        "engine_ready": engine_res.is_some(),
        "engine_error": engine_error,
        "infra_engine": engine_res.as_ref().map(|e| json!({
            "path": e.path,
            "source": e.source.as_str(),
        })),
        "project": project,
        "active_root": active_root,
        "state_dir": state_dir,
        "portfolio": portfolio,
    }));
    if portfolio_cached {
        let port_truncated = out.pointer("/portfolio/truncated").and_then(Value::as_bool)
            == Some(true)
            || out.get("truncated").and_then(Value::as_bool) == Some(true)
            || out.get("portfolio").is_some_and(|p| {
                let total = p
                    .get("total_projects")
                    .or_else(|| p.get("projects_total"))
                    .and_then(Value::as_u64);
                let ret = p
                    .get("returned_projects")
                    .and_then(Value::as_u64)
                    .or_else(|| {
                        p.get("projects")
                            .and_then(Value::as_array)
                            .map(|a| a.len() as u64)
                    });
                matches!((total, ret), (Some(t), Some(r)) if r < t)
            });
        if port_truncated {
            if let Some(p_obj) = out.get_mut("portfolio").and_then(Value::as_object_mut) {
                p_obj.insert("ui_page_available".to_string(), json!(true));
            }
            if let Some(root_obj) = out.as_object_mut() {
                root_obj.insert("ui_page_available".to_string(), json!(true));
            }
            out = ensure_within_structured_budget(out);
        }
    }
    Ok(out)
}

#[cfg(all(test, unix))]
fn handle_status_with_env(
    args: &Value,
    active_root: Option<&Path>,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
    env: &dyn engine::env::Env,
) -> Result<Value, String> {
    handle_status_with_env_and_progress(args, active_root, timeout, cancelled, env, None)
}

fn handle_status(
    args: &Value,
    active_root: Option<&Path>,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
    on_progress: Option<ChildProgressCallback<'_>>,
) -> Result<Value, String> {
    handle_status_with_env_and_progress(
        args,
        active_root,
        timeout,
        cancelled,
        &engine::env::SystemEnv,
        on_progress,
    )
}

fn build_sarif_summary_note(
    state_dir: &Path,
    code: i32,
    trimmed: bool,
    val: &Value,
    extra: Option<&str>,
    warnings: &[String],
) -> String {
    let (runs_count, total_results) = val
        .get("runs")
        .and_then(Value::as_array)
        .map(|runs| {
            let total: usize = runs
                .iter()
                .filter_map(|r| r.get("results").and_then(Value::as_array).map(Vec::len))
                .sum();
            (runs.len(), total)
        })
        .unwrap_or((0, 0));
    let mut parts = Vec::new();
    if let Some(ex) = extra.filter(|s| !s.is_empty()) {
        parts.push(ex.to_string());
    }
    parts.push(format!("state_dir={}", state_dir.display()));
    parts.push(format!("exit_code={code}"));
    parts.push(format!("sarif_runs={runs_count}"));
    parts.push(format!("total_results={total_results}"));
    if trimmed {
        parts.push("sarif_results_truncated=true".to_string());
    }
    if !warnings.is_empty() {
        parts.push(format!("warnings={}", warnings.join(" | ")));
    }
    parts.join(", ")
}

fn handle_scan(
    args: &Value,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
    on_progress: Option<ChildProgressCallback<'_>>,
) -> Result<ToolExecution, String> {
    check_cancelled(cancelled)?;
    let project = engine::validate_project_dir(
        opt_str(args, "project").ok_or_else(|| "Missing `project`.".to_string())?,
    )?;
    let state_dir = resolve_state_dir_checked(&project, opt_str(args, "state_dir"))?;
    let scope = scan_cache_scope(args);

    let mut cli = CliArgs::new("scan");
    cli.push_path("--project", &project);
    cli.push_path("--state-dir", &state_dir);
    cli.push_safe_str(args, "base", "--base")?;
    cli.push_safe_str(args, "target", "--target")?;
    if let Some(baseline) = opt_str(args, "baseline") {
        let validated = validate_input_file_path_with_state(
            baseline,
            "baseline",
            Some(&project),
            Some(&state_dir),
        )?;
        cli.push_path("--baseline", &validated);
    }
    cli.push_bool_flag(args, "new_only", "--new-only");
    cli.push_repeated_list(args, "presets", "--preset")?;
    if let Some(vex) = opt_str(args, "vex") {
        let validated =
            validate_input_file_path_with_state(vex, "vex", Some(&project), Some(&state_dir))?;
        cli.push_path("--vex", &validated);
    }
    cli.push_bool_flag(args, "ignore_vex_not_affected", "--ignore-vex-not-affected");
    cli.push_bool_flag(args, "publish", "--publish");
    cli.push_safe_str(args, "standard", "--standard")?;
    cli.push_safe_str(args, "format", "--format")?;

    let out_file = opt_str(args, "out")
        .map(|raw| validate_external_out_path_with_state(raw, Some(&project), Some(&state_dir)))
        .transpose()?;
    if let Some(ref p) = out_file {
        cli.push_path("--out", p);
    }

    let engine = ensure_engine_checked_with_env(true, &engine::env::SystemEnv, cancelled)?;
    let (code, mut val, warnings) =
        run_appsec_json_with_progress(&engine, &cli.0, false, timeout, cancelled, on_progress)?;
    if let Some(p) = out_file {
        let ok_flag = val.get("ok").and_then(Value::as_bool).unwrap_or(true);
        let mut resp = json!({
            "ok": ok_flag,
            "out": p,
            "project": project,
            "state_dir": state_dir,
            "exit_code": code,
            "format": opt_str(args, "format").unwrap_or("json"),
            "summary": val,
        });
        attach_stderr_warnings(&mut resp, &warnings);
        return Ok(ToolExecution {
            payload: enforce_payload_budget(resp),
            summary_note: None,
        });
    }
    if opt_str(args, "format") == Some("sarif") {
        cache_tool_payload_scoped(&state_dir, Some(&project), &scope, CacheKind::Sarif, &val);
        let (capped, trimmed) = cap_sarif_budget(val);
        let note = build_sarif_summary_note(&state_dir, code, trimmed, &capped, None, &warnings);
        return Ok(ToolExecution {
            payload: capped,
            summary_note: Some(note),
        });
    }
    attach_stderr_warnings(&mut val, &warnings);
    let enriched = attach_state_metadata(val, &state_dir, Some(&project), Some(code));
    cache_tool_payload_scoped(
        &state_dir,
        Some(&project),
        &scope,
        CacheKind::Scan,
        &enriched,
    );
    Ok(ToolExecution {
        payload: filter_findings_payload(enriched, args),
        summary_note: None,
    })
}

fn detect_array_key<'a>(val: &Value, candidates: &[&'a str], default: &'a str) -> &'a str {
    candidates
        .iter()
        .copied()
        .find(|k| {
            val.get(*k)
                .and_then(Value::as_array)
                .is_some_and(|arr| !arr.is_empty())
        })
        .or_else(|| {
            candidates
                .iter()
                .copied()
                .find(|k| val.get(*k).and_then(Value::as_array).is_some())
        })
        .unwrap_or(default)
}

fn extract_array_slice<'a>(val: &'a Value, candidates: &[&str]) -> &'a [Value] {
    candidates
        .iter()
        .find_map(|k| {
            val.get(*k)
                .and_then(Value::as_array)
                .filter(|arr| !arr.is_empty())
        })
        .or_else(|| {
            candidates
                .iter()
                .find_map(|k| val.get(*k).and_then(Value::as_array))
        })
        .map_or(&[][..], Vec::as_slice)
}

fn sync_domain_audit_count_parity(out: &mut Value, primary_key: &str) {
    let total_val = out
        .get(format!("total_{primary_key}"))
        .or_else(|| out.get("total_checks"))
        .or_else(|| out.get("total_findings"))
        .or_else(|| out.get("findings_count"))
        .and_then(Value::as_u64)
        .or_else(|| {
            out.get(primary_key)
                .and_then(Value::as_array)
                .map(|a| a.len() as u64)
        });
    let returned_val = out
        .get(primary_key)
        .and_then(Value::as_array)
        .map(|a| a.len() as u64)
        .or_else(|| {
            out.get(format!("returned_{primary_key}"))
                .or_else(|| out.get("returned_checks"))
                .or_else(|| out.get("returned_findings"))
                .and_then(Value::as_u64)
        });
    let truncated = out.get("truncated").and_then(Value::as_bool) == Some(true)
        || matches!((total_val, returned_val), (Some(t), Some(r)) if r < t);
    let Some(obj) = out.as_object_mut() else {
        return;
    };
    if let Some(tot) = total_val {
        obj.entry("total_checks").or_insert_with(|| json!(tot));
        obj.entry("total_findings").or_insert_with(|| json!(tot));
    }
    if let Some(ret) = returned_val {
        obj.insert("returned_checks".to_string(), json!(ret));
        obj.insert("returned_findings".to_string(), json!(ret));
    }
    if truncated {
        obj.insert("truncated".to_string(), json!(true));
        obj.insert("ui_page_available".to_string(), json!(true));
    }
}

#[allow(clippy::too_many_arguments)]
fn finalize_audit_payload_scoped(
    enriched: Value,
    state_dir: &Path,
    project: &Path,
    scope: &str,
    kind: CacheKind<'_>,
    candidates: &[&str],
    default_key: &str,
    args: &Value,
) -> Value {
    cache_tool_payload_scoped(state_dir, Some(project), scope, kind, &enriched);
    let array_key = detect_array_key(&enriched, candidates, default_key);
    let mut out = filter_named_array_payload(enriched, array_key, args);
    if matches!(kind, CacheKind::DomainAudit) {
        sync_domain_audit_count_parity(&mut out, array_key);
        if serde_json::to_vec(&out).is_ok_and(|v| v.len() > MAX_STRUCTURED_BYTES) {
            out = enforce_payload_budget(out);
            sync_domain_audit_count_parity(&mut out, array_key);
            for _ in 0..4 {
                if serde_json::to_vec(&out).is_ok_and(|v| v.len() <= MAX_STRUCTURED_BYTES) {
                    break;
                }
                let popped = out
                    .get_mut(array_key)
                    .and_then(Value::as_array_mut)
                    .is_some_and(|arr| arr.pop().is_some());
                if !popped {
                    break;
                }
                sync_domain_audit_count_parity(&mut out, array_key);
            }
            out = ensure_within_structured_budget(out);
        }
    } else if out.get("truncated").and_then(Value::as_bool) == Some(true)
        && out.get("ui_page_available").is_none()
    {
        if let Some(obj) = out.as_object_mut() {
            obj.insert("ui_page_available".to_string(), json!(true));
        }
        out = ensure_within_structured_budget(out);
    }
    out
}

#[cfg(test)]
fn finalize_audit_payload(
    enriched: Value,
    state_dir: &Path,
    project: &Path,
    kind: CacheKind<'_>,
    candidates: &[&str],
    default_key: &str,
    args: &Value,
) -> Value {
    finalize_audit_payload_scoped(
        enriched,
        state_dir,
        project,
        "",
        kind,
        candidates,
        default_key,
        args,
    )
}

fn handle_domain_audit(
    args: &Value,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
    on_progress: Option<ChildProgressCallback<'_>>,
) -> Result<Value, String> {
    check_cancelled(cancelled)?;
    let project = engine::validate_project_dir(
        opt_str(args, "project").ok_or_else(|| "Missing `project`.".to_string())?,
    )?;
    let state_dir = resolve_state_dir_checked(&project, opt_str(args, "state_dir"))?;
    let scope = domain_audit_cache_scope(args);

    let mut cli = CliArgs::new("domain-audit");
    cli.push_path("--project", &project);
    cli.push_path("--state-dir", &state_dir);
    cli.push_safe_str(args, "mode", "--mode")?;

    let engine = ensure_engine_checked_with_env(true, &engine::env::SystemEnv, cancelled)?;
    let (code, mut val, warnings) =
        run_appsec_json_with_progress(&engine, &cli.0, false, timeout, cancelled, on_progress)?;
    attach_stderr_warnings(&mut val, &warnings);
    let enriched = attach_state_metadata(val, &state_dir, Some(&project), Some(code));
    Ok(finalize_audit_payload_scoped(
        enriched,
        &state_dir,
        &project,
        &scope,
        CacheKind::DomainAudit,
        &["checks", "findings", "results"],
        "checks",
        args,
    ))
}

fn validated_redteam_allowlist(
    args: &Value,
    probe_live: bool,
    no_sandbox: bool,
) -> Result<Vec<String>, String> {
    if probe_live && no_sandbox {
        return Err("Cannot combine `probe_live: true` with `no_sandbox: true`.".to_string());
    }
    let Some(allow_val) = args.get("stdio_allowlist") else {
        if probe_live {
            return Err(
                "Argument `stdio_allowlist` is required and must be non-empty when `probe_live: true`."
                    .to_string(),
            );
        }
        return Ok(Vec::new());
    };
    if !probe_live || no_sandbox {
        return Err(
            "Argument `stdio_allowlist` requires `probe_live: true` and cannot be used when `probe_live` is false or `no_sandbox` is true."
                .to_string(),
        );
    }
    let items = opt_string_list(args, "stdio_allowlist")?;
    if items.is_empty() || !allow_val.is_array() {
        return Err(
            "Argument `stdio_allowlist` must be a non-empty array when `probe_live: true`."
                .to_string(),
        );
    }
    for item in &items {
        if item.contains('*') || item.contains(',') {
            return Err(
                "Argument `stdio_allowlist` entries must be explicit server names without `*` or `,`."
                    .to_string(),
            );
        }
    }
    Ok(items)
}

fn handle_redteam(
    args: &Value,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
    on_progress: Option<ChildProgressCallback<'_>>,
) -> Result<Value, String> {
    check_cancelled(cancelled)?;
    let probe_live = opt_bool(args, "probe_live") == Some(true);
    let no_sandbox = opt_bool(args, "no_sandbox") == Some(true);
    let allowlist = validated_redteam_allowlist(args, probe_live, no_sandbox)?;

    let project = engine::validate_project_dir(
        opt_str(args, "project").ok_or_else(|| "Missing `project`.".to_string())?,
    )?;
    let state_dir = resolve_state_dir_checked(&project, opt_str(args, "state_dir"))?;
    let scope = redteam_cache_scope(args);

    let mut cli = CliArgs::new("redteam");
    cli.push_path("--project", &project);
    cli.push_path("--state-dir", &state_dir);
    if probe_live {
        cli.push_raw("--allow-sandbox");
        cli.push_raw("--execute-stdio-probes");
        cli.push_raw("--stdio-allowlist");
        cli.push_raw(allowlist.join(","));
    } else {
        cli.push_raw("--no-sandbox");
    }
    cli.push_joined_list(args, "families", "--families")?;
    cli.push_joined_list(args, "target_servers", "--target-servers")?;
    if let Some(t) = args.get("timeout").and_then(Value::as_u64) {
        cli.push_raw("--timeout");
        cli.push_raw(t.to_string());
    }
    let engine = ensure_engine_checked_with_env(true, &engine::env::SystemEnv, cancelled)?;
    let (code, mut val, warnings) =
        run_appsec_json_with_progress(&engine, &cli.0, false, timeout, cancelled, on_progress)?;
    attach_stderr_warnings(&mut val, &warnings);
    let enriched = attach_state_metadata(val, &state_dir, Some(&project), Some(code));
    Ok(finalize_audit_payload_scoped(
        enriched,
        &state_dir,
        &project,
        &scope,
        CacheKind::Redteam,
        &["probes", "results", "findings"],
        "probes",
        args,
    ))
}

fn normalize_asvs_standard(raw: &str) -> Result<&'static str, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "asvs_v4" | "v4" | "4" | "4.0" => Ok("asvs_v4"),
        "asvs_v5" | "v5" | "5" | "5.0" => Ok("asvs_v5"),
        other => Err(format!(
            "Invalid `asvs_version` `{other}` (expected `asvs_v4` or `asvs_v5`)."
        )),
    }
}

fn infer_crosswalk_standard(payload: &Value, args: &Value) -> &'static str {
    payload
        .get("standard_version")
        .and_then(Value::as_str)
        .and_then(|s| normalize_asvs_standard(s).ok())
        .or_else(|| {
            opt_str(args, "standard")
                .or_else(|| opt_str(args, "asvs_version"))
                .and_then(|s| normalize_asvs_standard(s).ok())
        })
        .unwrap_or("asvs_v4")
}

fn finalize_crosswalk_payload_with_warnings(
    raw_json: &str,
    state_dir: &Path,
    project: &Path,
    exit_code: i32,
    args: &Value,
    warnings: &[String],
) -> Value {
    let mut parsed = parse_json_or_wrap(raw_json);
    attach_stderr_warnings(&mut parsed, warnings);
    let enriched = attach_state_metadata(parsed, state_dir, Some(project), Some(exit_code));
    let std_ver = infer_crosswalk_standard(&enriched, args);
    let scope = crosswalk_cache_scope(args);
    cache_tool_payload_scoped(
        state_dir,
        Some(project),
        &scope,
        CacheKind::Crosswalk(std_ver),
        &enriched,
    );
    filter_named_array_payload(enriched, "controls", args)
}

#[cfg(test)]
fn finalize_crosswalk_payload(
    raw_json: &str,
    state_dir: &Path,
    project: &Path,
    exit_code: i32,
    args: &Value,
) -> Value {
    finalize_crosswalk_payload_with_warnings(raw_json, state_dir, project, exit_code, args, &[])
}

fn handle_crosswalk(
    args: &Value,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
    on_progress: Option<ChildProgressCallback<'_>>,
) -> Result<Value, String> {
    check_cancelled(cancelled)?;
    let project = engine::validate_project_dir(
        opt_str(args, "project").ok_or_else(|| "Missing `project`.".to_string())?,
    )?;
    let state_dir = resolve_state_dir_checked(&project, opt_str(args, "state_dir"))?;

    let mut cli = CliArgs::new("crosswalk");
    cli.push_path("--project", &project);
    cli.push_path("--state-dir", &state_dir);
    if let Some(asvs) = opt_str(args, "standard").or_else(|| opt_str(args, "asvs_version")) {
        cli.push_raw("--standard");
        cli.push_raw(normalize_asvs_standard(asvs)?);
    }
    cli.push_safe_str(args, "framework", "--framework")?;
    cli.push_safe_str(args, "format", "--format")?;

    let engine = ensure_engine_checked_with_env(true, &engine::env::SystemEnv, cancelled)?;
    let (exit_code, stdout, warnings) =
        run_appsec_raw_with_progress(&engine, &cli.0, false, timeout, cancelled, on_progress)?;
    if opt_str(args, "format") == Some("md") {
        let mut resp = json!({
            "ok": true,
            "format": "md",
            "project": project,
            "state_dir": state_dir,
            "markdown": stdout,
        });
        attach_stderr_warnings(&mut resp, &warnings);
        Ok(enforce_payload_budget(resp))
    } else {
        Ok(finalize_crosswalk_payload_with_warnings(
            &stdout, &state_dir, &project, exit_code, args, &warnings,
        ))
    }
}

fn handle_sarif(
    args: &Value,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
    on_progress: Option<ChildProgressCallback<'_>>,
) -> Result<ToolExecution, String> {
    check_cancelled(cancelled)?;
    let project = engine::validate_project_dir(
        opt_str(args, "project").ok_or_else(|| "Missing `project`.".to_string())?,
    )?;
    let state_dir = resolve_state_dir_checked(&project, opt_str(args, "state_dir"))?;
    let scope = scan_cache_scope(args);

    let mut cli = CliArgs::new("sarif");
    cli.push_path("--project", &project);
    cli.push_path("--state-dir", &state_dir);
    cli.push_safe_str(args, "base", "--base")?;
    cli.push_safe_str(args, "target", "--target")?;
    if let Some(baseline) = opt_str(args, "baseline") {
        let validated = validate_input_file_path_with_state(
            baseline,
            "baseline",
            Some(&project),
            Some(&state_dir),
        )?;
        cli.push_path("--baseline", &validated);
    }
    cli.push_bool_flag(args, "new_only", "--new-only");
    if let Some(vex) = opt_str(args, "vex") {
        let validated =
            validate_input_file_path_with_state(vex, "vex", Some(&project), Some(&state_dir))?;
        cli.push_path("--vex", &validated);
    }
    cli.push_bool_flag(args, "ignore_vex_not_affected", "--ignore-vex-not-affected");
    cli.push_repeated_list(args, "presets", "--preset")?;
    cli.push_safe_str(args, "standard", "--standard")?;

    let out_file = opt_str(args, "out")
        .map(|raw| validate_external_out_path_with_state(raw, Some(&project), Some(&state_dir)))
        .transpose()?;
    if let Some(ref p) = out_file {
        cli.push_path("--out", p);
    }

    let engine = ensure_engine_checked_with_env(true, &engine::env::SystemEnv, cancelled)?;
    let (code, val, warnings) =
        run_appsec_json_with_progress(&engine, &cli.0, false, timeout, cancelled, on_progress)?;
    if let Some(p) = out_file {
        let ok_flag = val.get("ok").and_then(Value::as_bool).unwrap_or(true);
        let mut resp = json!({
            "ok": ok_flag,
            "out": p,
            "project": project,
            "state_dir": state_dir,
            "exit_code": code,
            "summary": val,
        });
        attach_stderr_warnings(&mut resp, &warnings);
        Ok(ToolExecution {
            payload: enforce_payload_budget(resp),
            summary_note: None,
        })
    } else {
        cache_tool_payload_scoped(&state_dir, Some(&project), &scope, CacheKind::Sarif, &val);
        let (capped, trimmed) = cap_sarif_budget(val);
        let note = build_sarif_summary_note(&state_dir, code, trimmed, &capped, None, &warnings);
        Ok(ToolExecution {
            payload: capped,
            summary_note: Some(note),
        })
    }
}

fn validate_verified_finding_pair(
    rule_id: &str,
    file: &str,
    project: &Path,
) -> Result<(String, String), String> {
    let clean_rule = reject_flag_injection("rule_id", rule_id)?;
    let clean_file = validate_verify_fix_file(file, project)?;
    Ok((clean_rule, clean_file))
}

fn lookup_rule_and_file_from_scan(
    engine: &ResolvedEngine,
    project: &Path,
    state_dir: &Path,
    finding_id: &str,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
    on_progress: Option<ChildProgressCallback<'_>>,
) -> Result<(String, String), String> {
    if let Some((rule, file)) =
        lookup_rule_and_file_from_cache(state_dir, Some(project), finding_id)
    {
        return validate_verified_finding_pair(&rule, &file, project);
    }
    let mut scan_cli = CliArgs::new("scan");
    scan_cli.push_path("--project", project);
    scan_cli.push_path("--state-dir", state_dir);
    let (code, mut scan_val, warnings) =
        run_appsec_json_with_progress(engine, &scan_cli.0, false, timeout, cancelled, on_progress)?;
    attach_stderr_warnings(&mut scan_val, &warnings);
    let enriched = attach_state_metadata(scan_val.clone(), state_dir, Some(project), Some(code));
    cache_tool_payload(state_dir, Some(project), CacheKind::Scan, &enriched);
    let findings = scan_val["findings"]
        .as_array()
        .ok_or_else(|| "Scan did not return a `findings` array.".to_string())?;
    let matched = findings.iter().find(|f| {
        f["id"].as_str() == Some(finding_id)
            || f["digest"].as_str() == Some(finding_id)
            || f["canonical_key"].as_str() == Some(finding_id)
    });
    let Some(f) = matched else {
        return Err(format!(
            "Finding `{finding_id}` not found; provide explicit `rule_id` and `file`."
        ));
    };
    let rule = f["rule_id"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "Matched finding has no `rule_id`; pass `rule_id` explicitly.".to_string()
        })?;
    let file = f["file"]
        .as_str()
        .or_else(|| f["path"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Matched finding has no `file`; pass `file` explicitly.".to_string())?;
    validate_verified_finding_pair(rule, file, project)
}

fn relative_repo_slash_path_with_case(
    resolved: &Path,
    canon_project: &Path,
    case_insensitive: bool,
) -> String {
    if let Some(rest) = strip_prefix_components_with_case(resolved, canon_project, case_insensitive)
    {
        if rest.is_empty() {
            return ".".to_string();
        }
        return rest.join("/");
    }
    resolved.to_string_lossy().replace('\\', "/")
}

fn relative_repo_slash_path(resolved: &Path, canon_project: &Path) -> String {
    relative_repo_slash_path_with_case(
        resolved,
        canon_project,
        cfg!(any(windows, target_os = "macos")),
    )
}

fn validate_verify_fix_file(raw_file: &str, project: &Path) -> Result<String, String> {
    let clean = reject_flag_injection("file", raw_file)?;
    if clean == "~" || clean.starts_with("~/") || clean.starts_with("~\\") {
        return Err(
            "Argument `file` must be a repository path, not a home-relative `~` path.".to_string(),
        );
    }
    let clean_pb = Path::new(&clean);
    if is_drive_relative(clean_pb) {
        return Err(format!(
            "Drive-relative `file` path `{clean}` is not supported."
        ));
    }
    let roots = vec![project.to_path_buf()];
    if is_sensitive_secret_path_with_roots(&clean, &roots, true)
        || is_sensitive_secret_dir(&clean)
        || path_inside_sensitive_dir(clean_pb)
        || path_has_git_component(clean_pb)
    {
        return Err("Refusing sensitive secret or `.git` file path in `file`.".to_string());
    }
    let abs = if clean_pb.is_absolute() {
        clean_pb.to_path_buf()
    } else {
        project.join(clean_pb)
    };
    let lex = engine::normalize_lexical(&abs);
    if !engine::inside_dir(&lex, project) || lex == project {
        return Err(
            "Argument `file` must stay within `project` (path traversal outside repository blocked)."
                .to_string(),
        );
    }
    if path_has_git_component(&abs) {
        return Err("Refusing sensitive secret or `.git` file path in `file`.".to_string());
    }
    let canon = canonical_or_missing(&abs)?;
    if !engine::inside_dir(&canon, project) || canon == project {
        return Err("Argument `file` resolves outside `project`.".to_string());
    }
    if fs::symlink_metadata(&abs).is_ok_and(|m| m.is_dir())
        || fs::metadata(&canon).is_ok_and(|m| m.is_dir())
    {
        return Err("Argument `file` must refer to a file, not a directory.".to_string());
    }
    if is_sensitive_secret_path_with_roots(&canon.to_string_lossy(), &roots, true)
        || path_inside_sensitive_dir(&canon)
        || path_has_git_component(&canon)
    {
        return Err("Refusing sensitive secret or `.git` file path in `file`.".to_string());
    }
    let rel = relative_repo_slash_path(&canon, project);
    reject_flag_injection("file", &rel)
}

fn handle_verify_fix(
    args: &Value,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
    on_progress: Option<ChildProgressCallback<'_>>,
) -> Result<Value, String> {
    check_cancelled(cancelled)?;
    let project = engine::validate_project_dir(
        opt_str(args, "project").ok_or_else(|| "Missing `project`.".to_string())?,
    )?;
    let state_dir = resolve_state_dir_checked(&project, opt_str(args, "state_dir"))?;

    let finding_id = opt_str(args, "finding_id")
        .map(|s| reject_flag_injection("finding_id", s))
        .transpose()?;
    let explicit_pair = match (opt_str(args, "rule_id"), opt_str(args, "file")) {
        (Some(r), Some(f)) => Some((
            reject_flag_injection("rule_id", r)?,
            validate_verify_fix_file(f, &project)?,
        )),
        (None, None) => {
            if finding_id.is_none() {
                return Err(
                    "Provide `rule_id` and `file`, or `finding_id` to look them up.".to_string(),
                );
            }
            None
        }
        _ => {
            return Err("Both `rule_id` and `file` are required together.".to_string());
        }
    };

    let mut suffix_cli = CliArgs::new("verify-fix");
    suffix_cli.push_safe_str(args, "target", "--target")?;
    suffix_cli.push_safe_str(args, "commit", "--commit")?;
    if let Some(t) = args.get("timeout").and_then(Value::as_u64) {
        suffix_cli.push_raw("--timeout");
        suffix_cli.push_raw(t.to_string());
    }

    let mut resolved_engine: Option<ResolvedEngine> = None;
    let (rule_id, file) = match explicit_pair {
        Some(pair) => pair,
        None => {
            let fid = finding_id
                .as_deref()
                .ok_or_else(|| "Missing `finding_id`.".to_string())?;
            if let Some((rule, file)) =
                lookup_rule_and_file_from_cache(&state_dir, Some(&project), fid)
            {
                validate_verified_finding_pair(&rule, &file, &project)?
            } else {
                let eng = ensure_engine_checked_with_env(true, &engine::env::SystemEnv, cancelled)?;
                let hit = lookup_rule_and_file_from_scan(
                    &eng,
                    &project,
                    &state_dir,
                    fid,
                    timeout,
                    cancelled,
                    on_progress,
                )?;
                resolved_engine = Some(eng);
                hit
            }
        }
    };

    let mut cli = CliArgs::new("verify-fix");
    cli.push_path("--project", &project);
    cli.push_path("--state-dir", &state_dir);
    cli.push_raw("--rule-id");
    cli.push_raw(rule_id);
    cli.push_raw("--file");
    cli.push_raw(file);
    if let Some(fid) = finding_id {
        cli.push_raw("--finding-id");
        cli.push_raw(fid);
    }
    cli.0.extend(suffix_cli.0.into_iter().skip(1));

    let engine = match resolved_engine {
        Some(eng) => eng,
        None => ensure_engine_checked_with_env(true, &engine::env::SystemEnv, cancelled)?,
    };
    let (code, mut val, warnings) =
        run_appsec_json_with_progress(&engine, &cli.0, true, timeout, cancelled, on_progress)?;
    if let Some(obj) = val.as_object_mut() {
        if code != 0 {
            obj.insert("ok".to_string(), json!(false));
        } else {
            obj.entry("ok".to_string()).or_insert_with(|| json!(true));
        }
    }
    attach_stderr_warnings(&mut val, &warnings);
    let enriched = attach_state_metadata(val, &state_dir, Some(&project), Some(code));
    Ok(enforce_payload_budget(enriched))
}

fn handle_remediate(
    args: &Value,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
    on_progress: Option<ChildProgressCallback<'_>>,
) -> Result<Value, String> {
    check_cancelled(cancelled)?;
    let project = engine::validate_project_dir(
        opt_str(args, "project").ok_or_else(|| "Missing `project`.".to_string())?,
    )?;
    let raw_finding =
        opt_str(args, "finding_id").ok_or_else(|| "Missing `finding_id`.".to_string())?;
    let finding_id = reject_flag_injection("finding_id", raw_finding)?;
    let state_dir = resolve_state_dir_checked(&project, opt_str(args, "state_dir"))?;

    let mut cli = CliArgs::new("remediate");
    cli.push_path("--project", &project);
    cli.push_path("--state-dir", &state_dir);
    cli.push_raw("--finding-id");
    cli.push_raw(finding_id);
    cli.push_bool_flag(args, "verify", "--verify");
    cli.push_bool_flag(args, "dsse", "--dsse");

    let out_file = opt_str(args, "out")
        .map(|raw| validate_external_out_path_with_state(raw, Some(&project), Some(&state_dir)))
        .transpose()?;
    if let Some(ref p) = out_file {
        cli.push_path("--out", p);
    }

    let engine = ensure_engine_checked_with_env(true, &engine::env::SystemEnv, cancelled)?;
    let (code, mut val, warnings) =
        run_appsec_json_with_progress(&engine, &cli.0, true, timeout, cancelled, on_progress)?;
    if let Some(p) = out_file {
        let mut resp = json!({
            "ok": code == 0,
            "exit_code": code,
            "project": project,
            "out": p,
            "state_dir": state_dir,
            "result": val,
        });
        attach_stderr_warnings(&mut resp, &warnings);
        Ok(enforce_payload_budget(resp))
    } else {
        if let Some(obj) = val.as_object_mut() {
            if code != 0 {
                obj.insert("ok".to_string(), json!(false));
            } else {
                obj.entry("ok".to_string()).or_insert_with(|| json!(true));
            }
        }
        attach_stderr_warnings(&mut val, &warnings);
        let enriched = attach_state_metadata(val, &state_dir, Some(&project), Some(code));
        Ok(enforce_payload_budget(enriched))
    }
}

fn handle_gate(
    args: &Value,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
    on_progress: Option<ChildProgressCallback<'_>>,
) -> Result<ToolExecution, String> {
    check_cancelled(cancelled)?;
    let project = engine::validate_project_dir(
        opt_str(args, "project").ok_or_else(|| "Missing `project`.".to_string())?,
    )?;
    let state_dir = resolve_state_dir_checked(&project, opt_str(args, "state_dir"))?;
    let scope = scan_cache_scope(args);

    let mut cli = CliArgs::new("gate");
    cli.push_path("--project", &project);
    cli.push_path("--state-dir", &state_dir);
    cli.push_safe_str(args, "base", "--base")?;
    cli.push_safe_str(args, "target", "--target")?;
    if let Some(baseline) = opt_str(args, "baseline") {
        let validated = validate_input_file_path_with_state(
            baseline,
            "baseline",
            Some(&project),
            Some(&state_dir),
        )?;
        cli.push_path("--baseline", &validated);
    }
    cli.push_bool_flag(args, "new_only", "--new-only");
    if let Some(vex) = opt_str(args, "vex") {
        let validated =
            validate_input_file_path_with_state(vex, "vex", Some(&project), Some(&state_dir))?;
        cli.push_path("--vex", &validated);
    }
    cli.push_bool_flag(args, "ignore_vex_not_affected", "--ignore-vex-not-affected");
    cli.push_bool_flag(args, "fail_on_kev", "--fail-on-kev");
    if let Some(epss) = args.get("fail_on_epss").and_then(Value::as_f64) {
        if !epss.is_finite() || !(0.0..=1.0).contains(&epss) {
            return Err("Argument `fail_on_epss` must be a finite number in [0, 1].".to_string());
        }
        let normalized = if epss == 0.0 { 0.0 } else { epss };
        cli.push_raw("--fail-on-epss");
        cli.push_raw(normalized.to_string());
    }
    cli.push_joined_list(args, "deny_license", "--deny-license")?;
    cli.push_bool_flag(args, "fail_on_sla_breach", "--fail-on-sla-breach");
    cli.push_safe_str(args, "fail_on", "--fail-on")?;
    if let Some(max_open) = args.get("max_open").and_then(Value::as_u64) {
        cli.push_raw("--max-open");
        cli.push_raw(max_open.to_string());
    }
    cli.push_repeated_list(args, "presets", "--preset")?;
    cli.push_bool_flag(args, "publish", "--publish");
    cli.push_safe_str(args, "standard", "--standard")?;
    cli.push_safe_str(args, "format", "--format")?;

    let out_file = opt_str(args, "out")
        .map(|raw| validate_external_out_path_with_state(raw, Some(&project), Some(&state_dir)))
        .transpose()?;
    if let Some(ref p) = out_file {
        cli.push_path("--out", p);
    }

    let engine = ensure_engine_checked_with_env(true, &engine::env::SystemEnv, cancelled)?;
    let (code, mut val, warnings) =
        run_appsec_json_with_progress(&engine, &cli.0, true, timeout, cancelled, on_progress)?;
    if let Some(p) = out_file {
        let mut resp = json!({
            "ok": code == 0,
            "exit_code": code,
            "gate_passed": code == 0,
            "blocked": code == 2,
            "project": project,
            "out": p,
            "state_dir": state_dir,
            "format": opt_str(args, "format").unwrap_or("json"),
            "summary": val,
        });
        attach_stderr_warnings(&mut resp, &warnings);
        return Ok(ToolExecution {
            payload: enforce_payload_budget(resp),
            summary_note: None,
        });
    }
    if opt_str(args, "format") == Some("sarif") {
        cache_tool_payload_scoped(&state_dir, Some(&project), &scope, CacheKind::Sarif, &val);
        let (capped, trimmed) = cap_sarif_budget(val);
        let extra = format!("gate_passed={}, blocked={}", code == 0, code == 2);
        let note =
            build_sarif_summary_note(&state_dir, code, trimmed, &capped, Some(&extra), &warnings);
        return Ok(ToolExecution {
            payload: capped,
            summary_note: Some(note),
        });
    }

    attach_stderr_warnings(&mut val, &warnings);
    if let Some(obj) = val.as_object_mut() {
        obj.insert("exit_code".into(), json!(code));
        obj.insert("gate_passed".into(), json!(code == 0));
        obj.insert("blocked".into(), json!(code == 2));
        obj.insert("state_dir".into(), json!(state_dir.display().to_string()));
        obj.entry("project")
            .or_insert_with(|| json!(project.display().to_string()));
    }
    cache_tool_payload_scoped(&state_dir, Some(&project), &scope, CacheKind::Gate, &val);
    Ok(ToolExecution {
        payload: filter_findings_payload(val, args),
        summary_note: None,
    })
}

fn is_forbidden_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let octets = ip.octets();
    ip.is_unspecified()
        || octets[0] == 0
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_documentation()
        || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64)
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
        || octets[0] >= 240
}

fn is_forbidden_ipv6(ip: std::net::Ipv6Addr) -> bool {
    let segs = ip.segments();
    if ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || (segs[0] & 0xfe00) == 0xfc00
        || (segs[0] & 0xffc0) == 0xfe80
        || (segs[0] & 0xffc0) == 0xfec0
        || (segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0)
        || (segs[0] == 0x2001 && segs[1] == 0x0db8)
        || (segs[0] == 0x2001 && segs[1] == 0x0000)
        || (segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0x0000)
        || (segs[0] == 0x2001 && ((segs[1] & 0xfff0) == 0x0010 || (segs[1] & 0xfff0) == 0x0020))
    {
        return true;
    }
    if segs[0] == 0
        && segs[1] == 0
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0xffff
        && segs[5] == 0
    {
        let embedded = std::net::Ipv4Addr::from(((segs[6] as u32) << 16) | (segs[7] as u32));
        return is_forbidden_ipv4(embedded);
    }
    if let Some(v4) = ip.to_ipv4_mapped().or_else(|| ip.to_ipv4()) {
        return is_forbidden_ipv4(v4);
    }
    if segs[0] == 0x0064 && segs[1] == 0xff9b {
        if segs[2] == 1 {
            return true;
        }
        let embedded = std::net::Ipv4Addr::from(((segs[6] as u32) << 16) | (segs[7] as u32));
        return is_forbidden_ipv4(embedded);
    }
    if segs[0] == 0x2002 {
        let embedded = std::net::Ipv4Addr::from(((segs[1] as u32) << 16) | (segs[2] as u32));
        return is_forbidden_ipv4(embedded);
    }
    false
}

fn is_numeric_host_token(label: &str) -> bool {
    let lower = label.to_ascii_lowercase();
    if let Some(hex) = lower.strip_prefix("0x") {
        !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
    } else {
        !lower.is_empty() && lower.bytes().all(|b| b.is_ascii_digit())
    }
}

fn validate_https_feed_url(raw_url: &str) -> Result<String, String> {
    let clean = reject_flag_injection("url", raw_url)?;
    if clean
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return Err(
            "Argument `url` must not contain whitespace, control characters, or backslashes."
                .to_string(),
        );
    }
    let Some(rest) = clean.strip_prefix("https://") else {
        return Err("Argument `url` must use an explicit `https://` URL.".to_string());
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err("Argument `url` has invalid HTTPS authority.".to_string());
    }
    let host_part = if let Some(inner_and_rest) = authority.strip_prefix('[') {
        let Some((inner, after)) = inner_and_rest.split_once(']') else {
            return Err("Argument `url` has malformed IPv6 authority.".to_string());
        };
        if !after.is_empty() {
            let Some(port_str) = after.strip_prefix(':') else {
                return Err("Argument `url` has invalid HTTPS authority port.".to_string());
            };
            if port_str.is_empty()
                || port_str.starts_with('+')
                || port_str.parse::<u16>().ok().filter(|p| *p > 0).is_none()
            {
                return Err("Argument `url` has invalid HTTPS port.".to_string());
            }
        }
        if inner.contains('%') {
            return Err("Refusing IPv6 zone identifier in threat-intel feed `url`.".to_string());
        }
        let v6: std::net::Ipv6Addr = inner
            .parse()
            .map_err(|_| "Argument `url` has invalid IPv6 host.".to_string())?;
        if is_forbidden_ipv6(v6) {
            return Err(format!(
                "Refusing private, loopback, or metadata IPv6 target `[{inner}]` in threat-intel feed `url`."
            ));
        }
        return Ok(clean);
    } else {
        if authority.contains('[') || authority.contains(']') {
            return Err("Argument `url` has malformed bracketed authority.".to_string());
        }
        if let Some((host, port_str)) = authority.split_once(':') {
            if port_str.is_empty()
                || port_str.contains(':')
                || port_str.starts_with('+')
                || port_str.parse::<u16>().ok().filter(|p| *p > 0).is_none()
            {
                return Err("Argument `url` has invalid HTTPS port.".to_string());
            }
            host
        } else {
            authority
        }
    };

    let host_trimmed = host_part.trim_end_matches('.');
    if host_trimmed.is_empty() || host_trimmed.starts_with('.') || host_trimmed.contains("..") {
        return Err("Argument `url` has empty or invalid HTTPS hostname.".to_string());
    }
    let host_lc = host_trimmed.to_ascii_lowercase();
    if host_lc.contains('%')
        || !host_lc
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return Err("Argument `url` has invalid characters in HTTPS hostname.".to_string());
    }
    if let Ok(v4) = host_lc.parse::<std::net::Ipv4Addr>() {
        if is_forbidden_ipv4(v4) {
            return Err(format!(
                "Refusing private, loopback, link-local, or metadata IPv4 target `{v4}` in threat-intel feed `url`."
            ));
        }
        return Ok(clean);
    }
    if host_lc
        .rsplit('.')
        .next()
        .is_some_and(is_numeric_host_token)
    {
        return Err(
            "Refusing non-canonical numeric IP literal in threat-intel feed `url`.".to_string(),
        );
    }
    if !host_lc.contains('.')
        || host_lc == "localhost"
        || host_lc.ends_with(".localhost")
        || host_lc.ends_with(".local")
        || host_lc.ends_with(".internal")
        || host_lc.ends_with(".localdomain")
        || host_lc.ends_with(".arpa")
        || host_lc.starts_with("metadata.")
    {
        return Err(format!(
            "Refusing internal, loopback, or metadata hostname `{host_trimmed}` in threat-intel feed `url`."
        ));
    }
    Ok(clean)
}

fn validate_portfolio_out_file(
    raw_out: &str,
    projects: &[PathBuf],
    custody_projects: &[PathBuf],
    state_dir: &Path,
    env: &dyn engine::env::Env,
) -> Result<PathBuf, String> {
    let validated = validate_external_out_path_with_state_and_env(
        raw_out,
        projects.first().map(PathBuf::as_path),
        Some(state_dir),
        env,
    )?;
    for proj in custody_projects {
        if engine::state::inside_dir_with_env(&validated, proj, env) {
            return Err(format!(
                "Refusing `out` path `{}` inside target repository `{}`; write exports outside all repositories.",
                validated.display(),
                proj.display()
            ));
        }
    }
    Ok(validated)
}

fn handle_portfolio(
    args: &Value,
    active_root: Option<&Path>,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
    on_progress: Option<ChildProgressCallback<'_>>,
) -> Result<Value, String> {
    check_cancelled(cancelled)?;
    let env = &engine::env::SystemEnv;
    let custody_root = validated_active_root(active_root, env);
    let mut raw_projects = opt_string_list(args, "projects")?;
    if let Some(single) = opt_str(args, "project") {
        raw_projects.push(reject_flag_injection("project", single)?);
    }
    if raw_projects.is_empty()
        && opt_str(args, "state_dir").is_none()
        && let Some(root) =
            active_root.filter(|r| !engine::state::is_plugin_dir_with_env(r, env) && r.is_dir())
    {
        raw_projects.push(root.display().to_string());
    }

    let mut projects: Vec<PathBuf> = Vec::with_capacity(raw_projects.len());
    for raw in &raw_projects {
        let canon = engine::validate_project_dir(raw)?;
        if !projects.contains(&canon) {
            projects.push(canon);
        }
    }
    let mut custody_projects = projects.clone();
    if custody_projects.is_empty()
        && let Some(ref root) = custody_root
    {
        custody_projects.push(root.clone());
    }
    let explicit_state = opt_str(args, "state_dir");
    if projects.is_empty() && explicit_state.is_none() {
        let state_dir =
            validate_portfolio_state_dir_checked_with_custody(&projects, &custody_projects, None)?;
        if let Some(raw_out) = opt_str(args, "out") {
            let _ = validate_portfolio_out_file(
                raw_out,
                &projects,
                &custody_projects,
                &state_dir,
                env,
            )?;
        }
        let locate_res = engine::locator::locate_engine_local_with_env_and_control(env, cancelled)
            .map_err(|e| sanitize_diagnostic_text(&e));
        check_cancelled(cancelled)?;
        let engine_ready = locate_res?.is_some();
        return Ok(json!({
            "ok": true,
            "projects_total": 0,
            "projects": [],
            "needs_project_selection": true,
            "engine_ready": engine_ready,
            "state_dir": state_dir,
        }));
    }

    let state_dir = resolve_portfolio_state_dir_checked_with_custody(
        &projects,
        &custody_projects,
        explicit_state,
    )?;
    let scope = portfolio_cache_scope(&projects, args);

    let out_file = opt_str(args, "out")
        .map(|raw_out| {
            validate_portfolio_out_file(raw_out, &projects, &custody_projects, &state_dir, env)
        })
        .transpose()?;

    let mut cli = CliArgs::new("portfolio");
    cli.push_path("--state-dir", &state_dir);
    for proj in &projects {
        cli.push_path("--project", proj);
    }
    cli.push_safe_str(args, "cve", "--cve")?;
    cli.push_joined_list(args, "deny_license", "--deny-license")?;
    cli.push_safe_str(args, "package", "--package")?;
    cli.push_safe_str(args, "search", "--search")?;
    cli.push_safe_str(args, "sort", "--sort")?;
    cli.push_bool_flag(args, "dsse", "--dsse");
    cli.push_bool_flag(args, "scan", "--scan");
    cli.push_safe_str(args, "format", "--format")?;
    if let Some(ref p) = out_file {
        cli.push_path("--out", p);
    }

    let engine = ensure_engine_checked_with_env(true, env, cancelled)?;
    let (exit_code, stdout, warnings) =
        run_appsec_raw_with_progress(&engine, &cli.0, false, timeout, cancelled, on_progress)?;
    if let Some(p) = out_file {
        let parsed = parse_json_or_wrap(&stdout);
        let ok_flag = parsed.get("ok").and_then(Value::as_bool).unwrap_or(true);
        let mut resp = json!({
            "ok": ok_flag,
            "out": p,
            "format": opt_str(args, "format").unwrap_or("json"),
            "state_dir": state_dir,
            "exit_code": exit_code,
            "projects_total": projects.len(),
            "result": parsed,
        });
        attach_stderr_warnings(&mut resp, &warnings);
        return Ok(enforce_payload_budget(resp));
    }
    match opt_str(args, "format") {
        Some("md") => {
            let mut resp = json!({
                "ok": true,
                "format": "md",
                "state_dir": state_dir,
                "markdown": stdout,
            });
            attach_stderr_warnings(&mut resp, &warnings);
            Ok(enforce_payload_budget(resp))
        }
        Some(fmt @ ("dsse" | "intoto")) => {
            let mut parsed = parse_json_or_wrap(&stdout);
            attach_stderr_warnings(&mut parsed, &warnings);
            if let Some(obj) = parsed.as_object_mut() {
                obj.entry("format".to_string())
                    .or_insert_with(|| json!(fmt));
            }
            let enriched = attach_state_metadata(
                parsed,
                &state_dir,
                projects.first().map(PathBuf::as_path),
                Some(exit_code),
            );
            Ok(enforce_payload_budget(enriched))
        }
        _ => {
            let mut parsed = parse_json_or_wrap(&stdout);
            attach_stderr_warnings(&mut parsed, &warnings);
            let enriched = attach_state_metadata(
                parsed,
                &state_dir,
                projects.first().map(PathBuf::as_path),
                Some(exit_code),
            );
            cache_tool_payload_scoped(
                &state_dir,
                projects.first().map(PathBuf::as_path),
                &scope,
                CacheKind::Portfolio,
                &enriched,
            );
            Ok(filter_named_array_payload(enriched, "projects", args))
        }
    }
}

fn handle_sync_threat_intel(
    args: &Value,
    active_root: Option<&Path>,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
    on_progress: Option<ChildProgressCallback<'_>>,
) -> Result<Value, String> {
    check_cancelled(cancelled)?;
    let env = &engine::env::SystemEnv;
    let project = opt_str(args, "project")
        .map(engine::validate_project_dir)
        .transpose()?;
    let custody_projects: Vec<PathBuf> = project
        .clone()
        .or_else(|| validated_active_root(active_root, env))
        .into_iter()
        .collect();
    let state_dir = resolve_threat_intel_state_dir_checked_with_custody_and_env(
        project.as_deref(),
        &custody_projects,
        opt_str(args, "state_dir"),
        env,
    )?;

    let mut cli = CliArgs::new("sync-threat-intel");
    cli.push_path("--state-dir", &state_dir);
    if let Some(ref proj) = project {
        cli.push_path("--project", proj);
    }
    cli.push_safe_str(args, "preset", "--preset")?;
    cli.push_joined_list(args, "feeds", "--feeds")?;
    cli.push_safe_str(args, "feed", "--feed")?;
    if let Some(raw_url) = opt_str(args, "url") {
        let valid_url = validate_https_feed_url(raw_url)?;
        cli.push_raw("--url");
        cli.push_raw(valid_url);
    }
    if let Some(bundle) = opt_str(args, "bundle") {
        let validated = validate_input_file_path_with_state(
            bundle,
            "bundle",
            project.as_deref(),
            Some(&state_dir),
        )?;
        cli.push_path("--bundle", &validated);
    }
    cli.push_bool_flag(args, "dry_run", "--dry-run");

    let engine = ensure_engine_checked_with_env(true, &engine::env::SystemEnv, cancelled)?;
    let (code, mut val, warnings) =
        run_appsec_json_with_progress(&engine, &cli.0, false, timeout, cancelled, on_progress)?;
    attach_stderr_warnings(&mut val, &warnings);
    Ok(enforce_payload_budget(attach_state_metadata(
        val,
        &state_dir,
        project.as_deref(),
        Some(code),
    )))
}

fn is_reintroduced_finding(item: &Value) -> bool {
    item.get("reintroduced").and_then(Value::as_bool) == Some(true)
        || item.get("new").and_then(Value::as_bool) == Some(true)
        || item.get("status").and_then(Value::as_str).is_some_and(|s| {
            let trimmed = s.trim();
            trimmed.eq_ignore_ascii_case("reintroduced")
                || trimmed.eq_ignore_ascii_case("regressed")
                || trimmed.eq_ignore_ascii_case("new")
        })
}

fn non_empty_trimmed(val: Option<&Value>) -> Option<&str> {
    val.and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn extract_vex_obj_token(val: Option<&Value>, allow_string: bool) -> Option<&str> {
    match val? {
        Value::Object(map) => {
            non_empty_trimmed(map.get("state")).or_else(|| non_empty_trimmed(map.get("status")))
        }
        Value::String(s) if allow_string => {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then_some(trimmed)
        }
        _ => None,
    }
}

fn is_vex_status_token(status: &str) -> bool {
    let mut norm = String::with_capacity(status.len());
    let mut prev_underscore = false;
    for ch in status.trim().chars() {
        if ch == '-' || ch.is_ascii_whitespace() {
            if !prev_underscore {
                norm.push('_');
                prev_underscore = true;
            }
        } else {
            for lc in ch.to_lowercase() {
                norm.push(lc);
            }
            prev_underscore = false;
        }
    }
    matches!(
        norm.as_str(),
        "not_affected"
            | "vex_not_affected"
            | "under_investigation"
            | "in_triage"
            | "false_positive"
            | "affected"
            | "exploitable"
            | "resolved_with_pedigree"
            | "vex_suppressed"
    ) || norm.starts_with("vex_")
        || norm.starts_with("vex:")
}

fn finding_has_vex_state(item: &Value) -> bool {
    let explicit = non_empty_trimmed(item.get("vex_state"))
        .or_else(|| extract_vex_obj_token(item.get("vex"), true))
        .or_else(|| non_empty_trimmed(item.pointer("/properties/vex_state")))
        .or_else(|| extract_vex_obj_token(item.pointer("/properties/vex"), false));

    if explicit.is_some_and(|tok| {
        !tok.eq_ignore_ascii_case("none")
            && !tok.eq_ignore_ascii_case("null")
            && !tok.eq_ignore_ascii_case("unset")
    }) {
        return true;
    }

    item.get("status")
        .and_then(Value::as_str)
        .is_some_and(is_vex_status_token)
}

fn compute_receipts_count(scan_or_gate: Option<&Value>) -> usize {
    let Some(val) = scan_or_gate else {
        return 0;
    };
    val.pointer("/secret_audit/receipts")
        .and_then(Value::as_array)
        .map(Vec::len)
        .or_else(|| {
            val.pointer("/secret_audit/receipts_count")
                .and_then(Value::as_u64)
                .map(|n| n as usize)
        })
        .unwrap_or(0)
}

fn materialize_crosswalk_control(
    ctrl: &Value,
    fw_id: Option<&str>,
    fw_title: Option<&str>,
) -> Value {
    let mut item = ctrl.clone();
    if let Some(obj) = item.as_object_mut() {
        if !obj.contains_key("framework")
            && let Some(id) = fw_id
        {
            obj.insert("framework".to_string(), json!(id));
        }
        if !obj.contains_key("framework_title")
            && let Some(title) = fw_title
        {
            obj.insert("framework_title".to_string(), json!(title));
        }
    }
    item
}

fn extract_crosswalk_frameworks_summary(payload: &Value) -> Option<Value> {
    match payload.get("frameworks") {
        Some(Value::Array(fws)) => {
            let stripped: Vec<Value> = fws
                .iter()
                .map(|fw| match fw.as_object() {
                    Some(obj) => {
                        let mut m = obj.clone();
                        m.remove("controls");
                        Value::Object(m)
                    }
                    None => fw.clone(),
                })
                .collect();
            Some(Value::Array(stripped))
        }
        Some(other) if !other.is_null() => Some(other.clone()),
        _ => None,
    }
}

fn compact_gap_summary(payload: &Value) -> Option<Value> {
    let gs = payload.get("gap_summary")?;
    let Some(obj) = gs.as_object() else {
        return (!gs.is_null()).then(|| gs.clone());
    };
    let mut out = serde_json::Map::new();
    for k in ["total_gaps", "by_framework"] {
        if let Some(v) = obj.get(k) {
            out.insert(k.to_string(), v.clone());
        }
    }
    if let Some(gaps) = obj.get("gaps").and_then(Value::as_array) {
        out.insert(
            "gaps".to_string(),
            Value::Array(gaps.iter().take(25).cloned().collect()),
        );
    }
    Some(Value::Object(out))
}

struct CrosswalkPageMeta {
    standard_version: String,
    available_versions: Vec<String>,
    summary: Option<Value>,
    frameworks: Option<Value>,
    gap_summary: Option<Value>,
}

struct UiPageFilters {
    search_lc: Option<String>,
    min_sev: Option<u8>,
    kev_only: bool,
    sla_breached: bool,
    reintroduced: bool,
    vex_only: bool,
    exclude_vex: bool,
    framework_filter: Option<String>,
    status_filter: Option<String>,
}

fn item_matches_non_crosswalk_filters(item: &Value, kind: &str, filters: &UiPageFilters) -> bool {
    if let Some(min_rank) = filters.min_sev {
        let item_sev = item
            .get("severity")
            .or_else(|| item.get("max_severity"))
            .or_else(|| item.get("risk_level"))
            .and_then(Value::as_str);
        if item_sev.is_some_and(|s| severity_rank(s) < min_rank)
            || (kind == "findings" && item_sev.is_none())
        {
            return false;
        }
    }
    if kind == "findings" {
        if filters.kev_only && item.get("kev").and_then(Value::as_bool) != Some(true) {
            return false;
        }
        if filters.sla_breached && item.get("sla_breached").and_then(Value::as_bool) != Some(true) {
            return false;
        }
        if filters.reintroduced && !is_reintroduced_finding(item) {
            return false;
        }
        if filters.vex_only && !finding_has_vex_state(item) {
            return false;
        }
        if filters.exclude_vex && finding_has_vex_state(item) {
            return false;
        }
    }
    if matches!(kind, "domain_audit" | "redteam")
        && let Some(st) = filters.status_filter.as_deref()
    {
        let item_st = item
            .get("verdict")
            .or_else(|| item.get("status"))
            .and_then(Value::as_str);
        if !item_st.is_some_and(|s| s.eq_ignore_ascii_case(st)) {
            return false;
        }
    }
    if let Some(needle) = filters.search_lc.as_deref() {
        return value_contains_icase(item, needle);
    }
    true
}

fn crosswalk_control_matches(
    ctrl: &Value,
    fw_id: Option<&str>,
    fw_title: Option<&str>,
    filters: &UiPageFilters,
) -> bool {
    if let Some(min_rank) = filters.min_sev {
        let item_sev = ctrl
            .get("severity")
            .or_else(|| ctrl.get("max_severity"))
            .or_else(|| ctrl.get("risk_level"))
            .and_then(Value::as_str);
        if item_sev.is_some_and(|s| severity_rank(s) < min_rank) {
            return false;
        }
    }
    if let Some(fw) = filters.framework_filter.as_deref() {
        let eff_fw = ctrl.get("framework").and_then(Value::as_str).or(fw_id);
        if !eff_fw.is_some_and(|s| s.eq_ignore_ascii_case(fw)) {
            return false;
        }
    }
    if let Some(st) = filters.status_filter.as_deref() {
        let matches_st = ctrl
            .get("status")
            .and_then(Value::as_str)
            .is_some_and(|s| s.eq_ignore_ascii_case(st));
        if !matches_st {
            return false;
        }
    }
    if let Some(needle) = filters.search_lc.as_deref() {
        if value_contains_icase(ctrl, needle) {
            return true;
        }
        let has_fw_key = ctrl
            .as_object()
            .is_some_and(|m| m.contains_key("framework"));
        let has_fw_title_key = ctrl
            .as_object()
            .is_some_and(|m| m.contains_key("framework_title"));
        return (!has_fw_key && fw_id.is_some_and(|s| s.to_ascii_lowercase().contains(needle)))
            || (!has_fw_title_key
                && fw_title.is_some_and(|s| s.to_ascii_lowercase().contains(needle)));
    }
    true
}

fn slice_crosswalk_page(
    payload: &Value,
    offset: usize,
    limit: usize,
    filters: &UiPageFilters,
    sort_spec: Option<(&str, bool)>,
) -> (usize, usize, usize, Vec<Value>) {
    let mut total = 0usize;
    let mut matched: Vec<(&Value, Option<&str>, Option<&str>)> = Vec::new();
    if let Some(fws) = payload.get("frameworks").and_then(Value::as_array) {
        for fw in fws {
            let fw_id = fw
                .get("id")
                .or_else(|| fw.get("framework"))
                .and_then(Value::as_str);
            let fw_title = fw.get("title").and_then(Value::as_str);
            if let Some(controls) = fw.get("controls").and_then(Value::as_array) {
                total += controls.len();
                for ctrl in controls {
                    if crosswalk_control_matches(ctrl, fw_id, fw_title, filters) {
                        matched.push((ctrl, fw_id, fw_title));
                    }
                }
            }
        }
    } else if let Some(controls) = payload.get("controls").and_then(Value::as_array) {
        total = controls.len();
        for ctrl in controls {
            if crosswalk_control_matches(ctrl, None, None, filters) {
                matched.push((ctrl, None, None));
            }
        }
    }
    let filtered_total = matched.len();
    let start = offset.min(filtered_total);
    let end = start.saturating_add(limit).min(filtered_total);
    let items = if let Some((field, asc)) = sort_spec {
        let mut materialized: Vec<Value> = matched
            .into_iter()
            .map(|(ctrl, fw_id, fw_title)| materialize_crosswalk_control(ctrl, fw_id, fw_title))
            .collect();
        materialized.sort_by(|a, b| {
            let ord = compare_ui_items(a, b, field);
            if asc { ord } else { ord.reverse() }
        });
        materialized.drain(start..end).collect()
    } else {
        matched[start..end]
            .iter()
            .map(|&(ctrl, fw_id, fw_title)| materialize_crosswalk_control(ctrl, fw_id, fw_title))
            .collect()
    };
    (total, filtered_total, start, items)
}

fn parse_ui_sort_spec(
    sort_raw: Option<&str>,
    dir_raw: Option<&str>,
) -> Option<(&'static str, bool)> {
    let raw = sort_raw.map(str::trim).filter(|s| !s.is_empty())?;
    let lc = raw.to_ascii_lowercase();
    if matches!(lc.as_str(), "default" | "none") {
        return None;
    }
    let (base, suffix_asc) = if let Some(b) = lc.strip_suffix("_asc") {
        (b, Some(true))
    } else if let Some(b) = lc.strip_suffix("_desc") {
        (b, Some(false))
    } else {
        (lc.as_str(), None)
    };
    let canonical = match base {
        "severity" => "severity",
        "rule" => "rule",
        "file" => "file",
        "risk" => "risk",
        "location" => "location",
        "key" => "key",
        "git" => "git",
        "open" => "open",
        "asvs" => "asvs",
        "name" => "name",
        "sla" => "sla",
        "kev" => "kev",
        _ => return None,
    };
    let explicit_asc = dir_raw.and_then(|d| match d.trim().to_ascii_lowercase().as_str() {
        "asc" => Some(true),
        "desc" => Some(false),
        _ => None,
    });
    let default_asc = matches!(
        canonical,
        "rule" | "file" | "location" | "key" | "name" | "asvs"
    );
    let asc = suffix_asc.or(explicit_asc).unwrap_or(default_asc);
    Some((canonical, asc))
}

fn item_f64_or(item: &Value, keys: &[&str], default: f64) -> f64 {
    for k in keys {
        if let Some(v) = item.get(*k).and_then(Value::as_f64)
            && v.is_finite()
        {
            return v;
        }
    }
    default
}

fn item_u64_or(item: &Value, keys: &[&str], default: u64) -> u64 {
    for k in keys {
        if let Some(v) = item.get(*k).and_then(Value::as_u64) {
            return v;
        }
    }
    default
}

fn item_str_lc(item: &Value, keys: &[&str]) -> String {
    for k in keys {
        if let Some(s) = item.get(*k).and_then(Value::as_str) {
            return s.to_ascii_lowercase();
        }
    }
    String::new()
}

fn finding_risk_score(item: &Value) -> f64 {
    if let Some(score) = item.get("risk_score").and_then(Value::as_f64)
        && score.is_finite()
    {
        return score;
    }
    let epss = item_f64_or(item, &["epss_score", "epss"], 0.0);
    let sla_boost = if item.get("sla_breached").and_then(Value::as_bool) == Some(true) {
        40.0
    } else if item.get("sla_warning").and_then(Value::as_bool) == Some(true) {
        20.0
    } else {
        0.0
    };
    let kev_boost = if item.get("kev").and_then(Value::as_bool) == Some(true) {
        30.0
    } else {
        0.0
    };
    let sev = item
        .get("severity")
        .or_else(|| item.get("max_severity"))
        .or_else(|| item.get("risk_level"))
        .or_else(|| item.get("level"))
        .and_then(Value::as_str)
        .map_or(0.0, |s| f64::from(severity_rank(s)) * 4.0);
    sla_boost + kev_boost + epss * 20.0 + sev
}

fn compare_ui_items(a: &Value, b: &Value, field: &str) -> CmpOrdering {
    match field {
        "severity" => {
            let sa = a
                .get("severity")
                .or_else(|| a.get("max_severity"))
                .or_else(|| a.get("risk_level"))
                .or_else(|| a.get("level"))
                .and_then(Value::as_str)
                .map_or(0, severity_rank);
            let sb = b
                .get("severity")
                .or_else(|| b.get("max_severity"))
                .or_else(|| b.get("risk_level"))
                .or_else(|| b.get("level"))
                .and_then(Value::as_str)
                .map_or(0, severity_rank);
            sa.cmp(&sb)
                .then_with(|| finding_risk_score(a).total_cmp(&finding_risk_score(b)))
        }
        "rule" => item_str_lc(a, &["rule_id", "control_id", "probe_id", "check_id", "id"]).cmp(
            &item_str_lc(b, &["rule_id", "control_id", "probe_id", "check_id", "id"]),
        ),
        "file" | "location" => item_str_lc(a, &["file", "path"])
            .cmp(&item_str_lc(b, &["file", "path"]))
            .then_with(|| {
                item_u64_or(a, &["line", "start_line"], 0).cmp(&item_u64_or(
                    b,
                    &["line", "start_line"],
                    0,
                ))
            }),
        "risk" => finding_risk_score(a)
            .total_cmp(&finding_risk_score(b))
            .then_with(|| {
                item_f64_or(a, &["epss_score", "epss"], 0.0).total_cmp(&item_f64_or(
                    b,
                    &["epss_score", "epss"],
                    0.0,
                ))
            })
            .then_with(|| {
                (a.get("sla_breached").and_then(Value::as_bool) == Some(true))
                    .cmp(&(b.get("sla_breached").and_then(Value::as_bool) == Some(true)))
            }),
        "key" => item_str_lc(a, &["key_name", "secret_label", "rule_id", "id"]).cmp(&item_str_lc(
            b,
            &["key_name", "secret_label", "rule_id", "id"],
        )),
        "git" => (a.get("git_tracked").and_then(Value::as_bool) == Some(true))
            .cmp(&(b.get("git_tracked").and_then(Value::as_bool) == Some(true))),
        "open" => item_u64_or(a, &["open_findings", "findings_count"], 0).cmp(&item_u64_or(
            b,
            &["open_findings", "findings_count"],
            0,
        )),
        "asvs" => item_f64_or(a, &["asvs_readiness_pct", "owasp_readiness_pct"], 0.0).total_cmp(
            &item_f64_or(b, &["asvs_readiness_pct", "owasp_readiness_pct"], 0.0),
        ),
        "name" => item_str_lc(a, &["name", "title", "project", "control_id", "path"]).cmp(
            &item_str_lc(b, &["name", "title", "project", "control_id", "path"]),
        ),
        "sla" => item_u64_or(a, &["sla_breached_count"], 0).cmp(&item_u64_or(
            b,
            &["sla_breached_count"],
            0,
        )),
        "kev" => {
            item_u64_or(a, &["kev_open_count"], 0).cmp(&item_u64_or(b, &["kev_open_count"], 0))
        }
        _ => CmpOrdering::Equal,
    }
}

fn slice_array_page(
    source_slice: &[Value],
    kind: &str,
    offset: usize,
    limit: usize,
    filters: &UiPageFilters,
    sort_spec: Option<(&str, bool)>,
) -> (usize, usize, usize, Vec<Value>) {
    let total = source_slice.len();
    let mut matched: Vec<&Value> = source_slice
        .iter()
        .filter(|item| item_matches_non_crosswalk_filters(item, kind, filters))
        .collect();
    if let Some((field, asc)) = sort_spec {
        // Stable sort preserves original server order on equal keys.
        matched.sort_by(|&a, &b| {
            let ord = compare_ui_items(a, b, field);
            if asc { ord } else { ord.reverse() }
        });
    }
    let filtered_total = matched.len();
    let start = offset.min(filtered_total);
    let end = start.saturating_add(limit).min(filtered_total);
    let items = matched[start..end]
        .iter()
        .map(|&item| item.clone())
        .collect();
    (total, filtered_total, start, items)
}

fn handle_ui_findings_page_with_control(
    args: &Value,
    active_root: Option<&Path>,
    cancelled: Option<&AtomicBool>,
) -> Result<Value, String> {
    check_cancelled(cancelled)?;
    let kind = opt_str(args, "kind").unwrap_or("findings");
    let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(50)
        .clamp(1, 200) as usize;
    let sort_spec = parse_ui_sort_spec(opt_str(args, "sort"), opt_str(args, "sort_dir"));
    let requested_std = if kind == "crosswalk" {
        opt_str(args, "standard")
            .or_else(|| opt_str(args, "asvs_version"))
            .map(normalize_asvs_standard)
            .transpose()?
    } else {
        None
    };
    let filters = UiPageFilters {
        search_lc: opt_str(args, "search").map(str::to_ascii_lowercase),
        min_sev: opt_str(args, "severity")
            .filter(|s| !s.eq_ignore_ascii_case("all"))
            .map(severity_rank),
        kev_only: opt_bool(args, "kev_only") == Some(true),
        sla_breached: opt_bool(args, "sla_breached") == Some(true),
        reintroduced: opt_bool(args, "reintroduced") == Some(true),
        vex_only: opt_bool(args, "vex_only") == Some(true),
        exclude_vex: opt_bool(args, "exclude_vex") == Some(true),
        framework_filter: opt_str(args, "framework")
            .filter(|s| !s.eq_ignore_ascii_case("all"))
            .map(str::to_ascii_lowercase),
        status_filter: opt_str(args, "status")
            .filter(|s| !s.eq_ignore_ascii_case("all"))
            .map(str::to_ascii_lowercase),
    };

    let explicit_project = opt_str(args, "project");
    let explicit_state = opt_str(args, "state_dir");
    let active_valid = validated_active_root(active_root, &engine::env::SystemEnv);
    let proj_opt = match explicit_project {
        Some(p) => Some(engine::validate_project_dir(p)?),
        None if explicit_state.is_none() => active_valid.clone(),
        None => None,
    };
    let mut custody_projects: Vec<PathBuf> = proj_opt.iter().cloned().collect();
    if custody_projects.is_empty()
        && let Some(ref ar) = active_valid
    {
        custody_projects.push(ar.clone());
    }

    let resolved_state = if kind == "portfolio" && explicit_state.is_none() {
        None
    } else {
        match (explicit_state, proj_opt.as_deref()) {
            (Some(sd), proj) => {
                peek_state_dir_no_create_with_custody(proj, &custody_projects, Some(sd), true)?
            }
            (None, Some(proj)) => {
                peek_state_dir_no_create_with_custody(Some(proj), &custody_projects, None, false)?
            }
            (None, None) => None,
        }
    };

    let allow_latest_fallback = proj_opt.is_none() && explicit_state.is_none();
    let requested_framework = if kind == "crosswalk" {
        opt_str(args, "framework")
    } else {
        None
    };
    let resp = with_cached_entry_for_ui_scoped(
        resolved_state.as_deref(),
        proj_opt.as_deref(),
        kind,
        requested_std,
        requested_framework,
        false,
        allow_latest_fallback,
        |entry_opt, avail_versions| {
            let Some(entry) = entry_opt else {
                let mut miss = json!({
                    "ok": true,
                    "kind": kind,
                    "cached": false,
                    "total": 0,
                    "filtered_total": 0,
                    "returned": 0,
                    "offset": offset,
                    "limit": limit,
                    "has_more": false,
                    "items": [],
                });
                if kind == "domain_audit"
                    && let Some(obj) = miss.as_object_mut()
                {
                    obj.insert("total_checks".to_string(), json!(0));
                    obj.insert("returned_checks".to_string(), json!(0));
                    obj.insert("total_findings".to_string(), json!(0));
                    obj.insert("returned_findings".to_string(), json!(0));
                }
                if kind == "crosswalk"
                    && let Some(obj) = miss.as_object_mut()
                {
                    if let Some(std_ver) = requested_std {
                        obj.insert("standard_version".to_string(), json!(std_ver));
                    }
                    obj.insert("available_versions".to_string(), json!(avail_versions));
                }
                return miss;
            };

            let mut cached_at: Option<String> = None;
            let mut source_tool: Option<String> = None;
            let mut severity_counts: Option<Value> = None;
            let mut receipts_count: Option<usize> = None;
            let mut gate_summary: Option<Value> = None;
            let mut crosswalk_meta: Option<CrosswalkPageMeta> = None;
            let mut domain_audit_summary: Option<Value> = None;

            let (total, filtered_total, start, items) = match kind {
                "secret_receipts" => {
                    cached_at = entry.scan_cached_at.clone();
                    source_tool = entry.scan_source_tool.clone();
                    let slice = entry
                        .scan_or_gate
                        .as_ref()
                        .and_then(|v| v.pointer("/secret_audit/receipts"))
                        .and_then(Value::as_array)
                        .map_or(&[][..], Vec::as_slice);
                    slice_array_page(slice, kind, offset, limit, &filters, sort_spec)
                }
                "portfolio" => {
                    cached_at = entry.portfolio_cached_at.clone();
                    source_tool = Some("appsec_portfolio".to_string());
                    let slice = entry
                        .portfolio
                        .as_ref()
                        .and_then(|v| v.get("projects"))
                        .and_then(Value::as_array)
                        .map_or(&[][..], Vec::as_slice);
                    slice_array_page(slice, kind, offset, limit, &filters, sort_spec)
                }
                "domain_audit" => {
                    cached_at = entry.domain_audit_cached_at.clone();
                    source_tool = Some("appsec_domain_audit".to_string());
                    domain_audit_summary = entry
                        .domain_audit
                        .as_ref()
                        .and_then(|v| v.get("summary"))
                        .filter(|v| !v.is_null())
                        .cloned();
                    let slice = entry.domain_audit.as_ref().map_or(&[][..], |v| {
                        extract_array_slice(v, &["checks", "findings", "results"])
                    });
                    slice_array_page(slice, kind, offset, limit, &filters, sort_spec)
                }
                "redteam" => {
                    cached_at = entry.redteam_cached_at.clone();
                    source_tool = Some("appsec_redteam".to_string());
                    let slice = entry.redteam.as_ref().map_or(&[][..], |v| {
                        extract_array_slice(v, &["probes", "results", "findings"])
                    });
                    slice_array_page(slice, kind, offset, limit, &filters, sort_spec)
                }
                "crosswalk" => {
                    let cw = requested_std
                        .and_then(|v| entry.crosswalks.get(v))
                        .or_else(|| {
                            entry
                                .latest_crosswalk_version
                                .as_deref()
                                .and_then(|v| entry.crosswalks.get(v))
                        })
                        .or_else(|| entry.crosswalks.values().next());
                    if let Some(cw) = cw {
                        cached_at = Some(cw.cached_at.clone());
                        source_tool = Some("appsec_crosswalk".to_string());
                        crosswalk_meta = Some(CrosswalkPageMeta {
                            standard_version: cw.standard_version.clone(),
                            available_versions: avail_versions.to_vec(),
                            summary: cw.payload.get("summary").filter(|v| !v.is_null()).cloned(),
                            frameworks: extract_crosswalk_frameworks_summary(&cw.payload),
                            gap_summary: compact_gap_summary(&cw.payload),
                        });
                        slice_crosswalk_page(&cw.payload, offset, limit, &filters, sort_spec)
                    } else {
                        (0, 0, 0, Vec::new())
                    }
                }
                _ => {
                    cached_at = entry.scan_cached_at.clone();
                    source_tool = entry.scan_source_tool.clone();
                    receipts_count = Some(compute_receipts_count(entry.scan_or_gate.as_ref()));
                    gate_summary = entry
                        .gate
                        .as_ref()
                        .map(|g| build_compact_gate_summary(g, entry.gate_cached_at.as_deref()));
                    let slice = entry
                        .scan_or_gate
                        .as_ref()
                        .and_then(|v| v.get("findings"))
                        .and_then(Value::as_array)
                        .map_or(&[][..], Vec::as_slice);
                    severity_counts = Some(compute_severity_counts(slice));
                    slice_array_page(slice, kind, offset, limit, &filters, sort_spec)
                }
            };

            let returned = items.len();
            let end = start.saturating_add(returned);
            let mut filters_obj = serde_json::Map::new();
            filters_obj.insert(
                "severity".to_string(),
                json!(opt_str(args, "severity").unwrap_or("all")),
            );
            if let Some(s) = opt_str(args, "search") {
                filters_obj.insert("search".to_string(), json!(s));
            }
            if kind == "findings" {
                filters_obj.insert("kev_only".to_string(), json!(filters.kev_only));
                filters_obj.insert("sla_breached".to_string(), json!(filters.sla_breached));
                filters_obj.insert("reintroduced".to_string(), json!(filters.reintroduced));
                filters_obj.insert("vex_only".to_string(), json!(filters.vex_only));
                filters_obj.insert("exclude_vex".to_string(), json!(filters.exclude_vex));
            }
            if let Some(fw) = opt_str(args, "framework") {
                filters_obj.insert("framework".to_string(), json!(fw));
            }
            if let Some(st) = opt_str(args, "status") {
                filters_obj.insert("status".to_string(), json!(st));
            }
            if let Some((field, asc)) = sort_spec {
                filters_obj.insert("sort".to_string(), json!(field));
                filters_obj.insert(
                    "sort_dir".to_string(),
                    json!(if asc { "asc" } else { "desc" }),
                );
            }

            let mut resp = json!({
                "ok": true,
                "kind": kind,
                "cached": true,
                "state_dir": entry.state_dir,
                "project": entry.project,
                "total": total,
                "filtered_total": filtered_total,
                "returned": returned,
                "offset": start,
                "limit": limit,
                "has_more": end < filtered_total,
                "filters": Value::Object(filters_obj),
                "items": items,
            });
            if let Some(obj) = resp.as_object_mut() {
                if kind == "domain_audit" {
                    obj.insert("total_checks".to_string(), json!(total));
                    obj.insert("returned_checks".to_string(), json!(returned));
                    obj.insert("total_findings".to_string(), json!(total));
                    obj.insert("returned_findings".to_string(), json!(returned));
                    obj.insert("ui_page_available".to_string(), json!(true));
                    if let Some(s) = domain_audit_summary {
                        obj.insert("summary".to_string(), s);
                    }
                }
                if let Some(ts) = cached_at {
                    obj.insert("cached_at".to_string(), json!(ts));
                }
                if let Some(tool) = source_tool {
                    obj.insert("source_tool".to_string(), json!(tool));
                }
                if let Some(counts) = severity_counts {
                    obj.insert("severity_counts".to_string(), counts);
                }
                if let Some(rc) = receipts_count {
                    obj.insert("receipts_count".to_string(), json!(rc));
                    obj.insert(
                        "gate_summary".to_string(),
                        gate_summary.unwrap_or(Value::Null),
                    );
                }
                if let Some(cw_meta) = crosswalk_meta {
                    obj.insert(
                        "standard_version".to_string(),
                        json!(cw_meta.standard_version),
                    );
                    obj.insert(
                        "available_versions".to_string(),
                        json!(cw_meta.available_versions),
                    );
                    if let Some(s) = cw_meta.summary {
                        obj.insert("summary".to_string(), s);
                    }
                    if let Some(fws) = cw_meta.frameworks {
                        obj.insert("frameworks".to_string(), fws);
                    }
                    if let Some(gs) = cw_meta.gap_summary {
                        obj.insert("gap_summary".to_string(), gs);
                    }
                }
            }
            resp
        },
    );
    let mut budgeted = enforce_payload_budget(resp);
    if budgeted.get("cached").and_then(Value::as_bool) == Some(true)
        && budgeted.get("items").and_then(Value::as_array).is_some()
    {
        let start_idx = budgeted.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
        let filtered_tot = budgeted
            .get("filtered_total")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| {
                budgeted
                    .get("items")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len) as u64
            }) as usize;
        let sync_page_counts = |v: &mut Value| {
            let actual_returned = v.get("items").and_then(Value::as_array).map_or(0, Vec::len);
            if let Some(obj) = v.as_object_mut() {
                obj.insert("returned".to_string(), json!(actual_returned));
                if kind == "domain_audit" {
                    obj.insert("returned_checks".to_string(), json!(actual_returned));
                    obj.insert("returned_findings".to_string(), json!(actual_returned));
                }
                obj.insert(
                    "has_more".to_string(),
                    json!(start_idx.saturating_add(actual_returned) < filtered_tot),
                );
            }
        };
        sync_page_counts(&mut budgeted);
        for _ in 0..4 {
            if serde_json::to_vec(&budgeted).is_ok_and(|v| v.len() <= MAX_STRUCTURED_BYTES) {
                break;
            }
            let popped = budgeted
                .get_mut("items")
                .and_then(Value::as_array_mut)
                .is_some_and(|arr| arr.pop().is_some());
            if !popped {
                break;
            }
            sync_page_counts(&mut budgeted);
        }
        budgeted = ensure_within_structured_budget(budgeted);
        sync_page_counts(&mut budgeted);
    } else {
        budgeted = ensure_within_structured_budget(budgeted);
    }
    Ok(budgeted)
}

#[cfg(test)]
fn handle_ui_findings_page(args: &Value, active_root: Option<&Path>) -> Result<Value, String> {
    handle_ui_findings_page_with_control(args, active_root, None)
}

fn verify_safe_existing_private_file_meta(
    meta: &fs::Metadata,
    path: &Path,
    label: &str,
) -> Result<(), String> {
    if meta.file_type().is_symlink() {
        return Err(format!("Refusing symlinked {label} `{}`.", path.display()));
    }
    if !meta.is_file() {
        return Err(format!(
            "{label} `{}` is not a regular file.",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Some((my_uid, my_gid)) = engine::state::current_unix_uid_and_gid() else {
            return Err(format!(
                "Refusing {label} `{}`: unable to verify owner UID/GID.",
                path.display()
            ));
        };
        if meta.uid() != my_uid {
            return Err(format!(
                "Refusing {label} `{}` owned by foreign UID {} (expected {my_uid}).",
                path.display(),
                meta.uid()
            ));
        }
        let mode = meta.mode();
        if mode & 0o002 != 0 {
            return Err(format!(
                "Refusing world-writable {label} `{}` (mode {:04o}).",
                path.display(),
                mode & 0o777
            ));
        }
        if (mode & 0o020 != 0) && meta.gid() != my_gid {
            return Err(format!(
                "Refusing group-writable {label} `{}` with foreign GID {} (mode {:04o}).",
                path.display(),
                meta.gid(),
                mode & 0o777
            ));
        }
    }
    Ok(())
}

fn read_regular_nofollow_limited_with_privacy(
    path: &Path,
    max_bytes: u64,
    private_label: Option<&str>,
) -> Result<String, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("Failed inspecting `{}`: {e}", path.display()))?;
    if let Some(label) = private_label {
        verify_safe_existing_private_file_meta(&meta, path, label)?;
    } else {
        if meta.file_type().is_symlink() {
            return Err(format!("Refusing symlinked file `{}`.", path.display()));
        }
        if !meta.is_file() {
            return Err(format!("Path `{}` is not a regular file.", path.display()));
        }
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "File `{}` exceeds {max_bytes} byte limit.",
            path.display()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let nofollow = crate::engine::state::unix_o_nofollow();
        if nofollow != 0 {
            opts.custom_flags(nofollow);
        }
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("Failed opening `{}`: {e}", path.display()))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| format!("Failed inspecting `{}`: {e}", path.display()))?;
    if let Some(label) = private_label {
        verify_safe_existing_private_file_meta(&opened_meta, path, label)?;
    } else if !opened_meta.is_file() {
        return Err(format!(
            "File `{}` is not a valid bounded regular file.",
            path.display()
        ));
    }
    if opened_meta.len() > max_bytes {
        return Err(format!(
            "File `{}` exceeds {max_bytes} byte limit.",
            path.display()
        ));
    }
    let mut buf = Vec::with_capacity(opened_meta.len().min(max_bytes) as usize);
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed reading `{}`: {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "File `{}` exceeds {max_bytes} byte limit.",
            path.display()
        ));
    }
    String::from_utf8(buf).map_err(|e| format!("File `{}` is not valid UTF-8: {e}", path.display()))
}

fn read_regular_nofollow_limited(path: &Path, max_bytes: u64) -> Result<String, String> {
    read_regular_nofollow_limited_with_privacy(path, max_bytes, None)
}

fn read_private_regular_nofollow_limited(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> Result<String, String> {
    read_regular_nofollow_limited_with_privacy(path, max_bytes, Some(label))
}

fn is_safe_existing_dir_nofollow(dir: &Path) -> bool {
    !is_sensitive_secret_dir(&dir.to_string_lossy())
        && !path_inside_sensitive_dir(dir)
        && !is_sensitive_system_dir_path(dir)
        && !path_has_git_component(dir)
        && engine::state::verify_safe_existing_private_dir(dir, "AppSec directory", false).is_ok()
}

fn validate_safe_optional_subdir_within_base(base: &Path, sub: &Path) -> Result<bool, String> {
    let rel = sub.strip_prefix(base).map_err(|_| {
        format!(
            "Refusing directory `{}` outside `{}`.",
            sub.display(),
            base.display()
        )
    })?;
    let inspect_dir = |p: &Path| -> Result<Option<bool>, String> {
        match fs::symlink_metadata(p) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("Failed inspecting `{}`: {e}", p.display())),
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!("Refusing symlinked directory `{}`.", p.display()));
                }
                if !meta.is_dir() {
                    return Ok(Some(false));
                }
                if !is_safe_existing_dir_nofollow(p) {
                    return Err(format!(
                        "Refusing unsafe AppSec directory `{}`.",
                        p.display()
                    ));
                }
                Ok(Some(true))
            }
        }
    };
    match inspect_dir(base)? {
        None | Some(false) => return Ok(false),
        Some(true) => {}
    }
    let mut cur = base.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(part) => {
                cur.push(part);
                match inspect_dir(&cur)? {
                    None | Some(false) => return Ok(false),
                    Some(true) => {}
                }
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("Refusing traversal directory `{}`.", sub.display()));
            }
        }
    }
    let base_canon = fs::canonicalize(base)
        .map_err(|e| format!("Failed resolving `{}`: {e}", base.display()))?;
    let sub_canon =
        fs::canonicalize(sub).map_err(|e| format!("Failed resolving `{}`: {e}", sub.display()))?;
    if !engine::state::inside_dir(&sub_canon, &base_canon) {
        return Err(format!(
            "Refusing directory `{}` escaping `{}`.",
            sub.display(),
            base.display()
        ));
    }
    Ok(true)
}

fn resolve_ui_state_target(
    args: &Value,
    active_root: Option<&Path>,
    create_dir: bool,
) -> Result<(Option<PathBuf>, Option<PathBuf>), String> {
    let explicit_project = opt_str(args, "project");
    let explicit_state = opt_str(args, "state_dir");
    let active_valid = active_root
        .filter(|r| !engine::is_plugin_dir(r) && r.is_dir())
        .map(Path::to_path_buf);
    let project = match explicit_project {
        Some(p) => Some(engine::validate_project_dir(p)?),
        None if explicit_state.is_none() => active_valid.clone(),
        None => None,
    };
    let mut custody_projects: Vec<PathBuf> = project.iter().cloned().collect();
    if custody_projects.is_empty()
        && let Some(ref ar) = active_valid
    {
        custody_projects.push(ar.clone());
    }

    let state_dir = if create_dir {
        match (&project, explicit_state) {
            (Some(p), s) => Some(resolve_state_dir_checked(p, s)?),
            (None, s) => Some(resolve_threat_intel_state_dir_checked_with_custody_and_env(
                None,
                &custody_projects,
                s,
                &engine::env::SystemEnv,
            )?),
        }
    } else {
        peek_state_dir_no_create_with_custody(
            project.as_deref(),
            &custody_projects,
            explicit_state,
            false,
        )?
    };

    Ok((project, state_dir))
}

enum UiStateReadError {
    Corrupt(String),
    Fatal(String),
}

impl UiStateReadError {
    fn into_string(self) -> String {
        match self {
            Self::Corrupt(s) | Self::Fatal(s) => s,
        }
    }
}

fn acquire_ui_state_lock_file(
    state_dir: &Path,
    cancelled: Option<&AtomicBool>,
) -> Result<fs::File, String> {
    if !is_safe_existing_dir_nofollow(state_dir) {
        return Err(format!(
            "Refusing unsafe UI state directory `{}`.",
            state_dir.display()
        ));
    }
    let lock_path = state_dir.join(UI_STATE_LOCK_FILENAME);
    let file = engine::state::open_private_file_rw_nofollow(&lock_path, "UI state lock file")?;
    let deadline = Instant::now() + UI_STATE_LOCK_TIMEOUT;
    loop {
        check_cancelled(cancelled)?;
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(std::fs::TryLockError::WouldBlock) => {
                if Instant::now() >= deadline {
                    return Err(format!(
                        "Timed out acquiring lock on UI state `{}`.",
                        lock_path.display()
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(std::fs::TryLockError::Error(e)) => {
                return Err(format!(
                    "Failed locking UI state `{}`: {e}",
                    lock_path.display()
                ));
            }
        }
    }
}

fn acquire_ui_state_shared_lock_if_exists(
    state_dir: &Path,
    cancelled: Option<&AtomicBool>,
) -> Result<Option<fs::File>, String> {
    if !is_safe_existing_dir_nofollow(state_dir) {
        return Err(format!(
            "Refusing unsafe UI state directory `{}`.",
            state_dir.display()
        ));
    }
    let lock_path = state_dir.join(UI_STATE_LOCK_FILENAME);
    match fs::symlink_metadata(&lock_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "Failed inspecting UI state lock `{}`: {e}",
                lock_path.display()
            ));
        }
        Ok(meta) => {
            verify_safe_existing_private_file_meta(&meta, &lock_path, "UI state lock file")?;
        }
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let nofollow = crate::engine::state::unix_o_nofollow();
        if nofollow != 0 {
            opts.custom_flags(nofollow);
        }
    }
    let file = opts.open(&lock_path).map_err(|e| {
        format!(
            "Failed opening UI state lock `{}`: {e}",
            lock_path.display()
        )
    })?;
    let opened_meta = file.metadata().map_err(|e| {
        format!(
            "Failed inspecting UI state lock `{}`: {e}",
            lock_path.display()
        )
    })?;
    verify_safe_existing_private_file_meta(&opened_meta, &lock_path, "UI state lock file")?;

    let deadline = Instant::now() + UI_STATE_LOCK_TIMEOUT;
    loop {
        check_cancelled(cancelled)?;
        match file.try_lock_shared() {
            Ok(()) => return Ok(Some(file)),
            Err(std::fs::TryLockError::WouldBlock) => {
                if Instant::now() >= deadline {
                    return Err(format!(
                        "Timed out acquiring shared lock on UI state `{}`.",
                        lock_path.display()
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(std::fs::TryLockError::Error(e)) => {
                return Err(format!(
                    "Failed locking UI state `{}`: {e}",
                    lock_path.display()
                ));
            }
        }
    }
}

fn read_ui_state_doc_classified(
    state_dir: &Path,
) -> Result<Option<Map<String, Value>>, UiStateReadError> {
    if !is_safe_existing_dir_nofollow(state_dir) {
        return Err(UiStateReadError::Fatal(format!(
            "Refusing unsafe UI state directory `{}`.",
            state_dir.display()
        )));
    }
    let path = state_dir.join(UI_STATE_FILENAME);
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(UiStateReadError::Fatal(format!(
                "Failed inspecting `{}`: {e}",
                path.display()
            )));
        }
        Ok(_) => {}
    }
    let raw =
        read_private_regular_nofollow_limited(&path, MAX_UI_STATE_BYTES as u64, "UI state file")
            .map_err(UiStateReadError::Fatal)?;
    let parsed: Value = serde_json::from_str(&raw).map_err(|e| {
        UiStateReadError::Corrupt(format!("Corrupt UI state `{}`: {e}", path.display()))
    })?;
    let obj = parsed
        .as_object()
        .ok_or_else(|| {
            UiStateReadError::Corrupt(format!(
                "UI state `{}` must be a JSON object.",
                path.display()
            ))
        })?
        .clone();
    Ok(Some(obj))
}

fn read_ui_state_doc(state_dir: &Path) -> Result<Option<Map<String, Value>>, String> {
    read_ui_state_doc_classified(state_dir).map_err(UiStateReadError::into_string)
}

fn handle_ui_state_get_with_control(
    args: &Value,
    active_root: Option<&Path>,
    cancelled: Option<&AtomicBool>,
) -> Result<Value, String> {
    check_cancelled(cancelled)?;
    let (project, state_dir) = resolve_ui_state_target(args, active_root, false)?;
    let doc = match state_dir.as_deref() {
        Some(sd) => {
            let lock = ui_state_mutex_for(sd);
            let _guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _flock = acquire_ui_state_shared_lock_if_exists(sd, cancelled)?;
            read_ui_state_doc(sd)?
        }
        None => None,
    };
    let exists = doc.is_some();
    let map = doc.unwrap_or_default();
    let saved_presets = map
        .get("savedPresets")
        .filter(|v| v.is_array())
        .cloned()
        .unwrap_or_else(|| json!([]));
    let gate_policy = map
        .get("gatePolicy")
        .filter(|v| v.is_object())
        .cloned()
        .unwrap_or(Value::Null);
    let ui_prefs = map
        .get("uiPrefs")
        .filter(|v| v.is_object())
        .cloned()
        .unwrap_or_else(|| json!({}));
    let updated_at = map
        .get("updated_at")
        .and_then(Value::as_str)
        .map(str::to_string);

    let mut out = json!({
        "ok": true,
        "exists": exists,
        "state_dir": state_dir.map(|p| p.display().to_string()),
        "project": project.map(|p| p.display().to_string()),
        "savedPresets": saved_presets,
        "gatePolicy": gate_policy,
        "uiPrefs": ui_prefs,
    });
    if let Some(ts) = updated_at
        && let Some(obj) = out.as_object_mut()
    {
        obj.insert("updated_at".to_string(), json!(ts));
    }
    Ok(out)
}

#[cfg(test)]
fn handle_ui_state_get(args: &Value, active_root: Option<&Path>) -> Result<Value, String> {
    handle_ui_state_get_with_control(args, active_root, None)
}

fn handle_ui_state_set_with_control(
    args: &Value,
    active_root: Option<&Path>,
    cancelled: Option<&AtomicBool>,
) -> Result<Value, String> {
    check_cancelled(cancelled)?;
    let (project, state_opt) = resolve_ui_state_target(args, active_root, true)?;
    let state_dir = state_opt.ok_or_else(|| "Unable to resolve state directory.".to_string())?;
    let lock = ui_state_mutex_for(&state_dir);
    let _guard = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _flock = acquire_ui_state_lock_file(&state_dir, cancelled)?;
    let mut warnings: Vec<String> = Vec::new();
    let mut doc = match read_ui_state_doc_classified(&state_dir) {
        Ok(opt) => opt.unwrap_or_default(),
        Err(UiStateReadError::Corrupt(msg)) => {
            warnings.push(sanitize_diagnostic_text(&msg));
            Map::new()
        }
        Err(UiStateReadError::Fatal(msg)) => return Err(msg),
    };

    if let Some(presets) = args.get("savedPresets") {
        doc.insert("savedPresets".to_string(), presets.clone());
    }
    if let Some(policy) = args.get("gatePolicy") {
        doc.insert("gatePolicy".to_string(), policy.clone());
    }
    if let Some(prefs) = args.get("uiPrefs") {
        doc.insert("uiPrefs".to_string(), prefs.clone());
    }
    doc.entry("savedPresets").or_insert_with(|| json!([]));
    doc.entry("gatePolicy").or_insert(Value::Null);
    doc.entry("uiPrefs").or_insert_with(|| json!({}));

    let updated_at = current_utc_iso_timestamp();
    doc.insert("updated_at".to_string(), json!(updated_at));
    let serialized = serde_json::to_string(&Value::Object(doc.clone()))
        .map_err(|e| format!("Failed encoding UI state: {e}"))?;
    if serialized.len() > MAX_UI_STATE_BYTES {
        return Err(format!(
            "UI state payload exceeds {MAX_UI_STATE_BYTES} byte limit ({} bytes).",
            serialized.len()
        ));
    }

    let path = state_dir.join(UI_STATE_FILENAME);
    engine::write_private_file(&path, &serialized)?;

    let mut out = json!({
        "ok": true,
        "saved": true,
        "bytes": serialized.len(),
        "state_dir": state_dir.display().to_string(),
        "project": project.map(|p| p.display().to_string()),
        "updated_at": updated_at,
        "savedPresets": doc.get("savedPresets").cloned().unwrap_or_else(|| json!([])),
        "gatePolicy": doc.get("gatePolicy").cloned().unwrap_or(Value::Null),
        "uiPrefs": doc.get("uiPrefs").cloned().unwrap_or_else(|| json!({})),
    });
    if !warnings.is_empty()
        && let Some(obj) = out.as_object_mut()
    {
        obj.insert("warnings".to_string(), json!(warnings));
    }
    Ok(out)
}

#[cfg(test)]
fn handle_ui_state_set(args: &Value, active_root: Option<&Path>) -> Result<Value, String> {
    handle_ui_state_set_with_control(args, active_root, None)
}

#[derive(Clone)]
struct DiscoveredArtifact {
    path: String,
    kind: &'static str,
    modified_secs: u64,
    modified_at: String,
    size_bytes: u64,
}

fn classify_history_artifact(file_name_lc: &str) -> Option<&'static str> {
    if file_name_lc.starts_with("cockpit-ui-state.json")
        || matches!(file_name_lc, "server.json" | "cockpit.pid")
    {
        return None;
    }
    if file_name_lc.ends_with(".openvex.json")
        || file_name_lc.ends_with(".vex.json")
        || (file_name_lc.contains("vex") && file_name_lc.ends_with(".json"))
    {
        return Some("vex");
    }
    if file_name_lc.ends_with(".sarif")
        || file_name_lc.ends_with(".sarif.json")
        || (file_name_lc.ends_with(".json")
            && (file_name_lc.contains("baseline")
                || file_name_lc.contains("scan")
                || file_name_lc.contains("findings")
                || file_name_lc.contains("sarif")))
    {
        return Some("baseline");
    }
    None
}

fn collect_history_artifacts_in_dir(
    base: &Path,
    dir: &Path,
    project: Option<&Path>,
    out: &mut Vec<DiscoveredArtifact>,
    max_entries: usize,
    cancelled: Option<&AtomicBool>,
) -> Result<(), String> {
    check_cancelled(cancelled)?;
    if !validate_safe_optional_subdir_within_base(base, dir)? {
        return Ok(());
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(());
    };
    let Ok(base_canon) = fs::canonicalize(base) else {
        return Ok(());
    };
    let roots: Vec<PathBuf> = project.map(|p| vec![p.to_path_buf()]).unwrap_or_default();
    let mut local: Vec<DiscoveredArtifact> = Vec::new();
    for entry in entries.flatten().take(4096) {
        check_cancelled(cancelled)?;
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let path_str = p.to_string_lossy();
        if is_sensitive_secret_path_with_roots(&path_str, &roots, true)
            || path_inside_sensitive_dir(&p)
            || is_sensitive_system_dir_path(&p)
            || path_has_git_component(&p)
        {
            continue;
        }
        let Some(name_lc) = p
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_ascii_lowercase)
        else {
            continue;
        };
        let Some(kind) = classify_history_artifact(&name_lc) else {
            continue;
        };
        let Ok(canon) = fs::canonicalize(&p) else {
            continue;
        };
        let canon_str = canon.to_string_lossy();
        if !engine::state::inside_dir(&canon, &base_canon)
            || is_sensitive_secret_path_with_roots(&canon_str, &roots, true)
            || path_inside_sensitive_dir(&canon)
            || is_sensitive_system_dir_path(&canon)
            || path_has_git_component(&canon)
        {
            continue;
        }
        let mtime_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs());
        local.push(DiscoveredArtifact {
            path: canon.display().to_string(),
            kind,
            modified_secs: mtime_secs,
            modified_at: format_unix_secs_utc(mtime_secs),
            size_bytes: meta.len(),
        });
    }
    local.sort_by(|a, b| {
        b.modified_secs
            .cmp(&a.modified_secs)
            .then_with(|| a.path.cmp(&b.path))
    });
    local.truncate(max_entries);
    out.extend(local);
    Ok(())
}

fn discover_git_refs(
    project: &Path,
    limit: usize,
    cancelled: Option<&AtomicBool>,
) -> Result<Vec<String>, String> {
    check_cancelled(cancelled)?;
    if fs::symlink_metadata(project.join(".git")).is_err() {
        return Ok(Vec::new());
    }
    let mut refs = Vec::new();
    let mut head_cmd = Command::new("git");
    head_cmd.args([
        "-C",
        &project.display().to_string(),
        "rev-parse",
        "--verify",
        "HEAD",
    ]);
    match engine::run_command_with_control(
        &mut head_cmd,
        Duration::from_secs(2),
        cancelled,
        Some(4096),
        "git",
    ) {
        Ok(out) if out.exit_code == 0 => refs.push("HEAD".to_string()),
        Ok(_) => {}
        Err(err) => {
            check_cancelled(cancelled)?;
            if err.starts_with("Cancelled ") {
                return Err(err);
            }
        }
    }

    let mut cmd = Command::new("git");
    cmd.args([
        "-C",
        &project.display().to_string(),
        "for-each-ref",
        "--sort=-committerdate",
        &format!("--count={limit}"),
        "--format=%(refname:short)",
        "refs/heads",
        "refs/tags",
    ]);
    match engine::run_command_with_control(
        &mut cmd,
        Duration::from_secs(2),
        cancelled,
        Some(64 * 1024),
        "git",
    ) {
        Ok(out) if out.exit_code == 0 => {
            for line in out.stdout.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('-') {
                    continue;
                }
                if !refs.iter().any(|existing| existing == trimmed) {
                    refs.push(trimmed.to_string());
                    if refs.len() >= limit {
                        break;
                    }
                }
            }
        }
        Ok(_) => {}
        Err(err) => {
            check_cancelled(cancelled)?;
            if err.starts_with("Cancelled ") {
                return Err(err);
            }
        }
    }
    Ok(refs)
}

fn query_posture_snapshots_sqlite(
    state_dir: &Path,
    limit: usize,
    cancelled: Option<&AtomicBool>,
) -> Result<Vec<Value>, String> {
    check_cancelled(cancelled)?;
    if !is_safe_existing_dir_nofollow(state_dir) {
        return Err(format!(
            "Refusing unsafe AppSec state directory `{}`.",
            state_dir.display()
        ));
    }
    let db_path = state_dir.join("sessions.sqlite3");
    let meta = match fs::symlink_metadata(&db_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("Failed inspecting `{}`: {e}", db_path.display())),
    };
    verify_safe_existing_private_file_meta(&meta, &db_path, "SQLite session database")?;
    for suffix in ["-wal", "-shm", "-journal"] {
        let sidecar = PathBuf::from(format!("{}{suffix}", db_path.display()));
        match fs::symlink_metadata(&sidecar) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("Failed inspecting `{}`: {e}", sidecar.display())),
            Ok(sc_meta) => {
                verify_safe_existing_private_file_meta(
                    &sc_meta,
                    &sidecar,
                    "SQLite session sidecar",
                )?;
            }
        }
    }
    let sql = format!(
        "SELECT id, project_id, captured_at, open_findings, critical_open, high_open, \
         medium_open, low_open, kev_open_count, sla_breached_count, \
         asvs_readiness_pct, posture_score \
         FROM posture_snapshots ORDER BY captured_at DESC LIMIT {limit};"
    );
    let mut cmd = Command::new("sqlite3");
    cmd.arg("-readonly").arg("-json").arg(&db_path).arg(&sql);
    let out = match engine::run_command_with_control(
        &mut cmd,
        Duration::from_secs(2),
        cancelled,
        Some(256 * 1024),
        "sqlite3",
    ) {
        Ok(out) => out,
        Err(err) => {
            check_cancelled(cancelled)?;
            if err.starts_with("Cancelled ") {
                return Err(err);
            }
            return Ok(Vec::new());
        }
    };
    if out.exit_code != 0 || out.stdout.trim().is_empty() {
        return Ok(Vec::new());
    }
    let Ok(Value::Array(rows)) = serde_json::from_str::<Value>(out.stdout.trim()) else {
        return Ok(Vec::new());
    };
    Ok(rows
        .into_iter()
        .filter_map(|row| {
            let obj = row.as_object()?;
            let captured_at = obj
                .get("captured_at")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let critical = obj
                .get("critical_open")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let high = obj.get("high_open").and_then(Value::as_u64).unwrap_or(0);
            let asvs_pct = obj
                .get("asvs_readiness_pct")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let mut normalized = obj.clone();
            normalized.insert("timestamp".to_string(), json!(captured_at));
            normalized.insert("critical".to_string(), json!(critical));
            normalized.insert("high".to_string(), json!(high));
            normalized.insert("asvs_pct".to_string(), json!(asvs_pct));
            Some(Value::Object(normalized))
        })
        .collect())
}

fn handle_ui_history(
    args: &Value,
    active_root: Option<&Path>,
    cancelled: Option<&AtomicBool>,
) -> Result<Value, String> {
    check_cancelled(cancelled)?;
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(20)
        .clamp(1, 100) as usize;
    let (project, state_dir) = resolve_ui_state_target(args, active_root, false)?;

    let mut discovered = Vec::new();
    if let Some(ref sd) = state_dir {
        for sub in [
            sd.to_path_buf(),
            sd.join("artifacts"),
            sd.join("baselines"),
            sd.join("vex"),
        ] {
            collect_history_artifacts_in_dir(
                sd,
                &sub,
                project.as_deref(),
                &mut discovered,
                128,
                cancelled,
            )?;
        }
    }
    if let Some(ref proj) = project {
        for sub in [proj.join(".appsec"), proj.join(".appsec/artifacts")] {
            collect_history_artifacts_in_dir(
                proj,
                &sub,
                Some(proj),
                &mut discovered,
                128,
                cancelled,
            )?;
        }
    }

    discovered.sort_by(|a, b| {
        b.modified_secs
            .cmp(&a.modified_secs)
            .then_with(|| a.path.cmp(&b.path))
    });
    let mut seen_paths = std::collections::HashSet::new();
    discovered.retain(|item| seen_paths.insert(item.path.clone()));

    let mut baselines = Vec::new();
    let mut vex_docs = Vec::new();
    for item in &discovered {
        match item.kind {
            "baseline" if baselines.len() < limit => baselines.push(json!(item.path)),
            "vex" if vex_docs.len() < limit => vex_docs.push(json!(item.path)),
            _ => {}
        }
    }
    let artifacts: Vec<Value> = discovered
        .into_iter()
        .take(limit)
        .map(|item| {
            json!({
                "path": item.path,
                "kind": item.kind,
                "modified_at": item.modified_at,
                "size_bytes": item.size_bytes,
            })
        })
        .collect();

    let git_refs = match project.as_deref() {
        Some(p) => discover_git_refs(p, limit, cancelled)?,
        None => Vec::new(),
    };
    let snapshots = match state_dir.as_deref() {
        Some(sd) => query_posture_snapshots_sqlite(sd, limit, cancelled)?,
        None => Vec::new(),
    };

    Ok(ensure_within_structured_budget(enforce_payload_budget(
        json!({
            "ok": true,
            "state_dir": state_dir.map(|p| p.display().to_string()),
            "project": project.map(|p| p.display().to_string()),
            "baselines": baselines,
            "vex_docs": vex_docs,
            "git_refs": git_refs,
            "artifacts": artifacts,
            "snapshots": snapshots,
        }),
    )))
}

fn classify_stride_category(item: &Value) -> &'static str {
    let mut hay = String::new();
    for key in ["cwe", "rule_id", "owasp", "owasp_api", "llm_top10", "title"] {
        if let Some(s) = item.get(key).and_then(Value::as_str) {
            hay.push(' ');
            hay.push_str(&s.to_ascii_lowercase());
        }
    }
    if hay.contains("cwe-287")
        || hay.contains("cwe-290")
        || hay.contains("cwe-306")
        || hay.contains("cwe-798")
        || hay.contains("auth")
        || hay.contains("secret")
        || hay.contains("credential")
        || hay.contains("token")
        || hay.contains("llm02")
    {
        "Spoofing"
    } else if hay.contains("cwe-200")
        || hay.contains("cwe-312")
        || hay.contains("cwe-532")
        || hay.contains("cwe-918")
        || hay.contains("ssrf")
        || hay.contains("disclosure")
        || hay.contains("plaintext")
        || hay.contains("leak")
        || hay.contains("llm06")
    {
        "Information Disclosure"
    } else if hay.contains("cwe-117") || hay.contains("cwe-778") || hay.contains("audit") {
        "Repudiation"
    } else if hay.contains("cwe-400")
        || hay.contains("cwe-770")
        || hay.contains("dos")
        || hay.contains("llm04")
    {
        "Denial of Service"
    } else if hay.contains("cwe-269")
        || hay.contains("cwe-284")
        || hay.contains("cwe-285")
        || hay.contains("cwe-639")
        || hay.contains("cwe-862")
        || hay.contains("cwe-863")
        || hay.contains("idor")
        || hay.contains("rbac")
        || hay.contains("priv")
        || hay.contains("sandbox")
        || hay.contains("a01")
        || hay.contains("llm07")
        || hay.contains("llm08")
    {
        "Elevation of Privilege"
    } else {
        "Tampering"
    }
}

fn collect_threat_model_files(
    base: &Path,
    dir: &Path,
    project: &Path,
    files_out: &mut Vec<Value>,
    models_out: &mut Vec<Value>,
    cancelled: Option<&AtomicBool>,
) -> Result<(), String> {
    check_cancelled(cancelled)?;
    if files_out.len() >= 16 {
        return Ok(());
    }
    if !validate_safe_optional_subdir_within_base(base, dir)? {
        return Ok(());
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(());
    };
    let Ok(base_canon) = fs::canonicalize(base) else {
        return Ok(());
    };
    let roots = vec![project.to_path_buf()];
    let mut candidates: Vec<(u64, String, PathBuf, bool, u64)> = Vec::new();
    for entry in entries.flatten().take(4096) {
        check_cancelled(cancelled)?;
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let path_str = p.to_string_lossy();
        if is_sensitive_secret_path_with_roots(&path_str, &roots, true)
            || path_inside_sensitive_dir(&p)
            || is_sensitive_system_dir_path(&p)
            || path_has_git_component(&p)
        {
            continue;
        }
        let Some(name_lc) = p
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_ascii_lowercase)
        else {
            continue;
        };
        if !name_lc.starts_with("threat-model") {
            continue;
        }
        let is_json = name_lc.ends_with(".json");
        let is_md = name_lc.ends_with(".md");
        if !is_json && !is_md {
            continue;
        }
        let Ok(canon) = fs::canonicalize(&p) else {
            continue;
        };
        let canon_str = canon.to_string_lossy();
        if !engine::state::inside_dir(&canon, &base_canon)
            || is_sensitive_secret_path_with_roots(&canon_str, &roots, true)
            || path_inside_sensitive_dir(&canon)
            || is_sensitive_system_dir_path(&canon)
            || path_has_git_component(&canon)
        {
            continue;
        }
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs());
        candidates.push((mtime, canon.display().to_string(), p, is_json, meta.len()));
    }
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    for (mtime, canon_str, raw_p, is_json, size_bytes) in candidates {
        check_cancelled(cancelled)?;
        if files_out.len() >= 16 {
            break;
        }
        files_out.push(json!({
            "path": canon_str,
            "format": if is_json { "json" } else { "md" },
            "modified_at": format_unix_secs_utc(mtime),
            "size_bytes": size_bytes,
        }));
        if is_json
            && models_out.len() < 4
            && let Ok(raw) = read_regular_nofollow_limited(&raw_p, MAX_THREAT_MODEL_FILE_BYTES)
            && let Ok(parsed) = serde_json::from_str::<Value>(&raw)
        {
            let title = parsed
                .pointer("/summary/title")
                .or_else(|| parsed.get("title"))
                .and_then(Value::as_str)
                .unwrap_or("Threat Model");
            let diagrams = parsed
                .pointer("/detail/diagrams")
                .or_else(|| parsed.get("diagrams"))
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            models_out.push(json!({
                "path": canon_str,
                "title": title,
                "diagrams_count": diagrams,
                "model": parsed,
            }));
        }
    }
    Ok(())
}

fn is_actionable_domain_audit_item(item: &Value) -> bool {
    if item.get("passed").and_then(Value::as_bool) == Some(true) {
        return false;
    }
    let status_lc = item
        .get("status")
        .or_else(|| item.get("verdict"))
        .or_else(|| item.get("result"))
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase());
    if let Some(ref st) = status_lc {
        if matches!(
            st.as_str(),
            "pass"
                | "passed"
                | "ok"
                | "compliant"
                | "satisfied"
                | "not_applicable"
                | "na"
                | "n/a"
                | "skipped"
                | "skip"
                | "info"
        ) {
            return false;
        }
        return true;
    }
    let sev_lc = item
        .get("severity")
        .or_else(|| item.get("max_severity"))
        .or_else(|| item.get("risk_level"))
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase());
    !matches!(
        sev_lc.as_deref(),
        Some("info" | "informational" | "none" | "ok")
    )
}

fn handle_threat_model(
    args: &Value,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
    on_progress: Option<ChildProgressCallback<'_>>,
) -> Result<Value, String> {
    check_cancelled(cancelled)?;
    let project = engine::validate_project_dir(
        opt_str(args, "project").ok_or_else(|| "Missing `project`.".to_string())?,
    )?;
    let state_dir = resolve_state_dir_checked(&project, opt_str(args, "state_dir"))?;
    let scope = opt_str(args, "scope")
        .map(|s| reject_flag_injection("scope", s))
        .transpose()?;
    let refresh = opt_bool(args, "refresh") == Some(true);

    let cached_scan = with_cached_entry_for_ui_scoped(
        Some(&state_dir),
        Some(&project),
        "findings",
        None,
        None,
        true,
        false,
        |entry, _| entry.and_then(|e| e.scan_or_gate.clone()),
    );
    let cached_da = with_cached_entry_for_ui_scoped(
        Some(&state_dir),
        Some(&project),
        "domain_audit",
        None,
        None,
        true,
        false,
        |entry, _| entry.and_then(|e| e.domain_audit.clone()),
    );

    let scan_payload = if !refresh
        && let Some(cached) = cached_scan.filter(|v| {
            v.get("attack_surface_summary")
                .is_some_and(Value::is_object)
        }) {
        cached
    } else {
        let mut cli = CliArgs::new("scan");
        cli.push_path("--project", &project);
        cli.push_path("--state-dir", &state_dir);
        let engine = ensure_engine_checked_with_env(true, &engine::env::SystemEnv, cancelled)?;
        let (code, mut val, warnings) =
            run_appsec_json_with_progress(&engine, &cli.0, false, timeout, cancelled, on_progress)?;
        attach_stderr_warnings(&mut val, &warnings);
        let enriched = attach_state_metadata(val, &state_dir, Some(&project), Some(code));
        cache_tool_payload(&state_dir, Some(&project), CacheKind::Scan, &enriched);
        enriched
    };

    let mut threat_model_files = Vec::new();
    let mut threat_models = Vec::new();
    for (base, dir) in [
        (project.as_path(), project.join(".appsec")),
        (state_dir.as_path(), state_dir.join("artifacts")),
    ] {
        collect_threat_model_files(
            base,
            &dir,
            &project,
            &mut threat_model_files,
            &mut threat_models,
            cancelled,
        )?;
    }

    let attack_surface_summary = scan_payload
        .get("attack_surface_summary")
        .filter(|v| v.is_object())
        .cloned()
        .unwrap_or_else(|| {
            json!({
                "entrypoints": 0,
                "routes": 0,
                "unguarded_routes": 0,
                "guards": 0,
                "sinks": 0,
                "sanitizers": 0,
                "reached_unguarded": 0,
                "reached_guarded": 0,
                "missing_authz_paths": 0,
                "taint_paths": 0,
                "trust_zone_edges": 0,
                "reachable_cves": 0,
                "vulnerable_packages": 0,
            })
        });

    let mut stride_counts = Map::new();
    for cat in [
        "Spoofing",
        "Tampering",
        "Repudiation",
        "Information Disclosure",
        "Denial of Service",
        "Elevation of Privilege",
    ] {
        stride_counts.insert(cat.to_string(), json!(0));
    }

    let scope_lc = scope.as_deref().map(str::to_ascii_lowercase);
    let mut combined_items: Vec<&Value> = Vec::new();
    if let Some(arr) = scan_payload.get("findings").and_then(Value::as_array) {
        combined_items.extend(arr.iter());
    }
    if let Some(ref da) = cached_da {
        combined_items.extend(
            extract_array_slice(da, &["checks", "findings", "results"])
                .iter()
                .filter(|item| is_actionable_domain_audit_item(item)),
        );
    }

    let mut threat_candidates: Vec<(&Value, &'static str)> = Vec::new();
    for item in combined_items {
        if let Some(ref s_lc) = scope_lc
            && !value_contains_icase(item, s_lc)
        {
            continue;
        }
        let cat = classify_stride_category(item);
        let prev = stride_counts.get(cat).and_then(Value::as_u64).unwrap_or(0);
        stride_counts.insert(cat.to_string(), json!(prev + 1));
        threat_candidates.push((item, cat));
    }

    threat_candidates.sort_by(|(a, _), (b, _)| {
        let sa = a
            .get("severity")
            .or_else(|| a.get("max_severity"))
            .or_else(|| a.get("risk_level"))
            .and_then(Value::as_str)
            .map_or(0, severity_rank);
        let sb = b
            .get("severity")
            .or_else(|| b.get("max_severity"))
            .or_else(|| b.get("risk_level"))
            .and_then(Value::as_str)
            .map_or(0, severity_rank);
        sb.cmp(&sa)
            .then_with(|| finding_risk_score(b).total_cmp(&finding_risk_score(a)))
    });

    let top_threats: Vec<Value> = threat_candidates
        .into_iter()
        .take(15)
        .map(|(item, stride)| {
            json!({
                "id": item.get("id").or_else(|| item.get("check_id")).cloned().unwrap_or(Value::Null),
                "stride": stride,
                "severity": item.get("severity").or_else(|| item.get("risk_level")).cloned().unwrap_or_else(|| json!("medium")),
                "rule_id": item.get("rule_id").or_else(|| item.get("check_id")).cloned().unwrap_or(Value::Null),
                "cwe": item.get("cwe").cloned().unwrap_or(Value::Null),
                "owasp": item.get("owasp").cloned().unwrap_or(Value::Null),
                "llm_top10": item.get("llm_top10").cloned().unwrap_or(Value::Null),
                "file": item.get("file").or_else(|| item.get("path")).cloned().unwrap_or(Value::Null),
                "line": item.get("line").or_else(|| item.get("start_line")).cloned().unwrap_or(Value::Null),
                "title": item.get("title").or_else(|| item.get("claim")).cloned().unwrap_or(Value::Null),
            })
        })
        .collect();

    let domain_audit_surfaces = cached_da.as_ref().map(|da| {
        json!({
            "ai_mcp_configs": da.pointer("/summary/ai_mcp_configs").cloned().unwrap_or_else(|| json!([])),
            "iac_cicd_files": da.pointer("/summary/iac_cicd_files").cloned().unwrap_or_else(|| json!([])),
            "skipped_or_unreadable": da.pointer("/summary/skipped_or_unreadable").cloned().unwrap_or_else(|| json!(0)),
        })
    });

    Ok(ensure_within_structured_budget(enforce_payload_budget(
        json!({
            "ok": true,
            "project": project.display().to_string(),
            "state_dir": state_dir.display().to_string(),
            "scope": scope,
            "attack_surface_summary": attack_surface_summary,
            "stride_counts": Value::Object(stride_counts),
            "threat_model_files": threat_model_files,
            "threat_models": threat_models,
            "domain_audit_surfaces": domain_audit_surfaces,
            "top_threats": top_threats,
        }),
    )))
}

pub fn is_known_tool(raw_name: &str) -> bool {
    let name = canonical_tool_name(raw_name);
    tools_list()
        .iter()
        .any(|s| s["name"].as_str() == Some(name))
}

fn apply_active_root_default(spec: &Value, arguments: &Value, active_root: Option<&Path>) -> Value {
    let Some(root) = active_root.filter(|r| !engine::is_plugin_dir(r) && r.is_dir()) else {
        return arguments.clone();
    };
    let Some(obj) = arguments.as_object() else {
        return arguments.clone();
    };
    let needs_project = spec["inputSchema"]["required"]
        .as_array()
        .is_some_and(|req| req.iter().any(|k| k.as_str() == Some("project")));
    if needs_project && !obj.contains_key("project") {
        let mut cloned = obj.clone();
        cloned.insert("project".to_string(), json!(root.display().to_string()));
        Value::Object(cloned)
    } else {
        arguments.clone()
    }
}

pub fn call_tool_for_transport_with_progress(
    raw_name: &str,
    arguments: &Value,
    active_root: Option<&Path>,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
    on_progress: Option<ChildProgressCallback<'_>>,
) -> Result<ToolExecution, String> {
    let name = canonical_tool_name(raw_name);
    let specs = tools_list();
    let spec = specs
        .iter()
        .find(|s| s["name"].as_str() == Some(name))
        .ok_or_else(|| format!("Unknown MCP tool `{raw_name}`."))?;
    let effective_args = apply_active_root_default(spec, arguments, active_root);
    validate_args(spec, &effective_args)?;
    check_cancelled(cancelled)?;

    let wrap = |res: Result<Value, String>| {
        res.map(|payload| ToolExecution {
            payload,
            summary_note: None,
        })
    };

    match name {
        "appsec_status" => wrap(handle_status(
            &effective_args,
            active_root,
            timeout,
            cancelled,
            on_progress,
        )),
        "appsec_scan" => handle_scan(&effective_args, timeout, cancelled, on_progress),
        "appsec_domain_audit" => wrap(handle_domain_audit(
            &effective_args,
            timeout,
            cancelled,
            on_progress,
        )),
        "appsec_redteam" => wrap(handle_redteam(
            &effective_args,
            timeout,
            cancelled,
            on_progress,
        )),
        "appsec_crosswalk" => wrap(handle_crosswalk(
            &effective_args,
            timeout,
            cancelled,
            on_progress,
        )),
        "appsec_sarif" => handle_sarif(&effective_args, timeout, cancelled, on_progress),
        "appsec_verify_fix" => wrap(handle_verify_fix(
            &effective_args,
            timeout,
            cancelled,
            on_progress,
        )),
        "appsec_remediate" => wrap(handle_remediate(
            &effective_args,
            timeout,
            cancelled,
            on_progress,
        )),
        "appsec_gate" => handle_gate(&effective_args, timeout, cancelled, on_progress),
        "appsec_portfolio" => wrap(handle_portfolio(
            &effective_args,
            active_root,
            timeout,
            cancelled,
            on_progress,
        )),
        "appsec_sync_threat_intel" => wrap(handle_sync_threat_intel(
            &effective_args,
            active_root,
            timeout,
            cancelled,
            on_progress,
        )),
        "appsec_ci_init" => wrap(
            handle_ci_init(&effective_args, active_root, timeout, cancelled)
                .map(|v| ensure_within_structured_budget(enforce_payload_budget(v))),
        ),
        "appsec_ensure_engine" => wrap(handle_ensure_engine(&effective_args, cancelled)),
        "appsec_threat_model" => wrap(handle_threat_model(
            &effective_args,
            timeout,
            cancelled,
            on_progress,
        )),
        _ if name == UI_PAGE_TOOL_NAME => wrap(handle_ui_findings_page_with_control(
            &effective_args,
            active_root,
            cancelled,
        )),
        _ if name == UI_STATE_GET_TOOL_NAME => wrap(handle_ui_state_get_with_control(
            &effective_args,
            active_root,
            cancelled,
        )),
        _ if name == UI_STATE_SET_TOOL_NAME => wrap(handle_ui_state_set_with_control(
            &effective_args,
            active_root,
            cancelled,
        )),
        _ if name == UI_HISTORY_TOOL_NAME => {
            wrap(handle_ui_history(&effective_args, active_root, cancelled))
        }
        _ => Err(format!("Unknown MCP tool `{raw_name}`.")),
    }
}

pub fn call_tool_for_transport(
    raw_name: &str,
    arguments: &Value,
    active_root: Option<&Path>,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
) -> Result<ToolExecution, String> {
    call_tool_for_transport_with_progress(
        raw_name,
        arguments,
        active_root,
        timeout,
        cancelled,
        None,
    )
}

pub fn call_tool_with_control(
    raw_name: &str,
    arguments: &Value,
    active_root: Option<&Path>,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
) -> Result<Value, String> {
    call_tool_for_transport(raw_name, arguments, active_root, timeout, cancelled)
        .map(|exec| exec.payload)
}

pub fn call_tool(
    raw_name: &str,
    arguments: &Value,
    active_root: Option<&Path>,
) -> Result<Value, String> {
    call_tool_with_control(
        raw_name,
        arguments,
        active_root,
        default_tool_timeout(),
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::super::budget::MAX_STRUCTURED_BYTES;
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn external_out_path_rejects_symlinks_and_relative_ci_init_custody() {
        let tmp = TempDir::new().unwrap();
        let proj = tmp.path().join("repo");
        fs::create_dir_all(&proj).unwrap();

        #[cfg(unix)]
        {
            let target = tmp.path().join("victim.txt");
            fs::write(&target, "keep").unwrap();
            let link = tmp.path().join("out.sarif");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let err = validate_external_out_path(link.to_str().unwrap(), Some(&proj)).unwrap_err();
            assert!(err.contains("symlink"));
        }

        // Relative `.github/workflows/appsec.yml` resolves inside `project` and is denied even in dry_run.
        for dry in [false, true] {
            let ci_err = call_tool(
                "appsec_ci_init",
                &json!({
                    "platform": "github",
                    "project": proj,
                    "out": ".github/workflows/appsec.yml",
                    "dry_run": dry
                }),
                None,
            )
            .unwrap_err();
            assert!(ci_err.contains("inside target repository"));
        }

        // Nested directory inside plugin checkout is denied.
        let nested_plugin = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/mcp/evil.yml");
        let plug_err =
            validate_external_out_path(nested_plugin.to_str().unwrap(), None).unwrap_err();
        assert!(plug_err.contains("inside plugin directory"));

        // Flag injection blocked.
        let flag_err = call_tool(
            "appsec_scan",
            &json!({ "project": proj, "base": "--help" }),
            None,
        )
        .unwrap_err();
        assert!(flag_err.contains("flag injection"));
    }

    #[test]
    fn sarif_budget_preserves_clean_root_and_ui_page_filters_cached_findings() {
        let huge_results: Vec<Value> = (0..1200)
            .map(|i| {
                json!({
                    "ruleId": format!("rule.{i}"),
                    "level": "warning",
                    "message": { "text": "x".repeat(900) }
                })
            })
            .collect();
        let sarif = json!({
            "version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{ "results": huge_results }]
        });
        let (capped, trimmed) = cap_sarif_budget(sarif);
        assert!(trimmed);
        assert_eq!(capped["version"], "2.1.0");
        assert!(capped.get("state_dir").is_none());
        assert!(capped.get("exit_code").is_none());
        assert!(serde_json::to_vec(&capped).unwrap().len() <= MAX_STRUCTURED_BYTES);

        let tmp = TempDir::new().unwrap();
        let proj_raw = tmp.path().join("cached-repo");
        let sd_raw = tmp.path().join("cached-state");
        fs::create_dir_all(&proj_raw).unwrap();
        fs::create_dir_all(&sd_raw).unwrap();
        let proj = fs::canonicalize(&proj_raw).unwrap();
        let sd = fs::canonicalize(&sd_raw).unwrap();
        let scan_payload = json!({
            "ok": true,
            "project": proj,
            "state_dir": sd,
            "findings_count": 3,
            "findings": [
                {"id": "f1", "rule_id": "sql.inj", "severity": "critical", "file": "a.rs"},
                {"id": "f2", "rule_id": "xss.dom", "severity": "high", "file": "b.ts"},
                {"id": "f3", "rule_id": "info.note", "severity": "low", "file": "c.py"}
            ]
        });
        cache_payload(&sd, Some(&proj), false, &scan_payload);
        let page = call_tool(
            UI_PAGE_TOOL_NAME,
            &json!({
                "state_dir": sd,
                "kind": "findings",
                "severity": "high",
                "search": "xss",
                "offset": 0,
                "limit": 10
            }),
            None,
        )
        .unwrap();
        assert_eq!(page["total"], 3);
        assert_eq!(page["filtered_total"], 1);
        assert_eq!(page["items"][0]["id"], "f2");
    }

    #[test]
    fn budget_shrinks_audits_and_arbitrary_arrays_and_platform_ensure_contracts() {
        use super::super::budget::{MAX_STRUCTURED_BYTES, cap_sarif_budget};
        use super::super::cockpit::{builtin_ci_template, handle_ensure_engine_with_env};
        use crate::engine::env::mock::MockEnv;

        let tmp = TempDir::new().unwrap();
        let proj = tmp.path().join("repo");
        fs::create_dir_all(&proj).unwrap();

        // Budget shrinks `checks` (domain_audit), `probes` (redteam), `portfolio.projects` (status), and unknown arrays.
        let big_items: Vec<Value> = (0..1500)
            .map(|i| json!({ "id": format!("x-{i}"), "detail": "d".repeat(700) }))
            .collect();
        for key in ["checks", "probes", "unknown_blobs"] {
            let capped = enforce_payload_budget(json!({ "ok": true, key: big_items }));
            assert!(serde_json::to_vec(&capped).unwrap().len() <= MAX_STRUCTURED_BYTES);
            assert_eq!(capped["truncated"], true);
        }
        let status_capped = enforce_payload_budget(json!({
            "ok": true,
            "portfolio": { "projects": big_items }
        }));
        assert!(serde_json::to_vec(&status_capped).unwrap().len() <= MAX_STRUCTURED_BYTES);
        assert_eq!(status_capped["truncated"], true);

        // `handle_ensure_engine_with_env` reports platform spec instead of hardcoded Linux x64 values.
        let env = MockEnv::new(&proj, &tmp.path().join("bin/appsec-cockpit"));
        let ensure_res =
            handle_ensure_engine_with_env(&json!({ "check_only": true }), None, &env).unwrap();
        assert_eq!(
            ensure_res["target"],
            format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
        );
        let expected_sha = crate::engine::current_release_spec()
            .and_then(|s| s.archive_sha256)
            .map(Value::from)
            .unwrap_or(Value::Null);
        assert_eq!(ensure_res["expected_sha256"], expected_sha);

        // GitLab CI template uses mktemp job-isolated state instead of `/tmp/appsec-state`.
        let gl = builtin_ci_template("gitlab").unwrap();
        assert!(gl.contains("mktemp -d"));
        assert!(!gl.contains("--state-dir /tmp/appsec-state"));
        let _ = cap_sarif_budget(json!({"version": "2.1.0", "runs": []}));
    }

    #[test]
    fn ui_page_and_crosswalk_finalize_preserve_severity_counts_and_nested_controls() {
        let tmp = TempDir::new().unwrap();
        let proj_raw = tmp.path().join("repo");
        let sd_raw = tmp.path().join("state");
        fs::create_dir_all(&proj_raw).unwrap();
        fs::create_dir_all(&sd_raw).unwrap();
        let proj = fs::canonicalize(&proj_raw).unwrap();
        let sd = fs::canonicalize(&sd_raw).unwrap();

        cache_payload(
            &sd,
            Some(&proj),
            false,
            &json!({
                "ok": true,
                "project": proj,
                "state_dir": sd,
                "findings": [
                    { "id": "f1", "rule_id": "r1", "severity": "critical", "file": "a.rs" },
                    { "id": "f2", "rule_id": "r2", "severity": "high", "file": "b.rs" },
                    { "id": "f3", "rule_id": "r3", "severity": "medium", "file": "c.rs" },
                    { "id": "f4", "rule_id": "r4", "severity": "low", "file": "d.rs" },
                    { "id": "f5", "rule_id": "r5", "severity": "info", "file": "e.rs" }
                ]
            }),
        );

        let page = call_tool(
            UI_PAGE_TOOL_NAME,
            &json!({
                "state_dir": sd,
                "kind": "findings",
                "severity": "high",
                "offset": 0,
                "limit": 1
            }),
            None,
        )
        .unwrap();
        assert_eq!(page["total"], 5);
        assert_eq!(page["filtered_total"], 2);
        assert_eq!(page["has_more"], true);
        assert_eq!(
            page["severity_counts"],
            json!({ "critical": 1, "high": 1, "medium": 1, "low": 1, "info": 1 })
        );

        let raw_crosswalk = json!({
            "kind": "compliance-crosswalk",
            "standard_version": "asvs_v5",
            "frameworks": [
                {
                    "id": "nist_ssdf",
                    "title": "NIST SSDF SP 800-218",
                    "controls": [
                        { "control_id": "PO.1.1", "status": "satisfied" },
                        { "control_id": "PW.4.1", "status": "gap" }
                    ]
                },
                {
                    "id": "iso_27001",
                    "title": "ISO/IEC 27001",
                    "controls": [
                        { "control_id": "A.8.28", "status": "partial" }
                    ]
                }
            ]
        })
        .to_string();

        let cw_paged = finalize_crosswalk_payload(
            &raw_crosswalk,
            &sd,
            &proj,
            0,
            &json!({ "limit": 1, "offset": 1 }),
        );
        assert_eq!(cw_paged["total_controls"], 3);
        assert_eq!(cw_paged["returned_controls"], 1);
        assert_eq!(cw_paged["truncated"], true);
        assert_eq!(
            cw_paged["frameworks"][0]["controls"],
            json!([{ "control_id": "PW.4.1", "status": "gap" }])
        );
        assert_eq!(cw_paged["frameworks"][1]["controls"], json!([]));

        let cw_summary = finalize_crosswalk_payload(
            &raw_crosswalk,
            &sd,
            &proj,
            0,
            &json!({ "summary_only": true }),
        );
        assert_eq!(cw_summary["total_controls"], 3);
        assert_eq!(cw_summary["returned_controls"], 0);
        assert_eq!(cw_summary["summary_only"], true);
        assert_eq!(cw_summary["frameworks"][0]["controls"], json!([]));
        assert_eq!(cw_summary["frameworks"][1]["controls"], json!([]));
    }

    #[test]
    fn ui_page_project_scoping_triage_filters_enriched_metadata_and_crosswalk_cache() {
        let tmp = TempDir::new().unwrap();
        let proj_a_raw = tmp.path().join("proj-a");
        let proj_b_raw = tmp.path().join("proj-b");
        let sd_a_raw = tmp.path().join("state-a");
        let sd_b_raw = tmp.path().join("state-b");
        fs::create_dir_all(&proj_a_raw).unwrap();
        fs::create_dir_all(&proj_b_raw).unwrap();
        fs::create_dir_all(&sd_a_raw).unwrap();
        fs::create_dir_all(&sd_b_raw).unwrap();
        let proj_a = fs::canonicalize(&proj_a_raw).unwrap();
        let proj_b = fs::canonicalize(&proj_b_raw).unwrap();
        let sd_a = fs::canonicalize(&sd_a_raw).unwrap();
        let sd_b = fs::canonicalize(&sd_b_raw).unwrap();

        // Cache rich scan for `proj_a` in `sd_a`.
        cache_tool_payload(
            &sd_a,
            Some(&proj_a),
            CacheKind::Scan,
            &json!({
                "ok": true,
                "project": proj_a,
                "state_dir": sd_a,
                "secret_audit": {
                    "receipts": [
                        { "path": ".env", "line": 1, "key_name": "API_KEY" },
                        { "path": "cfg.yml", "line": 4, "key_name": "TOKEN" }
                    ]
                },
                "findings": [
                    {
                        "id": "f-kev",
                        "rule_id": "cve.kev",
                        "severity": "critical",
                        "file": "Cargo.lock",
                        "kev": true,
                        "sla_breached": false,
                        "reintroduced": false
                    },
                    {
                        "id": "f-sla-reintro",
                        "rule_id": "sql.inj",
                        "severity": "high",
                        "file": "src/db.rs",
                        "kev": false,
                        "sla_breached": true,
                        "reintroduced": true
                    },
                    {
                        "id": "f-plain",
                        "rule_id": "lint.warn",
                        "severity": "medium",
                        "file": "src/main.rs",
                        "kev": false,
                        "sla_breached": false,
                        "reintroduced": false
                    }
                ]
            }),
        );

        // Cache ONLY portfolio for `proj_b` in `sd_b`.
        cache_tool_payload(
            &sd_b,
            Some(&proj_b),
            CacheKind::Portfolio,
            &json!({
                "ok": true,
                "project": proj_b,
                "state_dir": sd_b,
                "projects_total": 1,
                "projects": [{ "path": proj_b, "open_findings": 0 }]
            }),
        );

        // 1. Explicit `project: proj_b` for `kind: "findings"` must return `cached: false` (no proj_a fallback!).
        let miss_b = call_tool(
            UI_PAGE_TOOL_NAME,
            &json!({ "project": proj_b, "kind": "findings" }),
            None,
        )
        .unwrap();
        assert_eq!(miss_b["cached"], false);
        assert_eq!(miss_b["total"], 0);
        assert_eq!(miss_b["items"], json!([]));

        // Explicit `project: proj_b` for `kind: "portfolio"` hits `sd_b`.
        let port_b = call_tool(
            UI_PAGE_TOOL_NAME,
            &json!({ "project": proj_b, "kind": "portfolio" }),
            None,
        )
        .unwrap();
        assert_eq!(port_b["cached"], true);
        assert_eq!(port_b["source_tool"], "appsec_portfolio");
        assert!(port_b["cached_at"].as_str().unwrap().ends_with('Z'));
        assert_eq!(port_b["total"], 1);

        // Fallback when neither `project` nor `state_dir` is given returns a cached scan.
        let fallback_page = call_tool(UI_PAGE_TOOL_NAME, &json!({}), None).unwrap();
        assert_eq!(fallback_page["cached"], true);

        // 2. Enriched metadata before gate runs (`gate_summary: null`, `source_tool: "appsec_scan"`, `receipts_count: 2`).
        let page_before_gate = call_tool(
            UI_PAGE_TOOL_NAME,
            &json!({ "project": proj_a, "kind": "findings" }),
            None,
        )
        .unwrap();
        assert_eq!(page_before_gate["cached"], true);
        assert_eq!(page_before_gate["state_dir"], sd_a.display().to_string());
        assert_eq!(page_before_gate["source_tool"], "appsec_scan");
        assert!(
            page_before_gate["cached_at"]
                .as_str()
                .unwrap()
                .ends_with('Z')
        );
        assert_eq!(page_before_gate["receipts_count"], 2);
        assert!(page_before_gate["gate_summary"].is_null());

        // Cache `appsec_gate` for `sd_a` and verify `gate_summary` enriches `kind: "findings"`.
        cache_tool_payload(
            &sd_a,
            Some(&proj_a),
            CacheKind::Gate,
            &json!({
                "ok": false,
                "exit_code": 2,
                "gate_passed": false,
                "blocked": true,
                "decision": "blocked",
                "violations": [{ "rule": "fail_on_kev", "severity": "critical" }],
                "counts": { "critical": 1, "high": 1 }
            }),
        );
        let page_with_gate = call_tool(
            UI_PAGE_TOOL_NAME,
            &json!({ "project": proj_a, "kind": "findings" }),
            None,
        )
        .unwrap();
        assert_eq!(page_with_gate["gate_summary"]["blocked"], true);
        assert_eq!(page_with_gate["gate_summary"]["gate_passed"], false);
        assert_eq!(page_with_gate["gate_summary"]["exit_code"], 2);
        assert_eq!(page_with_gate["gate_summary"]["decision"], "blocked");
        assert_eq!(page_with_gate["gate_summary"]["violations_count"], 1);
        assert!(
            page_with_gate["gate_summary"]["cached_at"]
                .as_str()
                .unwrap()
                .ends_with('Z')
        );

        // 3. Triage filters (`kev_only`, `sla_breached`, `reintroduced`) preserve full `severity_counts`.
        let kev_page = call_tool(
            UI_PAGE_TOOL_NAME,
            &json!({ "project": proj_a, "kind": "findings", "kev_only": true }),
            None,
        )
        .unwrap();
        assert_eq!(kev_page["total"], 3);
        assert_eq!(kev_page["filtered_total"], 1);
        assert_eq!(kev_page["items"][0]["id"], "f-kev");
        assert_eq!(
            kev_page["severity_counts"],
            json!({ "critical": 1, "high": 1, "medium": 1, "low": 0, "info": 0 })
        );

        let sla_page = call_tool(
            UI_PAGE_TOOL_NAME,
            &json!({ "project": proj_a, "kind": "findings", "sla_breached": true }),
            None,
        )
        .unwrap();
        assert_eq!(sla_page["filtered_total"], 1);
        assert_eq!(sla_page["items"][0]["id"], "f-sla-reintro");

        let reintro_page = call_tool(
            UI_PAGE_TOOL_NAME,
            &json!({ "project": proj_a, "kind": "findings", "reintroduced": true }),
            None,
        )
        .unwrap();
        assert_eq!(reintro_page["filtered_total"], 1);
        assert_eq!(reintro_page["items"][0]["id"], "f-sla-reintro");

        let combo_empty = call_tool(
            UI_PAGE_TOOL_NAME,
            &json!({ "project": proj_a, "kind": "findings", "kev_only": true, "sla_breached": true }),
            None,
        )
        .unwrap();
        assert_eq!(combo_empty["filtered_total"], 0);
        assert_eq!(combo_empty["items"], json!([]));

        // 4. Crosswalk caching by `(state_dir, standard_version)` + `kind: "crosswalk"` query/paging.
        let cw_v4_raw = json!({
            "kind": "compliance-crosswalk",
            "standard_version": "asvs_v4",
            "summary": { "total_controls": 2, "readiness_pct": 50.0 },
            "frameworks": [
                {
                    "id": "nist_ssdf",
                    "title": "NIST SSDF",
                    "readiness_pct": 50.0,
                    "controls": [
                        { "control_id": "PO.1.1", "status": "satisfied", "title": "Security policy" },
                        { "control_id": "PW.4.1", "status": "gap", "title": "Input validation" }
                    ]
                }
            ]
        })
        .to_string();
        let cw_v5_raw = json!({
            "kind": "compliance-crosswalk",
            "standard_version": "asvs_v5",
            "summary": { "total_controls": 3, "readiness_pct": 66.7 },
            "frameworks": [
                {
                    "id": "nist_ssdf",
                    "title": "NIST SSDF",
                    "readiness_pct": 100.0,
                    "controls": [
                        { "control_id": "PO.1.1", "status": "satisfied", "title": "Security policy" }
                    ]
                },
                {
                    "id": "soc2",
                    "title": "SOC 2",
                    "readiness_pct": 50.0,
                    "controls": [
                        { "control_id": "CC6.1", "status": "gap", "title": "Access controls" },
                        { "control_id": "CC6.2", "status": "partial", "title": "MFA policy" }
                    ]
                }
            ]
        })
        .to_string();

        let _ = finalize_crosswalk_payload(
            &cw_v4_raw,
            &sd_a,
            &proj_a,
            0,
            &json!({ "standard": "asvs_v4", "summary_only": true }),
        );
        let cw_v5_miss = call_tool(
            UI_PAGE_TOOL_NAME,
            &json!({ "project": proj_a, "kind": "crosswalk", "standard": "asvs_v5" }),
            None,
        )
        .unwrap();
        assert_eq!(cw_v5_miss["cached"], false);
        assert_eq!(cw_v5_miss["standard_version"], "asvs_v5");
        assert_eq!(cw_v5_miss["available_versions"], json!(["asvs_v4"]));

        let _ = finalize_crosswalk_payload(
            &cw_v5_raw,
            &sd_a,
            &proj_a,
            0,
            &json!({ "standard": "asvs_v5", "limit": 1 }),
        );

        let query_v4 = call_tool(
            UI_PAGE_TOOL_NAME,
            &json!({ "project": proj_a, "kind": "crosswalk", "asvs_version": "4.0" }),
            None,
        )
        .unwrap();
        assert_eq!(query_v4["cached"], true);
        assert_eq!(query_v4["standard_version"], "asvs_v4");
        assert_eq!(
            query_v4["available_versions"],
            json!(["asvs_v4", "asvs_v5"])
        );
        assert_eq!(query_v4["total"], 2);
        assert_eq!(query_v4["summary"]["readiness_pct"], 50.0);
        assert!(query_v4["frameworks"][0].get("controls").is_none());

        let query_v5 = call_tool(
            UI_PAGE_TOOL_NAME,
            &json!({
                "project": proj_a,
                "kind": "crosswalk",
                "standard": "asvs_v5",
                "framework": "soc2",
                "status": "gap",
                "search": "access",
                "offset": 0,
                "limit": 10
            }),
            None,
        )
        .unwrap();
        assert_eq!(query_v5["cached"], true);
        assert_eq!(query_v5["standard_version"], "asvs_v5");
        assert_eq!(query_v5["source_tool"], "appsec_crosswalk");
        assert_eq!(query_v5["total"], 3);
        assert_eq!(query_v5["filtered_total"], 1);
        assert_eq!(query_v5["items"][0]["control_id"], "CC6.1");
        assert_eq!(query_v5["items"][0]["framework"], "soc2");
    }

    #[test]
    fn ui_page_reintroduced_variants_vex_filters_and_receipts_paging() {
        let tmp = TempDir::new().unwrap();
        let proj_raw = tmp.path().join("wave4-triage-repo");
        let sd = tmp.path().join("wave4-triage-state");
        fs::create_dir_all(&proj_raw).unwrap();
        fs::create_dir_all(&sd).unwrap();
        let proj = fs::canonicalize(&proj_raw).unwrap();

        cache_tool_payload(
            &sd,
            Some(&proj),
            CacheKind::Scan,
            &json!({
                "ok": true,
                "project": proj,
                "state_dir": sd,
                "secret_audit": {
                    "receipts": [
                        { "path": ".env", "line": 1, "key_name": "DB_PASS" },
                        { "path": "cfg/a.yml", "line": 2, "key_name": "TOKEN_A" },
                        { "path": "cfg/b.yml", "line": 3, "key_name": "TOKEN_B" }
                    ]
                },
                "findings": [
                    { "id": "f-reintro-bool", "severity": "high", "reintroduced": true },
                    { "id": "f-regressed-status", "severity": "high", "status": "Regressed" },
                    { "id": "f-reintro-status", "severity": "medium", "status": "REINTRODUCED" },
                    { "id": "f-new-bool", "severity": "medium", "new": true, "status": "open" },
                    { "id": "f-new-status", "severity": "low", "status": "new" },
                    { "id": "f-vex-top", "severity": "high", "vex_state": "not_affected", "status": "open" },
                    { "id": "f-vex-props", "severity": "medium", "properties": { "vex_state": "under_investigation" } },
                    { "id": "f-vex-status", "severity": "low", "status": "not_affected" },
                    { "id": "f-plain-open", "severity": "high", "status": "open", "reintroduced": false, "new": false }
                ]
            }),
        );

        let reintro = call_tool(
            UI_PAGE_TOOL_NAME,
            &json!({ "project": proj, "kind": "findings", "reintroduced": true }),
            None,
        )
        .unwrap();
        let reintro_ids: Vec<&str> = reintro["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["id"].as_str().unwrap())
            .collect();
        assert_eq!(
            reintro_ids,
            vec![
                "f-reintro-bool",
                "f-regressed-status",
                "f-reintro-status",
                "f-new-bool",
                "f-new-status"
            ]
        );

        let vex_only = call_tool(
            UI_PAGE_TOOL_NAME,
            &json!({ "project": proj, "kind": "findings", "vex_only": true }),
            None,
        )
        .unwrap();
        let vex_ids: Vec<&str> = vex_only["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["id"].as_str().unwrap())
            .collect();
        assert_eq!(vex_ids, vec!["f-vex-top", "f-vex-props", "f-vex-status"]);

        let excl_vex = call_tool(
            UI_PAGE_TOOL_NAME,
            &json!({ "project": proj, "kind": "findings", "exclude_vex": true }),
            None,
        )
        .unwrap();
        assert_eq!(excl_vex["total"], 9);
        assert_eq!(excl_vex["filtered_total"], 6);
        let excl_ids: Vec<&str> = excl_vex["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["id"].as_str().unwrap())
            .collect();
        assert!(excl_ids.contains(&"f-plain-open"));
        assert!(!excl_ids.contains(&"f-vex-top"));
        assert!(!excl_ids.contains(&"f-vex-props"));
        assert!(!excl_ids.contains(&"f-vex-status"));

        let both_vex = call_tool(
            UI_PAGE_TOOL_NAME,
            &json!({ "project": proj, "kind": "findings", "vex_only": true, "exclude_vex": true }),
            None,
        )
        .unwrap();
        assert_eq!(both_vex["filtered_total"], 0);
        assert_eq!(both_vex["items"], json!([]));

        let receipts_page = call_tool(
            UI_PAGE_TOOL_NAME,
            &json!({
                "project": proj,
                "kind": "secret_receipts",
                "search": "TOKEN",
                "offset": 1,
                "limit": 1
            }),
            None,
        )
        .unwrap();
        assert_eq!(receipts_page["total"], 3);
        assert_eq!(receipts_page["filtered_total"], 2);
        assert_eq!(receipts_page["has_more"], false);
        assert_eq!(receipts_page["items"][0]["key_name"], "TOKEN_B");

        // Crosswalk search over parent framework title + offset/limit page slicing.
        cache_tool_payload(
            &sd,
            Some(&proj),
            CacheKind::Crosswalk("asvs_v5"),
            &json!({
                "ok": true,
                "standard_version": "asvs_v5",
                "frameworks": [
                    {
                        "id": "soc2",
                        "title": "SOC 2",
                        "controls": [
                            { "control_id": "CC6.1", "status": "gap" },
                            { "control_id": "CC6.2", "status": "partial" }
                        ]
                    }
                ]
            }),
        );
        let cw_page = call_tool(
            UI_PAGE_TOOL_NAME,
            &json!({
                "project": proj,
                "kind": "crosswalk",
                "standard": "asvs_v5",
                "search": "SOC 2",
                "offset": 1,
                "limit": 1
            }),
            None,
        )
        .unwrap();
        assert_eq!(cw_page["total"], 2);
        assert_eq!(cw_page["filtered_total"], 2);
        assert_eq!(cw_page["offset"], 1);
        assert_eq!(cw_page["has_more"], false);
        assert_eq!(cw_page["items"][0]["control_id"], "CC6.2");
        assert_eq!(cw_page["items"][0]["framework"], "soc2");
        assert_eq!(cw_page["items"][0]["framework_title"], "SOC 2");
    }

    #[cfg(unix)]
    #[test]
    fn status_caches_embedded_portfolio() {
        use crate::engine::env::mock::MockEnv;
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let proj_raw = tmp.path().join("status-repo");
        let home = tmp.path().join("home");
        let xdg_state = tmp.path().join("xdg-state");
        fs::create_dir_all(&proj_raw).unwrap();
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&xdg_state).unwrap();
        let proj = fs::canonicalize(&proj_raw).unwrap();

        let mock_eng = tmp.path().join("mock-infra-engine");
        let mut temp_eng = tempfile::NamedTempFile::new_in(tmp.path()).unwrap();
        temp_eng
            .write_all(
                br#"#!/bin/sh
if [ "$1" = "--help" ]; then
  echo "Commands: memory, appsec"
  exit 0
fi
if [ "$1" = "appsec" ] && [ "$2" = "portfolio" ]; then
  echo '{"ok":true,"projects_total":1,"projects":[{"path":"'"$4"'","open_findings":2,"gate_decision":"blocked"}]}'
  exit 0
fi
exit 0
"#,
            )
            .unwrap();
        temp_eng.flush().unwrap();
        fs::set_permissions(temp_eng.path(), fs::Permissions::from_mode(0o755)).unwrap();
        temp_eng.persist(&mock_eng).unwrap();

        let mut env = MockEnv::new(&proj, &tmp.path().join("bin/appsec-cockpit"));
        env.set("HOME", &home);
        env.set("XDG_STATE_HOME", &xdg_state);
        env.set("APPSEC_INFRA_ENGINE", &mock_eng);

        let st = handle_status_with_env(
            &json!({ "project": proj }),
            None,
            Duration::from_secs(10),
            None,
            &env,
        )
        .unwrap();
        assert_eq!(st["ok"], true);
        assert!(st.get("cockpit").is_none());
        assert!(st.get("cockpit_source_available").is_none());
        assert_eq!(st["portfolio"]["projects_total"], 1);

        let sd_str = st["state_dir"].as_str().unwrap();
        let port_page = call_tool(
            UI_PAGE_TOOL_NAME,
            &json!({ "state_dir": sd_str, "kind": "portfolio" }),
            None,
        )
        .unwrap();
        assert_eq!(port_page["cached"], true);
        assert_eq!(port_page["source_tool"], "appsec_portfolio");
        assert_eq!(port_page["total"], 1);
        assert_eq!(port_page["items"][0]["open_findings"], 2);
    }

    #[test]
    fn vex_predicate_parity_verify_fix_file_hardening_and_audit_paging() {
        let tmp = TempDir::new().unwrap();
        let proj_raw = tmp.path().join("wave6-repo");
        let sd = tmp.path().join("wave6-state");
        fs::create_dir_all(proj_raw.join("src")).unwrap();
        fs::write(proj_raw.join("src/app.rs"), "fn main() {}\n").unwrap();
        fs::write(proj_raw.join(".env"), "SECRET=1\n").unwrap();
        fs::create_dir_all(&sd).unwrap();
        let proj = fs::canonicalize(&proj_raw).unwrap();

        // 1. VEX predicate parity with JS `findingHasVexState` across all shapes.
        cache_tool_payload(
            &sd,
            Some(&proj),
            CacheKind::Scan,
            &json!({
                "ok": true,
                "project": proj,
                "state_dir": sd,
                "findings": [
                    { "id": "v-str", "severity": "high", "vex": "not_affected" },
                    { "id": "v-obj-state", "severity": "high", "vex": { "state": "under_investigation" } },
                    { "id": "v-obj-status", "severity": "medium", "vex": { "status": "in_triage" } },
                    { "id": "v-props-obj-state", "severity": "medium", "properties": { "vex": { "state": "false_positive" } } },
                    { "id": "v-props-obj-status", "severity": "low", "properties": { "vex": { "status": "resolved_with_pedigree" } } },
                    { "id": "v-status-spaces", "severity": "low", "status": "not  affected" },
                    { "id": "v-none-fallback", "severity": "high", "vex_state": "none", "status": "vex-suppressed" },
                    { "id": "v-unset-plain", "severity": "high", "vex": "unset", "status": "open" }
                ]
            }),
        );

        let vex_only = call_tool(
            UI_PAGE_TOOL_NAME,
            &json!({ "project": proj, "kind": "findings", "vex_only": true, "limit": 50 }),
            None,
        )
        .unwrap();
        let vex_ids: Vec<&str> = vex_only["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["id"].as_str().unwrap())
            .collect();
        assert_eq!(
            vex_ids,
            vec![
                "v-str",
                "v-obj-state",
                "v-obj-status",
                "v-props-obj-state",
                "v-props-obj-status",
                "v-status-spaces",
                "v-none-fallback"
            ]
        );
        assert_eq!(vex_only["total"], 8);
        assert_eq!(vex_only["filtered_total"], 7);
        assert_eq!(vex_only["returned"], 7);
        assert_eq!(vex_only["filters"]["vex_only"], true);

        let excl_vex = call_tool(
            UI_PAGE_TOOL_NAME,
            &json!({ "project": proj, "kind": "findings", "exclude_vex": true }),
            None,
        )
        .unwrap();
        assert_eq!(excl_vex["filtered_total"], 1);
        assert_eq!(excl_vex["returned"], 1);
        assert_eq!(excl_vex["items"][0]["id"], "v-unset-plain");

        // 2. `validate_external_out_path` blocks sensitive secret files/dirs.
        for bad_out in [
            tmp.path().join(".env"),
            tmp.path().join(".npmrc"),
            tmp.path().join(".ssh/id_rsa"),
            tmp.path().join(".ssh/authorized_keys"),
            tmp.path().join(".aws/credentials"),
        ] {
            let err =
                validate_external_out_path(bad_out.to_str().unwrap(), Some(&proj)).unwrap_err();
            assert!(
                err.contains("sensitive"),
                "expected sensitive path rejection for {}: {err}",
                bad_out.display()
            );
        }

        // 3. `validate_verify_fix_file` blocks secret targets and traversal while keeping valid paths working.
        assert_eq!(
            validate_verify_fix_file("./src/../src/app.rs", &proj).unwrap(),
            "src/app.rs"
        );
        assert_eq!(
            validate_verify_fix_file(proj.join("src/app.rs").to_str().unwrap(), &proj).unwrap(),
            "src/app.rs"
        );
        assert_eq!(
            validate_verify_fix_file("src/deleted_fix.rs", &proj).unwrap(),
            "src/deleted_fix.rs"
        );
        for bad_vf in [
            ".env",
            "config/.env.production",
            "~/.ssh/id_rsa",
            "../../etc/passwd",
            "src/../../etc/shadow",
            "src",
            "--help",
        ] {
            assert!(
                validate_verify_fix_file(bad_vf, &proj).is_err(),
                "expected verify-fix file rejection for `{bad_vf}`"
            );
        }
        #[cfg(unix)]
        {
            let outside = tmp.path().join("outside-secret.txt");
            fs::write(&outside, "secret").unwrap();
            let link_in_repo = proj.join("src/escape.rs");
            std::os::unix::fs::symlink(&outside, &link_in_repo).unwrap();
            assert!(validate_verify_fix_file("src/escape.rs", &proj).is_err());
        }

        // 4. `finalize_audit_payload` caches and paginates `domain_audit` & `redteam` cleanly.
        let da_paged = finalize_audit_payload(
            json!({
                "ok": true,
                "checks": [
                    { "id": "da-1", "status": "fail", "severity": "high" },
                    { "id": "da-2", "status": "pass", "severity": "low" },
                    { "id": "da-3", "status": "warn", "severity": "medium" }
                ]
            }),
            &sd,
            &proj,
            CacheKind::DomainAudit,
            &["checks", "findings", "results"],
            "checks",
            &json!({ "min_severity": "medium", "limit": 1, "offset": 1 }),
        );
        assert_eq!(da_paged["total_checks"], 3);
        assert_eq!(da_paged["returned_checks"], 1);
        assert_eq!(da_paged["truncated"], true);
        assert_eq!(da_paged["ui_page_available"], true);
        assert_eq!(da_paged["checks"][0]["id"], "da-3");

        let da_ui = call_tool(
            UI_PAGE_TOOL_NAME,
            &json!({ "project": proj, "kind": "domain_audit", "status": "warn" }),
            None,
        )
        .unwrap();
        assert_eq!(da_ui["cached"], true);
        assert_eq!(da_ui["total"], 3);
        assert_eq!(da_ui["filtered_total"], 1);
        assert_eq!(da_ui["items"][0]["id"], "da-3");

        let rt_paged = finalize_audit_payload(
            json!({
                "ok": true,
                "probes": [
                    { "probe_id": "rt-1", "verdict": "vulnerable", "severity": "critical" },
                    { "probe_id": "rt-2", "verdict": "blocked", "severity": "info" }
                ]
            }),
            &sd,
            &proj,
            CacheKind::Redteam,
            &["probes", "results", "findings"],
            "probes",
            &json!({ "summary_only": true }),
        );
        assert_eq!(rt_paged["total_probes"], 2);
        assert_eq!(rt_paged["returned_probes"], 0);
        assert_eq!(rt_paged["truncated"], true);
        assert_eq!(rt_paged["ui_page_available"], true);

        let rt_ui = call_tool(
            UI_PAGE_TOOL_NAME,
            &json!({ "project": proj, "kind": "redteam", "severity": "high" }),
            None,
        )
        .unwrap();
        assert_eq!(rt_ui["cached"], true);
        assert_eq!(rt_ui["total"], 2);
        assert_eq!(rt_ui["filtered_total"], 1);
        assert_eq!(rt_ui["items"][0]["probe_id"], "rt-1");
    }

    #[cfg(unix)]
    #[test]
    fn status_sets_ui_page_available_when_embedded_portfolio_truncates() {
        use crate::engine::env::mock::MockEnv;
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let proj_raw = tmp.path().join("huge-status-repo");
        let home = tmp.path().join("home");
        let xdg_state = tmp.path().join("xdg-state");
        fs::create_dir_all(&proj_raw).unwrap();
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&xdg_state).unwrap();
        let proj = fs::canonicalize(&proj_raw).unwrap();

        // Mock engine returning >768 KiB of portfolio projects so `enforce_payload_budget` truncates `/portfolio/projects`.
        let mock_eng = tmp.path().join("mock-huge-portfolio-engine");
        let mut temp_eng = tempfile::NamedTempFile::new_in(tmp.path()).unwrap();
        temp_eng
            .write_all(
                br#"#!/bin/sh
if [ "$1" = "--help" ]; then
  echo "Commands: memory, appsec, serve"
  exit 0
fi
if [ "$1" = "appsec" ] && [ "$2" = "portfolio" ]; then
  awk 'BEGIN{
    pad=sprintf("%0700d",0); gsub(/0/,"x",pad);
    printf "{\"ok\":true,\"projects_total\":1500,\"projects\":[";
    for(i=0;i<1500;i++){
      if(i>0) printf ",";
      printf "{\"path\":\"/repos/r-%d\",\"note\":\"%s\"}", i, pad;
    }
    printf "]}\n";
  }'
  exit 0
fi
exit 0
"#,
            )
            .unwrap();
        temp_eng.flush().unwrap();
        fs::set_permissions(temp_eng.path(), fs::Permissions::from_mode(0o755)).unwrap();
        temp_eng.persist(&mock_eng).unwrap();

        let mut env = MockEnv::new(&proj, &tmp.path().join("bin/appsec-cockpit"));
        env.set("HOME", &home);
        env.set("XDG_STATE_HOME", &xdg_state);
        env.set("APPSEC_INFRA_ENGINE", &mock_eng);

        let st = handle_status_with_env(
            &json!({ "project": proj }),
            None,
            Duration::from_secs(10),
            None,
            &env,
        )
        .unwrap();
        assert!(serde_json::to_vec(&st).unwrap().len() <= MAX_STRUCTURED_BYTES);
        assert_eq!(st["truncated"], true);
        assert_eq!(st["ui_page_available"], true);
        assert_eq!(st["total_projects"], 1500);
        assert_eq!(st["portfolio"]["truncated"], true);
        assert_eq!(st["portfolio"]["ui_page_available"], true);
        assert_eq!(st["portfolio"]["total_projects"], 1500);
        let kept = st["portfolio"]["projects"].as_array().unwrap().len();
        assert!(kept > 0 && kept < 1500);
        assert_eq!(st["returned_projects"], kept);
        assert_eq!(st["portfolio"]["returned_projects"], kept);

        let sd_str = st["state_dir"].as_str().unwrap();
        let paged = call_tool(
            UI_PAGE_TOOL_NAME,
            &json!({ "state_dir": sd_str, "kind": "portfolio", "offset": 1400, "limit": 50 }),
            None,
        )
        .unwrap();
        assert_eq!(paged["cached"], true);
        assert_eq!(paged["total"], 1500);
        assert_eq!(paged["returned"], 50);
    }

    #[test]
    fn wave7_domain_audit_findings_parity_and_ui_page_sorting() {
        let tmp = TempDir::new().unwrap();
        let proj_raw = tmp.path().join("w7-da-repo");
        let sd = tmp.path().join("w7-da-state");
        fs::create_dir_all(&proj_raw).unwrap();
        fs::create_dir_all(&sd).unwrap();
        let proj = fs::canonicalize(&proj_raw).unwrap();

        // Real `infra-engine domain-audit` uses `"findings"`, `"findings_count"`, `"summary"`, `"markdown_report"`.
        let da_payload = json!({
            "ok": true,
            "mode": "all",
            "findings_count": 3,
            "summary": {
                "total": 3,
                "ai_mcp_configs": [".mcp.json"],
                "iac_cicd_files": [".github/workflows/ci.yml"],
                "skipped_or_unreadable": 0
            },
            "markdown_report": "# Audit\n",
            "findings": [
                { "id": "da-low", "rule_id": "R-LOW", "severity": "low", "status": "pass", "file": "b.yml" },
                { "id": "da-crit", "rule_id": "R-CRIT", "severity": "critical", "status": "fail", "file": ".mcp.json" },
                { "id": "da-med", "rule_id": "R-MED", "severity": "medium", "status": "warn", "file": "a.yml" }
            ]
        });

        let paged = finalize_audit_payload(
            da_payload,
            &sd,
            &proj,
            CacheKind::DomainAudit,
            &["checks", "findings", "results"],
            "checks",
            &json!({ "limit": 1, "offset": 0 }),
        );
        assert_eq!(paged["total_checks"], 3);
        assert_eq!(paged["returned_checks"], 1);
        assert_eq!(paged["total_findings"], 3);
        assert_eq!(paged["returned_findings"], 1);
        assert_eq!(paged["truncated"], true);
        assert_eq!(paged["ui_page_available"], true);
        assert_eq!(paged["findings"][0]["id"], "da-low");

        let da_page = call_tool(
            UI_PAGE_TOOL_NAME,
            &json!({
                "project": proj,
                "state_dir": sd,
                "kind": "domain_audit",
                "sort": "severity",
                "sort_dir": "desc",
                "limit": 2,
                "offset": 0
            }),
            None,
        )
        .unwrap();
        assert_eq!(da_page["cached"], true);
        assert_eq!(da_page["total_checks"], 3);
        assert_eq!(da_page["returned_checks"], 2);
        assert_eq!(da_page["total_findings"], 3);
        assert_eq!(da_page["returned_findings"], 2);
        assert_eq!(da_page["ui_page_available"], true);
        assert_eq!(da_page["summary"]["ai_mcp_configs"], json!([".mcp.json"]));
        assert_eq!(da_page["items"][0]["id"], "da-crit");
        assert_eq!(da_page["items"][1]["id"], "da-med");

        // Findings server-side sorting sorts across full cached dataset before pagination.
        cache_payload(
            &sd,
            Some(&proj),
            false,
            &json!({
                "ok": true,
                "project": proj,
                "state_dir": sd,
                "findings": [
                    { "id": "f1", "rule_id": "z.rule", "severity": "low", "risk_score": 10.0, "file": "src/z.rs", "line": 20 },
                    { "id": "f2", "rule_id": "a.rule", "severity": "high", "risk_score": 95.0, "file": "src/a.rs", "line": 5 },
                    { "id": "f3", "rule_id": "m.rule", "severity": "medium", "risk_score": 60.0, "file": "src/a.rs", "line": 2 }
                ]
            }),
        );
        let sorted_risk = call_tool(
            UI_PAGE_TOOL_NAME,
            &json!({ "project": proj, "state_dir": sd, "kind": "findings", "sort": "risk_desc", "limit": 1, "offset": 0 }),
            None,
        )
        .unwrap();
        assert_eq!(sorted_risk["items"][0]["id"], "f2");
        assert_eq!(sorted_risk["filters"]["sort"], "risk");
        assert_eq!(sorted_risk["filters"]["sort_dir"], "desc");

        let sorted_file = call_tool(
            UI_PAGE_TOOL_NAME,
            &json!({ "project": proj, "state_dir": sd, "kind": "findings", "sort": "file", "sort_dir": "asc", "limit": 2, "offset": 0 }),
            None,
        )
        .unwrap();
        assert_eq!(sorted_file["items"][0]["id"], "f3");
        assert_eq!(sorted_file["items"][1]["id"], "f2");
    }

    #[test]
    fn wave7_validate_input_file_path_hardening_and_stderr_warnings() {
        let tmp = TempDir::new().unwrap();
        let proj_raw = tmp.path().join("hardening-repo");
        fs::create_dir_all(proj_raw.join("artifacts")).unwrap();
        fs::create_dir_all(proj_raw.join(".git/hooks")).unwrap();
        fs::create_dir_all(proj_raw.join(".ssh")).unwrap();
        fs::write(proj_raw.join("artifacts/baseline.sarif"), "{}").unwrap();
        fs::write(proj_raw.join(".env"), "SECRET=1").unwrap();
        fs::write(proj_raw.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(proj_raw.join(".ssh/config"), "Host *").unwrap();
        let proj = fs::canonicalize(&proj_raw).unwrap();

        // Valid regular workspace artifact succeeds.
        let valid =
            validate_input_file_path("artifacts/baseline.sarif", "baseline", Some(&proj)).unwrap();
        assert_eq!(valid, proj.join("artifacts/baseline.sarif"));

        // Sensitive files, sensitive dirs, and `.git` components are blocked.
        for bad in [
            ".env",
            ".ssh/config",
            ".git/HEAD",
            "~/.ssh/id_rsa",
            "--flag",
        ] {
            assert!(
                validate_input_file_path(bad, "baseline", Some(&proj)).is_err(),
                "expected rejection for `{bad}`"
            );
        }

        // Oversized input file (> MAX_INPUT_FILE_BYTES) is rejected.
        let huge_path = proj.join("artifacts/huge.json");
        let f = fs::File::create(&huge_path).unwrap();
        f.set_len(MAX_INPUT_FILE_BYTES + 1).unwrap();
        let err_big =
            validate_input_file_path("artifacts/huge.json", "bundle", Some(&proj)).unwrap_err();
        assert!(err_big.contains("exceeds maximum"));

        #[cfg(unix)]
        {
            let outside_valid = tmp.path().join("outside.json");
            fs::write(&outside_valid, "{}").unwrap();

            // Direct symlinked file is rejected.
            let sym_file = proj.join("artifacts/link.json");
            std::os::unix::fs::symlink(&outside_valid, &sym_file).unwrap();
            assert!(
                validate_input_file_path("artifacts/link.json", "vex", Some(&proj))
                    .unwrap_err()
                    .contains("symlink")
            );

            // Symlinked parent directory escaping project is rejected.
            let outside_dir = tmp.path().join("outside-dir");
            fs::create_dir_all(&outside_dir).unwrap();
            fs::write(outside_dir.join("base.json"), "{}").unwrap();
            let link_dir = proj.join("artifacts/escape-dir");
            std::os::unix::fs::symlink(&outside_dir, &link_dir).unwrap();
            assert!(
                validate_input_file_path("artifacts/escape-dir/base.json", "baseline", Some(&proj))
                    .unwrap_err()
                    .contains("symlink")
            );

            // `run_appsec_json_with_control` captures ANSI/control-sanitized stderr warnings on exit 0 and 2.
            use std::io::Write;
            use std::os::unix::fs::PermissionsExt;
            let mock_eng = tmp.path().join("warn-engine");
            let mut tf = tempfile::NamedTempFile::new_in(tmp.path()).unwrap();
            tf.write_all(
                br#"#!/bin/sh
printf '\033[33mwarn: offline cache stale\033[0m\nwarn: line\007two\n' >&2
echo '{"ok":false,"blocked":true}'
exit 2
"#,
            )
            .unwrap();
            tf.flush().unwrap();
            fs::set_permissions(tf.path(), fs::Permissions::from_mode(0o755)).unwrap();
            tf.persist(&mock_eng).unwrap();
            let eng = ResolvedEngine {
                path: mock_eng,
                source: engine::EngineSource::EnvOverride,
            };
            let (code, val) = run_appsec_json_with_control(
                &eng,
                &["gate".to_string()],
                true,
                Duration::from_secs(5),
                None,
            )
            .unwrap();
            assert_eq!(code, 2);
            let warns = val["warnings"].as_array().unwrap();
            assert_eq!(warns.len(), 2);
            assert_eq!(warns[0], "warn: offline cache stale");
            assert_eq!(warns[1], "warn: linetwo");
        }
    }

    #[test]
    fn wave7_ui_state_persistence_and_history_discovery() {
        let tmp = TempDir::new().unwrap();
        let proj_raw = tmp.path().join("w7-state-repo");
        let sd = tmp.path().join("w7-state-dir");
        fs::create_dir_all(proj_raw.join(".appsec")).unwrap();
        fs::create_dir_all(sd.join("artifacts")).unwrap();
        let proj = fs::canonicalize(&proj_raw).unwrap();

        // 1. Initial get returns `exists: false` cleanly.
        let init_get = call_tool(
            UI_STATE_GET_TOOL_NAME,
            &json!({ "project": proj, "state_dir": sd }),
            None,
        )
        .unwrap();
        assert_eq!(init_get["ok"], true);
        assert_eq!(init_get["exists"], false);
        assert_eq!(init_get["savedPresets"], json!([]));

        // 2. Partial set merges cleanly across calls.
        let s1 = call_tool(
            UI_STATE_SET_TOOL_NAME,
            &json!({
                "project": proj,
                "state_dir": sd,
                "savedPresets": [{ "id": "p1", "name": "CritOnly" }]
            }),
            None,
        )
        .unwrap();
        assert_eq!(s1["saved"], true);
        let s2 = call_tool(
            UI_STATE_SET_TOOL_NAME,
            &json!({
                "project": proj,
                "state_dir": sd,
                "gatePolicy": { "fail_on": "critical", "fail_on_kev": true }
            }),
            None,
        )
        .unwrap();
        assert_eq!(s2["savedPresets"][0]["id"], "p1");
        assert_eq!(s2["gatePolicy"]["fail_on"], "critical");

        let loaded = call_tool(
            UI_STATE_GET_TOOL_NAME,
            &json!({ "project": proj, "state_dir": sd }),
            None,
        )
        .unwrap();
        assert_eq!(loaded["exists"], true);
        assert_eq!(loaded["savedPresets"][0]["name"], "CritOnly");
        assert_eq!(loaded["gatePolicy"]["fail_on_kev"], true);

        // 3. >64 KiB payload is rejected cleanly without corrupting stored file.
        let err_big = call_tool(
            UI_STATE_SET_TOOL_NAME,
            &json!({
                "project": proj,
                "state_dir": sd,
                "uiPrefs": { "blob": "x".repeat(MAX_UI_STATE_BYTES + 128) }
            }),
            None,
        )
        .unwrap_err();
        assert!(err_big.contains("exceeds"));

        // 4. Symlinked UI state file is refused.
        #[cfg(unix)]
        {
            let state_file = sd.join(UI_STATE_FILENAME);
            fs::remove_file(&state_file).unwrap();
            let victim = tmp.path().join("victim.json");
            fs::write(&victim, "{}").unwrap();
            std::os::unix::fs::symlink(&victim, &state_file).unwrap();
            assert!(
                call_tool(
                    UI_STATE_GET_TOOL_NAME,
                    &json!({ "project": proj, "state_dir": sd }),
                    None
                )
                .unwrap_err()
                .contains("symlink")
            );
            fs::remove_file(&state_file).unwrap();
        }

        // 5. History discovers baselines/vex_docs safely and returns empty `snapshots` when no sqlite db exists.
        fs::write(proj.join(".appsec/baseline-prev.sarif"), "{}").unwrap();
        fs::write(sd.join("artifacts/my-app.openvex.json"), "{}").unwrap();
        fs::write(proj.join(".appsec/.env"), "BAD=1").unwrap();
        let hist = call_tool(
            UI_HISTORY_TOOL_NAME,
            &json!({ "project": proj, "state_dir": sd, "limit": 10 }),
            None,
        )
        .unwrap();
        assert_eq!(hist["ok"], true);
        assert_eq!(hist["snapshots"], json!([]));
        let baselines = hist["baselines"].as_array().unwrap();
        assert!(
            baselines
                .iter()
                .any(|v| v.as_str().unwrap().ends_with("baseline-prev.sarif"))
        );
        assert!(
            !baselines
                .iter()
                .any(|v| v.as_str().unwrap().ends_with(".env"))
        );
        let vex_docs = hist["vex_docs"].as_array().unwrap();
        assert!(
            vex_docs
                .iter()
                .any(|v| v.as_str().unwrap().ends_with("my-app.openvex.json"))
        );

        // 6. If `sqlite3` CLI is available, verify `posture_snapshots` discovery from `sessions.sqlite3`.
        let db = sd.join("sessions.sqlite3");
        if Command::new("sqlite3")
            .arg(&db)
            .arg("CREATE TABLE posture_snapshots(id TEXT PRIMARY KEY, project_id TEXT NOT NULL, captured_at TEXT NOT NULL, open_findings INTEGER NOT NULL DEFAULT 0, critical_open INTEGER NOT NULL DEFAULT 0, high_open INTEGER NOT NULL DEFAULT 0, medium_open INTEGER NOT NULL DEFAULT 0, low_open INTEGER NOT NULL DEFAULT 0, kev_open_count INTEGER NOT NULL DEFAULT 0, sla_breached_count INTEGER NOT NULL DEFAULT 0, asvs_readiness_pct REAL NOT NULL DEFAULT 0.0, posture_score REAL NOT NULL DEFAULT 0.0); INSERT INTO posture_snapshots VALUES('s1','p1','2026-12-01T10:00:00Z',5,1,2,2,0,1,0,75.0,82.5);")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            let hist2 = call_tool(
                UI_HISTORY_TOOL_NAME,
                &json!({ "project": proj, "state_dir": sd }),
                None,
            )
            .unwrap();
            let snaps = hist2["snapshots"].as_array().unwrap();
            assert_eq!(snaps.len(), 1);
            assert_eq!(snaps[0]["id"], "s1");
            assert_eq!(snaps[0]["open_findings"], 5);
            assert_eq!(snaps[0]["critical"], 1);
            assert_eq!(snaps[0]["high"], 2);
            assert_eq!(snaps[0]["asvs_pct"], 75.0);
            assert_eq!(snaps[0]["posture_score"], 82.5);
        }
    }

    #[test]
    fn redteam_allowlist_and_verify_fix_custody_reject_wildcard_flags_and_traversal() {
        assert!(validated_redteam_allowlist(&json!({}), false, false).is_ok());
        assert!(validated_redteam_allowlist(&json!({ "no_sandbox": true }), false, true).is_ok());
        assert!(validated_redteam_allowlist(&json!({ "probe_live": true }), true, false).is_err());
        assert!(
            validated_redteam_allowlist(
                &json!({ "probe_live": true, "stdio_allowlist": [] }),
                true,
                false
            )
            .is_err()
        );
        assert!(
            validated_redteam_allowlist(
                &json!({ "probe_live": true, "stdio_allowlist": ["*"] }),
                true,
                false
            )
            .is_err()
        );
        assert!(
            validated_redteam_allowlist(
                &json!({ "probe_live": true, "stdio_allowlist": ["a,b"] }),
                true,
                false
            )
            .is_err()
        );
        assert!(
            validated_redteam_allowlist(
                &json!({ "probe_live": false, "stdio_allowlist": ["srv"] }),
                false,
                false
            )
            .is_err()
        );
        assert!(
            validated_redteam_allowlist(
                &json!({ "no_sandbox": true, "stdio_allowlist": ["srv"] }),
                false,
                true
            )
            .is_err()
        );
        assert_eq!(
            validated_redteam_allowlist(
                &json!({ "probe_live": true, "stdio_allowlist": ["safe-mcp"] }),
                true,
                false
            )
            .unwrap(),
            vec!["safe-mcp".to_string()]
        );

        let tmp = TempDir::new().unwrap();
        let proj_a_raw = tmp.path().join("vf-proj-a");
        let proj_b_raw = tmp.path().join("vf-proj-b");
        let sd = tmp.path().join("vf-state");
        fs::create_dir_all(&proj_a_raw).unwrap();
        fs::create_dir_all(&proj_b_raw).unwrap();
        fs::create_dir_all(&sd).unwrap();
        let proj_a = fs::canonicalize(&proj_a_raw).unwrap();
        let proj_b = fs::canonicalize(&proj_b_raw).unwrap();
        fs::write(proj_a.join("-flag.js"), "eval(x)").unwrap();
        fs::write(proj_a.join("ok.js"), "ok").unwrap();

        assert!(validate_verify_fix_file("./-flag.js", &proj_a).is_err());
        assert!(validate_verify_fix_file("../outside.js", &proj_a).is_err());
        assert!(validate_verified_finding_pair("-bad-rule", "ok.js", &proj_a).is_err());
        assert_eq!(
            validate_verified_finding_pair("js/eval", "ok.js", &proj_a).unwrap(),
            ("js/eval".to_string(), "ok.js".to_string())
        );

        cache_tool_payload(
            &sd,
            Some(&proj_a),
            CacheKind::Scan,
            &json!({
                "findings": [{
                    "id": "vf-isolated-1",
                    "rule_id": "-tainted-rule",
                    "file": "ok.js"
                }]
            }),
        );
        assert!(lookup_rule_and_file_from_cache(&sd, Some(&proj_b), "vf-isolated-1").is_none());
        let hit = lookup_rule_and_file_from_cache(&sd, Some(&proj_a), "vf-isolated-1").unwrap();
        assert!(validate_verified_finding_pair(&hit.0, &hit.1, &proj_a).is_err());
    }

    #[test]
    fn https_feed_url_blocks_ssrf_and_windows_prefix_boundary() {
        assert!(validate_https_feed_url("https://kev.example.com/feed.json").is_ok());
        assert!(validate_https_feed_url("https://example.invalid/feed.json").is_ok());
        assert!(validate_https_feed_url("https://1.1.1.1:8443/feed.json").is_ok());
        assert!(validate_https_feed_url("https://[2606:4700:4700::1111]/feed.json").is_ok());

        for bad in [
            "http://example.com/feed.json",
            "https://user:pass@example.com/feed.json",
            "https://example.com\\@127.0.0.1/feed.json",
            "https://localhost/feed.json",
            "https://sub.localhost/feed.json",
            "https://metadata/latest",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://service.internal/feed.json",
            "https://printer.local/feed.json",
            "https://127.0.0.1/feed.json",
            "https://0.0.0.0/feed.json",
            "https://10.0.0.1/feed.json",
            "https://172.16.0.5/feed.json",
            "https://192.168.1.1/feed.json",
            "https://169.254.169.254/latest/meta-data/",
            "https://100.100.100.200/latest/meta-data/",
            "https://100.64.0.1/feed.json",
            "https://2130706433/feed.json",
            "https://0x7f000001/feed.json",
            "https://0177.0.0.1/feed.json",
            "https://127.1/feed.json",
            "https://[::1]/feed.json",
            "https://[::]/feed.json",
            "https://[::ffff:127.0.0.1]/feed.json",
            "https://[::ffff:169.254.169.254]/latest/meta-data/",
            "https://[fe80::1]/feed.json",
            "https://[fe80::1%eth0]/feed.json",
            "https://[fc00::1]/feed.json",
            "https://[fd00:ec2::254]/latest/meta-data/",
            "https://[64:ff9b::169.254.169.254]/feed.json",
            "https://[2002:a9fe:a9fe::]/feed.json",
            "https://example.com:0/feed.json",
        ] {
            assert!(
                validate_https_feed_url(bad).is_err(),
                "expected SSRF/invalid URL rejection for {bad}"
            );
        }

        assert!(windows_slash_starts_with(
            Path::new("C:\\Foo\\Sub\\file.txt"),
            Path::new("\\\\?\\c:/foo")
        ));
        assert!(!windows_slash_starts_with(
            Path::new("C:\\foo-bar\\file.txt"),
            Path::new("C:\\foo")
        ));
    }

    #[test]
    fn stderr_and_engine_error_strip_ansi_osc_and_redact_secrets() {
        let dirty = "\x1b[31mError\x1b[0m \x1b]8;;https://evil.test\x07link\x1b]8;;\x07 \
            https://alice:hunter2@api.example.com/v1 Bearer topsecret123 \
            token=ghp_0123456789abcdef0123456789abcdef0123 /home/bob/.ssh/id_rsa";
        let warnings = sanitize_stderr_warnings(dirty);
        assert_eq!(warnings.len(), 1);
        let w = &warnings[0];
        assert!(!w.contains('\x1b'));
        assert!(!w.contains("hunter2"));
        assert!(!w.contains("topsecret123"));
        assert!(!w.contains("ghp_0123456789abcdef"));
        assert!(!w.contains("id_rsa"));
        assert!(w.contains("[REDACTED]"));
        assert!(w.contains("[REDACTED_PATH]"));

        let huge_stderr = format!(
            "Prefix ghp_abcdefghijklmnopqrstuvwxyz0123456789 {}",
            "z".repeat(4096)
        );
        let formatted = format_engine_status_error(2, "", &huge_stderr);
        assert!(formatted.len() <= MAX_ENGINE_ERROR_BYTES);
        assert!(!formatted.contains("ghp_abcdefghijklmnopqrstuvwxyz"));
    }

    #[test]
    fn readonly_ui_tools_do_not_create_state_dirs_and_serialize_concurrent_writes() {
        let tmp = TempDir::new().unwrap();
        let proj_raw = tmp.path().join("ro-proj");
        fs::create_dir_all(&proj_raw).unwrap();
        let proj = fs::canonicalize(&proj_raw).unwrap();
        let fake_home = tmp.path().join("home");
        let fake_xdg = tmp.path().join("xdg-state");
        fs::create_dir_all(&fake_home).unwrap();
        let mut env = engine::env::mock::MockEnv::new(&proj, &proj.join("bin/cockpit"));
        env.set("HOME", &fake_home);
        env.set("XDG_STATE_HOME", &fake_xdg);

        let absent_sd = tmp.path().join("absent-explicit-state");
        assert!(
            peek_state_dir_no_create_with_env(
                None,
                Some(&absent_sd.to_string_lossy()),
                false,
                &env
            )
            .unwrap()
            .is_none()
        );
        assert!(!absent_sd.exists());
        assert!(
            peek_state_dir_no_create_with_env(Some(&proj), None, false, &env)
                .unwrap()
                .is_none()
        );
        assert!(!fake_xdg.exists());

        assert!(peek_state_dir_no_create_with_env(None, Some("/etc/appsec"), true, &env).is_err());
        assert!(
            peek_state_dir_no_create_with_env(
                None,
                Some(&proj.join(".git/state").to_string_lossy()),
                true,
                &env
            )
            .is_err()
        );
        let repo_with_git = tmp.path().join("other-git-repo");
        fs::create_dir_all(repo_with_git.join(".git")).unwrap();
        assert!(
            peek_state_dir_no_create_with_env(
                None,
                Some(&repo_with_git.join("sub").to_string_lossy()),
                true,
                &env
            )
            .is_err()
        );

        let global_sd = resolve_threat_intel_state_dir_checked_with_env(None, None, &env).unwrap();
        assert!(global_sd.is_dir());
        assert_eq!(
            peek_state_dir_no_create_with_env(None, None, false, &env).unwrap(),
            Some(global_sd)
        );

        let race_sd = tmp.path().join("race-state");
        fs::create_dir_all(&race_sd).unwrap();
        std::thread::scope(|scope| {
            for idx in 0..8usize {
                let p_ref = &proj;
                let s_ref = &race_sd;
                scope.spawn(move || {
                    let args = match idx % 3 {
                        0 => json!({ "project": p_ref, "state_dir": s_ref, "savedPresets": [{ "id": format!("p-{idx}"), "name": "N" }] }),
                        1 => json!({ "project": p_ref, "state_dir": s_ref, "gatePolicy": { "fail_on": "high", "fail_on_kev": true } }),
                        _ => json!({ "project": p_ref, "state_dir": s_ref, "uiPrefs": { "idx": idx } }),
                    };
                    handle_ui_state_set(&args, None).unwrap();
                });
            }
        });
        let final_doc = read_ui_state_doc(&race_sd).unwrap().unwrap();
        assert!(final_doc.contains_key("savedPresets"));
        assert!(final_doc.contains_key("gatePolicy"));
        assert!(final_doc.contains_key("uiPrefs"));
    }

    #[test]
    fn ui_findings_page_crosswalk_sorting_active_root_isolation_and_threat_model_filters() {
        let tmp = TempDir::new().unwrap();
        let proj_a_raw = tmp.path().join("iso-proj-a");
        let proj_b_raw = tmp.path().join("iso-proj-b");
        let sd_a = tmp.path().join("iso-sd-a");
        fs::create_dir_all(&proj_a_raw).unwrap();
        fs::create_dir_all(&proj_b_raw).unwrap();
        fs::create_dir_all(&sd_a).unwrap();
        let proj_a = fs::canonicalize(&proj_a_raw).unwrap();
        let proj_b = fs::canonicalize(&proj_b_raw).unwrap();

        cache_tool_payload(
            &sd_a,
            Some(&proj_a),
            CacheKind::Scan,
            &json!({ "findings": [{ "id": "a-1", "severity": "critical", "rule_id": "r1" }] }),
        );
        // With `active_root = Some(&proj_b)` (unscanned), ui_findings_page must NOT fall back to proj_a.
        let miss_b =
            handle_ui_findings_page(&json!({ "kind": "findings" }), Some(&proj_b)).unwrap();
        assert_eq!(miss_b["cached"], false);
        assert_eq!(miss_b["items"], json!([]));

        // Crosswalk sorting + post-budget warnings attachment.
        let cw = finalize_crosswalk_payload_with_warnings(
            &json!({
                "ok": true,
                "standard_version": "asvs_v5",
                "frameworks": [{
                    "id": "soc2",
                    "title": "SOC 2",
                    "controls": [
                        { "control_id": "CC9", "status": "fail", "severity": "low" },
                        { "control_id": "CC1", "status": "fail", "severity": "critical" },
                    ]
                }]
            })
            .to_string(),
            &sd_a,
            &proj_a,
            0,
            &json!({ "project": proj_a, "framework": "soc2", "standard": "asvs_v5" }),
            &["sample-warning".to_string()],
        );
        assert_eq!(cw["warnings"], json!(["sample-warning"]));
        let sorted_cw = handle_ui_findings_page(
            &json!({
                "project": proj_a,
                "state_dir": sd_a,
                "kind": "crosswalk",
                "standard": "asvs_v5",
                "framework": "soc2",
                "sort": "severity",
                "sort_dir": "desc"
            }),
            None,
        )
        .unwrap();
        assert_eq!(sorted_cw["cached"], true);
        assert_eq!(sorted_cw["items"][0]["control_id"], "CC1");

        // Passing/info domain audit checks do not count as actionable threats.
        assert!(!is_actionable_domain_audit_item(
            &json!({ "check_id": "c1", "passed": true, "severity": "high" })
        ));
        assert!(!is_actionable_domain_audit_item(
            &json!({ "check_id": "c2", "status": "pass", "severity": "medium" })
        ));
        assert!(!is_actionable_domain_audit_item(
            &json!({ "check_id": "c3", "severity": "info" })
        ));
        assert!(is_actionable_domain_audit_item(
            &json!({ "check_id": "c4", "status": "warn", "severity": "medium" })
        ));
    }

    #[test]
    fn artifacts_carve_out_and_input_path_hardening() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let proj = root.join("proj");
        let fake_home = root.join("home");
        let xdg_state = root.join("xdg-state");
        let xdg_data = root.join("xdg-data");
        let explicit_sd = root.join("explicit-state");
        let env_sd = root.join("env-state");
        let tmp_base = root.join("custom-tmp");
        for d in [
            &proj,
            &fake_home,
            &xdg_state,
            &xdg_data,
            &explicit_sd,
            &env_sd,
            &tmp_base,
        ] {
            fs::create_dir_all(d).unwrap();
        }
        let mut env = engine::env::mock::MockEnv::new(&proj, &proj.join("bin/cockpit"));
        env.set("HOME", &fake_home);
        env.set("XDG_STATE_HOME", &xdg_state);
        env.set("XDG_DATA_HOME", &xdg_data);
        env.set("APPSEC_STATE_DIR", &env_sd);
        env.set_temp_dir(&tmp_base);

        // Create regular non-symlink `artifacts/` dirs across XDG, env, explicit, and temp roots.
        let xdg_artifacts = xdg_state.join("appsec-cockpit/projects/p1/artifacts");
        let ti_artifacts = xdg_state.join("appsec-cockpit/threat-intel/artifacts");
        let explicit_artifacts = explicit_sd.join("artifacts");
        let env_artifacts = env_sd.join("artifacts");
        let temp_proj_artifacts = temp_state_root_with_env(&env).join("projects/p1/artifacts");
        for d in [
            &xdg_artifacts,
            &ti_artifacts,
            &explicit_artifacts,
            &env_artifacts,
            &temp_proj_artifacts,
        ] {
            fs::create_dir_all(d).unwrap();
        }

        // Valid subpaths inside `artifacts/` are allowed as MCP out targets.
        for allowed in [
            xdg_artifacts.join("report.sarif"),
            ti_artifacts.join("intel.json"),
            explicit_artifacts.join("nested/ci.yml"),
            env_artifacts.join("sbom.json"),
            temp_proj_artifacts.join("scan.sarif"),
            explicit_artifacts.clone(),
        ] {
            assert!(
                !is_cockpit_internal_out_path_with_state_and_env(
                    &allowed,
                    Some(&explicit_sd),
                    &env
                ),
                "Expected artifacts path `{}` to be allowed",
                allowed.display()
            );
        }

        // Internal DB/PID/UI-state/log/cache/non-artifacts files remain strictly blocked.
        let cache_bin = xdg_data.join("appsec-cockpit/v0.1.1/appsec-cockpit");
        for blocked in [
            explicit_artifacts.join("cockpit-ui-state.json"),
            explicit_artifacts.join("cockpit-ui-state.json.lock"),
            explicit_artifacts.join("cockpit.pid"),
            explicit_artifacts.join("sessions.sqlite3"),
            explicit_artifacts.join("sessions.sqlite3-wal"),
            explicit_artifacts.join("logs/run.log"),
            explicit_artifacts.join("cache/data.json"),
            explicit_artifacts.join(".infra-engine"),
            explicit_sd.join("notes.sarif"),
            xdg_state.join("appsec-cockpit/projects/p1/cockpit-ui-state.json"),
            env_sd.join("sessions.sqlite3"),
            cache_bin,
        ] {
            assert!(
                is_cockpit_internal_out_path_with_state_and_env(&blocked, Some(&explicit_sd), &env),
                "Expected internal path `{}` to be blocked",
                blocked.display()
            );
        }

        // Symlinked `artifacts/` directory inside state_dir is blocked.
        #[cfg(unix)]
        {
            let outside_dir = root.join("outside-artifacts");
            fs::create_dir_all(&outside_dir).unwrap();
            let symlink_sd = root.join("sym-state");
            fs::create_dir_all(&symlink_sd).unwrap();
            let sym_artifacts = symlink_sd.join("artifacts");
            std::os::unix::fs::symlink(&outside_dir, &sym_artifacts).unwrap();
            assert!(is_cockpit_internal_out_path_with_state_and_env(
                &sym_artifacts,
                Some(&symlink_sd),
                &env
            ));
            let err = validate_external_out_path_with_state_and_env(
                &sym_artifacts.join("out.sarif").to_string_lossy(),
                Some(&proj),
                Some(&symlink_sd),
                &env,
            )
            .unwrap_err();
            assert!(err.contains("symlink") || err.contains("internal"));
        }

        // `validate_external_out_path_with_state_and_env` accepts regular `<state_dir>/artifacts/out.sarif`.
        let out_ok = validate_external_out_path_with_state_and_env(
            &explicit_artifacts.join("out.sarif").to_string_lossy(),
            Some(&proj),
            Some(&explicit_sd),
            &env,
        )
        .unwrap();
        assert_eq!(out_ok, explicit_artifacts.join("out.sarif"));

        // `validate_input_file_path` allows `<state_dir>/artifacts/baseline.sarif`, while rejecting
        // system dirs, plugin dir, internal state (non-artifacts), and case-insensitive `.GIT`.
        let valid_in = explicit_artifacts.join("baseline.sarif");
        fs::write(&valid_in, "{}").unwrap();
        assert_eq!(
            validate_input_file_path_with_state_and_env(
                &valid_in.to_string_lossy(),
                "baseline",
                Some(&proj),
                Some(&explicit_sd),
                &env,
            )
            .unwrap(),
            valid_in
        );

        let db_in = explicit_sd.join("sessions.sqlite3");
        fs::write(&db_in, "sqlite").unwrap();
        assert!(
            validate_input_file_path_with_state_and_env(
                &db_in.to_string_lossy(),
                "baseline",
                Some(&proj),
                Some(&explicit_sd),
                &env,
            )
            .is_err()
        );

        let art_db = explicit_artifacts.join("sessions.sqlite3");
        fs::write(&art_db, "sqlite").unwrap();
        assert!(
            validate_input_file_path_with_state_and_env(
                &art_db.to_string_lossy(),
                "baseline",
                Some(&proj),
                Some(&explicit_sd),
                &env,
            )
            .is_err()
        );

        let plugin_file = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        assert!(
            validate_input_file_path_with_state_and_env(
                &plugin_file.to_string_lossy(),
                "baseline",
                Some(&proj),
                Some(&explicit_sd),
                &env,
            )
            .is_err()
        );

        let etc_hosts = Path::new("/etc/hosts");
        if etc_hosts.is_file() {
            assert!(
                validate_input_file_path_with_state_and_env(
                    "/etc/hosts",
                    "baseline",
                    Some(&proj),
                    Some(&explicit_sd),
                    &env,
                )
                .is_err()
            );
        }

        let upper_git_file = proj.join(".GIT/baseline.sarif");
        fs::create_dir_all(upper_git_file.parent().unwrap()).unwrap();
        fs::write(&upper_git_file, "{}").unwrap();
        assert!(path_has_git_component(&upper_git_file));
        assert!(
            validate_input_file_path_with_state_and_env(
                &upper_git_file.to_string_lossy(),
                "baseline",
                Some(&proj),
                Some(&explicit_sd),
                &env,
            )
            .is_err()
        );
    }

    #[test]
    fn threat_intel_temp_root_parity_and_private_dir_file_checks() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let cwd = root.join("cwd");
        let tmp_base = root.join("isolated-tmp");
        fs::create_dir_all(&cwd).unwrap();
        fs::create_dir_all(&tmp_base).unwrap();

        let mut env = engine::env::mock::MockEnv::new(&cwd, &cwd.join("cockpit"));
        // Leave HOME / USERPROFILE / XDG_STATE_HOME unset so temp fallback triggers, matching `engine::state`.
        env.set_temp_dir(&tmp_base);
        let expected_temp_ti = temp_state_root_with_env(&env).join("threat-intel");
        assert_eq!(
            default_threat_intel_candidate_no_create_with_env(&env),
            Some(expected_temp_ti.clone())
        );
        assert_eq!(
            peek_state_dir_no_create_with_env(None, None, false, &env).unwrap(),
            None
        );

        let temp_ti = expected_temp_ti;
        fs::create_dir_all(&temp_ti).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(temp_ti.parent().unwrap(), fs::Permissions::from_mode(0o700))
                .unwrap();
            fs::set_permissions(&temp_ti, fs::Permissions::from_mode(0o700)).unwrap();
        }
        assert_eq!(
            default_threat_intel_candidate_no_create_with_env(&env),
            Some(temp_ti.clone())
        );
        assert_eq!(
            peek_state_dir_no_create_with_env(None, None, false, &env).unwrap(),
            Some(fs::canonicalize(&temp_ti).unwrap())
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // `umask 0002` parity: `0o775` / `0o664` owned by same UID & primary GID still passes.
            let group_sd = root.join("group-0775-sd");
            fs::create_dir_all(&group_sd).unwrap();
            fs::set_permissions(&group_sd, fs::Permissions::from_mode(0o775)).unwrap();
            assert!(is_safe_existing_dir_nofollow(&group_sd));
            let db = group_sd.join("sessions.sqlite3");
            fs::write(&db, "").unwrap();
            fs::set_permissions(&db, fs::Permissions::from_mode(0o664)).unwrap();
            assert!(query_posture_snapshots_sqlite(&group_sd, 5, None).is_ok());

            // World-writable `0o777` dir fails dir check, peek, and sqlite query.
            let world_sd = root.join("world-0777-sd");
            fs::create_dir_all(&world_sd).unwrap();
            fs::set_permissions(&world_sd, fs::Permissions::from_mode(0o777)).unwrap();
            assert!(!is_safe_existing_dir_nofollow(&world_sd));
            assert!(
                peek_state_dir_no_create_with_env(
                    None,
                    Some(&world_sd.to_string_lossy()),
                    true,
                    &env
                )
                .is_err()
            );
            assert!(query_posture_snapshots_sqlite(&world_sd, 5, None).is_err());

            // World-writable `0o666` sessions.sqlite3 or `-wal` fails sqlite query.
            fs::set_permissions(&db, fs::Permissions::from_mode(0o666)).unwrap();
            assert!(query_posture_snapshots_sqlite(&group_sd, 5, None).is_err());
            fs::set_permissions(&db, fs::Permissions::from_mode(0o600)).unwrap();
            let wal = group_sd.join("sessions.sqlite3-wal");
            fs::write(&wal, "").unwrap();
            fs::set_permissions(&wal, fs::Permissions::from_mode(0o666)).unwrap();
            assert!(query_posture_snapshots_sqlite(&group_sd, 5, None).is_err());
            fs::remove_file(&wal).unwrap();

            // Symlinked sessions.sqlite3 fails sqlite query.
            let victim_db = root.join("victim.sqlite3");
            fs::write(&victim_db, "").unwrap();
            fs::remove_file(&db).unwrap();
            std::os::unix::fs::symlink(&victim_db, &db).unwrap();
            assert!(query_posture_snapshots_sqlite(&group_sd, 5, None).is_err());
        }
    }

    #[test]
    fn active_root_retained_in_custody_when_state_dir_without_project() {
        let tmp = TempDir::new().unwrap();
        let active_ws = fs::canonicalize(tmp.path())
            .unwrap()
            .join("non-git-workspace");
        fs::create_dir_all(&active_ws).unwrap();
        let inside_sd = active_ws.join("sneaky-state");
        let args = json!({ "state_dir": inside_sd });

        assert!(
            handle_status(&args, Some(&active_ws), Duration::from_secs(1), None, None).is_err()
        );
        assert!(
            handle_portfolio(&args, Some(&active_ws), Duration::from_secs(1), None, None).is_err()
        );
        assert!(
            handle_sync_threat_intel(&args, Some(&active_ws), Duration::from_secs(1), None, None)
                .is_err()
        );
        assert!(handle_ui_findings_page(&args, Some(&active_ws)).is_err());
        assert!(handle_ui_state_get(&args, Some(&active_ws)).is_err());
        assert!(handle_ui_state_set(&args, Some(&active_ws)).is_err());
        assert!(handle_ui_history(&args, Some(&active_ws), None).is_err());
    }

    #[test]
    #[cfg(unix)]
    fn ui_history_and_threat_model_block_symlinked_appsec_ancestors() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let proj = root.join("repo");
        let outside = root.join("outside-secret");
        fs::create_dir_all(&proj).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("leak-baseline.sarif"), "{}").unwrap();
        fs::write(
            outside.join("threat-model-leak.json"),
            r#"{"title":"Leak"}"#,
        )
        .unwrap();

        let dot_appsec = proj.join(".appsec");
        std::os::unix::fs::symlink(&outside, &dot_appsec).unwrap();

        assert!(handle_ui_history(&json!({ "project": proj }), None, None).is_err());
        let mut files = Vec::new();
        let mut models = Vec::new();
        assert!(
            collect_threat_model_files(
                &proj,
                &proj.join(".appsec/artifacts"),
                &proj,
                &mut files,
                &mut models,
                None
            )
            .is_err()
        );

        // Real `.appsec` with symlinked `.appsec/artifacts` also fails closed.
        fs::remove_file(&dot_appsec).unwrap();
        fs::create_dir_all(&dot_appsec).unwrap();
        std::os::unix::fs::symlink(&outside, dot_appsec.join("artifacts")).unwrap();
        assert!(handle_ui_history(&json!({ "project": proj }), None, None).is_err());
    }

    #[test]
    fn diagnostic_redaction_and_control_char_sanitization() {
        assert_eq!(
            strip_ansi_and_control("line1\nline2\r\nline3\t\x1b[31mred\x1b[0m", false),
            "line1 line2  line3 red"
        );
        let redacted = redact_sensitive_diagnostics(
            "header: Authorization: Bearer top_secret_jwt_123 {\"password\": \"hunter2\"} \
             [token=bracket_secret] ~/.azure/accessTokens.json /home/u/.config/gcloud/creds.db \
             /home/u/.ssh/id_ed25519 /tmp/tls.key /tmp/credentials.json /home/u/.pgpass",
        );
        for leaked in [
            "top_secret_jwt_123",
            "hunter2",
            "bracket_secret",
            ".azure",
            "gcloud",
            "id_ed25519",
            "tls.key",
            "credentials.json",
            ".pgpass",
        ] {
            assert!(
                !redacted.contains(leaked),
                "Expected `{leaked}` to be redacted in `{redacted}`"
            );
        }

        // Multiline stderr key=value redaction across lines.
        let warn = sanitize_stderr_warnings("token=\nmultiline_secret_value\nok");
        assert!(!warn[0].contains("multiline_secret_value"));

        let wrapped = parse_json_or_wrap("error: Authorization: Bearer raw_secret_999");
        let raw_out = wrapped["raw_output"].as_str().unwrap();
        assert!(!raw_out.contains("raw_secret_999"));
    }

    #[test]
    fn cancellation_propagates_across_ui_history_and_engine_checks() {
        let tmp = TempDir::new().unwrap();
        let proj = fs::canonicalize(tmp.path()).unwrap().join("proj");
        fs::create_dir_all(&proj).unwrap();
        let cancel = AtomicBool::new(true);

        let mut env = engine::env::mock::MockEnv::new(&proj, &proj.join("cockpit"));
        env.set("HOME", tmp.path());
        for err in [
            ensure_engine_checked_with_env(false, &env, Some(&cancel)).unwrap_err(),
            handle_ui_history(&json!({ "project": proj }), None, Some(&cancel)).unwrap_err(),
            handle_ui_findings_page_with_control(
                &json!({ "kind": "findings", "project": proj }),
                None,
                Some(&cancel),
            )
            .unwrap_err(),
            handle_ui_state_get_with_control(&json!({ "project": proj }), None, Some(&cancel))
                .unwrap_err(),
            handle_ui_state_set_with_control(
                &json!({ "project": proj, "uiPrefs": {} }),
                None,
                Some(&cancel),
            )
            .unwrap_err(),
            discover_git_refs(&proj, 5, Some(&cancel)).unwrap_err(),
            query_posture_snapshots_sqlite(&proj, 5, Some(&cancel)).unwrap_err(),
            collect_history_artifacts_in_dir(
                &proj,
                &proj,
                Some(&proj),
                &mut Vec::new(),
                10,
                Some(&cancel),
            )
            .unwrap_err(),
            call_tool_for_transport_with_progress(
                "appsec_ensure_engine",
                &json!({}),
                None,
                Duration::from_secs(1),
                Some(&cancel),
                None,
            )
            .err()
            .expect("cancelled"),
        ] {
            assert!(
                err.to_ascii_lowercase().contains("cancelled"),
                "Expected cancellation message, got: {err}"
            );
        }
    }

    #[test]
    fn portfolio_cache_threat_model_ipv6_case_budget_and_ui_locks() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let proj_a = root.join("repo-a");
        let proj_b = root.join("repo-b");
        let port_sd = root.join("portfolio-multi-sd");
        let single_sd = root.join("single-sd");
        for d in [&proj_a, &proj_b, &port_sd, &single_sd] {
            fs::create_dir_all(d).unwrap();
        }

        // Portfolio cache hit when queried for one participating repo without explicit state_dir.
        cache_tool_payload(
            &port_sd,
            None,
            CacheKind::Portfolio,
            &json!({
                "ok": true,
                "projects": [
                    { "path": proj_a, "project": proj_a, "risk_score": 88.0, "critical": 1 },
                    { "path": proj_b, "project": proj_b, "risk_score": 12.0, "critical": 0 },
                ]
            }),
        );
        let port_page =
            handle_ui_findings_page(&json!({ "kind": "portfolio", "project": proj_a }), None)
                .unwrap();
        assert_eq!(port_page["cached"], true);
        assert_eq!(port_page["total"], 2);

        // Domain audit `mode="all"` normalizes to unfiltered scope `""`.
        assert_eq!(domain_audit_cache_scope(&json!({ "mode": "all" })), "");
        assert_eq!(
            domain_audit_cache_scope(&json!({ "mode": "AI" })),
            "mode=ai"
        );
        cache_tool_payload_scoped(
            &single_sd,
            Some(&proj_a),
            &domain_audit_cache_scope(&json!({ "mode": "all" })),
            CacheKind::DomainAudit,
            &json!({
                "ok": true,
                "summary": { "ai_mcp_configs": [".mcp.json"] },
                "checks": [{ "check_id": "da-1", "severity": "high", "title": "Auth missing" }]
            }),
        );
        let da_for_tm = with_cached_entry_for_ui_scoped(
            Some(&single_sd),
            Some(&proj_a),
            "domain_audit",
            None,
            None,
            true,
            false,
            |entry, _| entry.and_then(|e| e.domain_audit.clone()),
        );
        assert!(da_for_tm.is_some());

        // IPv6 SIIT `::ffff:0:0/96`, benchmarking `2001:2::/48`, and ORCHID `2001:10::/28`, `2001:20::/28`.
        use std::net::Ipv6Addr;
        for forbidden in [
            "::ffff:127.0.0.1",
            "::ffff:0:127.0.0.1",
            "::ffff:0:10.0.0.1",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
        ] {
            let ip: Ipv6Addr = forbidden.parse().unwrap();
            assert!(is_forbidden_ipv6(ip), "Expected {forbidden} forbidden");
        }
        assert!(!is_forbidden_ipv6("2606:4700:4700::1111".parse().unwrap()));

        // Case-insensitive repo relative path parity.
        assert_eq!(
            relative_repo_slash_path_with_case(
                Path::new("/Repo/Sub/File.rs"),
                Path::new("/repo"),
                true,
            ),
            "Sub/File.rs"
        );

        // `handle_ui_findings_page` post-budget loop caps serialized payload `<= MAX_STRUCTURED_BYTES`.
        let giant_findings: Vec<Value> = (0..120)
            .map(|i| {
                json!({
                    "id": format!("huge-{i}"),
                    "severity": "high",
                    "rule_id": format!("rule-{i}"),
                    "title": "X".repeat(900),
                })
            })
            .collect();
        cache_tool_payload(
            &single_sd,
            Some(&proj_a),
            CacheKind::Scan,
            &json!({ "findings": giant_findings }),
        );
        let capped_page = handle_ui_findings_page(
            &json!({
                "kind": "findings",
                "project": proj_a,
                "state_dir": single_sd,
                "limit": 100
            }),
            None,
        )
        .unwrap();
        assert!(serde_json::to_vec(&capped_page).unwrap().len() <= MAX_STRUCTURED_BYTES);

        // Corrupt JSON recovery in `ui_state_set` emits warnings while saving new state;
        // `ui_state_get` avoids creating `.lock` on absent dir, and lock file contention times out / coordinates.
        let ui_sd = root.join("ui-lock-sd");
        let empty_sd = root.join("ui-empty-sd");
        fs::create_dir_all(&ui_sd).unwrap();
        fs::create_dir_all(&empty_sd).unwrap();
        let got_empty =
            handle_ui_state_get(&json!({ "project": proj_a, "state_dir": empty_sd }), None)
                .unwrap();
        assert_eq!(got_empty["exists"], false);
        assert!(!empty_sd.join(UI_STATE_LOCK_FILENAME).exists());

        fs::write(ui_sd.join(UI_STATE_FILENAME), "{corrupt-json").unwrap();
        assert!(
            handle_ui_state_get(&json!({ "project": proj_a, "state_dir": ui_sd }), None).is_err()
        );
        let recovered = handle_ui_state_set(
            &json!({ "project": proj_a, "state_dir": ui_sd, "uiPrefs": { "theme": "dark" } }),
            None,
        )
        .unwrap();
        assert_eq!(recovered["saved"], true);
        assert!(
            recovered["warnings"]
                .as_array()
                .is_some_and(|w| !w.is_empty())
        );

        // Verify advisory lock prevents concurrent exclusive or shared lock on another open file handle.
        let lock_file = acquire_ui_state_lock_file(&ui_sd, None).unwrap();
        let competing_writer = OpenOptions::new()
            .read(true)
            .write(true)
            .open(ui_sd.join(UI_STATE_LOCK_FILENAME))
            .unwrap();
        assert!(matches!(
            competing_writer.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        let reader_fd = OpenOptions::new()
            .read(true)
            .open(ui_sd.join(UI_STATE_LOCK_FILENAME))
            .unwrap();
        assert!(matches!(
            reader_fd.try_lock_shared(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        drop(lock_file);
        assert!(reader_fd.try_lock_shared().is_ok());

        // `UI_STATE_LOCKS` prunes dropped `Weak` entries above `MAX_UI_STATE_LOCK_ENTRIES`.
        for idx in 0..(MAX_UI_STATE_LOCK_ENTRIES + 20) {
            let p = root.join(format!("weak-lock-{idx}"));
            drop(ui_state_mutex_for(&p));
        }
        let table_len = UI_STATE_LOCKS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        assert!(table_len <= MAX_UI_STATE_LOCK_ENTRIES);
    }
}
