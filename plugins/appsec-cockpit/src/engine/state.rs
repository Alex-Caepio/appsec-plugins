//! Path canonicalization, project validation, external state isolation, and private file helpers.

use super::env::{Env, SystemEnv};
use super::sha256::sha256_prefix16;
use serde_json::Value;
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Component, Path, PathBuf},
};

/// Platform `O_NOFOLLOW` constant for `OpenOptionsExt::custom_flags` without external `libc`.
#[cfg(unix)]
pub fn unix_o_nofollow() -> i32 {
    #[cfg(all(
        target_os = "linux",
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
        target_os = "linux",
        not(any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        ))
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
        target_os = "linux",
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

pub fn canonical_or_missing_with_env(path: &Path, env: &dyn Env) -> Result<PathBuf, String> {
    let raw = path.to_string_lossy();
    if raw.is_empty() || raw.contains('\0') {
        return Err("Invalid empty or NUL path.".to_string());
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env.current_dir()?.join(path)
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

pub fn canonical_or_missing(path: &Path) -> Result<PathBuf, String> {
    canonical_or_missing_with_env(path, &SystemEnv)
}

fn manifest_is_appsec_cockpit(manifest: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(manifest) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return false;
    };
    val.get("name").and_then(Value::as_str) == Some("appsec-cockpit")
}

/// Returns `true` only when `path` is this plugin's own checkout or installed directory,
/// allowing third-party plugin repositories to be audited normally.
pub fn is_plugin_dir_with_env(path: &Path, env: &dyn Env) -> bool {
    if manifest_is_appsec_cockpit(&path.join(".claude-plugin/plugin.json"))
        || manifest_is_appsec_cockpit(&path.join(".codex-plugin/plugin.json"))
        || manifest_is_appsec_cockpit(&path.join("plugin.json"))
    {
        return true;
    }
    if path.join("scripts/run-appsec-cockpit").is_file()
        && (path.join(".mcp.json").is_file()
            || path.join("mcp_config.json").is_file()
            || path.join("Cargo.toml").is_file())
    {
        return true;
    }

    let canon_target = canonical_or_missing_with_env(path, env).unwrap_or_else(|_| path.to_path_buf());
    for var in [
        "APPSEC_PLUGIN_ROOT",
        "PLUGIN_ROOT",
        "CLAUDE_PLUGIN_ROOT",
        "ANTIGRAVITY_PLUGIN_ROOT",
    ] {
        if let Some(root) = env.non_empty(var) {
            let root_path = PathBuf::from(root);
            let canon_root =
                canonical_or_missing_with_env(&root_path, env).unwrap_or(root_path);
            if canon_target == canon_root
                && (canon_root.join("scripts/run-appsec-cockpit").is_file()
                    || manifest_is_appsec_cockpit(&canon_root.join(".claude-plugin/plugin.json"))
                    || manifest_is_appsec_cockpit(&canon_root.join(".codex-plugin/plugin.json"))
                    || manifest_is_appsec_cockpit(&canon_root.join("plugin.json")))
            {
                return true;
            }
        }
    }

    let norm = canon_target.to_string_lossy().replace('\\', "/");
    let in_plugin_cache = norm.contains("/.codex/plugins/cache/")
        || norm.contains("/.claude/plugins/cache/")
        || norm.contains("/.gemini/config/plugins/")
        || norm.contains("/.antigravity/plugins/");
    in_plugin_cache && (norm.ends_with("/appsec-cockpit") || norm.contains("/appsec-cockpit/"))
}

pub fn is_plugin_dir(path: &Path) -> bool {
    is_plugin_dir_with_env(path, &SystemEnv)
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

pub fn validate_project_dir_with_env(raw: &str, env: &dyn Env) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("Project path cannot be empty or contain NUL bytes.".to_string());
    }
    let abs = if Path::new(trimmed).is_absolute() {
        PathBuf::from(trimmed)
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
    let canon = fs::canonicalize(&abs)
        .map_err(|e| format!("Failed canonicalizing target project `{}`: {e}", abs.display()))?;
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
    env.non_empty("HOME")
        .or_else(|| env.non_empty("USERPROFILE"))
        .map(PathBuf::from)
}

pub fn home_dir() -> Option<PathBuf> {
    home_dir_with_env(&SystemEnv)
}

fn default_state_candidate_for_hash(hash16: &str, subdir: &str, env: &dyn Env) -> PathBuf {
    if let Some(xdg_state) = env.non_empty("XDG_STATE_HOME") {
        PathBuf::from(xdg_state)
            .join("appsec-cockpit")
            .join(subdir)
            .join(hash16)
    } else if let Some(home) = home_dir_with_env(env) {
        let leaf = if subdir == "projects" { "state" } else { subdir };
        home.join(".local/share/appsec-cockpit")
            .join(leaf)
            .join(hash16)
    } else {
        std::env::temp_dir()
            .join("appsec-cockpit")
            .join(subdir)
            .join(hash16)
    }
}

fn validate_external_state_candidate_with_env(
    raw_candidate: &Path,
    projects: &[&Path],
    env: &dyn Env,
) -> Result<PathBuf, String> {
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
    let lex_state = normalize_lexical(&abs);
    let canon_state = canonical_or_missing_with_env(&abs, env)?;

    for proj in projects {
        let lex_proj = normalize_lexical(proj);
        let canon_proj = canonical_or_missing_with_env(proj, env)?;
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

fn create_private_state_dir(validated: &Path, label: &str) -> Result<(), String> {
    if fs::symlink_metadata(validated).is_ok() {
        // Never chmod pre-existing directories (e.g. an existing APPSEC_STATE_DIR not created by us).
        return Ok(());
    }
    if let Some(parent) = validated.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "Failed creating parent directory for {label} `{}`: {e}",
                validated.display()
            )
        })?;
    }
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(validated) {
        Ok(()) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(validated, fs::Permissions::from_mode(0o700));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(format!(
            "Failed creating {label} `{}`: {e}",
            validated.display()
        )),
    }
}

/// Resolve an external AppSec state directory outside `project`, creating it cleanly.
pub fn resolve_state_dir_with_env(
    project: &Path,
    explicit_state_dir: Option<&str>,
    env: &dyn Env,
) -> Result<PathBuf, String> {
    let canon_project = canonical_or_missing_with_env(project, env)?;
    let candidate = if let Some(explicit) =
        explicit_state_dir.map(str::trim).filter(|s| !s.is_empty())
    {
        if explicit.contains('\0') {
            return Err("Invalid NUL byte in state_dir.".to_string());
        }
        PathBuf::from(explicit)
    } else if let Some(env_state) = env.non_empty("APPSEC_STATE_DIR") {
        PathBuf::from(env_state)
    } else {
        let hash16 = sha256_prefix16(&canon_project.to_string_lossy());
        default_state_candidate_for_hash(&hash16, "projects", env)
    };

    let validated =
        validate_external_state_candidate_with_env(&candidate, &[&canon_project], env)?;
    create_private_state_dir(&validated, "external AppSec state directory")?;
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
    let candidate = if let Some(env_state) = env.non_empty("APPSEC_STATE_DIR") {
        PathBuf::from(env_state)
    } else {
        let hash16 = sha256_prefix16(&canon_project.to_string_lossy());
        default_state_candidate_for_hash(&hash16, "projects", env)
    };
    let validated =
        validate_external_state_candidate_with_env(&candidate, &[&canon_project], env).ok()?;
    if validated.is_dir() {
        Some(validated)
    } else {
        None
    }
}

pub fn peek_existing_state_dir(project: &Path) -> Option<PathBuf> {
    peek_existing_state_dir_with_env(project, &SystemEnv)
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
    let mut canons = Vec::with_capacity(projects.len());
    for p in projects {
        canons.push(canonical_or_missing_with_env(p, env)?);
    }
    let refs: Vec<&Path> = canons.iter().map(PathBuf::as_path).collect();
    let candidate = if let Some(explicit) =
        explicit_state_dir.map(str::trim).filter(|s| !s.is_empty())
    {
        if explicit.contains('\0') {
            return Err("Invalid NUL byte in state_dir.".to_string());
        }
        PathBuf::from(explicit)
    } else if let Some(env_state) = env.non_empty("APPSEC_STATE_DIR") {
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
        default_state_candidate_for_hash(&hash16, "portfolio", env)
    };
    let validated = validate_external_state_candidate_with_env(&candidate, &refs, env)?;
    create_private_state_dir(&validated, "external portfolio state directory")?;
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
    let candidate = if let Some(explicit) =
        explicit_state_dir.map(str::trim).filter(|s| !s.is_empty())
    {
        if explicit.contains('\0') {
            return Err("Invalid NUL byte in state_dir.".to_string());
        }
        PathBuf::from(explicit)
    } else if let Some(env_state) = env.non_empty("APPSEC_STATE_DIR") {
        PathBuf::from(env_state)
    } else if let Some(xdg_state) = env.non_empty("XDG_STATE_HOME") {
        PathBuf::from(xdg_state).join("appsec-cockpit/threat-intel")
    } else if let Some(home) = home_dir_with_env(env) {
        home.join(".local/share/appsec-cockpit/threat-intel")
    } else {
        std::env::temp_dir().join("appsec-cockpit/threat-intel")
    };
    let validated = validate_external_state_candidate_with_env(&candidate, &[], env)?;
    create_private_state_dir(&validated, "threat-intel state directory")?;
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

pub fn create_private_log_file(path: &Path) -> Result<fs::File, String> {
    reject_symlink_or_non_file(path)?;
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        let nofollow = unix_o_nofollow();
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
    if meta.len() > 256 * 1024 {
        let _ = file.set_len(0);
    }
    Ok(file)
}

pub fn write_private_file(path: &Path, contents: &str) -> Result<(), String> {
    reject_symlink_or_non_file(path)?;
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        let nofollow = unix_o_nofollow();
        if nofollow != 0 {
            opts.custom_flags(nofollow);
        }
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("Failed writing `{}`: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Failed inspecting `{}`: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("Refusing non-regular file `{}`.", path.display()));
    }
    file.write_all(contents.as_bytes())
        .map_err(|e| format!("Failed writing `{}`: {e}", path.display()))?;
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
        assert_eq!(mode_after, 0o755, "must not chmod pre-existing APPSEC_STATE_DIR");

        let new_portfolio = tmp.path().join("new-portfolio");
        let p_res = resolve_portfolio_state_dir_with_env(
            &[proj.clone()],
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
}
