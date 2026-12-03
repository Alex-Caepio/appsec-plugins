//! Secret path/glob matching, URI normalization, certificate inspection, and repo audit-state checks.

use crate::engine::{self, canonical_or_missing, home_dir, normalize_lexical};
use std::{
    borrow::Cow,
    fs,
    io::Read,
    path::{Path, PathBuf},
};

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            out.push(((hi << 4) | lo) as u8);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Normalize `file://` URIs (including `file://localhost/...`, `%XX`, and `/C:/...`) into filesystem paths.
pub fn strip_file_uri(raw: &str) -> Cow<'_, str> {
    if raw.len() <= 7 || !raw[..7].eq_ignore_ascii_case("file://") {
        return Cow::Borrowed(raw);
    }
    let rest = &raw[7..];
    let rest = if rest.len() >= 9
        && rest[..9].eq_ignore_ascii_case("localhost")
        && rest.as_bytes().get(9) == Some(&b'/')
    {
        &rest[9..]
    } else {
        rest
    };
    let decoded = percent_decode(rest);
    let bytes = decoded.as_bytes();
    let normalized = if bytes.first() == Some(&b'/')
        && bytes.get(1).is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(2) == Some(&b':')
    {
        decoded[1..].to_string()
    } else {
        decoded
    };
    if normalized.is_empty() {
        Cow::Borrowed(raw)
    } else {
        Cow::Owned(normalized)
    }
}

pub fn expand_tilde(raw: &str) -> String {
    if raw == "~"
        && let Some(home) = home_dir()
    {
        return home.to_string_lossy().into_owned();
    }
    if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\"))
        && let Some(home) = home_dir()
    {
        return home.join(rest).to_string_lossy().into_owned();
    }
    raw.to_string()
}

pub fn is_safe_env_template(file_name: &str) -> bool {
    matches!(
        file_name,
        ".env.example"
            | ".env.sample"
            | ".env.template"
            | ".env.dist"
            | ".env.schema"
            | ".env.defaults"
            | ".env.test.example"
    ) || file_name.ends_with(".example")
        || file_name.ends_with(".sample")
        || file_name.ends_with(".template")
}

pub(crate) fn has_non_secret_code_extension(basename: &str) -> bool {
    let Some((_, ext)) = basename.rsplit_once('.') else {
        return false;
    };
    matches!(
        ext,
        "rs" | "py"
            | "js"
            | "ts"
            | "tsx"
            | "jsx"
            | "mjs"
            | "cjs"
            | "go"
            | "java"
            | "kt"
            | "c"
            | "cc"
            | "cpp"
            | "h"
            | "hpp"
            | "rb"
            | "php"
            | "cs"
            | "swift"
            | "scala"
            | "sh"
            | "md"
            | "rst"
            | "yaml"
            | "yml"
            | "toml"
            | "json"
            | "xml"
            | "html"
            | "css"
            | "sql"
            | "lock"
    )
}

fn is_unconditionally_sensitive_pem(basename: &str) -> bool {
    basename.ends_with(".pem")
        && (basename.contains("key")
            || basename.contains("priv")
            || basename.contains("secret")
            || (basename.contains("dsse") && !basename.contains(".pub")))
}

fn is_ambiguous_strict_pem(basename: &str) -> bool {
    basename.ends_with(".pem")
        && !basename.contains("public")
        && !basename.contains("cacert")
        && !basename.contains("ca-cert")
        && !basename.ends_with(".pub.pem")
}

pub fn is_sensitive_secret_path(raw: &str, strict_pem: bool) -> bool {
    let cleaned = raw
        .trim()
        .trim_start_matches('@')
        .trim_end_matches([')', '}']);
    if cleaned.is_empty() || cleaned.starts_with('-') {
        return false;
    }
    let uri_norm = strip_file_uri(cleaned);
    let expanded = expand_tilde(uri_norm.as_ref()).replace('\\', "/");
    let lower = expanded.to_ascii_lowercase();
    let basename = lower.rsplit('/').next().unwrap_or(&lower);

    if (basename == ".env" || basename.starts_with(".env.")) && !is_safe_env_template(basename) {
        return true;
    }
    if (lower.contains("/.ssh/id_") || lower.starts_with(".ssh/id_")) && !basename.ends_with(".pub")
    {
        return true;
    }
    if (basename.starts_with("id_rsa")
        || basename.starts_with("id_ed25519")
        || basename.starts_with("id_ecdsa")
        || basename.starts_with("id_dsa"))
        && !basename.ends_with(".pub")
        && !has_non_secret_code_extension(basename)
    {
        return true;
    }
    if lower == ".aws/credentials"
        || lower.ends_with("/.aws/credentials")
        || lower == ".netrc"
        || lower.ends_with("/.netrc")
        || lower == ".git-credentials"
        || lower.ends_with("/.git-credentials")
        || lower == ".docker/config.json"
        || lower.ends_with("/.docker/config.json")
        || lower == ".kube/config"
        || lower.ends_with("/.kube/config")
        || matches!(
            basename,
            ".netrc"
                | ".git-credentials"
                | ".npmrc"
                | ".pypirc"
                | ".pgpass"
                | ".terraform.tfstate"
                | ".terraform.tfstate.backup"
                | "terraform.tfstate"
                | "terraform.tfstate.backup"
                | "credentials.json"
        )
    {
        return true;
    }
    // `.key` is always treated as sensitive because raw/DER/API keys lack PEM headers.
    if basename.ends_with(".key")
        || basename.ends_with(".p12")
        || basename.ends_with(".pfx")
        || basename.ends_with(".jks")
        || basename.ends_with(".keystore")
        || is_unconditionally_sensitive_pem(basename)
        || (strict_pem && is_ambiguous_strict_pem(basename))
    {
        return true;
    }
    false
}

pub fn is_sensitive_secret_dir(raw: &str) -> bool {
    let uri_norm = strip_file_uri(raw.trim());
    let expanded = expand_tilde(uri_norm.as_ref()).replace('\\', "/");
    let lower = expanded.trim_end_matches('/').to_ascii_lowercase();
    lower == ".ssh"
        || lower.ends_with("/.ssh")
        || lower == ".aws"
        || lower.ends_with("/.aws")
        || lower == ".docker"
        || lower.ends_with("/.docker")
        || lower == ".kube"
        || lower.ends_with("/.kube")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeyFileScan {
    PrivateKey,
    PublicCertOnly,
    MissingOrUnreadable,
}

fn scan_key_or_cert_file(path: &Path) -> KeyFileScan {
    let Ok(meta) = fs::metadata(path) else {
        return KeyFileScan::MissingOrUnreadable;
    };
    if !meta.is_file() || meta.len() > 2 * 1024 * 1024 {
        return KeyFileScan::MissingOrUnreadable;
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if !matches!(ext.as_str(), "pem" | "crt" | "cer" | "asc") {
        return KeyFileScan::MissingOrUnreadable;
    }
    let Ok(mut file) = fs::File::open(path) else {
        return KeyFileScan::MissingOrUnreadable;
    };
    let mut buf = [0u8; 8192];
    let mut overlap = String::new();
    let mut saw_public = false;
    loop {
        let Ok(n) = file.read(&mut buf) else {
            return KeyFileScan::MissingOrUnreadable;
        };
        if n == 0 {
            break;
        }
        let chunk = String::from_utf8_lossy(&buf[..n]);
        let mut window = String::with_capacity(overlap.len() + chunk.len());
        window.push_str(&overlap);
        window.push_str(&chunk);
        if (window.contains("-----BEGIN ") && window.contains("PRIVATE KEY-----"))
            || window.contains("-----BEGIN PGP PRIVATE KEY BLOCK-----")
        {
            return KeyFileScan::PrivateKey;
        }
        if window.contains("-----BEGIN CERTIFICATE-----")
            || window.contains("-----BEGIN X509 CRL-----")
            || window.contains("-----BEGIN TRUSTED CERTIFICATE-----")
            || window.contains("-----BEGIN PUBLIC KEY-----")
        {
            saw_public = true;
        }
        let tail_start = window
            .char_indices()
            .rev()
            .nth(64)
            .map(|(idx, _)| idx)
            .unwrap_or(0);
        overlap = window[tail_start..].to_string();
    }
    if saw_public {
        KeyFileScan::PublicCertOnly
    } else {
        KeyFileScan::MissingOrUnreadable
    }
}

fn path_has_ambiguous_pem_name(raw: &str) -> bool {
    let uri_norm = strip_file_uri(raw);
    let expanded = expand_tilde(uri_norm.as_ref())
        .replace('\\', "/")
        .to_ascii_lowercase();
    let base = expanded.rsplit('/').next().unwrap_or(&expanded);
    is_ambiguous_strict_pem(base) && !is_unconditionally_sensitive_pem(base)
}

pub fn is_sensitive_secret_path_with_roots(raw: &str, roots: &[PathBuf], strict_pem: bool) -> bool {
    if is_sensitive_secret_path(raw, false) {
        return true;
    }
    let cleaned = raw
        .trim()
        .trim_start_matches('@')
        .trim_end_matches([')', '}']);
    if cleaned.is_empty() || cleaned.starts_with('-') {
        return false;
    }
    let uri_norm = strip_file_uri(cleaned);
    let expanded_str = expand_tilde(uri_norm.as_ref());
    let expanded = PathBuf::from(&expanded_str);
    let candidates: Vec<PathBuf> = if expanded.is_absolute() || roots.is_empty() {
        vec![expanded]
    } else {
        roots.iter().map(|r| r.join(&expanded)).collect()
    };

    let mut saw_ambiguous_pem = path_has_ambiguous_pem_name(&expanded_str);
    let mut saw_public_only = false;

    for cand in candidates {
        if let Ok(canon) = canonical_or_missing(&cand) {
            let canon_str = canon.to_string_lossy();
            if is_sensitive_secret_path(&canon_str, false) {
                return true;
            }
            if path_has_ambiguous_pem_name(&canon_str) {
                saw_ambiguous_pem = true;
            }
            match scan_key_or_cert_file(&canon) {
                KeyFileScan::PrivateKey => return true,
                KeyFileScan::PublicCertOnly => saw_public_only = true,
                KeyFileScan::MissingOrUnreadable => {}
            }
        }
        match scan_key_or_cert_file(&cand) {
            KeyFileScan::PrivateKey => return true,
            KeyFileScan::PublicCertOnly => saw_public_only = true,
            KeyFileScan::MissingOrUnreadable => {}
        }
    }
    strict_pem && saw_ambiguous_pem && !saw_public_only
}

#[derive(Clone, Debug)]
enum GlobAtom {
    Star,
    Any,
    Lit(char),
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

fn parse_glob_atoms(pattern: &str) -> Vec<GlobAtom> {
    let p: Vec<char> = pattern.chars().collect();
    let mut atoms = Vec::with_capacity(p.len());
    let mut i = 0;
    while i < p.len() {
        match p[i] {
            '*' => {
                atoms.push(GlobAtom::Star);
                i += 1;
            }
            '?' => {
                atoms.push(GlobAtom::Any);
                i += 1;
            }
            '[' => {
                let mut j = i + 1;
                let mut negated = false;
                if matches!(p.get(j), Some('!' | '^')) {
                    negated = true;
                    j += 1;
                }
                let mut ranges = Vec::new();
                let mut first = true;
                let mut closed = false;
                while j < p.len() {
                    if p[j] == ']' && !first {
                        closed = true;
                        break;
                    }
                    first = false;
                    if j + 2 < p.len() && p[j + 1] == '-' && p[j + 2] != ']' {
                        let lo = p[j].min(p[j + 2]);
                        let hi = p[j].max(p[j + 2]);
                        ranges.push((lo, hi));
                        j += 3;
                    } else {
                        ranges.push((p[j], p[j]));
                        j += 1;
                    }
                }
                if closed {
                    atoms.push(GlobAtom::Class { negated, ranges });
                    i = j + 1;
                } else {
                    atoms.push(GlobAtom::Lit('['));
                    i += 1;
                }
            }
            c => {
                atoms.push(GlobAtom::Lit(c));
                i += 1;
            }
        }
    }
    atoms
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let atoms = parse_glob_atoms(pattern);
    let t: Vec<char> = text.chars().collect();
    let mut prev = vec![false; t.len() + 1];
    prev[0] = true;
    for atom in &atoms {
        let mut curr = vec![false; t.len() + 1];
        match atom {
            GlobAtom::Star => {
                let mut any = false;
                for (p_slot, c_slot) in prev.iter().zip(curr.iter_mut()) {
                    any = any || *p_slot;
                    *c_slot = any;
                }
            }
            GlobAtom::Any => {
                curr[1..].copy_from_slice(&prev[..t.len()]);
            }
            GlobAtom::Lit(c) => {
                for (j, &tc) in t.iter().enumerate() {
                    curr[j + 1] = prev[j] && tc == *c;
                }
            }
            GlobAtom::Class { negated, ranges } => {
                for (j, &tc) in t.iter().enumerate() {
                    let hit = ranges.iter().any(|&(lo, hi)| tc >= lo && tc <= hi);
                    let ok = if *negated { !hit } else { hit };
                    curr[j + 1] = prev[j] && ok;
                }
            }
        }
        prev = curr;
    }
    prev[t.len()]
}

pub fn is_sensitive_secret_glob(raw: &str, roots: &[PathBuf], strict_pem: bool) -> bool {
    let cleaned = raw
        .trim()
        .trim_start_matches('@')
        .trim_end_matches([')', '}']);
    if cleaned.is_empty() || !cleaned.contains(['*', '?', '[']) {
        return false;
    }
    let uri_norm = strip_file_uri(cleaned);
    let expanded = expand_tilde(uri_norm.as_ref()).replace('\\', "/");
    let lower = expanded.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);

    let targets_secret_glob = !matches!(base, "*" | "**" | "*.*" | ".*" | ".e*")
        && !base.starts_with("*.")
        && [
            ".env",
            ".env.production",
            "id_rsa",
            "id_ed25519",
            "id_ecdsa",
            "id_dsa",
            "credentials.json",
            ".npmrc",
            ".pypirc",
            ".pgpass",
            ".netrc",
            ".git-credentials",
            ".terraform.tfstate",
            "terraform.tfstate",
        ]
        .iter()
        .any(|target| glob_match(base, target));

    let ssh_key_glob = (base.starts_with("id_rsa")
        || base.starts_with("id_ed25519")
        || base.starts_with("id_ecdsa")
        || base.starts_with("id_dsa"))
        && !has_non_secret_code_extension(base)
        && !base.ends_with(".pub");

    if targets_secret_glob
        || base.starts_with(".en?")
        || base.starts_with(".env*")
        || base.starts_with(".env.*")
        || base.starts_with(".env[")
        || base == "*.env"
        || base == "*.env*"
        || ssh_key_glob
        || base.ends_with(".key")
        || base.ends_with(".p12")
        || base.ends_with(".pfx")
        || base.ends_with(".jks")
        || base.ends_with(".keystore")
        || base.contains(".npmrc")
        || base.contains(".pypirc")
        || base.contains(".pgpass")
        || base.contains(".netrc")
        || base.contains("git-credentials")
        || base.contains("terraform.tfstate")
        || lower.contains(".aws/cred")
        || lower.contains(".ssh/id_")
        || lower.contains(".docker/config.json")
        || lower.contains(".kube/config")
        || (strict_pem && base.ends_with(".pem") && !base.contains("public"))
    {
        return true;
    }

    // Check existing entries on disk in target roots for matches like `.*`, `.en?`, or `.en[v]`,
    // skipping dotfiles when the glob pattern does not explicitly start with `.` (matching POSIX globbing).
    let rel = Path::new(&expanded);
    let pat_base = rel
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let pat_parent = rel.parent().unwrap_or_else(|| Path::new(""));
    if pat_base.is_empty() {
        return false;
    }
    for root in roots {
        let search_dir = if rel.is_absolute() {
            pat_parent.to_path_buf()
        } else if pat_parent.as_os_str().is_empty() {
            root.clone()
        } else {
            root.join(pat_parent)
        };
        if let Ok(entries) = fs::read_dir(&search_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with('.') && !pat_base.starts_with('.') {
                    continue;
                }
                if glob_match(&pat_base, &name.to_ascii_lowercase())
                    && is_sensitive_secret_path_with_roots(
                        &entry.path().to_string_lossy(),
                        roots,
                        strict_pem,
                    )
                {
                    return true;
                }
            }
        }
    }
    false
}

pub fn resolve_against_root(raw: &str, root: &Path) -> PathBuf {
    let uri_norm = strip_file_uri(raw.trim());
    let expanded = expand_tilde(uri_norm.as_ref());
    let pb = PathBuf::from(expanded);
    let abs = if pb.is_absolute() { pb } else { root.join(pb) };
    canonical_or_missing(&abs).unwrap_or_else(|_| normalize_lexical(&abs))
}

fn relative_slash_string(resolved: &Path, canon_root: &Path) -> String {
    #[cfg(windows)]
    {
        let r_str = resolved.to_string_lossy().replace('\\', "/");
        let c_str = canon_root.to_string_lossy().replace('\\', "/");
        let r_lc = r_str.to_ascii_lowercase();
        let c_lc = c_str.trim_end_matches('/').to_ascii_lowercase();
        if r_lc == c_lc {
            return String::new();
        }
        if let Some(rest) = r_lc.strip_prefix(&format!("{c_lc}/")) {
            let start = r_str.len() - rest.len();
            return r_str[start..].to_string();
        }
        r_str
    }
    #[cfg(not(windows))]
    {
        resolved
            .strip_prefix(canon_root)
            .unwrap_or(resolved)
            .to_string_lossy()
            .replace('\\', "/")
    }
}

pub fn check_write_inside_repo_audit_state(raw_path: &str, roots: &[PathBuf]) -> Option<String> {
    let trimmed = raw_path.trim().trim_end_matches([')', '}']);
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return None;
    }
    let uri_norm = strip_file_uri(trimmed);
    for root in roots {
        let resolved = resolve_against_root(uri_norm.as_ref(), root);
        if !engine::inside_dir(&resolved, root) {
            continue;
        }
        let canon_root = canonical_or_missing(root).unwrap_or_else(|_| root.to_path_buf());
        let rel = relative_slash_string(&resolved, &canon_root);
        let lower = rel.to_ascii_lowercase();
        let file_name = lower.rsplit('/').next().unwrap_or(&lower);
        let is_audit_dir = lower == ".appsec-audit"
            || lower.starts_with(".appsec-audit/")
            || lower.contains("/.appsec-audit/")
            || lower == ".appsec-state"
            || lower.starts_with(".appsec-state/")
            || lower.contains("/.appsec-state/")
            || lower == "appsec-state"
            || lower.starts_with("appsec-state/")
            || lower.contains("/appsec-state/");
        let is_always_audit_file = matches!(
            file_name,
            "sessions.sqlite3"
                | "sessions.sqlite3-wal"
                | "sessions.sqlite3-shm"
                | "dsse-ed25519.key.pem"
                | "dsse-ed25519.pub.pem"
                | "cockpit.pid"
        );
        let is_scoped_server_file = matches!(file_name, "server.json" | "server.log")
            && (!lower.contains('/') || is_audit_dir);
        if is_audit_dir || is_always_audit_file || is_scoped_server_file {
            return Some(format!(
                "Refusing to write AppSec audit/state artifact `{raw_path}` inside target repository `{}`; store state externally under `$XDG_STATE_HOME/appsec-cockpit/projects/` or `~/.local/state/appsec-cockpit/projects/<sha256_prefix16>/`.",
                root.display()
            ));
        }
    }
    None
}
