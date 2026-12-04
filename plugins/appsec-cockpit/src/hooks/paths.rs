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
    if raw.len() <= 7
        || !raw
            .as_bytes()
            .get(..7)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"file://"))
    {
        return Cow::Borrowed(raw);
    }
    let rest = &raw[7..];
    let rest = if rest
        .as_bytes()
        .get(..10)
        .is_some_and(|b| b[..9].eq_ignore_ascii_case(b"localhost") && b[9] == b'/')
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
        || (file_name.starts_with(".env.")
            && (file_name.ends_with(".dist")
                || file_name.ends_with(".schema")
                || file_name.ends_with(".defaults")))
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
            | "mdx"
            | "rst"
            | "yaml"
            | "yml"
            | "toml"
            | "json"
            | "xml"
            | "html"
            | "css"
            | "scss"
            | "sass"
            | "less"
            | "sql"
            | "lock"
            | "tf"
            | "hcl"
            | "vue"
            | "svelte"
            | "proto"
            | "dart"
            | "ex"
            | "exs"
            | "heex"
            | "erl"
            | "hrl"
            | "zig"
            | "nim"
            | "lua"
            | "clj"
            | "cljs"
            | "hs"
            | "ml"
            | "mli"
            | "groovy"
            | "gradle"
            | "nix"
            | "bzl"
    )
}

fn is_explicit_public_pem_name(basename: &str) -> bool {
    !basename.contains("priv")
        && !basename.contains("secret")
        && (basename.contains("public")
            || basename.contains("pubkey")
            || basename.contains("cacert")
            || basename.contains("ca-cert")
            || basename.ends_with(".pub.pem")
            || basename.ends_with("-pub.pem"))
}

fn is_unconditionally_sensitive_pem(basename: &str) -> bool {
    basename.ends_with(".pem")
        && !is_explicit_public_pem_name(basename)
        && (basename.contains("key")
            || basename.contains("priv")
            || basename.contains("secret")
            || (basename.contains("dsse") && !basename.contains(".pub")))
}

fn is_ambiguous_strict_pem(basename: &str) -> bool {
    basename.ends_with(".pem") && !is_explicit_public_pem_name(basename)
}

fn is_sensitive_non_pem_path(lower: &str, basename: &str) -> bool {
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
    basename.ends_with(".key")
        || basename.ends_with(".p12")
        || basename.ends_with(".pfx")
        || basename.ends_with(".jks")
        || basename.ends_with(".keystore")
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

    if is_sensitive_non_pem_path(&lower, basename) {
        return true;
    }
    is_unconditionally_sensitive_pem(basename) || (strict_pem && is_ambiguous_strict_pem(basename))
}

fn is_secret_dir_path_normalized(norm: &Path) -> bool {
    let s = norm.to_string_lossy().replace('\\', "/");
    let lower = s.trim_end_matches('/').to_ascii_lowercase();
    lower == ".ssh"
        || lower.ends_with("/.ssh")
        || lower == ".aws"
        || lower.ends_with("/.aws")
        || lower == ".docker"
        || lower.ends_with("/.docker")
        || lower == ".kube"
        || lower.ends_with("/.kube")
}

pub fn is_sensitive_secret_dir(raw: &str) -> bool {
    is_sensitive_secret_dir_with_cwd(raw, &[], None)
}

pub fn is_sensitive_secret_dir_with_roots(raw: &str, roots: &[PathBuf]) -> bool {
    is_sensitive_secret_dir_with_cwd(raw, roots, None)
}

pub fn is_sensitive_secret_dir_with_cwd(raw: &str, roots: &[PathBuf], cwd: Option<&Path>) -> bool {
    let trimmed = raw
        .trim()
        .trim_start_matches('@')
        .trim_end_matches([')', '}']);
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return false;
    }
    let uri_norm = strip_file_uri(trimmed);
    let expanded_str = expand_tilde(uri_norm.as_ref()).replace('\\', "/");
    let pb = PathBuf::from(&expanded_str);
    let lex = normalize_lexical(&pb);
    if is_secret_dir_path_normalized(&lex) {
        return true;
    }
    let candidates: Vec<PathBuf> = if pb.is_absolute() {
        vec![pb]
    } else if let Some(cur_dir) = cwd {
        vec![cur_dir.join(&pb)]
    } else if roots.is_empty() {
        vec![pb]
    } else {
        roots.iter().map(|r| r.join(&pb)).collect()
    };
    for cand in candidates {
        let cand_lex = normalize_lexical(&cand);
        if is_secret_dir_path_normalized(&cand_lex) {
            return true;
        }
        if let Ok(canon) = canonical_or_missing(&cand)
            && is_secret_dir_path_normalized(&canon)
        {
            return true;
        }
    }
    false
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
            || window.contains("-----BEGIN RSA PUBLIC KEY-----")
            || window.contains("-----BEGIN EC PUBLIC KEY-----")
            || window.contains("-----BEGIN PGP PUBLIC KEY BLOCK-----")
            || window.contains("-----BEGIN CERTIFICATE REQUEST-----")
            || window.contains("-----BEGIN NEW CERTIFICATE REQUEST-----")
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

pub(crate) fn scan_key_or_cert_file_is_private(path: &Path) -> Option<bool> {
    match scan_key_or_cert_file(path) {
        KeyFileScan::PrivateKey => Some(true),
        KeyFileScan::PublicCertOnly => Some(false),
        KeyFileScan::MissingOrUnreadable => None,
    }
}

fn path_has_pem_name_signal(raw: &str) -> (bool, bool) {
    let uri_norm = strip_file_uri(raw);
    let expanded = expand_tilde(uri_norm.as_ref())
        .replace('\\', "/")
        .to_ascii_lowercase();
    let base = expanded.rsplit('/').next().unwrap_or(&expanded);
    (
        is_unconditionally_sensitive_pem(base),
        is_ambiguous_strict_pem(base),
    )
}

fn check_non_pem_str(raw: &str) -> bool {
    let uri_norm = strip_file_uri(raw);
    let expanded = expand_tilde(uri_norm.as_ref()).replace('\\', "/");
    let lower = expanded.to_ascii_lowercase();
    let basename = lower.rsplit('/').next().unwrap_or(&lower);
    is_sensitive_non_pem_path(&lower, basename)
}

pub fn is_sensitive_secret_path_with_roots(raw: &str, roots: &[PathBuf], strict_pem: bool) -> bool {
    is_sensitive_secret_path_with_cwd(raw, roots, None, strict_pem)
}

pub fn is_sensitive_secret_path_with_cwd(
    raw: &str,
    roots: &[PathBuf],
    cwd: Option<&Path>,
    strict_pem: bool,
) -> bool {
    let cleaned = raw
        .trim()
        .trim_start_matches('@')
        .trim_end_matches([')', '}']);
    if cleaned.is_empty() || cleaned.starts_with('-') {
        return false;
    }
    if check_non_pem_str(cleaned) {
        return true;
    }
    let uri_norm = strip_file_uri(cleaned);
    let expanded_str = expand_tilde(uri_norm.as_ref());
    let expanded = PathBuf::from(&expanded_str);
    let candidates: Vec<PathBuf> = if expanded.is_absolute() {
        vec![expanded]
    } else if let Some(cur_dir) = cwd {
        vec![cur_dir.join(&expanded)]
    } else if roots.is_empty() {
        vec![expanded]
    } else {
        roots.iter().map(|r| r.join(&expanded)).collect()
    };

    let (mut saw_uncond_pem, mut saw_ambiguous_pem) = path_has_pem_name_signal(&expanded_str);
    let mut saw_public_only = false;

    for cand in candidates {
        let lex = normalize_lexical(&cand);
        let lex_str = lex.to_string_lossy();
        if check_non_pem_str(&lex_str) {
            return true;
        }
        if let Ok(canon) = canonical_or_missing(&cand) {
            let canon_str = canon.to_string_lossy();
            if check_non_pem_str(&canon_str) {
                return true;
            }
            let (u, a) = path_has_pem_name_signal(&canon_str);
            saw_uncond_pem |= u;
            saw_ambiguous_pem |= a;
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

    if saw_public_only {
        return false;
    }
    saw_uncond_pem || (strict_pem && saw_ambiguous_pem)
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

fn has_extglob_syntax(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes
        .windows(2)
        .any(|w| matches!(w[0], b'@' | b'?' | b'*' | b'+' | b'!') && w[1] == b'(')
}

/// Expand non-negated extglob `@(a|b)`, `?(a|b)`, `*(a|b)`, `+(a|b)` into concrete branch variants,
/// and return `(variants, has_negated_extglob)`.
fn expand_extglob_variants(raw: &str, depth: u8) -> (Vec<String>, bool) {
    if depth > 4 || !has_extglob_syntax(raw) {
        return (Vec::new(), false);
    }
    let chars: Vec<char> = raw.chars().collect();
    let mut open_idx = None;
    let mut prefix_op = ' ';
    for i in 0..chars.len().saturating_sub(1) {
        if matches!(chars[i], '@' | '?' | '*' | '+' | '!') && chars[i + 1] == '(' {
            open_idx = Some(i);
            prefix_op = chars[i];
            break;
        }
    }
    let Some(op_idx) = open_idx else {
        return (Vec::new(), false);
    };
    let mut pdepth = 1usize;
    let mut j = op_idx + 2;
    let mut pipes = Vec::new();
    let mut close_idx = None;
    while j < chars.len() {
        match chars[j] {
            '(' => pdepth += 1,
            ')' => {
                pdepth -= 1;
                if pdepth == 0 {
                    close_idx = Some(j);
                    break;
                }
            }
            '|' if pdepth == 1 => pipes.push(j),
            _ => {}
        }
        j += 1;
    }
    let Some(close) = close_idx else {
        return (Vec::new(), prefix_op == '!');
    };
    if prefix_op == '!' {
        return (Vec::new(), true);
    }

    let prefix: String = chars[..op_idx].iter().collect();
    let suffix: String = chars[close + 1..].iter().collect();
    let (suffix_vars, suffix_neg) = expand_extglob_variants(&suffix, depth + 1);
    let suffixes = if suffix_vars.is_empty() {
        vec![suffix]
    } else {
        suffix_vars
    };

    let mut alts = Vec::new();
    let mut start = op_idx + 2;
    for p in pipes {
        alts.push(chars[start..p].iter().collect::<String>());
        start = p + 1;
    }
    alts.push(chars[start..close].iter().collect::<String>());
    if prefix_op == '?' || prefix_op == '*' {
        alts.push(String::new());
    }

    let mut out = Vec::new();
    let mut any_neg = suffix_neg;
    for alt in alts {
        let (sub_vars, sub_neg) = expand_extglob_variants(&alt, depth + 1);
        any_neg |= sub_neg;
        let parts = if sub_vars.is_empty() {
            vec![alt]
        } else {
            sub_vars
        };
        for p in &parts {
            for s in &suffixes {
                if out.len() >= 64 {
                    return (out, any_neg);
                }
                out.push(format!("{prefix}{p}{s}"));
            }
        }
    }
    (out, any_neg)
}

fn match_extglob_basename(pattern: &str, text: &str, depth: u8) -> bool {
    if depth > 4 {
        return false;
    }
    if !has_extglob_syntax(pattern) {
        return glob_match(pattern, text);
    }
    let chars: Vec<char> = pattern.chars().collect();
    let Some(op_idx) = (0..chars.len().saturating_sub(1))
        .find(|&i| matches!(chars[i], '@' | '?' | '*' | '+' | '!') && chars[i + 1] == '(')
    else {
        return glob_match(pattern, text);
    };
    let op = chars[op_idx];
    let mut pdepth = 1usize;
    let mut j = op_idx + 2;
    let mut pipes = Vec::new();
    let mut close_idx = None;
    while j < chars.len() {
        match chars[j] {
            '(' => pdepth += 1,
            ')' => {
                pdepth -= 1;
                if pdepth == 0 {
                    close_idx = Some(j);
                    break;
                }
            }
            '|' if pdepth == 1 => pipes.push(j),
            _ => {}
        }
        j += 1;
    }
    let Some(close) = close_idx else {
        return glob_match(pattern, text);
    };
    let prefix: String = chars[..op_idx].iter().collect();
    let suffix: String = chars[close + 1..].iter().collect();
    if !text.starts_with(&prefix) || !text.ends_with(&suffix) {
        return false;
    }
    let inner_text = &text[prefix.len()..text.len() - suffix.len()];
    let mut alts = Vec::new();
    let mut start = op_idx + 2;
    for p in pipes {
        alts.push(chars[start..p].iter().collect::<String>());
        start = p + 1;
    }
    alts.push(chars[start..close].iter().collect::<String>());

    let matched_any = alts
        .iter()
        .any(|alt| match_extglob_basename(alt, inner_text, depth + 1));
    match op {
        '!' => !matched_any,
        '?' => inner_text.is_empty() || matched_any,
        '@' | '+' => matched_any,
        '*' => inner_text.is_empty() || matched_any,
        _ => false,
    }
}

pub fn is_sensitive_secret_glob(raw: &str, roots: &[PathBuf], strict_pem: bool) -> bool {
    is_sensitive_secret_glob_with_cwd(raw, roots, None, strict_pem)
}

pub fn is_sensitive_secret_glob_with_cwd(
    raw: &str,
    roots: &[PathBuf],
    cwd: Option<&Path>,
    strict_pem: bool,
) -> bool {
    let raw_trimmed = raw.trim();
    let trimmed_raw = if raw_trimmed.starts_with('@') && !raw_trimmed.starts_with("@(") {
        &raw_trimmed[1..]
    } else {
        raw_trimmed
    };
    let cleaned = trimmed_raw.trim_end_matches([')', '}']);
    let has_extglob = has_extglob_syntax(trimmed_raw);
    if has_extglob {
        let (variants, has_neg) = expand_extglob_variants(trimmed_raw, 0);
        for v in variants {
            if is_sensitive_secret_path_with_cwd(&v, roots, cwd, strict_pem)
                || (!has_extglob_syntax(&v)
                    && is_sensitive_secret_glob_with_cwd(&v, roots, cwd, strict_pem))
            {
                return true;
            }
        }
        if has_neg {
            let uri_norm = strip_file_uri(trimmed_raw);
            let expanded = expand_tilde(uri_norm.as_ref()).replace('\\', "/");
            let lower = expanded.to_ascii_lowercase();
            let pat_base = lower.rsplit('/').next().unwrap_or(&lower);
            if pat_base.starts_with(".!") && match_extglob_basename(pat_base, ".env", 0) {
                return true;
            }
            let rel = Path::new(&expanded);
            let pat_parent = rel.parent().unwrap_or_else(|| Path::new(""));
            let base_dirs: Vec<PathBuf> = if rel.is_absolute() {
                vec![pat_parent.to_path_buf()]
            } else if let Some(cur) = cwd {
                vec![if pat_parent.as_os_str().is_empty() {
                    cur.to_path_buf()
                } else {
                    cur.join(pat_parent)
                }]
            } else {
                roots
                    .iter()
                    .map(|r| {
                        if pat_parent.as_os_str().is_empty() {
                            r.clone()
                        } else {
                            r.join(pat_parent)
                        }
                    })
                    .collect()
            };
            for search_dir in base_dirs {
                if let Ok(entries) = fs::read_dir(&search_dir) {
                    for entry in entries.flatten() {
                        let name = entry.file_name().to_string_lossy().into_owned();
                        if name.starts_with('.') && !pat_base.starts_with('.') {
                            continue;
                        }
                        if match_extglob_basename(pat_base, &name.to_ascii_lowercase(), 0)
                            && is_sensitive_secret_path_with_cwd(
                                &entry.path().to_string_lossy(),
                                roots,
                                cwd,
                                strict_pem,
                            )
                        {
                            return true;
                        }
                    }
                }
            }
        }
        return false;
    }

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

    let sensitive_pem_glob = base.ends_with(".pem")
        && !is_explicit_public_pem_name(base)
        && (base.contains("key")
            || base.contains("priv")
            || base.contains("secret")
            || (base.contains("dsse") && !base.contains(".pub")));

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
        || sensitive_pem_glob
    {
        return true;
    }

    // Check existing entries on disk in target roots/cwd for matches like `.*`, `.en?`, or `.en[v]`,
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
    let search_dirs: Vec<PathBuf> = if rel.is_absolute() {
        vec![pat_parent.to_path_buf()]
    } else if let Some(cur) = cwd {
        vec![if pat_parent.as_os_str().is_empty() {
            cur.to_path_buf()
        } else {
            cur.join(pat_parent)
        }]
    } else {
        roots
            .iter()
            .map(|r| {
                if pat_parent.as_os_str().is_empty() {
                    r.clone()
                } else {
                    r.join(pat_parent)
                }
            })
            .collect()
    };
    for search_dir in search_dirs {
        if let Ok(entries) = fs::read_dir(&search_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with('.') && !pat_base.starts_with('.') {
                    continue;
                }
                if glob_match(&pat_base, &name.to_ascii_lowercase())
                    && is_sensitive_secret_path_with_cwd(
                        &entry.path().to_string_lossy(),
                        roots,
                        cwd,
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
    check_write_inside_repo_audit_state_with_cwd(raw_path, roots, None)
}

pub fn check_write_inside_repo_audit_state_with_cwd(
    raw_path: &str,
    roots: &[PathBuf],
    cwd: Option<&Path>,
) -> Option<String> {
    let trimmed = raw_path.trim().trim_end_matches([')', '}']);
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return None;
    }
    let uri_norm = strip_file_uri(trimmed);
    for root in roots {
        let base_dir = cwd.unwrap_or(root.as_path());
        let resolved = resolve_against_root(uri_norm.as_ref(), base_dir);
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
