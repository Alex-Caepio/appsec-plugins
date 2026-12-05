//! Secret path/glob matching, URI normalization, certificate inspection, and repo audit-state checks.

use crate::engine::{self, canonical_or_missing, home_dir, normalize_lexical};
use std::{
    borrow::Cow,
    collections::HashSet,
    fs,
    io::Read,
    path::{Component, Path, PathBuf, Prefix},
};

const MAX_KEY_SCAN_BYTES: u64 = 2 * 1024 * 1024;
const KEY_SCAN_OVERLAP_CHARS: usize = 128;
const MAX_EXPANSION_DEPTH: u8 = 4;
const MAX_EXPANSION_VARIANTS: usize = 64;
const MAX_SEGMENT_MATCH_DEPTH: u8 = 24;
const MAX_SEGMENT_MATCH_STEPS: usize = 50_000;
const MAX_GLOB_WALK_DEPTH: usize = 16;
const MAX_GLOB_WALK_ENTRIES: usize = 4096;

fn is_file_uri_scheme(raw: &str) -> bool {
    raw.len() > 7
        && raw
            .as_bytes()
            .get(..7)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"file://"))
}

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

fn has_nul_byte(raw: &str) -> bool {
    if raw.contains('\0') {
        return true;
    }
    is_file_uri_scheme(raw) && percent_decode(&raw[7..]).contains('\0')
}

/// Normalize `file://` URIs (including `file://localhost/...`, `%XX`, `?query`/`#fragment`, and `/C:/...`) into filesystem paths.
pub fn strip_file_uri(raw: &str) -> Cow<'_, str> {
    if !is_file_uri_scheme(raw) {
        return Cow::Borrowed(raw);
    }
    let rest = &raw[7..];
    let path_part = rest.split(['?', '#']).next().unwrap_or(rest);
    let decoded = percent_decode(path_part);
    let without_host =
        if decoded.as_bytes().get(..10).is_some_and(|b| {
            b[..9].eq_ignore_ascii_case(b"localhost") && matches!(b[9], b'/' | b'\\')
        }) {
            &decoded[9..]
        } else {
            decoded.as_str()
        };
    let bytes = without_host.as_bytes();
    let normalized = if bytes.first() == Some(&b'/')
        && bytes.get(1).is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(2) == Some(&b':')
    {
        without_host[1..].to_string()
    } else {
        without_host.to_string()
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
        let clean_rest = rest.trim_start_matches(['/', '\\']);
        if clean_rest.is_empty() {
            return home.to_string_lossy().into_owned();
        }
        if Path::new(clean_rest)
            .components()
            .any(|c| matches!(c, Component::Prefix(_) | Component::RootDir))
        {
            return raw.to_string();
        }
        return home.join(clean_rest).to_string_lossy().into_owned();
    }
    raw.to_string()
}

fn normalize_path_slashes(raw: &str) -> String {
    let uri_norm = strip_file_uri(raw);
    expand_tilde(uri_norm.as_ref()).replace('\\', "/")
}

fn normalize_component_with_windows(comp: &str, windows_mode: bool) -> &str {
    if windows_mode && comp != "." && comp != ".." {
        comp.trim_end_matches(['.', ' '])
    } else {
        comp
    }
}

fn normalize_component_for_os(comp: &str) -> &str {
    normalize_component_with_windows(comp, cfg!(windows))
}

fn split_normalized_components_with_windows(slash_lower: &str, windows_mode: bool) -> Vec<&str> {
    slash_lower
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .map(|s| normalize_component_with_windows(s, windows_mode))
        .filter(|s| !s.is_empty())
        .collect()
}

fn has_sensitive_dir_components(comps: &[&str]) -> bool {
    comps.iter().any(|c| {
        matches!(
            *c,
            ".ssh" | ".aws" | ".docker" | ".kube" | ".gnupg" | ".azure"
        )
    }) || comps
        .windows(2)
        .any(|w| w[0] == ".config" && w[1] == "gcloud")
}

pub fn is_safe_env_template(file_name: &str) -> bool {
    let base = normalize_component_for_os(file_name);
    matches!(
        base,
        ".env.example"
            | ".env.sample"
            | ".env.template"
            | ".env.dist"
            | ".env.schema"
            | ".env.defaults"
            | ".env.test.example"
    ) || base.ends_with(".example")
        || base.ends_with(".sample")
        || base.ends_with(".template")
        || (base.starts_with(".env.")
            && (base.ends_with(".dist")
                || base.ends_with(".schema")
                || base.ends_with(".defaults")))
}

pub(crate) fn has_non_secret_code_extension(basename: &str) -> bool {
    let base = normalize_component_for_os(basename);
    let Some((_, ext)) = base.rsplit_once('.') else {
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
    let base = normalize_component_for_os(basename);
    !base.contains("priv")
        && !base.contains("secret")
        && (base.contains("public")
            || base.contains("pubkey")
            || base.contains("cacert")
            || base.contains("ca-cert")
            || base.ends_with(".pub.pem")
            || base.ends_with("-pub.pem"))
}

fn is_unconditionally_sensitive_pem(basename: &str) -> bool {
    let base = normalize_component_for_os(basename);
    base.ends_with(".pem")
        && !is_explicit_public_pem_name(base)
        && (base.contains("key")
            || base.contains("priv")
            || base.contains("secret")
            || (base.contains("dsse") && !base.contains(".pub")))
}

fn is_ambiguous_strict_pem(basename: &str) -> bool {
    let base = normalize_component_for_os(basename);
    base.ends_with(".pem") && !is_explicit_public_pem_name(base)
}

fn is_sensitive_non_pem_path_with_windows(
    lower: &str,
    raw_basename: &str,
    windows_mode: bool,
) -> bool {
    let basename = normalize_component_with_windows(raw_basename, windows_mode);
    if (basename == ".env" || basename.starts_with(".env.")) && !is_safe_env_template(basename) {
        return true;
    }
    let comps = split_normalized_components_with_windows(lower, windows_mode);
    if !basename.ends_with(".pub")
        && (comps
            .windows(2)
            .any(|w| w[0] == ".ssh" && w[1].starts_with("id_"))
            || ((basename.starts_with("id_rsa")
                || basename.starts_with("id_ed25519")
                || basename.starts_with("id_ecdsa")
                || basename.starts_with("id_dsa"))
                && !has_non_secret_code_extension(basename)))
    {
        return true;
    }
    let dir_comps = if comps.len() > 1 {
        &comps[..comps.len() - 1]
    } else {
        &[]
    };
    if (!basename.ends_with(".pub") && !basename.ends_with(".asc") && dir_comps.contains(&".gnupg"))
        || (!basename.ends_with(".pub")
            && (dir_comps.contains(&".azure")
                || dir_comps
                    .windows(2)
                    .any(|w| w[0] == ".config" && w[1] == "gcloud")
                || dir_comps
                    .windows(2)
                    .any(|w| w[0] == ".aws" && w[1] == "sso")))
    {
        return true;
    }
    if comps.windows(2).any(|w| {
        matches!(
            w,
            [".aws", "credentials"] | [".docker", "config.json"] | [".kube", "config"]
        )
    }) || matches!(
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
    ) {
        return true;
    }
    // `.key` is always treated as sensitive because raw/DER/API keys lack PEM headers.
    basename.ends_with(".key")
        || basename.ends_with(".p12")
        || basename.ends_with(".pfx")
        || basename.ends_with(".jks")
        || basename.ends_with(".keystore")
}

fn is_sensitive_non_pem_path(lower: &str, basename: &str) -> bool {
    is_sensitive_non_pem_path_with_windows(lower, basename, cfg!(windows))
}

fn strip_shell_path_wrappers(raw: &str) -> &str {
    raw.trim_start_matches('@').trim_end_matches([')', '}'])
}

fn check_literal_sensitive_secret_path(raw: &str, strict_pem: bool) -> bool {
    let lower = normalize_path_slashes(raw).to_ascii_lowercase();
    let basename = lower.rsplit('/').next().unwrap_or(&lower);
    if is_sensitive_non_pem_path(&lower, basename) {
        return true;
    }
    is_unconditionally_sensitive_pem(basename) || (strict_pem && is_ambiguous_strict_pem(basename))
}

pub fn is_sensitive_secret_path(raw: &str, strict_pem: bool) -> bool {
    if has_nul_byte(raw) {
        return true;
    }
    let raw_trimmed = raw.trim();
    if raw_trimmed.is_empty() {
        return false;
    }
    if check_literal_sensitive_secret_path(raw_trimmed, strict_pem) {
        return true;
    }
    let stripped = strip_shell_path_wrappers(raw_trimmed);
    !stripped.is_empty()
        && stripped != raw_trimmed
        && check_literal_sensitive_secret_path(stripped, strict_pem)
}

fn is_secret_dir_path_normalized_with_windows(norm: &Path, windows_mode: bool) -> bool {
    let s = norm.to_string_lossy().replace('\\', "/");
    let lower = s.trim_end_matches('/').to_ascii_lowercase();
    let comps = split_normalized_components_with_windows(&lower, windows_mode);
    has_sensitive_dir_components(&comps)
}

fn is_secret_dir_path_normalized(norm: &Path) -> bool {
    is_secret_dir_path_normalized_with_windows(norm, cfg!(windows))
}

fn build_relative_candidates(pb: &Path, roots: &[PathBuf], cwd: Option<&Path>) -> Vec<PathBuf> {
    if pb.is_absolute() {
        return vec![pb.to_path_buf()];
    }
    let mut out: Vec<PathBuf> = Vec::new();
    let mut seen_lex: Vec<PathBuf> = Vec::new();
    let mut push_unique = |cand: PathBuf| {
        let lex = normalize_lexical(&cand);
        if !seen_lex.contains(&lex) {
            seen_lex.push(lex);
            out.push(cand);
        }
    };
    if let Some(cur_dir) = cwd {
        push_unique(cur_dir.join(pb));
    }
    for r in roots {
        push_unique(r.join(pb));
    }
    if out.is_empty() {
        out.push(pb.to_path_buf());
    }
    out
}

pub fn is_sensitive_secret_dir(raw: &str) -> bool {
    is_sensitive_secret_dir_with_cwd(raw, &[], None)
}

pub fn is_sensitive_secret_dir_with_roots(raw: &str, roots: &[PathBuf]) -> bool {
    is_sensitive_secret_dir_with_cwd(raw, roots, None)
}

fn check_literal_sensitive_secret_dir_with_cwd(
    raw: &str,
    roots: &[PathBuf],
    cwd: Option<&Path>,
) -> (bool, bool) {
    let expanded_str = normalize_path_slashes(raw);
    let pb = PathBuf::from(&expanded_str);
    let lex = normalize_lexical(&pb);
    if is_secret_dir_path_normalized(&lex) {
        return (true, false);
    }
    let candidates = build_relative_candidates(&pb, roots, cwd);
    let mut saw_existing_on_disk = false;
    for cand in candidates {
        if fs::symlink_metadata(&cand).is_ok() {
            saw_existing_on_disk = true;
        }
        let cand_lex = normalize_lexical(&cand);
        if is_secret_dir_path_normalized(&cand_lex) {
            return (true, saw_existing_on_disk);
        }
        match canonical_or_missing(&cand) {
            Ok(canon) => {
                if is_secret_dir_path_normalized(&canon) {
                    return (true, saw_existing_on_disk);
                }
            }
            // Fail closed on symlink loops or unresolvable existing paths.
            Err(_) => return (true, saw_existing_on_disk),
        }
    }
    (false, saw_existing_on_disk)
}

pub fn is_sensitive_secret_dir_with_cwd(raw: &str, roots: &[PathBuf], cwd: Option<&Path>) -> bool {
    if has_nul_byte(raw) {
        return true;
    }
    let raw_trimmed = raw.trim();
    if raw_trimmed.is_empty() {
        return false;
    }
    let (matched, saw_existing) =
        check_literal_sensitive_secret_dir_with_cwd(raw_trimmed, roots, cwd);
    if matched {
        return true;
    }
    if !saw_existing {
        let stripped = strip_shell_path_wrappers(raw_trimmed);
        if !stripped.is_empty() && stripped != raw_trimmed {
            return check_literal_sensitive_secret_dir_with_cwd(stripped, roots, cwd).0;
        }
    }
    false
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeyFileScan {
    PrivateKey,
    OversizedOrUnverified,
    PublicCertOnly,
    MissingOrUnreadable,
}

fn normalized_key_scan_extension(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    let norm = normalize_component_for_os(name);
    let (_, ext) = norm.rsplit_once('.')?;
    Some(ext.to_ascii_lowercase())
}

fn scan_key_or_cert_file(path: &Path) -> KeyFileScan {
    let ext = normalized_key_scan_extension(path).unwrap_or_default();
    if !matches!(ext.as_str(), "pem" | "crt" | "cer" | "asc") {
        return KeyFileScan::MissingOrUnreadable;
    }
    let Ok(meta) = fs::metadata(path) else {
        return KeyFileScan::MissingOrUnreadable;
    };
    if meta.is_dir() {
        return KeyFileScan::MissingOrUnreadable;
    }
    if !meta.is_file() || meta.len() > MAX_KEY_SCAN_BYTES {
        return KeyFileScan::OversizedOrUnverified;
    }
    let Ok(mut file) = fs::File::open(path) else {
        return KeyFileScan::MissingOrUnreadable;
    };
    let mut buf = [0u8; 8192];
    let mut overlap = String::new();
    let mut saw_public = false;
    let mut total_read = 0u64;
    loop {
        let Ok(n) = file.read(&mut buf) else {
            return KeyFileScan::MissingOrUnreadable;
        };
        if n == 0 {
            break;
        }
        total_read = total_read.saturating_add(n as u64);
        if total_read > MAX_KEY_SCAN_BYTES {
            return KeyFileScan::OversizedOrUnverified;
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
            .nth(KEY_SCAN_OVERLAP_CHARS)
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
        KeyFileScan::PrivateKey | KeyFileScan::OversizedOrUnverified => Some(true),
        KeyFileScan::PublicCertOnly => Some(false),
        KeyFileScan::MissingOrUnreadable => None,
    }
}

fn path_has_pem_name_signal(raw: &str) -> (bool, bool) {
    let expanded = normalize_path_slashes(raw).to_ascii_lowercase();
    let base = expanded.rsplit('/').next().unwrap_or(&expanded);
    (
        is_unconditionally_sensitive_pem(base),
        is_ambiguous_strict_pem(base),
    )
}

fn check_non_pem_str(raw: &str) -> bool {
    let lower = normalize_path_slashes(raw).to_ascii_lowercase();
    let basename = lower.rsplit('/').next().unwrap_or(&lower);
    is_sensitive_non_pem_path(&lower, basename)
}

pub fn is_sensitive_secret_path_with_roots(raw: &str, roots: &[PathBuf], strict_pem: bool) -> bool {
    is_sensitive_secret_path_with_cwd(raw, roots, None, strict_pem)
}

fn check_literal_sensitive_secret_path_with_cwd(
    raw: &str,
    roots: &[PathBuf],
    cwd: Option<&Path>,
    strict_pem: bool,
) -> (bool, bool) {
    if check_non_pem_str(raw) {
        return (true, false);
    }
    let expanded_str = normalize_path_slashes(raw);
    let expanded = PathBuf::from(&expanded_str);
    let candidates = build_relative_candidates(&expanded, roots, cwd);
    let (raw_uncond_pem, raw_ambig_pem) = path_has_pem_name_signal(&expanded_str);

    let mut saw_existing_on_disk = false;
    for cand in candidates {
        if fs::symlink_metadata(&cand).is_ok() {
            saw_existing_on_disk = true;
        }
        let lex = normalize_lexical(&cand);
        let lex_str = lex.to_string_lossy();
        if check_non_pem_str(&lex_str) {
            return (true, saw_existing_on_disk);
        }

        let (lex_uncond, lex_ambig) = path_has_pem_name_signal(&lex_str);
        let mut cand_uncond = raw_uncond_pem || lex_uncond;
        let mut cand_ambig = raw_ambig_pem || lex_ambig;

        let canon = match canonical_or_missing(&cand) {
            Ok(c) => c,
            // Fail closed on symlink loops or unresolvable existing paths.
            Err(_) => return (true, saw_existing_on_disk),
        };
        let canon_str = canon.to_string_lossy();
        if check_non_pem_str(&canon_str) {
            return (true, saw_existing_on_disk);
        }
        let (canon_uncond, canon_ambig) = path_has_pem_name_signal(&canon_str);
        cand_uncond |= canon_uncond;
        cand_ambig |= canon_ambig;

        let canon_scan = scan_key_or_cert_file(&canon);
        if matches!(
            canon_scan,
            KeyFileScan::PrivateKey | KeyFileScan::OversizedOrUnverified
        ) {
            return (true, saw_existing_on_disk);
        }
        let cand_scan = if cand != canon {
            scan_key_or_cert_file(&cand)
        } else {
            canon_scan
        };
        if matches!(
            cand_scan,
            KeyFileScan::PrivateKey | KeyFileScan::OversizedOrUnverified
        ) {
            return (true, saw_existing_on_disk);
        }
        let cand_public_only =
            canon_scan == KeyFileScan::PublicCertOnly || cand_scan == KeyFileScan::PublicCertOnly;

        if cand_uncond || (strict_pem && cand_ambig && !cand_public_only) {
            return (true, saw_existing_on_disk);
        }
    }

    (false, saw_existing_on_disk)
}

pub fn is_sensitive_secret_path_with_cwd(
    raw: &str,
    roots: &[PathBuf],
    cwd: Option<&Path>,
    strict_pem: bool,
) -> bool {
    if has_nul_byte(raw) {
        return true;
    }
    let raw_trimmed = raw.trim();
    if raw_trimmed.is_empty() {
        return false;
    }
    let (matched, saw_existing) =
        check_literal_sensitive_secret_path_with_cwd(raw_trimmed, roots, cwd, strict_pem);
    if matched {
        return true;
    }
    if !saw_existing {
        let stripped = strip_shell_path_wrappers(raw_trimmed);
        if !stripped.is_empty() && stripped != raw_trimmed {
            return check_literal_sensitive_secret_path_with_cwd(stripped, roots, cwd, strict_pem)
                .0;
        }
    }
    false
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

fn parse_char_class(p: &[char], open_idx: usize) -> Option<(GlobAtom, usize)> {
    let mut j = open_idx + 1;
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
        Some((GlobAtom::Class { negated, ranges }, j + 1))
    } else {
        None
    }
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
                if let Some((atom, next_i)) = parse_char_class(&p, i) {
                    atoms.push(atom);
                    i = next_i;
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

#[derive(Clone, Debug)]
enum SegmentAtom {
    Star,
    Any,
    Lit(char),
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
    Ext {
        op: char,
        alts: Vec<Vec<SegmentAtom>>,
    },
}

fn find_extglob_group_chars(chars: &[char], op_idx: usize) -> Option<(usize, Vec<usize>)> {
    let mut pdepth = 1usize;
    let mut j = op_idx + 2;
    let mut pipes = Vec::new();
    let mut in_class = false;
    let mut class_first = false;
    while j < chars.len() {
        let ch = chars[j];
        if in_class {
            if ch == ']' && !class_first {
                in_class = false;
            }
            class_first = false;
        } else {
            match ch {
                '[' => {
                    in_class = true;
                    class_first = true;
                }
                '(' => pdepth += 1,
                ')' => {
                    pdepth -= 1;
                    if pdepth == 0 {
                        return Some((j, pipes));
                    }
                }
                '|' if pdepth == 1 => pipes.push(j),
                _ => {}
            }
        }
        j += 1;
    }
    None
}

fn parse_segment_atoms_chars(chars: &[char], depth: u8) -> Result<Vec<SegmentAtom>, ()> {
    if depth > MAX_SEGMENT_MATCH_DEPTH {
        return Err(());
    }
    let mut atoms = Vec::with_capacity(chars.len());
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if matches!(ch, '@' | '?' | '*' | '+' | '!')
            && chars.get(i + 1) == Some(&'(')
            && let Some((close, pipes)) = find_extglob_group_chars(chars, i)
        {
            let mut alts = Vec::with_capacity(pipes.len() + 1);
            let mut start = i + 2;
            for p in pipes {
                alts.push(parse_segment_atoms_chars(&chars[start..p], depth + 1)?);
                start = p + 1;
            }
            alts.push(parse_segment_atoms_chars(&chars[start..close], depth + 1)?);
            atoms.push(SegmentAtom::Ext { op: ch, alts });
            i = close + 1;
            continue;
        }
        match ch {
            '*' => {
                if !matches!(atoms.last(), Some(SegmentAtom::Star)) {
                    atoms.push(SegmentAtom::Star);
                }
                i += 1;
            }
            '?' => {
                atoms.push(SegmentAtom::Any);
                i += 1;
            }
            '[' => {
                if let Some((GlobAtom::Class { negated, ranges }, next_i)) =
                    parse_char_class(chars, i)
                {
                    atoms.push(SegmentAtom::Class { negated, ranges });
                    i = next_i;
                } else {
                    atoms.push(SegmentAtom::Lit('['));
                    i += 1;
                }
            }
            _ => {
                atoms.push(SegmentAtom::Lit(ch));
                i += 1;
            }
        }
    }
    Ok(atoms)
}

fn parse_segment_atoms(pattern: &str) -> Result<Vec<SegmentAtom>, ()> {
    let chars: Vec<char> = pattern.chars().collect();
    parse_segment_atoms_chars(&chars, 0)
}

fn match_segment_plus(
    alts: &[Vec<SegmentAtom>],
    sub: &[char],
    depth: u8,
    steps: &mut usize,
) -> Result<bool, ()> {
    if depth > MAX_SEGMENT_MATCH_DEPTH {
        return Err(());
    }
    *steps += 1;
    if *steps > MAX_SEGMENT_MATCH_STEPS {
        return Err(());
    }
    if sub.is_empty() {
        for alt in alts {
            if match_segment_atoms_exact(alt, &[], depth + 1, steps)? {
                return Ok(true);
            }
        }
        return Ok(false);
    }
    for alt in alts {
        if match_segment_atoms_exact(alt, sub, depth + 1, steps)? {
            return Ok(true);
        }
    }
    for split in 1..sub.len() {
        let prefix = &sub[..split];
        let mut prefix_ok = false;
        for alt in alts {
            if match_segment_atoms_exact(alt, prefix, depth + 1, steps)? {
                prefix_ok = true;
                break;
            }
        }
        if prefix_ok && match_segment_plus(alts, &sub[split..], depth + 1, steps)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn match_segment_atoms_dp(
    atoms: &[SegmentAtom],
    atom_idx: usize,
    chars: &[char],
    pos: usize,
    depth: u8,
    steps: &mut usize,
    memo: &mut [Option<bool>],
) -> Result<bool, ()> {
    if depth > MAX_SEGMENT_MATCH_DEPTH {
        return Err(());
    }
    *steps += 1;
    if *steps > MAX_SEGMENT_MATCH_STEPS {
        return Err(());
    }
    let stride = chars.len() + 1;
    let key = atom_idx * stride + pos;
    if let Some(cached) = memo[key] {
        return Ok(cached);
    }
    let res = if atom_idx == atoms.len() {
        pos == chars.len()
    } else {
        match &atoms[atom_idx] {
            SegmentAtom::Star => {
                if atom_idx + 1 == atoms.len() {
                    true
                } else {
                    let mut hit = false;
                    for next_pos in pos..=chars.len() {
                        if match_segment_atoms_dp(
                            atoms,
                            atom_idx + 1,
                            chars,
                            next_pos,
                            depth,
                            steps,
                            memo,
                        )? {
                            hit = true;
                            break;
                        }
                    }
                    hit
                }
            }
            SegmentAtom::Any => {
                pos < chars.len()
                    && match_segment_atoms_dp(
                        atoms,
                        atom_idx + 1,
                        chars,
                        pos + 1,
                        depth,
                        steps,
                        memo,
                    )?
            }
            SegmentAtom::Lit(c) => {
                chars.get(pos) == Some(c)
                    && match_segment_atoms_dp(
                        atoms,
                        atom_idx + 1,
                        chars,
                        pos + 1,
                        depth,
                        steps,
                        memo,
                    )?
            }
            SegmentAtom::Class { negated, ranges } => {
                if let Some(&tc) = chars.get(pos) {
                    let in_range = ranges.iter().any(|&(lo, hi)| tc >= lo && tc <= hi);
                    let ok = if *negated { !in_range } else { in_range };
                    ok && match_segment_atoms_dp(
                        atoms,
                        atom_idx + 1,
                        chars,
                        pos + 1,
                        depth,
                        steps,
                        memo,
                    )?
                } else {
                    false
                }
            }
            SegmentAtom::Ext { op, alts } => {
                let mut hit = false;
                let range = if atom_idx + 1 == atoms.len() {
                    chars.len()..=chars.len()
                } else {
                    pos..=chars.len()
                };
                for split in range {
                    let sub = &chars[pos..split];
                    let ext_ok = match op {
                        '@' => {
                            let mut any = false;
                            for alt in alts {
                                if match_segment_atoms_exact(alt, sub, depth + 1, steps)? {
                                    any = true;
                                    break;
                                }
                            }
                            any
                        }
                        '?' => {
                            if sub.is_empty() {
                                true
                            } else {
                                let mut any = false;
                                for alt in alts {
                                    if match_segment_atoms_exact(alt, sub, depth + 1, steps)? {
                                        any = true;
                                        break;
                                    }
                                }
                                any
                            }
                        }
                        '!' => {
                            let mut any = false;
                            for alt in alts {
                                if match_segment_atoms_exact(alt, sub, depth + 1, steps)? {
                                    any = true;
                                    break;
                                }
                            }
                            !any
                        }
                        '*' => sub.is_empty() || match_segment_plus(alts, sub, depth + 1, steps)?,
                        '+' => match_segment_plus(alts, sub, depth + 1, steps)?,
                        _ => false,
                    };
                    if ext_ok
                        && match_segment_atoms_dp(
                            atoms,
                            atom_idx + 1,
                            chars,
                            split,
                            depth,
                            steps,
                            memo,
                        )?
                    {
                        hit = true;
                        break;
                    }
                }
                hit
            }
        }
    };
    memo[key] = Some(res);
    Ok(res)
}

fn match_segment_atoms_exact(
    atoms: &[SegmentAtom],
    chars: &[char],
    depth: u8,
    steps: &mut usize,
) -> Result<bool, ()> {
    if depth > MAX_SEGMENT_MATCH_DEPTH {
        return Err(());
    }
    let mut memo = vec![None; (atoms.len() + 1) * (chars.len() + 1)];
    match_segment_atoms_dp(atoms, 0, chars, 0, depth, steps, &mut memo)
}

fn match_segment_pattern(pattern: &str, text: &str) -> Result<bool, ()> {
    if !has_extglob_syntax(pattern) {
        return Ok(glob_match(pattern, text));
    }
    let atoms = parse_segment_atoms(pattern)?;
    let chars: Vec<char> = text.chars().collect();
    let mut steps = 0usize;
    match_segment_atoms_exact(&atoms, &chars, 0, &mut steps)
}

fn has_extglob_syntax(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes
        .windows(2)
        .any(|w| matches!(w[0], b'@' | b'?' | b'*' | b'+' | b'!') && w[1] == b'(')
}

fn has_glob_or_extglob_syntax(s: &str) -> bool {
    s.contains(['*', '?', '[']) || has_extglob_syntax(s)
}

fn strip_unbalanced_shell_trailers(raw: &str) -> Cow<'_, str> {
    let mut paren_balance: isize = 0;
    let mut brace_balance: isize = 0;
    for ch in raw.chars() {
        match ch {
            '(' => paren_balance += 1,
            ')' => paren_balance -= 1,
            '{' => brace_balance += 1,
            '}' => brace_balance -= 1,
            _ => {}
        }
    }
    let mut end = raw.len();
    let mut changed = false;
    while end > 0 {
        let slice = &raw[..end];
        if slice.ends_with(')') && paren_balance < 0 {
            end -= 1;
            paren_balance += 1;
            changed = true;
        } else if slice.ends_with('}') && brace_balance < 0 {
            end -= 1;
            brace_balance += 1;
            changed = true;
        } else {
            break;
        }
    }
    if changed {
        Cow::Owned(raw[..end].to_string())
    } else {
        Cow::Borrowed(raw)
    }
}

/// Expand bounded comma brace globs `{a,b}` into concrete variants. Returns `(variants, truncated)`.
fn expand_brace_glob_variants(raw: &str, depth: u8) -> (Vec<String>, bool) {
    if !raw.contains('{') {
        return (vec![raw.to_string()], false);
    }
    if depth > MAX_EXPANSION_DEPTH {
        return (Vec::new(), raw.contains('{'));
    }
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0usize;
    let mut in_class = false;
    let mut class_first = false;
    while i < chars.len() {
        let ch = chars[i];
        if in_class {
            if ch == ']' && !class_first {
                in_class = false;
            }
            class_first = false;
            i += 1;
            continue;
        }
        if ch == '[' {
            in_class = true;
            class_first = true;
            i += 1;
            continue;
        }
        if ch != '{' {
            i += 1;
            continue;
        }
        let mut bdepth = 1usize;
        let mut j = i + 1;
        let mut commas = Vec::new();
        let mut close_idx = None;
        let mut sub_class = false;
        let mut sub_first = false;
        while j < chars.len() {
            let cj = chars[j];
            if sub_class {
                if cj == ']' && !sub_first {
                    sub_class = false;
                }
                sub_first = false;
            } else {
                match cj {
                    '[' => {
                        sub_class = true;
                        sub_first = true;
                    }
                    '{' => bdepth += 1,
                    '}' => {
                        bdepth -= 1;
                        if bdepth == 0 {
                            close_idx = Some(j);
                            break;
                        }
                    }
                    ',' if bdepth == 1 => commas.push(j),
                    _ => {}
                }
            }
            j += 1;
        }
        let Some(close) = close_idx else {
            i += 1;
            continue;
        };
        if commas.is_empty() {
            i += 1;
            continue;
        }
        let prefix: String = chars[..i].iter().collect();
        let suffix: String = chars[close + 1..].iter().collect();
        let (suffix_vars, suffix_trunc) = expand_brace_glob_variants(&suffix, depth);
        if suffix_trunc {
            return (Vec::new(), true);
        }
        let mut alts = Vec::with_capacity(commas.len() + 1);
        let mut start = i + 1;
        for c in commas {
            alts.push(chars[start..c].iter().collect::<String>());
            start = c + 1;
        }
        alts.push(chars[start..close].iter().collect::<String>());

        let mut out = Vec::new();
        for alt in alts {
            let (alt_vars, alt_trunc) = expand_brace_glob_variants(&alt, depth + 1);
            if alt_trunc {
                return (out, true);
            }
            for av in &alt_vars {
                for sv in &suffix_vars {
                    if out.len() >= MAX_EXPANSION_VARIANTS {
                        return (out, true);
                    }
                    out.push(format!("{prefix}{av}{sv}"));
                }
            }
        }
        return (out, false);
    }
    (vec![raw.to_string()], false)
}

/// Expand non-negated extglob `@(a|b)`, `?(a|b)`, `*(a|b)`, `+(a|b)` into concrete branch variants,
/// keeping `!(...)` intact while continuing to expand sibling extglobs.
/// Returns `(variants, has_negated_extglob, truncated)`.
fn expand_extglob_variants(raw: &str, depth: u8) -> (Vec<String>, bool, bool) {
    if !has_extglob_syntax(raw) {
        return (Vec::new(), false, false);
    }
    if depth > MAX_EXPANSION_DEPTH {
        return (Vec::new(), false, true);
    }
    let chars: Vec<char> = raw.chars().collect();
    let mut scan_from = 0usize;
    let mut has_neg = false;
    while scan_from + 1 < chars.len() {
        let Some(op_idx) = (scan_from..chars.len().saturating_sub(1))
            .find(|&i| matches!(chars[i], '@' | '?' | '*' | '+' | '!') && chars[i + 1] == '(')
        else {
            break;
        };
        let prefix_op = chars[op_idx];
        let Some((close, pipes)) = find_extglob_group_chars(&chars, op_idx) else {
            if prefix_op == '!' {
                has_neg = true;
            }
            return (Vec::new(), has_neg, false);
        };
        if prefix_op == '!' {
            has_neg = true;
            scan_from = close + 1;
            continue;
        }

        let prefix: String = chars[..op_idx].iter().collect();
        let suffix: String = chars[close + 1..].iter().collect();
        let (suffix_vars, suffix_neg, suffix_trunc) = expand_extglob_variants(&suffix, depth);
        has_neg |= suffix_neg;
        if suffix_trunc {
            return (Vec::new(), has_neg, true);
        }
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
        for alt in alts {
            let (sub_vars, sub_neg, sub_trunc) = expand_extglob_variants(&alt, depth + 1);
            has_neg |= sub_neg;
            if sub_trunc {
                return (out, has_neg, true);
            }
            let parts = if sub_vars.is_empty() {
                vec![alt]
            } else {
                sub_vars
            };
            for p in &parts {
                for s in &suffixes {
                    if out.len() >= MAX_EXPANSION_VARIANTS {
                        return (out, has_neg, true);
                    }
                    out.push(format!("{prefix}{p}{s}"));
                }
            }
        }
        return (out, has_neg, false);
    }
    (Vec::new(), has_neg, false)
}

#[cfg(test)]
fn match_extglob_basename(pattern: &str, text: &str, depth: u8) -> bool {
    if depth > MAX_SEGMENT_MATCH_DEPTH {
        return false;
    }
    if !has_extglob_syntax(pattern) {
        return glob_match(pattern, text);
    }
    let chars: Vec<char> = pattern.chars().collect();
    if let Some(op_idx) = (0..chars.len().saturating_sub(1))
        .find(|&i| matches!(chars[i], '@' | '?' | '*' | '+' | '!') && chars[i + 1] == '(')
        && let Some((close, _)) = find_extglob_group_chars(&chars, op_idx)
    {
        let prefix: String = chars[..op_idx].iter().collect();
        let suffix: String = chars[close + 1..].iter().collect();
        if !has_glob_or_extglob_syntax(&prefix)
            && !has_glob_or_extglob_syntax(&suffix)
            && (text.len() < prefix.len() + suffix.len()
                || !text.starts_with(&prefix)
                || !text.ends_with(&suffix))
        {
            return false;
        }
    }
    match_segment_pattern(pattern, text).unwrap_or(true)
}

fn pattern_matches_benign_non_dotfile(base_pat: &str) -> Result<bool, ()> {
    for sample in [
        "sample.txt",
        "sample.rs",
        "sample.json",
        "sample.md",
        "sample.yml",
        "sample.pem",
    ] {
        if match_segment_pattern(base_pat, sample)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn pattern_can_start_with_dot(pat: &str) -> bool {
    if pat.starts_with('.') {
        return true;
    }
    let chars: Vec<char> = pat.chars().collect();
    if matches!(chars.first(), Some('@' | '?' | '*' | '+'))
        && chars.get(1) == Some(&'(')
        && let Some((close, pipes)) = find_extglob_group_chars(&chars, 0)
    {
        let mut start = 2usize;
        for p in pipes.into_iter().chain(std::iter::once(close)) {
            let alt: String = chars[start..p].iter().collect();
            if pattern_can_start_with_dot(&alt) {
                return true;
            }
            start = p + 1;
        }
    }
    false
}

fn is_sensitive_glob_pattern_static(expanded: &str, strict_pem: bool, windows_mode: bool) -> bool {
    let lower = expanded.to_ascii_lowercase();
    let raw_base = lower.rsplit('/').next().unwrap_or(&lower);
    let base = normalize_component_with_windows(raw_base, windows_mode);
    if base.is_empty() {
        return false;
    }

    if is_safe_env_template(base) || has_non_secret_code_extension(base) {
        return false;
    }

    let comps: Vec<&str> = lower
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .map(|s| normalize_component_with_windows(s, windows_mode))
        .filter(|s| !s.is_empty())
        .collect();
    if comps.len() >= 2 {
        let dir_comps = &comps[..comps.len() - 1];
        if !base.ends_with(".pub")
            && (dir_comps.iter().any(|c| matches!(*c, ".gnupg" | ".azure"))
                || dir_comps
                    .windows(2)
                    .any(|w| w[0] == ".config" && w[1] == "gcloud"))
        {
            return true;
        }
        let parent = dir_comps[dir_comps.len() - 1];
        if let (Ok(p_aws), Ok(b_cred)) = (
            match_segment_pattern(parent, ".aws"),
            match_segment_pattern(base, "credentials"),
        ) && p_aws
            && (b_cred || base == "*")
        {
            return true;
        }
        if let Ok(p_ssh) = match_segment_pattern(parent, ".ssh")
            && p_ssh
            && !base.ends_with(".pub")
            && (base == "*"
                || base.starts_with("id_")
                || matches!(match_segment_pattern(base, "id_rsa"), Ok(true) | Err(()))
                || matches!(
                    match_segment_pattern(base, "id_ed25519"),
                    Ok(true) | Err(())
                )
                || matches!(match_segment_pattern(base, "id_ecdsa"), Ok(true) | Err(()))
                || matches!(match_segment_pattern(base, "id_dsa"), Ok(true) | Err(())))
        {
            return true;
        }
    }

    if base.starts_with(".en?")
        || base.starts_with(".env*")
        || base.starts_with(".env.*")
        || base.starts_with(".env[")
        || base.starts_with(".e*")
        || base == "*.env"
        || base == "*.env*"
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
    {
        return true;
    }

    let ssh_key_glob = (base.starts_with("id_rsa")
        || base.starts_with("id_ed25519")
        || base.starts_with("id_ecdsa")
        || base.starts_with("id_dsa"))
        && !base.ends_with(".pub");
    if ssh_key_glob {
        return true;
    }

    let sensitive_pem_glob = base.ends_with(".pem")
        && !is_explicit_public_pem_name(base)
        && (base.contains("key")
            || base.contains("priv")
            || base.contains("secret")
            || (base.contains("dsse") && !base.contains(".pub")));
    if sensitive_pem_glob {
        return true;
    }

    if matches!(base, "*" | "**" | "*.*" | ".*") {
        return false;
    }
    match pattern_matches_benign_non_dotfile(base) {
        Ok(true) => return false,
        Err(()) => return true,
        Ok(false) => {}
    }

    const SECRET_BASENAME_TARGETS: &[&str] = &[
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
        "sample.key",
        "sample.p12",
        "sample.pfx",
        "sample.jks",
        "sample.keystore",
    ];
    for target in SECRET_BASENAME_TARGETS {
        match match_segment_pattern(base, target) {
            Ok(true) => return true,
            Err(()) => return true,
            Ok(false) => {}
        }
    }

    if !is_explicit_public_pem_name(base) {
        let matches_public_pem = matches!(
            match_segment_pattern(base, "public.pem"),
            Ok(true) | Err(())
        ) || matches!(
            match_segment_pattern(base, "cacert.pem"),
            Ok(true) | Err(())
        );
        if !matches_public_pem {
            for pem_target in [
                "private.pem",
                "key.pem",
                "secret.pem",
                "privkey.pem",
                "dsse.pem",
            ] {
                match match_segment_pattern(base, pem_target) {
                    Ok(true) => return true,
                    Err(()) => return true,
                    Ok(false) => {}
                }
            }
            if strict_pem
                && matches!(
                    match_segment_pattern(base, "server.pem"),
                    Ok(true) | Err(())
                )
                && base.contains("server")
            {
                return true;
            }
        }
    }

    false
}

fn split_glob_walk_root(expanded: &str) -> (PathBuf, bool, Vec<String>) {
    let mut lit_prefix = PathBuf::new();
    let mut rel_comps = Vec::new();
    let mut seen_wild = false;
    let path = Path::new(expanded);
    let is_abs = path.is_absolute();
    for comp in path.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => {
                if !seen_wild {
                    lit_prefix.push(comp.as_os_str());
                }
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if !seen_wild {
                    lit_prefix.push(comp.as_os_str());
                } else {
                    rel_comps.push("..".to_string());
                }
            }
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if !seen_wild && !has_glob_or_extglob_syntax(&s) {
                    lit_prefix.push(seg);
                } else {
                    seen_wild = true;
                    rel_comps.push(s.into_owned());
                }
            }
        }
    }
    (lit_prefix, is_abs, rel_comps)
}

#[allow(clippy::too_many_arguments)]
fn walk_match_glob_components(
    dir: &Path,
    rel_comps: &[String],
    roots: &[PathBuf],
    cwd: Option<&Path>,
    strict_pem: bool,
    depth: usize,
    entries_seen: &mut usize,
    visited_dirs: &mut HashSet<PathBuf>,
) -> bool {
    if depth > MAX_GLOB_WALK_DEPTH || *entries_seen >= MAX_GLOB_WALK_ENTRIES {
        return false;
    }
    if rel_comps.is_empty() {
        return is_sensitive_secret_dir_with_cwd(&dir.to_string_lossy(), roots, cwd);
    }
    let head = rel_comps[0].as_str();
    let tail = &rel_comps[1..];
    if head == "**" {
        if walk_match_glob_components(
            dir,
            tail,
            roots,
            cwd,
            strict_pem,
            depth,
            entries_seen,
            visited_dirs,
        ) {
            return true;
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return false;
        };
        for entry in entries.flatten() {
            *entries_seen += 1;
            if *entries_seen > MAX_GLOB_WALK_ENTRIES {
                return false;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.eq_ignore_ascii_case(".git") {
                continue;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            let sub_path = entry.path();
            let is_dir = ft.is_dir()
                || (ft.is_symlink() && fs::metadata(&sub_path).is_ok_and(|m| m.is_dir()));
            if !is_dir {
                continue;
            }
            let Ok(canon) = canonical_or_missing(&sub_path) else {
                return true;
            };
            if !visited_dirs.insert(canon) {
                continue;
            }
            if walk_match_glob_components(
                &sub_path,
                rel_comps,
                roots,
                cwd,
                strict_pem,
                depth + 1,
                entries_seen,
                visited_dirs,
            ) {
                return true;
            }
        }
        return false;
    }

    if head == ".." {
        let parent = dir.join("..");
        return walk_match_glob_components(
            &parent,
            tail,
            roots,
            cwd,
            strict_pem,
            depth + 1,
            entries_seen,
            visited_dirs,
        );
    }

    let head_lc = head.to_ascii_lowercase();
    let allow_dot = pattern_can_start_with_dot(&head_lc);
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        *entries_seen += 1;
        if *entries_seen > MAX_GLOB_WALK_ENTRIES {
            return false;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') && !allow_dot {
            continue;
        }
        let name_lc = normalize_component_for_os(&name).to_ascii_lowercase();
        let matched = match match_segment_pattern(&head_lc, &name_lc) {
            Ok(m) => m,
            Err(()) => return true,
        };
        if !matched {
            continue;
        }
        let entry_path = entry.path();
        if tail.is_empty() {
            if is_sensitive_secret_path_with_cwd(
                &entry_path.to_string_lossy(),
                roots,
                cwd,
                strict_pem,
            ) {
                return true;
            }
        } else {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            let is_dir = ft.is_dir()
                || (ft.is_symlink() && fs::metadata(&entry_path).is_ok_and(|m| m.is_dir()));
            if !is_dir {
                continue;
            }
            if is_sensitive_secret_dir_with_cwd(&entry_path.to_string_lossy(), roots, cwd) {
                let tail_last = tail.last().map(String::as_str).unwrap_or("");
                if !tail_last.to_ascii_lowercase().ends_with(".pub") {
                    return true;
                }
            }
            let Ok(canon) = canonical_or_missing(&entry_path) else {
                return true;
            };
            if !visited_dirs.insert(canon) {
                continue;
            }
            if walk_match_glob_components(
                &entry_path,
                tail,
                roots,
                cwd,
                strict_pem,
                depth + 1,
                entries_seen,
                visited_dirs,
            ) {
                return true;
            }
        }
    }
    false
}

fn check_single_glob_variant(
    raw_pat: &str,
    roots: &[PathBuf],
    cwd: Option<&Path>,
    strict_pem: bool,
) -> bool {
    if has_nul_byte(raw_pat) {
        return true;
    }
    let trimmed = raw_pat.trim();
    if trimmed.is_empty() {
        return false;
    }

    if has_extglob_syntax(trimmed) {
        let (ext_vars, _has_neg, truncated) = expand_extglob_variants(trimmed, 0);
        if truncated {
            return true;
        }
        for v in ext_vars {
            if is_sensitive_secret_path_with_cwd(&v, roots, cwd, strict_pem)
                || (!has_extglob_syntax(&v)
                    && check_single_glob_variant(&v, roots, cwd, strict_pem))
            {
                return true;
            }
        }
    }

    if !has_glob_or_extglob_syntax(trimmed) {
        if is_sensitive_secret_path_with_cwd(trimmed, roots, cwd, strict_pem) {
            return true;
        }
        let expanded_lc = normalize_path_slashes(trimmed).to_ascii_lowercase();
        let comps = split_normalized_components_with_windows(&expanded_lc, cfg!(windows));
        let leaf_is_secret_dir = comps.last().is_some_and(|c| {
            matches!(
                *c,
                ".ssh" | ".aws" | ".docker" | ".kube" | ".gnupg" | ".azure"
            )
        }) || comps
            .windows(2)
            .last()
            .is_some_and(|w| w[0] == ".config" && w[1] == "gcloud");
        if leaf_is_secret_dir {
            return true;
        }
        let pb = PathBuf::from(normalize_path_slashes(trimmed));
        return !expanded_lc.ends_with(".pub")
            && build_relative_candidates(&pb, roots, cwd)
                .into_iter()
                .any(|cand| {
                    cand.is_dir() && is_sensitive_secret_dir_with_cwd(trimmed, roots, cwd)
                });
    }

    let expanded = normalize_path_slashes(trimmed);
    if is_sensitive_glob_pattern_static(&expanded, strict_pem, cfg!(windows)) {
        return true;
    }

    let (lit_prefix, is_abs, rel_comps) = split_glob_walk_root(&expanded);
    if rel_comps.is_empty() {
        return false;
    }
    let search_dirs: Vec<PathBuf> = if is_abs {
        vec![normalize_lexical(&lit_prefix)]
    } else {
        let mut dirs = Vec::new();
        let mut seen = Vec::new();
        let mut push_dir = |base: &Path| {
            let joined = if lit_prefix.as_os_str().is_empty() {
                base.to_path_buf()
            } else {
                base.join(&lit_prefix)
            };
            let lex = normalize_lexical(&joined);
            if !seen.contains(&lex) {
                seen.push(lex);
                dirs.push(joined);
            }
        };
        if let Some(cur) = cwd {
            push_dir(cur);
        }
        for r in roots {
            push_dir(r);
        }
        dirs
    };

    let mut entries_seen = 0usize;
    let mut visited_dirs = HashSet::new();
    for dir in search_dirs {
        if walk_match_glob_components(
            &dir,
            &rel_comps,
            roots,
            cwd,
            strict_pem,
            0,
            &mut entries_seen,
            &mut visited_dirs,
        ) {
            return true;
        }
    }
    false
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
    if has_nul_byte(raw) {
        return true;
    }
    let raw_trimmed = raw.trim();
    if raw_trimmed.is_empty() {
        return false;
    }
    let no_at = if raw_trimmed.starts_with('@') && !raw_trimmed.starts_with("@(") {
        &raw_trimmed[1..]
    } else {
        raw_trimmed
    };
    let cleaned = strip_unbalanced_shell_trailers(no_at);
    if cleaned.is_empty() {
        return false;
    }
    let (brace_vars, brace_truncated) = expand_brace_glob_variants(cleaned.as_ref(), 0);
    if brace_truncated {
        return true;
    }
    for v in brace_vars {
        if check_single_glob_variant(&v, roots, cwd, strict_pem) {
            return true;
        }
    }
    false
}

pub fn resolve_against_root(raw: &str, root: &Path) -> PathBuf {
    let expanded = normalize_path_slashes(raw.trim());
    let pb = PathBuf::from(expanded);
    let abs = if pb.is_absolute() { pb } else { root.join(pb) };
    canonical_or_missing(&abs).unwrap_or_else(|_| normalize_lexical(&abs))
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

fn strip_prefix_components_with_case(
    resolved: &Path,
    root: &Path,
    case_insensitive: bool,
) -> Option<String> {
    let mut r_comps = resolved.components();
    let mut p_comps = root.components();
    loop {
        match p_comps.next() {
            None => {
                let parts: Vec<String> = r_comps
                    .filter_map(|c| match c {
                        Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                        Component::ParentDir => Some("..".to_string()),
                        Component::CurDir | Component::RootDir | Component::Prefix(_) => None,
                    })
                    .collect();
                return Some(parts.join("/"));
            }
            Some(pc) => {
                let rc = r_comps.next()?;
                if !components_equal(rc, pc, case_insensitive) {
                    return None;
                }
            }
        }
    }
}

fn relative_slash_string(resolved: &Path, canon_root: &Path) -> String {
    strip_prefix_components_with_case(
        resolved,
        canon_root,
        cfg!(any(windows, target_os = "macos")),
    )
    .unwrap_or_else(|| resolved.to_string_lossy().replace('\\', "/"))
}

pub fn check_write_inside_repo_audit_state(raw_path: &str, roots: &[PathBuf]) -> Option<String> {
    check_write_inside_repo_audit_state_with_cwd(raw_path, roots, None)
}

fn audit_state_denial_message(raw_path: &str, root: &Path) -> String {
    format!(
        "Refusing to write AppSec audit/state artifact `{raw_path}` inside target repository `{}`; store state externally under `$XDG_STATE_HOME/appsec-cockpit/projects/` or `~/.local/state/appsec-cockpit/projects/<sha256_prefix16>/`.",
        root.display()
    )
}

fn check_write_audit_candidate(
    raw_path: &str,
    cand_str: &str,
    roots: &[PathBuf],
    cwd: Option<&Path>,
) -> (Option<String>, bool) {
    let expanded = normalize_path_slashes(cand_str);
    let pb = PathBuf::from(expanded);
    let mut saw_existing_on_disk = false;

    for root in roots {
        let canon_root = canonical_or_missing(root).unwrap_or_else(|_| normalize_lexical(root));
        let lex_root = normalize_lexical(root);
        let mut bases: Vec<(&Path, bool)> = Vec::new();
        if let Some(cur) = cwd {
            bases.push((cur, true));
            if normalize_lexical(cur) != lex_root {
                bases.push((root.as_path(), false));
            }
        } else {
            bases.push((root.as_path(), true));
        }

        for (base_dir, is_cwd_base) in bases {
            let abs = if pb.is_absolute() {
                pb.clone()
            } else {
                base_dir.join(&pb)
            };
            if fs::symlink_metadata(&abs).is_ok() {
                saw_existing_on_disk = true;
            }
            let resolved = match canonical_or_missing(&abs) {
                Ok(r) => r,
                Err(_) => {
                    if engine::inside_dir(&abs, root) {
                        return (
                            Some(audit_state_denial_message(raw_path, root)),
                            saw_existing_on_disk,
                        );
                    }
                    continue;
                }
            };
            if !engine::inside_dir(&resolved, root) {
                continue;
            }
            let rel = strip_prefix_components_with_case(
                &resolved,
                &canon_root,
                cfg!(any(windows, target_os = "macos")),
            )
            .or_else(|| {
                strip_prefix_components_with_case(
                    &resolved,
                    &lex_root,
                    cfg!(any(windows, target_os = "macos")),
                )
            })
            .unwrap_or_else(|| relative_slash_string(&resolved, &canon_root));

            let lower = rel.to_ascii_lowercase();
            let comps = split_normalized_components_with_windows(&lower, cfg!(windows));
            let file_name = comps.last().copied().unwrap_or("");
            let is_audit_dir = comps
                .iter()
                .any(|c| matches!(*c, ".appsec-audit" | ".appsec-state" | "appsec-state"));
            let is_always_audit_file = matches!(
                file_name,
                "sessions.sqlite3"
                    | "sessions.sqlite3-wal"
                    | "sessions.sqlite3-shm"
                    | "dsse-ed25519.key.pem"
                    | "dsse-ed25519.pub.pem"
                    | "cockpit.pid"
            );
            let is_server_file_name = matches!(file_name, "server.json" | "server.log");
            let is_root_server_file = is_server_file_name && comps.len() <= 1;
            let check_root_server_file = if !is_cwd_base
                && is_root_server_file
                && let Some(cur) = cwd
            {
                let cur_canon =
                    canonical_or_missing(cur).unwrap_or_else(|_| normalize_lexical(cur));
                let cur_strictly_inside_root = engine::inside_dir(cur, root)
                    && cur_canon != canon_root
                    && normalize_lexical(cur) != lex_root;
                if cur_strictly_inside_root {
                    let abs_lex = normalize_lexical(&abs);
                    let lex_rel = strip_prefix_components_with_case(
                        &abs_lex,
                        &lex_root,
                        cfg!(any(windows, target_os = "macos")),
                    )
                    .unwrap_or_default();
                    // Allow `cd subdir && echo {} > server.json` when `subdir` is inside `root`,
                    // unless a symlink redirected a nested path to `<root>/server.json`.
                    !lex_rel.eq_ignore_ascii_case(&rel)
                } else {
                    true
                }
            } else {
                true
            };
            let is_scoped_server_file = is_server_file_name
                && (is_audit_dir || (is_root_server_file && check_root_server_file));
            if is_audit_dir || is_always_audit_file || is_scoped_server_file {
                return (
                    Some(audit_state_denial_message(raw_path, root)),
                    saw_existing_on_disk,
                );
            }
        }
    }
    (None, saw_existing_on_disk)
}

pub fn check_write_inside_repo_audit_state_with_cwd(
    raw_path: &str,
    roots: &[PathBuf],
    cwd: Option<&Path>,
) -> Option<String> {
    if has_nul_byte(raw_path) {
        return Some(format!(
            "Refusing path `{raw_path}` containing NUL byte in AppSec audit/state custody check."
        ));
    }
    let raw_trimmed = raw_path.trim();
    if raw_trimmed.is_empty() {
        return None;
    }
    let (reason, saw_existing) = check_write_audit_candidate(raw_path, raw_trimmed, roots, cwd);
    if reason.is_some() {
        return reason;
    }
    if !saw_existing {
        let stripped = raw_trimmed.trim_end_matches([')', '}']);
        if !stripped.is_empty() && stripped != raw_trimmed {
            return check_write_audit_candidate(raw_path, stripped, roots, cwd).0;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::TempDir;

    #[test]
    fn strip_file_uri_and_nul_byte_fail_closed() {
        assert_eq!(strip_file_uri("docs/plain.txt").as_ref(), "docs/plain.txt");
        assert_eq!(
            strip_file_uri("file:///C:/repo/.env").as_ref(),
            "C:/repo/.env"
        );
        assert_eq!(
            strip_file_uri("file://localhost/tmp/my%20repo/.env").as_ref(),
            "/tmp/my repo/.env"
        );
        assert_eq!(
            strip_file_uri("file://localhost%2Ftmp%2Frepo%2F.env").as_ref(),
            "/tmp/repo/.env"
        );
        assert_eq!(
            strip_file_uri("file:///repo/.env#frag").as_ref(),
            "/repo/.env"
        );
        assert_eq!(
            strip_file_uri("file:///repo/server.json?x=1#y").as_ref(),
            "/repo/server.json"
        );
        assert_eq!(
            strip_file_uri("file://localhost/C%3A/repo/.env?v=1").as_ref(),
            "C:/repo/.env"
        );

        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        let roots = vec![fs::canonicalize(&repo).unwrap()];

        for nul in [
            ".env\0.txt",
            "safe.txt\0",
            "file:///repo/.env%00.txt",
            "file:///repo/safe.txt?q=%00",
            ".appsec-audit\0/pwn",
            "server.json\0",
        ] {
            assert!(
                is_sensitive_secret_path(nul, true),
                "expected NUL fail-closed for `{nul}`"
            );
            assert!(
                is_sensitive_secret_path_with_cwd(nul, &roots, None, true),
                "expected NUL path fail-closed for `{nul}`"
            );
            assert!(
                is_sensitive_secret_dir_with_cwd(nul, &roots, None),
                "expected NUL dir fail-closed for `{nul}`"
            );
            assert!(
                is_sensitive_secret_glob_with_cwd(nul, &roots, None, true),
                "expected NUL glob fail-closed for `{nul}`"
            );
            assert!(
                check_write_inside_repo_audit_state_with_cwd(nul, &roots, None).is_some(),
                "expected NUL audit check fail-closed for `{nul}`"
            );
        }

        assert!(is_sensitive_secret_path("file:///repo/.env#1", true));
        assert!(is_sensitive_secret_path(
            "file://localhost%2Frepo%2F.env",
            true
        ));
        let repo_uri_prefix = {
            let s = roots[0].to_string_lossy().replace('\\', "/");
            if s.starts_with('/') {
                format!("file://{s}")
            } else {
                format!("file:///{s}")
            }
        };
        assert!(
            check_write_inside_repo_audit_state(
                &format!("{repo_uri_prefix}/server.json?x=1"),
                &roots
            )
            .is_some()
        );
        assert!(
            check_write_inside_repo_audit_state(
                &format!(
                    "file://localhost%2F{}/server.json#frag",
                    roots[0]
                        .to_string_lossy()
                        .replace('\\', "/")
                        .trim_start_matches('/')
                ),
                &roots
            )
            .is_some()
        );
    }

    #[test]
    fn expand_tilde_prevents_leading_slash_and_prefix_reset() {
        if let Some(home) = home_dir() {
            let home_str = home.to_string_lossy().into_owned();
            assert_eq!(expand_tilde("~"), home_str);
            assert_eq!(expand_tilde("~/"), home_str);
            assert_eq!(expand_tilde("~//"), home_str);
            assert_eq!(
                expand_tilde("~//docs/public-cert.pem"),
                home.join("docs/public-cert.pem").to_string_lossy()
            );
            assert_eq!(
                expand_tilde("~\\\\.aws/credentials"),
                home.join(".aws/credentials").to_string_lossy()
            );
            assert!(is_sensitive_secret_dir("~//.aws"));
            assert!(is_sensitive_secret_path("~//.aws/credentials", true));
        }
    }

    #[test]
    fn scan_key_or_cert_file_covers_boundaries_formats_and_oversized_files() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path();

        // Private key header straddling the 8192-byte chunk boundary.
        let straddle_pem = dir.join("public-straddle.pem");
        let mut f = fs::File::create(&straddle_pem).unwrap();
        f.write_all(&vec![b'A'; 8182]).unwrap();
        f.write_all(b"-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----\n")
            .unwrap();
        drop(f);
        assert_eq!(
            scan_key_or_cert_file(&straddle_pem),
            KeyFileScan::PrivateKey
        );
        assert!(is_sensitive_secret_path_with_roots(
            &straddle_pem.to_string_lossy(),
            &[],
            true
        ));

        // `.crt`, `.cer`, `.asc` public vs private (including PGP PRIVATE KEY BLOCK).
        let pub_crt = dir.join("ca.crt");
        fs::write(
            &pub_crt,
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        assert_eq!(scan_key_or_cert_file(&pub_crt), KeyFileScan::PublicCertOnly);
        assert!(!is_sensitive_secret_path_with_roots(
            &pub_crt.to_string_lossy(),
            &[],
            true
        ));

        let priv_cer = dir.join("device.cer");
        fs::write(
            &priv_cer,
            "-----BEGIN EC PRIVATE KEY-----\nSECRET\n-----END EC PRIVATE KEY-----\n",
        )
        .unwrap();
        assert_eq!(scan_key_or_cert_file(&priv_cer), KeyFileScan::PrivateKey);
        assert!(is_sensitive_secret_path_with_roots(
            &priv_cer.to_string_lossy(),
            &[],
            true
        ));

        let pgp_pub = dir.join("release.asc");
        fs::write(
            &pgp_pub,
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\nMIIB\n-----END PGP PUBLIC KEY BLOCK-----\n",
        )
        .unwrap();
        assert_eq!(scan_key_or_cert_file(&pgp_pub), KeyFileScan::PublicCertOnly);

        let pgp_priv = dir.join("signing.asc");
        fs::write(
            &pgp_priv,
            "-----BEGIN PGP PRIVATE KEY BLOCK-----\nSECRET\n-----END PGP PRIVATE KEY BLOCK-----\n",
        )
        .unwrap();
        assert_eq!(scan_key_or_cert_file(&pgp_priv), KeyFileScan::PrivateKey);
        assert_eq!(scan_key_or_cert_file_is_private(&pgp_priv), Some(true));

        // >2 MiB `.crt` / `public-*.pem` files fail closed.
        let huge_crt = dir.join("huge.crt");
        let f_crt = fs::File::create(&huge_crt).unwrap();
        f_crt.set_len(MAX_KEY_SCAN_BYTES + 1).unwrap();
        assert_eq!(
            scan_key_or_cert_file(&huge_crt),
            KeyFileScan::OversizedOrUnverified
        );
        assert!(is_sensitive_secret_path_with_roots(
            &huge_crt.to_string_lossy(),
            &[],
            true
        ));

        let huge_pub = dir.join("public-huge.pem");
        let f_pub = fs::File::create(&huge_pub).unwrap();
        f_pub.set_len(MAX_KEY_SCAN_BYTES + 1024).unwrap();
        assert!(is_sensitive_secret_path_with_roots(
            &huge_pub.to_string_lossy(),
            &[],
            true
        ));
    }

    #[test]
    fn multi_root_public_cert_only_does_not_bleed_across_candidates() {
        let tmp = TempDir::new().unwrap();
        let r0 = tmp.path().join("root0");
        let r1 = tmp.path().join("root1");
        fs::create_dir_all(&r0).unwrap();
        fs::create_dir_all(&r1).unwrap();

        fs::write(
            r0.join("server.pem"),
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        fs::write(
            r0.join("private-key.pem"),
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        // `r1/server.pem` and `r1/private-key.pem` do not exist yet.
        let roots = vec![
            fs::canonicalize(&r0).unwrap(),
            fs::canonicalize(&r1).unwrap(),
        ];

        assert!(!is_sensitive_secret_path_with_roots(
            "server.pem",
            &[roots[0].clone()],
            true
        ));
        assert!(is_sensitive_secret_path_with_roots(
            "server.pem",
            &roots,
            true
        ));
        assert!(is_sensitive_secret_path_with_roots(
            "private-key.pem",
            &[roots[0].clone()],
            true
        ));
        assert!(is_sensitive_secret_path_with_roots(
            "private-key.pem",
            &roots,
            true
        ));
    }

    #[test]
    fn decoy_cwd_still_evaluates_roots_across_all_helpers() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        let decoy = tmp.path().join("decoy");
        let fake_ssh = tmp.path().join("home/.ssh");
        fs::create_dir_all(repo.join("docs")).unwrap();
        fs::create_dir_all(repo.join("src/config")).unwrap();
        fs::create_dir_all(&decoy).unwrap();
        fs::create_dir_all(&fake_ssh).unwrap();
        fs::write(repo.join(".env"), "SECRET=1\n").unwrap();

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(repo.join(".env"), repo.join("docs/innocent.txt")).unwrap();
            std::os::unix::fs::symlink(&fake_ssh, repo.join("docs/keys")).unwrap();
        }

        let roots = vec![fs::canonicalize(&repo).unwrap()];
        let decoy_cwd = fs::canonicalize(&decoy).unwrap();

        #[cfg(unix)]
        {
            assert!(is_sensitive_secret_path_with_cwd(
                "docs/innocent.txt",
                &roots,
                Some(&decoy_cwd),
                true
            ));
            assert!(is_sensitive_secret_dir_with_cwd(
                "docs/keys",
                &roots,
                Some(&decoy_cwd)
            ));
        }
        assert!(is_sensitive_secret_glob_with_cwd(
            ".*",
            &roots,
            Some(&decoy_cwd),
            true
        ));
        assert!(
            check_write_inside_repo_audit_state_with_cwd(
                ".appsec-audit/pwn",
                &roots,
                Some(&decoy_cwd)
            )
            .is_some()
        );
        assert!(
            check_write_inside_repo_audit_state_with_cwd("server.json", &roots, Some(&decoy_cwd))
                .is_some()
        );

        // Legitimate `cd src/config && echo {} > server.json` remains allowed.
        let sub_cwd = fs::canonicalize(repo.join("src/config")).unwrap();
        assert!(
            check_write_inside_repo_audit_state_with_cwd("server.json", &roots, Some(&sub_cwd))
                .is_none()
        );
    }

    #[test]
    fn glob_extglob_braces_negation_caps_and_recursive_walk() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir_all(repo.join("sub/deep")).unwrap();
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::create_dir_all(repo.join("dist")).unwrap();
        fs::write(repo.join("sub/.env"), "SECRET=1\n").unwrap();
        fs::write(repo.join("src/app.rs"), "fn main() {}\n").unwrap();
        fs::write(repo.join("dist/.env"), "DIST=1\n").unwrap();
        let roots = vec![fs::canonicalize(&repo).unwrap()];

        // Panic guard on overlapping prefix + suffix.
        assert!(!match_extglob_basename(".!(x).env", ".env", 0));
        assert!(!match_extglob_basename("a!(x)a", "a", 0));
        assert!(!is_sensitive_secret_glob("**/.!(x).env", &roots, true));

        // Exact non-wildcard, brace globs, negated extglobs, repetition, truncation, and wildcard parents.
        for bad in [
            ".env",
            "id_rsa",
            ".ssh",
            ".{env,txt}",
            "**/.{env,example}",
            "**/{.env,foo}",
            "**/*.{key,rs}",
            "**/*.{env,json}",
            "!(node_modules)/.env",
            "!(dist)/.env*",
            "src/!(test)/*.key",
            "**/.!(x)*",
            "**/.e!(x)",
            "!(dist)/.*",
            "**/.e*",
            "*/.e*",
            "**/.*",
            "*/.*",
            "**/*.k?y",
            "**/*.ke[y]",
            "**/*private*.p?m",
            "**/*secret*.pe[m]",
            "**/*.p[1]2",
            "+(.e|nv)",
            "*(a)*(b)*(c)*(d)*(e)*(.env)",
            "@(a|b|@(c|d|@(e|f|@(g|h|@(i|j|@(k|l))))))",
            "@(.env|foo)",
            "?(.env|foo)",
            "*(x|.env)",
            "**/.en[!a]",
            "**/.en[^a]",
            ".env[",
            "~/.gnupg/*",
            "~/.azure/*",
            "~/.config/gcloud/*",
        ] {
            assert!(
                is_sensitive_secret_glob(bad, &roots, true),
                "expected sensitive glob match for `{bad}`"
            );
        }

        // >64 extglob variants and >64 brace variants fail closed.
        let alts_65 = (1..=65)
            .map(|n| format!("f{n}.txt"))
            .collect::<Vec<_>>()
            .join("|");
        assert!(is_sensitive_secret_glob(
            &format!("@({alts_65}|.env)"),
            &roots,
            true
        ));
        assert!(is_sensitive_secret_glob(
            &format!("@({alts_65})"),
            &roots,
            true
        ));
        assert!(is_sensitive_secret_glob(
            "*(a)*(b)*(c)*(d)*(e)*(f)*(g).txt",
            &roots,
            true
        ));
        let braces_65 = (1..=65)
            .map(|n| format!("f{n}"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(is_sensitive_secret_glob(
            &format!("{{{braces_65}}}.txt"),
            &roots,
            true
        ));

        // Unclosed `@(` and `[` do not panic; safe globs remain allowed.
        assert!(!is_sensitive_secret_glob("foo@(.rs", &roots, true));
        assert!(!is_sensitive_secret_glob("foo[.rs", &roots, true));
        for safe in [
            "*",
            "**",
            "*.*",
            "*.rs",
            "*.pem",
            "**/*.pem",
            "**/*.eslint*",
            "**/*valid_dsa*",
            ".env.example",
            "**/.env.example",
            "!(node_modules)/*.rs",
            "src/*.{rs,md}",
            "UserController",
        ] {
            assert!(
                !is_sensitive_secret_glob(safe, &roots, true),
                "unexpected sensitive glob match on `{safe}`"
            );
        }
    }

    #[test]
    fn secret_dirs_and_literal_symlinks_with_special_prefix_or_suffix() {
        for d in [
            ".gnupg",
            "~/.gnupg",
            "~/.gnupg/private-keys-v1.d",
            ".azure",
            "~/.azure/cliextensions",
            "~/.config/gcloud",
            "~/.config/gcloud/legacy_credentials",
            "~/.ssh/keys",
            "~/.aws/sso",
            "~/.docker/contexts",
            "~/.kube/cache",
        ] {
            assert!(is_sensitive_secret_dir(d), "expected secret dir `{d}`");
        }
        assert!(is_sensitive_secret_path("~/.gnupg/secring.gpg", true));
        assert!(is_sensitive_secret_path("~/.azure/accessTokens.json", true));
        assert!(is_sensitive_secret_path(
            "~/.config/gcloud/application_default_credentials.json",
            true
        ));
        assert!(!is_sensitive_secret_path("~/.ssh/id_ed25519.pub", true));
        assert!(!is_sensitive_secret_glob(
            "~/.ssh/id_ed25519.pub",
            &[],
            true
        ));

        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        let ssh_dir = tmp.path().join("home/.ssh");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(&ssh_dir).unwrap();
        fs::create_dir_all(repo.join(".appsec-audit")).unwrap();
        fs::write(repo.join(".env"), "SECRET=1\n").unwrap();
        fs::write(repo.join("readme.txt"), "ok\n").unwrap();
        fs::create_dir_all(repo.join("@scope/pkg/docs")).unwrap();
        fs::write(repo.join("@scope/pkg/docs/readme.txt"), "ok\n").unwrap();
        let roots = vec![fs::canonicalize(&repo).unwrap()];

        assert!(!is_sensitive_secret_path_with_roots(
            "@scope/pkg/docs/readme.txt",
            &roots,
            true
        ));
        assert!(is_sensitive_secret_path_with_roots("@.env", &roots, true));
        assert!(is_sensitive_secret_path_with_roots(".env)", &roots, true));
        assert!(check_write_inside_repo_audit_state(".appsec-audit/pwn}", &roots).is_some());

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(repo.join(".env"), repo.join("@env")).unwrap();
            std::os::unix::fs::symlink(repo.join(".env"), repo.join("-leak")).unwrap();
            std::os::unix::fs::symlink(repo.join(".env"), repo.join("foo)")).unwrap();
            std::os::unix::fs::symlink(&ssh_dir, repo.join("-keys")).unwrap();
            std::os::unix::fs::symlink(&ssh_dir, repo.join("@keys")).unwrap();
            std::os::unix::fs::symlink(repo.join(".appsec-audit"), repo.join("-audit")).unwrap();

            assert!(is_sensitive_secret_path_with_roots("@env", &roots, true));
            assert!(is_sensitive_secret_path_with_roots("-leak", &roots, true));
            assert!(is_sensitive_secret_path_with_roots("foo)", &roots, true));
            assert!(is_sensitive_secret_dir_with_roots("-keys", &roots));
            assert!(is_sensitive_secret_dir_with_roots("@keys", &roots));
            assert!(check_write_inside_repo_audit_state("-audit/pwn", &roots).is_some());

            // Symlink loop (>32 hops) must fail closed in path, dir, and repo audit checks.
            let loop_a = repo.join("loop_a");
            let loop_b = repo.join("loop_b");
            std::os::unix::fs::symlink(&loop_b, &loop_a).unwrap();
            std::os::unix::fs::symlink(&loop_a, &loop_b).unwrap();
            assert!(is_sensitive_secret_path_with_roots("loop_a", &roots, true));
            assert!(is_sensitive_secret_dir_with_roots("loop_a", &roots));
            assert!(check_write_inside_repo_audit_state("loop_a", &roots).is_some());
        }
    }

    #[test]
    fn audit_state_custody_components_nested_dirs_and_windows_trailing_dots() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir_all(repo.join("sub")).unwrap();
        let roots = vec![fs::canonicalize(&repo).unwrap()];

        for bad in [
            "sessions.sqlite3",
            "sessions.sqlite3-wal",
            "sessions.sqlite3-shm",
            "dsse-ed25519.key.pem",
            "dsse-ed25519.pub.pem",
            "cockpit.pid",
            "appsec-state/data.json",
            "sub/.appsec-audit",
            "sub/.appsec-state",
            "sub/appsec-state",
            "sub/.appsec-audit/findings.json",
            "server.json",
            "server.log",
        ] {
            assert!(
                check_write_inside_repo_audit_state(bad, &roots).is_some(),
                "expected audit denial for `{bad}`"
            );
        }
        assert!(check_write_inside_repo_audit_state("sub/server.json", &roots).is_none());

        // Case-insensitive component prefix stripping matches `inside_dir`.
        assert_eq!(
            strip_prefix_components_with_case(
                Path::new("/Repo/Server.json"),
                Path::new("/repo"),
                true
            ),
            Some("Server.json".to_string())
        );
        assert_eq!(
            strip_prefix_components_with_case(
                Path::new("/Repo/sub/.appsec-audit"),
                Path::new("/repo"),
                true
            ),
            Some("sub/.appsec-audit".to_string())
        );

        // Windows trailing dots/spaces normalization parity.
        assert!(is_sensitive_non_pem_path_with_windows(
            "credentials.json.",
            "credentials.json.",
            true
        ));
        assert!(is_sensitive_non_pem_path_with_windows(
            ".netrc ", ".netrc ", true
        ));
        assert!(is_sensitive_non_pem_path_with_windows(
            "secret.key.",
            "secret.key.",
            true
        ));
        assert!(is_secret_dir_path_normalized_with_windows(
            Path::new("/home/user/.ssh."),
            true
        ));
        assert!(is_sensitive_glob_pattern_static("*.key.", true, true));
    }
}
