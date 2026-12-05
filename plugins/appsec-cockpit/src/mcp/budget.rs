//! True-LRU session cache for UI pagination/lookup, payload filtering, and 768 KiB budget enforcement.

use serde_json::{Map, Value, json};
use std::{
    collections::HashMap,
    fs,
    path::Path,
    sync::{LazyLock, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

fn cache_path_key(path: &Path) -> String {
    fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .display()
        .to_string()
}

pub(super) const MAX_STRUCTURED_BYTES: usize = 768 * 1024;
pub(super) const MAX_CACHE_ENTRIES: usize = 16;
const MAX_CACHE_TOTAL_BYTES: usize = 64 * 1024 * 1024;
const MAX_CROSSWALKS_PER_ENTRY: usize = 8;

#[derive(Clone, Copy)]
pub(super) enum CacheKind<'a> {
    Scan,
    Sarif,
    Gate,
    Portfolio,
    Crosswalk(&'a str),
    DomainAudit,
    Redteam,
}

#[derive(Clone)]
pub(super) struct CachedCrosswalk {
    pub standard_version: String,
    pub payload: Value,
    pub cached_at: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CacheKey {
    state_dir: String,
    project: String,
    scope: String,
}

#[derive(Clone, Default)]
pub(super) struct CachedEntry {
    pub state_dir: String,
    pub project: Option<String>,
    pub scan_or_gate: Option<Value>,
    pub scan_source_tool: Option<String>,
    pub scan_cached_at: Option<String>,
    pub sarif: Option<Value>,
    pub sarif_cached_at: Option<String>,
    pub gate: Option<Value>,
    pub gate_cached_at: Option<String>,
    pub portfolio: Option<Value>,
    pub portfolio_cached_at: Option<String>,
    pub crosswalks: HashMap<String, CachedCrosswalk>,
    pub latest_crosswalk_version: Option<String>,
    pub domain_audit: Option<Value>,
    pub domain_audit_cached_at: Option<String>,
    pub redteam: Option<Value>,
    pub redteam_cached_at: Option<String>,
    crosswalk_order: Vec<String>,
    approx_bytes: usize,
}

impl CachedEntry {
    pub(super) fn available_crosswalk_versions(&self) -> Vec<String> {
        let mut versions: Vec<String> = self.crosswalks.keys().cloned().collect();
        versions.sort();
        versions
    }

    fn recompute_bytes(&mut self) -> usize {
        let mut total = 0usize;
        for slot in [
            &self.scan_or_gate,
            &self.sarif,
            &self.gate,
            &self.portfolio,
            &self.domain_audit,
            &self.redteam,
        ]
        .into_iter()
        .flatten()
        {
            total = total.saturating_add(json_byte_len(slot));
        }
        for cw in self.crosswalks.values() {
            total = total.saturating_add(json_byte_len(&cw.payload));
        }
        self.approx_bytes = total;
        total
    }
}

#[derive(Default)]
struct SessionCache {
    order: Vec<CacheKey>,
    entries: HashMap<CacheKey, CachedEntry>,
    total_bytes: usize,
    latest_scan_key: Option<CacheKey>,
    latest_portfolio_key: Option<CacheKey>,
    latest_crosswalk_key: Option<CacheKey>,
    latest_domain_audit_key: Option<CacheKey>,
    latest_redteam_key: Option<CacheKey>,
}

static SESSION_CACHE: LazyLock<Mutex<SessionCache>> =
    LazyLock::new(|| Mutex::new(SessionCache::default()));

pub(super) fn format_unix_secs_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    // Proleptic Gregorian civil date from Unix day count (Howard Hinnant algorithm).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

pub(super) fn current_utc_iso_timestamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    format_unix_secs_utc(secs)
}

fn sarif_level_to_severity(level: Option<&str>) -> &'static str {
    match level.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
        Some("error") => "high",
        Some("warning") => "medium",
        Some("note") => "low",
        Some("none") => "info",
        _ => "medium",
    }
}

/// Convert a SARIF 2.1.0 report into a lightweight scan summary payload for UI paging
/// when no richer JSON scan has been cached yet.
fn sarif_to_findings_summary(sarif: &Value, state_dir: &Path, project: Option<&Path>) -> Value {
    let mut findings = Vec::new();
    let mut global_idx = 0usize;
    if let Some(runs) = sarif.get("runs").and_then(Value::as_array) {
        for run in runs {
            let driver_name = run
                .pointer("/tool/driver/name")
                .and_then(Value::as_str)
                .unwrap_or("sarif");
            if let Some(results) = run.get("results").and_then(Value::as_array) {
                for res in results {
                    let rule_id = res
                        .get("ruleId")
                        .and_then(Value::as_str)
                        .unwrap_or("sarif.finding");
                    let sev = sarif_level_to_severity(res.get("level").and_then(Value::as_str));
                    let file = res
                        .pointer("/locations/0/physicalLocation/artifactLocation/uri")
                        .and_then(Value::as_str)
                        .unwrap_or("-");
                    let line = res
                        .pointer("/locations/0/physicalLocation/region/startLine")
                        .and_then(Value::as_u64);
                    let msg = res
                        .pointer("/message/text")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let finding_id = res
                        .pointer("/properties/finding_id")
                        .and_then(Value::as_str)
                        .or_else(|| {
                            res.pointer("/partialFingerprints/primaryLocationLineHash")
                                .and_then(Value::as_str)
                        })
                        .or_else(|| {
                            res.pointer("/fingerprints/matchBasedId/v1")
                                .and_then(Value::as_str)
                        })
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("sarif-{global_idx}"));
                    global_idx += 1;
                    let mut item = json!({
                        "id": finding_id,
                        "rule_id": rule_id,
                        "severity": sev,
                        "file": file,
                        "source_tool": driver_name,
                        "title": msg,
                    });
                    if let Some(l) = line
                        && let Some(m) = item.as_object_mut()
                    {
                        m.insert("line".to_string(), json!(l));
                    }
                    findings.push(item);
                }
            }
        }
    }
    let count = findings.len();
    let severity_counts = compute_severity_counts(&findings);
    json!({
        "ok": true,
        "format": "sarif",
        "state_dir": state_dir.display().to_string(),
        "project": project.map(|p| p.display().to_string()),
        "findings_count": count,
        "severity_counts": severity_counts,
        "findings": findings,
    })
}

impl SessionCache {
    fn touch(&mut self, key: &CacheKey) {
        if let Some(pos) = self.order.iter().position(|k| k == key) {
            self.order.remove(pos);
        }
        self.order.push(key.clone());
    }

    fn evict_key(&mut self, oldest: &CacheKey) {
        if let Some(removed) = self.entries.remove(oldest) {
            self.total_bytes = self.total_bytes.saturating_sub(removed.approx_bytes);
        }
        if self.latest_scan_key.as_ref() == Some(oldest) {
            self.latest_scan_key = None;
        }
        if self.latest_portfolio_key.as_ref() == Some(oldest) {
            self.latest_portfolio_key = None;
        }
        if self.latest_crosswalk_key.as_ref() == Some(oldest) {
            self.latest_crosswalk_key = None;
        }
        if self.latest_domain_audit_key.as_ref() == Some(oldest) {
            self.latest_domain_audit_key = None;
        }
        if self.latest_redteam_key.as_ref() == Some(oldest) {
            self.latest_redteam_key = None;
        }
    }

    fn evict_lru_if_full(&mut self) {
        while self.order.len() >= MAX_CACHE_ENTRIES {
            let oldest = self.order.remove(0);
            self.evict_key(&oldest);
        }
    }

    fn evict_to_byte_budget(&mut self) {
        while self.order.len() > 1 && self.total_bytes > MAX_CACHE_TOTAL_BYTES {
            let oldest = self.order.remove(0);
            self.evict_key(&oldest);
        }
    }

    #[cfg(test)]
    fn insert_payload(
        &mut self,
        state_dir: &Path,
        project: Option<&Path>,
        is_portfolio: bool,
        payload: &Value,
    ) {
        let kind = if is_portfolio {
            CacheKind::Portfolio
        } else if payload.get("blocked").is_some()
            || payload.get("gate_passed").is_some()
            || payload.get("decision").is_some()
        {
            CacheKind::Gate
        } else {
            CacheKind::Scan
        };
        self.insert_with_kind(state_dir, project, kind, payload);
    }

    #[cfg(test)]
    fn insert_with_kind(
        &mut self,
        state_dir: &Path,
        project: Option<&Path>,
        kind: CacheKind<'_>,
        payload: &Value,
    ) {
        self.insert_with_kind_scoped(state_dir, project, "", kind, payload);
    }

    fn insert_with_kind_scoped(
        &mut self,
        state_dir: &Path,
        project: Option<&Path>,
        scope: &str,
        kind: CacheKind<'_>,
        payload: &Value,
    ) {
        let sd_key = cache_path_key(state_dir);
        let proj_opt = project.map(cache_path_key).or_else(|| {
            payload
                .get("project")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| cache_path_key(Path::new(s)))
        });
        let key = CacheKey {
            state_dir: sd_key.clone(),
            project: proj_opt.clone().unwrap_or_default(),
            scope: scope.to_string(),
        };
        let now_iso = current_utc_iso_timestamp();
        if !self.entries.contains_key(&key) {
            self.evict_lru_if_full();
        }
        self.touch(&key);
        let old_bytes = self.entries.get(&key).map_or(0, |e| e.approx_bytes);
        let new_bytes = {
            let entry = self
                .entries
                .entry(key.clone())
                .or_insert_with(|| CachedEntry {
                    state_dir: sd_key,
                    project: proj_opt.clone(),
                    ..CachedEntry::default()
                });
            if proj_opt.is_some() {
                entry.project = proj_opt;
            }
            match kind {
                CacheKind::Scan => {
                    entry.scan_or_gate = Some(payload.clone());
                    entry.scan_source_tool = Some("appsec_scan".to_string());
                    entry.scan_cached_at = Some(now_iso);
                    self.latest_scan_key = Some(key);
                }
                CacheKind::Sarif => {
                    entry.sarif = Some(payload.clone());
                    entry.sarif_cached_at = Some(now_iso.clone());
                    if entry.scan_or_gate.is_none()
                        || entry.scan_source_tool.as_deref() == Some("appsec_scan_sarif")
                    {
                        entry.scan_or_gate =
                            Some(sarif_to_findings_summary(payload, state_dir, project));
                        entry.scan_source_tool = Some("appsec_scan_sarif".to_string());
                        entry.scan_cached_at = Some(now_iso);
                        self.latest_scan_key = Some(key);
                    }
                }
                CacheKind::Gate => {
                    entry.gate = Some(payload.clone());
                    entry.gate_cached_at = Some(now_iso.clone());
                    let has_findings = payload.get("findings").and_then(Value::as_array).is_some();
                    if entry.scan_or_gate.is_none() || has_findings {
                        entry.scan_or_gate = Some(payload.clone());
                        entry.scan_source_tool = Some("appsec_gate".to_string());
                        entry.scan_cached_at = Some(now_iso);
                    }
                    self.latest_scan_key = Some(key);
                }
                CacheKind::Portfolio => {
                    entry.portfolio = Some(payload.clone());
                    entry.portfolio_cached_at = Some(now_iso);
                    self.latest_portfolio_key = Some(key);
                }
                CacheKind::Crosswalk(std_ver) => {
                    let ver = std_ver.to_string();
                    if let Some(pos) = entry.crosswalk_order.iter().position(|v| v == &ver) {
                        entry.crosswalk_order.remove(pos);
                    }
                    while entry.crosswalk_order.len() >= MAX_CROSSWALKS_PER_ENTRY {
                        let evicted_ver = entry.crosswalk_order.remove(0);
                        entry.crosswalks.remove(&evicted_ver);
                    }
                    entry.crosswalk_order.push(ver.clone());
                    entry.crosswalks.insert(
                        ver.clone(),
                        CachedCrosswalk {
                            standard_version: ver.clone(),
                            payload: payload.clone(),
                            cached_at: now_iso,
                        },
                    );
                    entry.latest_crosswalk_version = Some(ver);
                    self.latest_crosswalk_key = Some(key);
                }
                CacheKind::DomainAudit => {
                    entry.domain_audit = Some(payload.clone());
                    entry.domain_audit_cached_at = Some(now_iso);
                    self.latest_domain_audit_key = Some(key);
                }
                CacheKind::Redteam => {
                    entry.redteam = Some(payload.clone());
                    entry.redteam_cached_at = Some(now_iso);
                    self.latest_redteam_key = Some(key);
                }
            }
            entry.recompute_bytes()
        };
        self.total_bytes = self
            .total_bytes
            .saturating_sub(old_bytes)
            .saturating_add(new_bytes);
        if self.total_bytes > MAX_CACHE_TOTAL_BYTES {
            self.evict_to_byte_budget();
        }
    }

    #[cfg(test)]
    fn lookup_rule_and_file(
        &mut self,
        state_dir: &Path,
        finding_id: &str,
    ) -> Option<(String, String)> {
        self.lookup_rule_and_file_for_project(state_dir, None, finding_id)
    }

    fn lookup_rule_and_file_for_project(
        &mut self,
        state_dir: &Path,
        project: Option<&Path>,
        finding_id: &str,
    ) -> Option<(String, String)> {
        let sd_key = cache_path_key(state_dir);
        let proj_key = project.map(cache_path_key);
        let extract = |entry: &CachedEntry| -> Option<(String, String)> {
            let scan_val = entry.scan_or_gate.as_ref().or(entry.gate.as_ref())?;
            let findings = scan_val.get("findings").and_then(Value::as_array)?;
            let f = findings.iter().find(|f| {
                f["id"].as_str() == Some(finding_id)
                    || f["digest"].as_str() == Some(finding_id)
                    || f["canonical_key"].as_str() == Some(finding_id)
            })?;
            let rule = f["rule_id"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())?;
            let file = f["file"]
                .as_str()
                .or_else(|| f["path"].as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())?;
            Some((rule.to_string(), file.to_string()))
        };

        let mut matched: Option<(CacheKey, (String, String))> = None;
        for prefer_unfiltered in [true, false] {
            for k in self.order.iter().rev() {
                if k.state_dir != sd_key {
                    continue;
                }
                if prefer_unfiltered && !k.scope.is_empty() {
                    continue;
                }
                if !prefer_unfiltered && k.scope.is_empty() {
                    continue;
                }
                let Some(entry) = self.entries.get(k) else {
                    continue;
                };
                if let Some(ref pk) = proj_key
                    && entry.project.as_deref() != Some(pk.as_str())
                {
                    continue;
                }
                if let Some(pair) = extract(entry) {
                    matched = Some((k.clone(), pair));
                    break;
                }
            }
            if matched.is_some() {
                break;
            }
        }
        if let Some((key, pair)) = matched {
            self.touch(&key);
            Some(pair)
        } else {
            None
        }
    }

    fn entry_has_kind(entry: &CachedEntry, kind: &str, crosswalk_std: Option<&str>) -> bool {
        match kind {
            "portfolio" => entry.portfolio.is_some(),
            "crosswalk" => match crosswalk_std {
                Some(std_ver) => entry.crosswalks.contains_key(std_ver),
                None => !entry.crosswalks.is_empty(),
            },
            "domain_audit" => entry.domain_audit.is_some(),
            "redteam" => entry.redteam.is_some(),
            _ => entry.scan_or_gate.is_some(),
        }
    }

    fn entry_matches_project(entry: &CachedEntry, proj_str: &str, kind: &str) -> bool {
        if entry.project.as_deref() == Some(proj_str) {
            return true;
        }
        if kind == "portfolio"
            && let Some(projects) = entry
                .portfolio
                .as_ref()
                .and_then(|p| p.get("projects"))
                .and_then(Value::as_array)
        {
            return projects.iter().any(|row| {
                row.get("path")
                    .or_else(|| row.get("project"))
                    .and_then(Value::as_str)
                    .map(|s| cache_path_key(Path::new(s)))
                    .as_deref()
                    == Some(proj_str)
            });
        }
        false
    }

    #[cfg(test)]
    fn resolve_for_ui(
        &mut self,
        resolved_state: Option<&Path>,
        project: Option<&Path>,
        kind: &str,
    ) -> Option<&CachedEntry> {
        self.resolve_for_ui_with_options(resolved_state, project, kind, None, project.is_none())
    }

    #[cfg(test)]
    fn resolve_for_ui_with_options(
        &mut self,
        resolved_state: Option<&Path>,
        project: Option<&Path>,
        kind: &str,
        crosswalk_std: Option<&str>,
        allow_latest_fallback: bool,
    ) -> Option<&CachedEntry> {
        let key = self.resolve_key_for_ui(
            resolved_state,
            project,
            kind,
            crosswalk_std,
            None,
            false,
            allow_latest_fallback,
        )?;
        self.touch(&key);
        self.entries.get(&key)
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_key_for_ui(
        &self,
        resolved_state: Option<&Path>,
        project: Option<&Path>,
        kind: &str,
        crosswalk_std: Option<&str>,
        requested_framework: Option<&str>,
        unfiltered_only: bool,
        allow_latest_fallback: bool,
    ) -> Option<CacheKey> {
        let sd_key = resolved_state.map(cache_path_key);
        let proj_str = project.map(cache_path_key);
        let fw_scope = requested_framework
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"))
            .map(|fw| format!("crosswalk:framework={}", fw.to_ascii_lowercase()));

        let matches_entry = |k: &CacheKey, e: &CachedEntry| -> bool {
            if !Self::entry_has_kind(e, kind, crosswalk_std) {
                return false;
            }
            if unfiltered_only && !k.scope.is_empty() {
                return false;
            }
            if kind == "crosswalk"
                && let Some(ref expected_fw_scope) = fw_scope
                && !k.scope.is_empty()
                && k.scope != *expected_fw_scope
            {
                return false;
            }
            match proj_str.as_deref() {
                Some(ps) => Self::entry_matches_project(e, ps, kind),
                None => true,
            }
        };

        if let Some(ref sd) = sd_key {
            let hit = self.order.iter().rev().find_map(|k| {
                if k.state_dir != *sd {
                    return None;
                }
                let e = self.entries.get(k)?;
                matches_entry(k, e).then(|| k.clone())
            });
            if hit.is_some() {
                return hit;
            }
            // Project-scoped queries and callers disabling fallback (`allow_latest_fallback == false`)
            // must never fall back across other `state_dir`s.
            if proj_str.is_some() || !allow_latest_fallback {
                return None;
            }
        } else if let Some(ref _ps) = proj_str {
            let hit = self.order.iter().rev().find_map(|k| {
                let e = self.entries.get(k)?;
                matches_entry(k, e).then(|| k.clone())
            });
            if hit.is_some() || !allow_latest_fallback {
                return hit;
            }
        }

        if !allow_latest_fallback {
            return None;
        }
        let primary = match kind {
            "portfolio" => self.latest_portfolio_key.clone(),
            "crosswalk" => self.latest_crosswalk_key.clone(),
            "domain_audit" => self.latest_domain_audit_key.clone(),
            "redteam" => self.latest_redteam_key.clone(),
            _ => self.latest_scan_key.clone(),
        };
        primary
            .filter(|k| {
                self.entries.get(k).is_some_and(|e| {
                    Self::entry_has_kind(e, kind, crosswalk_std)
                        && (!unfiltered_only || k.scope.is_empty())
                })
            })
            .or_else(|| {
                self.order.iter().rev().find_map(|k| {
                    let e = self.entries.get(k)?;
                    (Self::entry_has_kind(e, kind, crosswalk_std)
                        && (!unfiltered_only || k.scope.is_empty()))
                    .then(|| k.clone())
                })
            })
    }
}

pub(super) fn cache_tool_payload_scoped(
    state_dir: &Path,
    project: Option<&Path>,
    scope: &str,
    kind: CacheKind<'_>,
    payload: &Value,
) {
    let mut cache = SESSION_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    cache.insert_with_kind_scoped(state_dir, project, scope, kind, payload);
}

pub(super) fn cache_tool_payload(
    state_dir: &Path,
    project: Option<&Path>,
    kind: CacheKind<'_>,
    payload: &Value,
) {
    cache_tool_payload_scoped(state_dir, project, "", kind, payload);
}

#[cfg(test)]
pub(super) fn cache_payload(
    state_dir: &Path,
    project: Option<&Path>,
    is_portfolio: bool,
    payload: &Value,
) {
    let mut cache = SESSION_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    cache.insert_payload(state_dir, project, is_portfolio, payload);
}

pub(super) fn lookup_rule_and_file_from_cache(
    state_dir: &Path,
    project: Option<&Path>,
    finding_id: &str,
) -> Option<(String, String)> {
    let mut cache = SESSION_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    cache.lookup_rule_and_file_for_project(state_dir, project, finding_id)
}

/// Inspect and slice a cached UI entry strictly by reference under `SESSION_CACHE` lock
/// without cloning the `CachedEntry` or full payload arrays.
#[allow(clippy::too_many_arguments)]
pub(super) fn with_cached_entry_for_ui_scoped<R>(
    resolved_state: Option<&Path>,
    project: Option<&Path>,
    kind: &str,
    crosswalk_std: Option<&str>,
    requested_framework: Option<&str>,
    unfiltered_only: bool,
    allow_latest_fallback: bool,
    f: impl FnOnce(Option<&CachedEntry>, &[String]) -> R,
) -> R {
    let mut cache = SESSION_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let matched_key = cache.resolve_key_for_ui(
        resolved_state,
        project,
        kind,
        crosswalk_std,
        requested_framework,
        unfiltered_only,
        allow_latest_fallback,
    );
    if let Some(key) = matched_key {
        cache.touch(&key);
        let entry = cache.entries.get(&key);
        let avail = if kind == "crosswalk" {
            entry
                .map(CachedEntry::available_crosswalk_versions)
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        f(entry, &avail)
    } else {
        let avail = if kind == "crosswalk" && crosswalk_std.is_some() {
            cache
                .resolve_key_for_ui(
                    resolved_state,
                    project,
                    "crosswalk",
                    None,
                    requested_framework,
                    unfiltered_only,
                    allow_latest_fallback,
                )
                .and_then(|k| cache.entries.get(&k))
                .map(CachedEntry::available_crosswalk_versions)
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        f(None, &avail)
    }
}

#[cfg(test)]
pub(super) fn with_cached_entry_for_ui<R>(
    resolved_state: Option<&Path>,
    project: Option<&Path>,
    kind: &str,
    crosswalk_std: Option<&str>,
    allow_latest_fallback: bool,
    f: impl FnOnce(Option<&CachedEntry>, &[String]) -> R,
) -> R {
    with_cached_entry_for_ui_scoped(
        resolved_state,
        project,
        kind,
        crosswalk_std,
        None,
        false,
        allow_latest_fallback,
        f,
    )
}

pub(super) fn build_compact_gate_summary(gate: &Value, cached_at: Option<&str>) -> Value {
    let mut map = Map::new();
    for key in [
        "gate_passed",
        "blocked",
        "exit_code",
        "decision",
        "counts",
        "policy",
    ] {
        if let Some(v) = gate.get(key)
            && !v.is_null()
        {
            map.insert(key.to_string(), v.clone());
        }
    }
    let explicit_vc = gate
        .get("violations_count")
        .or_else(|| gate.get("total_violations"))
        .filter(|v| !v.is_null());
    if let Some(violations) = gate.get("violations").and_then(Value::as_array) {
        let count_val = explicit_vc
            .cloned()
            .unwrap_or_else(|| json!(violations.len()));
        map.insert("violations_count".to_string(), count_val);
        let preview: Vec<Value> = violations.iter().take(10).cloned().collect();
        map.insert("violations".to_string(), Value::Array(preview));
    } else if let Some(vc) = explicit_vc {
        map.insert("violations_count".to_string(), vc.clone());
    }
    if let Some(ts) = cached_at {
        map.insert("cached_at".to_string(), json!(ts));
    }
    Value::Object(map)
}

pub(super) fn severity_rank(sev: &str) -> u8 {
    match sev.trim().to_ascii_lowercase().as_str() {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        "info" => 1,
        _ => 0,
    }
}

pub(super) fn value_contains_icase(val: &Value, needle_lc: &str) -> bool {
    match val {
        Value::String(s) => s.to_ascii_lowercase().contains(needle_lc),
        Value::Number(n) => n.to_string().to_ascii_lowercase().contains(needle_lc),
        Value::Array(arr) => arr.iter().any(|item| value_contains_icase(item, needle_lc)),
        Value::Object(map) => map.values().any(|v| value_contains_icase(v, needle_lc)),
        _ => false,
    }
}

const LARGE_STR_FIELDS: &[&str] = &[
    "markdown",
    "markdown_report",
    "template",
    "raw_output",
    "diff",
    "patch",
    "patch_diff",
    "stdout",
    "stderr",
];

#[derive(Clone, Copy)]
struct FilterArgs {
    summary_only: bool,
    min_sev: Option<u8>,
    limit: Option<usize>,
    offset: usize,
}

impl FilterArgs {
    fn parse(args: &Value) -> Self {
        let summary_only = args.get("summary_only").and_then(Value::as_bool) == Some(true);
        let min_sev = args
            .get("min_severity")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(severity_rank);
        let limit = args
            .get("limit")
            .and_then(Value::as_u64)
            .map(|n| usize::try_from(n).unwrap_or(usize::MAX));
        let offset = args
            .get("offset")
            .and_then(Value::as_u64)
            .map_or(0, |n| usize::try_from(n).unwrap_or(usize::MAX));
        Self {
            summary_only,
            min_sev,
            limit,
            offset,
        }
    }

    fn has_controls(self) -> bool {
        self.summary_only || self.min_sev.is_some() || self.limit.is_some() || self.offset > 0
    }
}

pub(super) fn compute_severity_counts(items: &[Value]) -> Value {
    let mut critical = 0u64;
    let mut high = 0u64;
    let mut medium = 0u64;
    let mut low = 0u64;
    let mut info = 0u64;

    for item in items {
        if let Some(sev) = item.get("severity").and_then(Value::as_str) {
            match sev.trim().to_ascii_lowercase().as_str() {
                "critical" => critical += 1,
                "high" => high += 1,
                "medium" => medium += 1,
                "low" => low += 1,
                "info" => info += 1,
                _ => {}
            }
        }
    }

    json!({
        "critical": critical,
        "high": high,
        "medium": medium,
        "low": low,
        "info": info,
    })
}

fn item_matches_min_severity(item: &Value, min_rank: u8) -> bool {
    let sev = item
        .get("severity")
        .or_else(|| item.get("max_severity"))
        .or_else(|| item.get("risk_level"))
        .and_then(Value::as_str);
    sev.is_none_or(|s| severity_rank(s) >= min_rank)
}

fn compute_slice_window(
    total: usize,
    filtered_total: usize,
    opts: FilterArgs,
) -> (usize, usize, bool) {
    if opts.summary_only {
        (0, 0, total > 0)
    } else {
        let start = opts.offset.min(filtered_total);
        let end = match opts.limit {
            Some(lim) => start.saturating_add(lim).min(filtered_total),
            None => filtered_total,
        };
        let truncated = start > 0 || end < filtered_total || filtered_total < total;
        (start, end, truncated)
    }
}

pub(super) fn filter_findings_payload(mut val: Value, args: &Value) -> Value {
    let opts = FilterArgs::parse(args);
    let Some(orig_findings) = val.get("findings").and_then(Value::as_array).cloned() else {
        return enforce_payload_budget(val);
    };
    let total_findings = orig_findings.len();
    let severity_counts = compute_severity_counts(&orig_findings);
    if let Some(obj) = val.as_object_mut() {
        obj.insert("severity_counts".to_string(), severity_counts);
    }
    if !opts.has_controls() {
        return enforce_payload_budget(val);
    }

    let mut filtered: Vec<Value> = if let Some(min_rank) = opts.min_sev {
        orig_findings
            .into_iter()
            .filter(|f| {
                let s = f.get("severity").and_then(Value::as_str).unwrap_or("");
                severity_rank(s) >= min_rank
            })
            .collect()
    } else {
        orig_findings
    };
    let filtered_total = filtered.len();

    let (start, end, truncated) = compute_slice_window(total_findings, filtered_total, opts);
    let slice: Vec<Value> = if opts.summary_only {
        Vec::new()
    } else {
        filtered.drain(start..end).collect()
    };
    let returned = slice.len();

    if let Some(obj) = val.as_object_mut() {
        obj.insert("findings".to_string(), Value::Array(slice));
        obj.insert("total_findings".to_string(), json!(total_findings));
        obj.insert("filtered_findings".to_string(), json!(filtered_total));
        obj.insert("returned_findings".to_string(), json!(returned));
        if opts.offset > 0 {
            obj.insert("offset".to_string(), json!(opts.offset));
        }
        let mut receipts_stripped = false;
        let mut stripped_receipts_count = 0usize;
        if opts.summary_only {
            obj.insert("summary_only".to_string(), json!(true));
            if let Some(sa) = obj.get_mut("secret_audit").and_then(Value::as_object_mut)
                && let Some(receipts) = sa.get("receipts").and_then(Value::as_array)
            {
                let count = receipts.len();
                if count > 0 {
                    receipts_stripped = true;
                    stripped_receipts_count = count;
                }
                sa.entry("receipts_count").or_insert_with(|| json!(count));
                sa.entry("total_receipts").or_insert_with(|| json!(count));
                sa.insert("returned_receipts".to_string(), json!(0));
                sa.insert("receipts".to_string(), json!([]));
            }
        }
        if receipts_stripped {
            obj.entry("total_receipts")
                .or_insert_with(|| json!(stripped_receipts_count));
            obj.insert("returned_receipts".to_string(), json!(0));
        }
        let effective_truncated = truncated || receipts_stripped;
        obj.insert("truncated".to_string(), json!(effective_truncated));
        if effective_truncated {
            obj.insert("ui_page_available".to_string(), json!(true));
        }
    }

    enforce_payload_budget(val)
}

fn has_nested_framework_controls(val: &Value) -> bool {
    val.get("frameworks")
        .and_then(Value::as_array)
        .is_some_and(|fws| {
            fws.is_empty()
                || fws
                    .iter()
                    .any(|fw| fw.get("controls").and_then(Value::as_array).is_some())
        })
}

fn filter_nested_frameworks_controls(mut val: Value, opts: FilterArgs) -> Value {
    let Some(orig_fws) = val.get("frameworks").and_then(Value::as_array).cloned() else {
        return enforce_payload_budget(val);
    };
    let mut total = 0usize;
    let mut filtered_total = 0usize;
    let mut per_fw: Vec<Option<(usize, Vec<Value>)>> = Vec::with_capacity(orig_fws.len());

    for fw in &orig_fws {
        if let Some(orig_controls) = fw.get("controls").and_then(Value::as_array) {
            let orig_len = orig_controls.len();
            total += orig_len;
            let filtered_controls: Vec<Value> = if let Some(min_rank) = opts.min_sev {
                orig_controls
                    .iter()
                    .filter(|item| item_matches_min_severity(item, min_rank))
                    .cloned()
                    .collect()
            } else {
                orig_controls.clone()
            };
            filtered_total += filtered_controls.len();
            per_fw.push(Some((orig_len, filtered_controls)));
        } else {
            per_fw.push(None);
        }
    }

    let (start, end, truncated) = compute_slice_window(total, filtered_total, opts);
    let returned = if opts.summary_only {
        0
    } else {
        end.saturating_sub(start)
    };

    if let Some(fws_mut) = val.get_mut("frameworks").and_then(Value::as_array_mut) {
        let mut cursor = 0usize;
        for (fw_val, slot) in fws_mut.iter_mut().zip(per_fw) {
            let Some((orig_len, mut fw_filtered)) = slot else {
                continue;
            };
            let len = fw_filtered.len();
            let kept: Vec<Value> = if opts.summary_only {
                Vec::new()
            } else {
                let local_start = start.saturating_sub(cursor).min(len);
                let local_end = end.saturating_sub(cursor).min(len);
                if local_start < local_end {
                    fw_filtered.drain(local_start..local_end).collect()
                } else {
                    Vec::new()
                }
            };
            cursor += len;
            let kept_len = kept.len();
            if let Some(fw_obj) = fw_val.as_object_mut() {
                fw_obj
                    .entry("total_controls")
                    .or_insert_with(|| json!(orig_len));
                fw_obj.insert("returned_controls".to_string(), json!(kept_len));
                fw_obj.insert("controls".to_string(), Value::Array(kept));
            }
        }
    }

    if let Some(obj) = val.as_object_mut() {
        obj.insert("total_controls".to_string(), json!(total));
        if opts.min_sev.is_some() {
            obj.insert("filtered_controls".to_string(), json!(filtered_total));
        }
        obj.insert("returned_controls".to_string(), json!(returned));
        if opts.offset > 0 {
            obj.insert("offset".to_string(), json!(opts.offset));
        }
        if opts.summary_only {
            obj.insert("summary_only".to_string(), json!(true));
        }
        obj.insert("truncated".to_string(), json!(truncated));
        if truncated {
            obj.insert("ui_page_available".to_string(), json!(true));
        }
    }

    enforce_payload_budget(val)
}

pub(super) fn filter_named_array_payload(mut val: Value, key: &str, args: &Value) -> Value {
    let opts = FilterArgs::parse(args);
    let Some(orig) = val.get(key).and_then(Value::as_array).cloned() else {
        if key == "controls" && has_nested_framework_controls(&val) && opts.has_controls() {
            return filter_nested_frameworks_controls(val, opts);
        }
        return enforce_payload_budget(val);
    };
    let total = orig.len();
    if !opts.has_controls() {
        return enforce_payload_budget(val);
    }

    let mut filtered: Vec<Value> = if let Some(min_rank) = opts.min_sev {
        orig.into_iter()
            .filter(|item| item_matches_min_severity(item, min_rank))
            .collect()
    } else {
        orig
    };
    let filtered_total = filtered.len();
    let (start, end, truncated) = compute_slice_window(total, filtered_total, opts);
    let slice: Vec<Value> = if opts.summary_only {
        Vec::new()
    } else {
        filtered.drain(start..end).collect()
    };
    let returned = slice.len();
    if let Some(obj) = val.as_object_mut() {
        obj.insert(key.to_string(), Value::Array(slice));
        obj.insert(format!("total_{key}"), json!(total));
        if opts.min_sev.is_some() {
            obj.insert(format!("filtered_{key}"), json!(filtered_total));
        }
        obj.insert(format!("returned_{key}"), json!(returned));
        if opts.offset > 0 {
            obj.insert("offset".to_string(), json!(opts.offset));
        }
        if opts.summary_only {
            obj.insert("summary_only".to_string(), json!(true));
        }
        obj.insert("truncated".to_string(), json!(truncated));
        if truncated
            && matches!(
                key,
                "projects" | "controls" | "checks" | "probes" | "findings" | "results"
            )
        {
            obj.insert("ui_page_available".to_string(), json!(true));
        }
    }
    enforce_payload_budget(val)
}

struct ByteCounter(usize);

impl std::io::Write for ByteCounter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn json_byte_len(val: &Value) -> usize {
    let mut counter = ByteCounter(0);
    if serde_json::to_writer(&mut counter, val).is_ok() {
        counter.0
    } else {
        usize::MAX
    }
}

fn json_map_byte_len(map: &Map<String, Value>) -> usize {
    let mut counter = ByteCounter(0);
    if serde_json::to_writer(&mut counter, map).is_ok() {
        counter.0
    } else {
        usize::MAX
    }
}

fn json_str_len(s: &str) -> usize {
    let mut counter = ByteCounter(0);
    if serde_json::to_writer(&mut counter, s).is_ok() {
        counter.0
    } else {
        usize::MAX
    }
}

pub(super) fn shrink_array_to_budget(
    val: &mut Value,
    pointer: &str,
    max_bytes: usize,
) -> Option<(usize, usize)> {
    let orig = val.pointer(pointer).and_then(Value::as_array).cloned()?;
    let total = orig.len();
    if total == 0 {
        return None;
    }
    let mut lo = 0usize;
    let mut hi = total;
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        if let Some(arr) = val.pointer_mut(pointer).and_then(Value::as_array_mut) {
            *arr = orig[..mid].to_vec();
        }
        if json_byte_len(val) <= max_bytes {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    if let Some(arr) = val.pointer_mut(pointer).and_then(Value::as_array_mut) {
        *arr = orig[..lo].to_vec();
    }
    Some((total, lo))
}

fn set_frameworks_controls_cap(val: &mut Value, orig: &[Option<Vec<Value>>], cap: usize) {
    let Some(fws) = val.get_mut("frameworks").and_then(Value::as_array_mut) else {
        return;
    };
    for (fw_val, slot) in fws.iter_mut().zip(orig.iter()) {
        if let Some(orig_controls) = slot
            && let Some(arr) = fw_val.get_mut("controls").and_then(Value::as_array_mut)
        {
            let take = cap.min(orig_controls.len());
            *arr = orig_controls[..take].to_vec();
        }
    }
}

fn apply_frameworks_metadata(
    val: &mut Value,
    orig: &[Option<Vec<Value>>],
    cap: usize,
    orig_total: usize,
) -> usize {
    let mut kept_total = 0usize;
    if let Some(fws_mut) = val.get_mut("frameworks").and_then(Value::as_array_mut) {
        for (fw_val, slot) in fws_mut.iter_mut().zip(orig.iter()) {
            let Some(orig_controls) = slot else {
                continue;
            };
            let kept_len = cap.min(orig_controls.len());
            kept_total += kept_len;
            if kept_len < orig_controls.len()
                && let Some(fw_obj) = fw_val.as_object_mut()
            {
                fw_obj
                    .entry("total_controls")
                    .or_insert_with(|| json!(orig_controls.len()));
                fw_obj.insert("returned_controls".to_string(), json!(kept_len));
            }
        }
    }
    if kept_total < orig_total
        && let Some(obj) = val.as_object_mut()
    {
        obj.entry("total_controls")
            .or_insert_with(|| json!(orig_total));
        obj.insert("returned_controls".to_string(), json!(kept_total));
        obj.insert("truncated".to_string(), json!(true));
        obj.insert("ui_page_available".to_string(), json!(true));
    }
    kept_total
}

fn shrink_crosswalk_frameworks_to_budget(val: &mut Value, max_bytes: usize) {
    let Some(fws) = val.get("frameworks").and_then(Value::as_array) else {
        return;
    };
    let orig: Vec<Option<Vec<Value>>> = fws
        .iter()
        .map(|fw| fw.get("controls").and_then(Value::as_array).cloned())
        .collect();
    let orig_total: usize = orig.iter().flatten().map(Vec::len).sum();
    let max_len = orig.iter().flatten().map(Vec::len).max().unwrap_or(0);
    if max_len == 0 {
        return;
    }

    let mut lo = 0usize;
    let mut hi = max_len;
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        set_frameworks_controls_cap(val, &orig, mid);
        if json_byte_len(val) <= max_bytes {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    set_frameworks_controls_cap(val, &orig, lo);
    apply_frameworks_metadata(val, &orig, lo, orig_total);

    // Metadata fields inserted above can push a boundary-exact fit just over `max_bytes`.
    while lo > 0 && json_byte_len(val) > max_bytes {
        lo -= 1;
        set_frameworks_controls_cap(val, &orig, lo);
        apply_frameworks_metadata(val, &orig, lo, orig_total);
    }
}

fn truncate_string_to_budget(s: &str, max_json_bytes: usize) -> Option<String> {
    if json_str_len(s) <= max_json_bytes {
        return None;
    }
    const SUFFIX: &str = "\n... [truncated to fit 768 KiB MCP budget]";
    if max_json_bytes <= 2 {
        return Some(String::new());
    }
    if json_str_len(SUFFIX) > max_json_bytes {
        let mut lo = 0usize;
        let mut hi = s.len();
        while lo < hi {
            let mut mid = (lo + hi).div_ceil(2);
            while mid > lo && !s.is_char_boundary(mid) {
                mid -= 1;
            }
            if mid == lo {
                mid = lo + 1;
                while mid < hi && !s.is_char_boundary(mid) {
                    mid += 1;
                }
            }
            if json_str_len(&s[..mid]) <= max_json_bytes {
                lo = mid;
            } else {
                hi = mid - 1;
                while hi > lo && !s.is_char_boundary(hi) {
                    hi -= 1;
                }
            }
        }
        return Some(s[..lo].to_string());
    }
    let mut lo = 0usize;
    let mut hi = s.len();
    while lo < hi {
        let mut mid = (lo + hi).div_ceil(2);
        while mid > lo && !s.is_char_boundary(mid) {
            mid -= 1;
        }
        if mid == lo {
            mid = lo + 1;
            while mid < hi && !s.is_char_boundary(mid) {
                mid += 1;
            }
        }
        let candidate = format!("{}{SUFFIX}", &s[..mid]);
        if json_str_len(&candidate) <= max_json_bytes {
            lo = mid;
        } else {
            hi = mid - 1;
            while hi > lo && !s.is_char_boundary(hi) {
                hi -= 1;
            }
        }
    }
    Some(format!("{}{SUFFIX}", &s[..lo]))
}

fn truncate_str_field(obj: &mut Map<String, Value>, field: &str, max_json_bytes: usize) -> bool {
    if let Some(s) = obj.get(field).and_then(Value::as_str)
        && let Some(truncated) = truncate_string_to_budget(s, max_json_bytes)
    {
        obj.insert(field.to_string(), json!(truncated));
        obj.insert("truncated".to_string(), json!(true));
        return true;
    }
    false
}

fn truncate_oversized_strings_in_value(val: &mut Value, max_json_bytes: usize) -> bool {
    match val {
        Value::String(s) => {
            if let Some(truncated) = truncate_string_to_budget(s, max_json_bytes) {
                *s = truncated;
                true
            } else {
                false
            }
        }
        Value::Array(arr) => {
            let mut changed = false;
            for item in arr.iter_mut() {
                changed |= truncate_oversized_strings_in_value(item, max_json_bytes);
            }
            changed
        }
        Value::Object(map) => {
            let mut changed = false;
            for v in map.values_mut() {
                changed |= truncate_oversized_strings_in_value(v, max_json_bytes);
            }
            changed
        }
        _ => false,
    }
}

fn max_nested_array_len(val: &Value) -> usize {
    match val {
        Value::Array(arr) => arr
            .iter()
            .map(max_nested_array_len)
            .fold(arr.len(), usize::max),
        Value::Object(map) => map.values().map(max_nested_array_len).max().unwrap_or(0),
        _ => 0,
    }
}

fn cap_nested_arrays(val: &mut Value, cap: usize) {
    match val {
        Value::Array(arr) => {
            if arr.len() > cap {
                arr.truncate(cap);
            }
            for item in arr.iter_mut() {
                cap_nested_arrays(item, cap);
            }
        }
        Value::Object(map) => {
            for v in map.values_mut() {
                cap_nested_arrays(v, cap);
            }
        }
        _ => {}
    }
}

fn shrink_feeds_object_to_budget(val: &mut Value, max_bytes: usize, force: bool) {
    let Some(feeds_val) = val.get("feeds").filter(|v| v.is_object()) else {
        return;
    };
    let orig_total = feeds_val.as_object().map_or(0, Map::len);
    if orig_total == 0 {
        return;
    }
    let feeds_bytes = json_byte_len(feeds_val);
    if !force && feeds_bytes <= max_bytes / 4 {
        return;
    }

    let mut modified = false;
    if let Some(feeds_mut) = val.get_mut("feeds") {
        modified |= truncate_oversized_strings_in_value(feeds_mut, 4096);
    }

    if json_byte_len(val) > max_bytes {
        let max_arr = val.get("feeds").map_or(0, max_nested_array_len);
        if max_arr > 0 {
            let orig_feeds = val.get("feeds").cloned().expect("checked feeds object");
            let mut lo = 0usize;
            let mut hi = max_arr;
            while lo < hi {
                let mid = (lo + hi).div_ceil(2);
                if let Some(feeds_mut) = val.get_mut("feeds") {
                    *feeds_mut = orig_feeds.clone();
                    cap_nested_arrays(feeds_mut, mid);
                }
                if json_byte_len(val) <= max_bytes {
                    lo = mid;
                } else {
                    hi = mid - 1;
                }
            }
            if let Some(feeds_mut) = val.get_mut("feeds") {
                *feeds_mut = orig_feeds;
                cap_nested_arrays(feeds_mut, lo);
            }
            if lo < max_arr {
                modified = true;
            }
        }
    }

    if json_byte_len(val) > max_bytes {
        let orig_map = val
            .get("feeds")
            .and_then(Value::as_object)
            .cloned()
            .expect("checked feeds object");
        let entries: Vec<(String, Value)> = orig_map.into_iter().collect();
        let mut lo = 0usize;
        let mut hi = entries.len();
        while lo < hi {
            let mid = (lo + hi).div_ceil(2);
            if let Some(feeds_map) = val.get_mut("feeds").and_then(Value::as_object_mut) {
                *feeds_map = entries[..mid].iter().cloned().collect();
            }
            if json_byte_len(val) <= max_bytes {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        if let Some(feeds_map) = val.get_mut("feeds").and_then(Value::as_object_mut) {
            *feeds_map = entries.into_iter().take(lo).collect();
        }
    }

    let mut kept = val
        .get("feeds")
        .and_then(Value::as_object)
        .map_or(0, Map::len);
    if modified || kept < orig_total {
        if let Some(obj) = val.as_object_mut() {
            obj.entry("total_feeds")
                .or_insert_with(|| json!(orig_total));
            obj.insert("returned_feeds".to_string(), json!(kept));
            obj.insert("truncated".to_string(), json!(true));
        }
        while kept > 0 && json_byte_len(val) > max_bytes {
            let Some(feeds_map) = val.get_mut("feeds").and_then(Value::as_object_mut) else {
                break;
            };
            let Some(last_key) = feeds_map.keys().next_back().cloned() else {
                break;
            };
            feeds_map.remove(&last_key);
            kept = feeds_map.len();
            if let Some(obj) = val.as_object_mut() {
                obj.insert("returned_feeds".to_string(), json!(kept));
            }
        }
    }
}

fn trim_pointer_array_to_fit(val: &mut Value, pointer: &str, max_bytes: usize) -> usize {
    while json_byte_len(val) > max_bytes {
        let Some(arr) = val.pointer_mut(pointer).and_then(Value::as_array_mut) else {
            break;
        };
        if arr.pop().is_none() {
            break;
        }
    }
    val.pointer(pointer)
        .and_then(Value::as_array)
        .map_or(0, Vec::len)
}

fn shrink_pointer_array_with_meta(val: &mut Value, ptr: &str, ui_avail: bool, max_bytes: usize) {
    let Some((total, kept)) = shrink_array_to_budget(val, ptr, max_bytes) else {
        return;
    };
    if kept >= total {
        return;
    }
    let key_name = ptr.rsplit('/').next().unwrap_or("items");
    let parent_ptr = ptr
        .rsplit_once('/')
        .map(|(p, _)| p)
        .filter(|p| !p.is_empty());

    let apply_meta = |target: &mut Value, cur_kept: usize| {
        if let Some(parent) = parent_ptr
            && let Some(sub_obj) = target.pointer_mut(parent).and_then(Value::as_object_mut)
        {
            if ptr == "/secret_audit/receipts" {
                sub_obj
                    .entry("receipts_count")
                    .or_insert_with(|| json!(total));
            }
            sub_obj
                .entry(format!("total_{key_name}"))
                .or_insert_with(|| json!(total));
            sub_obj.insert(format!("returned_{key_name}"), json!(cur_kept));
            sub_obj.insert("truncated".to_string(), json!(true));
        }
        if let Some(root_obj) = target.as_object_mut() {
            // UI page responses already carry `total`/`filtered_total`/`returned`; do not inject slice-length `total_items`.
            let is_ui_page_items = ptr == "/items" && root_obj.contains_key("filtered_total");
            if !is_ui_page_items {
                root_obj
                    .entry(format!("total_{key_name}"))
                    .or_insert_with(|| json!(total));
                root_obj.insert(format!("returned_{key_name}"), json!(cur_kept));
            }
            root_obj.insert("truncated".to_string(), json!(true));
            if ui_avail {
                root_obj.insert("ui_page_available".to_string(), json!(true));
            }
        }
    };

    apply_meta(val, kept);
    let final_kept = trim_pointer_array_to_fit(val, ptr, max_bytes);
    if final_kept != kept {
        apply_meta(val, final_kept);
    }
}

fn is_primary_or_policy_array_key(key: &str) -> bool {
    matches!(
        key,
        "findings"
            | "projects"
            | "checks"
            | "probes"
            | "results"
            | "controls"
            | "items"
            | "frameworks"
            | "feeds"
            | "violations"
    )
}

fn clear_root_arrays_matching(
    obj: &mut Map<String, Value>,
    max_bytes: usize,
    include_primary: bool,
    min_bytes: usize,
) {
    let mut oversized_entries: Vec<(String, usize)> = obj
        .iter()
        .filter_map(|(k, v)| match v {
            Value::Array(arr) if !arr.is_empty() => {
                if !include_primary && is_primary_or_policy_array_key(k) {
                    return None;
                }
                let bytes = json_byte_len(v);
                (bytes >= min_bytes).then(|| (k.clone(), bytes))
            }
            _ => None,
        })
        .collect();
    oversized_entries.sort_by_key(|a| std::cmp::Reverse(a.1));

    let mut dropped_arrays = match obj.get("dropped_arrays").and_then(Value::as_object) {
        Some(existing) => existing.clone(),
        None => Map::new(),
    };
    let mut total_dropped = obj
        .get("dropped_items")
        .and_then(Value::as_u64)
        .unwrap_or(0);

    let mut cur_bytes = json_map_byte_len(obj);
    for (key, entry_bytes) in &oversized_entries {
        if cur_bytes <= max_bytes {
            cur_bytes = json_map_byte_len(obj);
            if cur_bytes <= max_bytes {
                break;
            }
        }
        if let Some(len) = obj.get(key).and_then(Value::as_array).map(Vec::len)
            && len > 0
        {
            if key == "violations" {
                obj.entry("violations_count").or_insert_with(|| json!(len));
            }
            obj.entry(format!("total_{key}"))
                .or_insert_with(|| json!(len));
            obj.insert(format!("returned_{key}"), json!(0));
            obj.insert(key.clone(), json!([]));
            obj.insert("truncated".to_string(), json!(true));
            total_dropped = total_dropped.saturating_add(len as u64);
            obj.insert("dropped_items".to_string(), json!(total_dropped));
            dropped_arrays.insert(key.clone(), json!(len));
            cur_bytes = cur_bytes.saturating_sub(entry_bytes.saturating_sub(96));
        }
    }
    if !dropped_arrays.is_empty() {
        obj.insert("dropped_arrays".to_string(), Value::Object(dropped_arrays));
    }
}

fn shrink_nested_arrays_recursive(val: &mut Value) -> bool {
    let mut changed = false;
    match val {
        Value::Array(arr) => {
            if !arr.is_empty() {
                let next_len = (arr.len() / 2).min(arr.len() - 1);
                arr.truncate(next_len);
                changed = true;
            }
            for item in arr.iter_mut() {
                changed |= shrink_nested_arrays_recursive(item);
            }
        }
        Value::Object(map) => {
            for v in map.values_mut() {
                changed |= shrink_nested_arrays_recursive(v);
            }
        }
        _ => {}
    }
    changed
}

fn prune_oversized_nested_fields(val: &mut Value, max_bytes: usize) {
    let mut cur_bytes = json_byte_len(val);
    if cur_bytes <= max_bytes {
        return;
    }
    let Some(root) = val.as_object_mut() else {
        return;
    };

    // 1. Remove largest non-essential sub-keys from nested objects in batches proportional to excess bytes.
    let mut sub_objs: Vec<(String, usize)> = root
        .iter()
        .filter_map(|(k, v)| {
            v.as_object()
                .filter(|m| k != "severity_counts" && !m.is_empty())
                .map(|m| (k.clone(), json_map_byte_len(m)))
        })
        .collect();
    sub_objs.sort_by_key(|a| std::cmp::Reverse(a.1));

    for (sub_key, _) in sub_objs {
        if cur_bytes <= max_bytes {
            return;
        }
        while cur_bytes > max_bytes {
            let excess = cur_bytes - max_bytes;
            let Some(sub_obj) = root.get_mut(&sub_key).and_then(Value::as_object_mut) else {
                break;
            };
            if sub_obj.is_empty() {
                break;
            }
            let mut children: Vec<(String, usize)> = sub_obj
                .iter()
                .map(|(ck, cv)| {
                    let est = json_str_len(ck)
                        .saturating_add(2)
                        .saturating_add(json_byte_len(cv));
                    (ck.clone(), est)
                })
                .collect();
            children.sort_by_key(|a| std::cmp::Reverse(a.1));
            let mut dropped_est = 0usize;
            let mut dropped_any = false;
            for (ck, cbytes) in children {
                if dropped_est >= excess {
                    break;
                }
                if sub_obj.remove(&ck).is_some() {
                    dropped_est = dropped_est.saturating_add(cbytes);
                    dropped_any = true;
                }
            }
            if !dropped_any {
                break;
            }
            root.insert("truncated".to_string(), json!(true));
            cur_bytes = json_map_byte_len(root);
        }
    }

    if cur_bytes <= max_bytes {
        return;
    }

    // 2. Batch-prune non-preserved root keys, then preserved keys (except `truncated` / `payload_trimmed`).
    let is_preserved = |k: &str| {
        matches!(
            k,
            "ok" | "blocked"
                | "gate_passed"
                | "exit_code"
                | "project"
                | "state_dir"
                | "version"
                | "sarif_results_truncated"
                | "truncated"
                | "payload_trimmed"
                | "findings_count"
                | "total_findings"
                | "returned_findings"
                | "violations_count"
                | "projects_total"
                | "severity_counts"
        )
    };

    for allow_preserved in [false, true] {
        while cur_bytes > max_bytes {
            let excess = cur_bytes - max_bytes;
            let mut candidates: Vec<(String, usize)> = root
                .iter()
                .filter(|(k, _)| {
                    if allow_preserved {
                        !matches!(k.as_str(), "truncated" | "payload_trimmed")
                    } else {
                        !is_preserved(k)
                    }
                })
                .map(|(k, v)| {
                    let est = json_str_len(k)
                        .saturating_add(2)
                        .saturating_add(json_byte_len(v));
                    (k.clone(), est)
                })
                .collect();
            if candidates.is_empty() {
                break;
            }
            candidates.sort_by_key(|a| std::cmp::Reverse(a.1));
            let mut dropped_est = 0usize;
            let mut dropped_any = false;
            for (k, bytes) in candidates {
                if dropped_est >= excess {
                    break;
                }
                if root.remove(&k).is_some() {
                    dropped_est = dropped_est.saturating_add(bytes);
                    dropped_any = true;
                }
            }
            if !dropped_any {
                break;
            }
            root.insert("truncated".to_string(), json!(true));
            root.insert("payload_trimmed".to_string(), json!(true));
            cur_bytes = json_map_byte_len(root);
        }
    }
}

pub(super) fn enforce_payload_budget(mut val: Value) -> Value {
    if json_byte_len(&val) <= MAX_STRUCTURED_BYTES {
        return val;
    }

    if !val.is_object() {
        if let Value::Array(arr) = val {
            let orig = arr;
            let mut lo = 0usize;
            let mut hi = orig.len();
            while lo < hi {
                let mid = (lo + hi).div_ceil(2);
                let cand = Value::Array(orig[..mid].to_vec());
                if json_byte_len(&cand) <= MAX_STRUCTURED_BYTES {
                    lo = mid;
                } else {
                    hi = mid - 1;
                }
            }
            let mut trimmed = Value::Array(orig[..lo].to_vec());
            if json_byte_len(&trimmed) > MAX_STRUCTURED_BYTES {
                trimmed = json!({
                    "ok": true,
                    "truncated": true,
                    "payload_trimmed": true,
                });
            }
            return trimmed;
        }
        let mut wrapped = json!({
            "ok": true,
            "truncated": true,
            "payload_trimmed": true,
            "data": val,
        });
        truncate_oversized_strings_in_value(&mut wrapped, MAX_STRUCTURED_BYTES / 2);
        if json_byte_len(&wrapped) > MAX_STRUCTURED_BYTES {
            wrapped = json!({
                "ok": true,
                "truncated": true,
                "payload_trimmed": true,
            });
        }
        return wrapped;
    }

    // 1. Truncate large text/diff blobs BEFORE shrinking actionable findings or receipts.
    for field in LARGE_STR_FIELDS {
        if let Some(obj) = val.as_object_mut() {
            truncate_str_field(obj, field, MAX_STRUCTURED_BYTES / 2);
        }
        if json_byte_len(&val) <= MAX_STRUCTURED_BYTES {
            return val;
        }
    }

    for (ptr, cap) in [
        ("/result", MAX_STRUCTURED_BYTES / 2),
        ("/patch", MAX_STRUCTURED_BYTES / 4),
        ("/result/patch", MAX_STRUCTURED_BYTES / 4),
    ] {
        if let Some(nested_obj) = val.pointer_mut(ptr).and_then(Value::as_object_mut) {
            let mut changed = false;
            for field in LARGE_STR_FIELDS {
                changed |= truncate_str_field(nested_obj, field, cap);
            }
            if changed && let Some(root_obj) = val.as_object_mut() {
                root_obj.insert("truncated".to_string(), json!(true));
            }
        }
        if json_byte_len(&val) <= MAX_STRUCTURED_BYTES {
            return val;
        }
    }

    if let Some(obj) = val.as_object_mut() {
        let mut oversized_strs: Vec<(String, usize)> = obj
            .iter()
            .filter_map(|(k, v)| match v {
                Value::String(s) if !LARGE_STR_FIELDS.contains(&k.as_str()) => {
                    let slen = json_str_len(s);
                    (slen > 4096).then(|| (k.clone(), slen))
                }
                _ => None,
            })
            .collect();
        oversized_strs.sort_by_key(|a| std::cmp::Reverse(a.1));
        let mut cur_bytes = json_map_byte_len(obj);
        for (key, orig_len) in oversized_strs {
            if cur_bytes <= MAX_STRUCTURED_BYTES {
                cur_bytes = json_map_byte_len(obj);
                if cur_bytes <= MAX_STRUCTURED_BYTES {
                    break;
                }
            }
            if truncate_str_field(obj, &key, 4096) {
                cur_bytes = cur_bytes.saturating_sub(orig_len.saturating_sub(4128));
            }
        }
        // Clear oversized non-primary arrays before touching `/findings`.
        clear_root_arrays_matching(obj, MAX_STRUCTURED_BYTES, false, 32 * 1024);
    }
    if json_byte_len(&val) <= MAX_STRUCTURED_BYTES {
        return val;
    }

    // 2. Shrink `/findings` while preserving full pre-truncation `severity_counts`.
    let pre_findings_counts = val
        .get("findings")
        .and_then(Value::as_array)
        .map(|arr| compute_severity_counts(arr));
    if let Some((total, kept)) = shrink_array_to_budget(&mut val, "/findings", MAX_STRUCTURED_BYTES)
        && kept < total
    {
        if let Some(obj) = val.as_object_mut() {
            obj.entry("total_findings").or_insert_with(|| json!(total));
            obj.insert("returned_findings".to_string(), json!(kept));
            if let Some(counts) = pre_findings_counts {
                obj.entry("severity_counts").or_insert(counts);
            }
            obj.insert("truncated".to_string(), json!(true));
            obj.insert("ui_page_available".to_string(), json!(true));
        }
        let final_kept = trim_pointer_array_to_fit(&mut val, "/findings", MAX_STRUCTURED_BYTES);
        if final_kept != kept
            && let Some(obj) = val.as_object_mut()
        {
            obj.insert("returned_findings".to_string(), json!(final_kept));
        }
    }
    if json_byte_len(&val) <= MAX_STRUCTURED_BYTES {
        return val;
    }

    for (ptr, ui_avail) in [
        ("/secret_audit/receipts", true),
        ("/projects", true),
        ("/portfolio/projects", false),
        ("/checks", true),
        ("/probes", true),
        ("/results", true),
        ("/controls", true),
        ("/items", false),
        ("/feeds", false),
    ] {
        shrink_pointer_array_with_meta(&mut val, ptr, ui_avail, MAX_STRUCTURED_BYTES);
        if json_byte_len(&val) <= MAX_STRUCTURED_BYTES {
            return val;
        }
    }

    shrink_feeds_object_to_budget(&mut val, MAX_STRUCTURED_BYTES, false);
    if json_byte_len(&val) <= MAX_STRUCTURED_BYTES {
        return val;
    }

    shrink_crosswalk_frameworks_to_budget(&mut val, MAX_STRUCTURED_BYTES);
    if json_byte_len(&val) <= MAX_STRUCTURED_BYTES {
        return val;
    }

    shrink_pointer_array_with_meta(&mut val, "/gap_summary/gaps", false, MAX_STRUCTURED_BYTES);
    if json_byte_len(&val) <= MAX_STRUCTURED_BYTES {
        return val;
    }

    if let Some(obj) = val.as_object_mut() {
        clear_root_arrays_matching(obj, MAX_STRUCTURED_BYTES, true, 0);
        let mut str_keys: Vec<(String, usize)> = obj
            .iter()
            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), json_str_len(s))))
            .filter(|(_, slen)| *slen > 4096)
            .collect();
        str_keys.sort_by_key(|a| std::cmp::Reverse(a.1));
        let mut cur_bytes = json_map_byte_len(obj);
        for (key, orig_len) in &str_keys {
            if cur_bytes <= MAX_STRUCTURED_BYTES {
                cur_bytes = json_map_byte_len(obj);
                if cur_bytes <= MAX_STRUCTURED_BYTES {
                    break;
                }
            }
            if truncate_str_field(obj, key, 4096) {
                cur_bytes = cur_bytes.saturating_sub(orig_len.saturating_sub(4128));
            }
        }
        if json_map_byte_len(obj) > MAX_STRUCTURED_BYTES {
            obj.remove("dropped_arrays");
        }
    }
    if json_byte_len(&val) <= MAX_STRUCTURED_BYTES {
        return val;
    }

    shrink_feeds_object_to_budget(&mut val, MAX_STRUCTURED_BYTES, true);
    if json_byte_len(&val) <= MAX_STRUCTURED_BYTES {
        return val;
    }

    // 3. Recursive fallback for oversized nested objects (e.g., `summary`, `result`, `gate_summary`) and JSON-escaping inflation.
    if let Some(obj) = val.as_object_mut() {
        obj.insert("truncated".to_string(), json!(true));
    }
    for cap in [4096, 1024, 256, 64] {
        if json_byte_len(&val) <= MAX_STRUCTURED_BYTES {
            return val;
        }
        truncate_oversized_strings_in_value(&mut val, cap);
    }
    for _ in 0..24 {
        if json_byte_len(&val) <= MAX_STRUCTURED_BYTES || !shrink_nested_arrays_recursive(&mut val)
        {
            break;
        }
    }
    prune_oversized_nested_fields(&mut val, MAX_STRUCTURED_BYTES);
    val
}

fn set_sarif_runs_results_cap(val: &mut Value, orig: &[Option<Vec<Value>>], cap: usize) {
    let Some(runs) = val.get_mut("runs").and_then(Value::as_array_mut) else {
        return;
    };
    for (run, slot) in runs.iter_mut().zip(orig.iter()) {
        if let Some(orig_results) = slot
            && let Some(arr) = run.get_mut("results").and_then(Value::as_array_mut)
        {
            let take = cap.min(orig_results.len());
            *arr = orig_results[..take].to_vec();
        }
    }
}

pub(super) fn cap_sarif_budget(mut val: Value) -> (Value, bool) {
    if json_byte_len(&val) <= MAX_STRUCTURED_BYTES {
        return (val, false);
    }
    let mut trimmed = false;
    let orig: Vec<Option<Vec<Value>>> = val
        .get("runs")
        .and_then(Value::as_array)
        .map(|runs| {
            runs.iter()
                .map(|r| r.get("results").and_then(Value::as_array).cloned())
                .collect()
        })
        .unwrap_or_default();
    let max_len = orig.iter().flatten().map(Vec::len).max().unwrap_or(0);
    if max_len > 0 {
        let mut lo = 0usize;
        let mut hi = max_len;
        while lo < hi {
            let mid = (lo + hi).div_ceil(2);
            set_sarif_runs_results_cap(&mut val, &orig, mid);
            if json_byte_len(&val) <= MAX_STRUCTURED_BYTES {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        set_sarif_runs_results_cap(&mut val, &orig, lo);
        if lo < max_len {
            trimmed = true;
        }
        while lo > 0 && json_byte_len(&val) > MAX_STRUCTURED_BYTES {
            lo -= 1;
            set_sarif_runs_results_cap(&mut val, &orig, lo);
            trimmed = true;
        }
    }

    // If non-result SARIF fields (e.g. `tool.driver.rules`, `tool.extensions`, `artifacts`, `invocations`, or multi-run bloat) still exceed budget:
    let mut approx_total = json_byte_len(&val);
    if approx_total > MAX_STRUCTURED_BYTES
        && let Some(runs) = val.get_mut("runs").and_then(Value::as_array_mut)
    {
        for heavy_key in [
            "artifacts",
            "invocations",
            "taxonomies",
            "webRequests",
            "webResponses",
            "threadFlowLocations",
            "graphs",
            "logicalLocations",
            "properties",
        ] {
            for run in runs.iter_mut() {
                if approx_total <= MAX_STRUCTURED_BYTES {
                    break;
                }
                if let Some(run_obj) = run.as_object_mut()
                    && let Some(removed) = run_obj.remove(heavy_key)
                {
                    trimmed = true;
                    approx_total = approx_total.saturating_sub(json_byte_len(&removed));
                }
            }
            if approx_total <= MAX_STRUCTURED_BYTES {
                break;
            }
        }
        if approx_total > MAX_STRUCTURED_BYTES {
            for run in runs.iter_mut() {
                if approx_total <= MAX_STRUCTURED_BYTES {
                    break;
                }
                if let Some(tool_obj) = run
                    .as_object_mut()
                    .and_then(|r| r.get_mut("tool"))
                    .and_then(Value::as_object_mut)
                {
                    if let Some(removed) = tool_obj.remove("extensions") {
                        trimmed = true;
                        approx_total = approx_total.saturating_sub(json_byte_len(&removed));
                    }
                    if approx_total > MAX_STRUCTURED_BYTES
                        && let Some(driver) =
                            tool_obj.get_mut("driver").and_then(Value::as_object_mut)
                    {
                        for driver_key in ["notifications", "rules"] {
                            if approx_total <= MAX_STRUCTURED_BYTES {
                                break;
                            }
                            if let Some(removed) = driver.remove(driver_key) {
                                trimmed = true;
                                approx_total = approx_total.saturating_sub(json_byte_len(&removed));
                            }
                        }
                    }
                }
            }
        }
    }
    if json_byte_len(&val) > MAX_STRUCTURED_BYTES {
        for cap in [4096, 1024, 256] {
            if json_byte_len(&val) <= MAX_STRUCTURED_BYTES {
                break;
            }
            trimmed |= truncate_oversized_strings_in_value(&mut val, cap);
        }
    }
    if json_byte_len(&val) > MAX_STRUCTURED_BYTES
        && let Some((total, kept)) = shrink_array_to_budget(&mut val, "/runs", MAX_STRUCTURED_BYTES)
        && kept < total
    {
        trimmed = true;
    }

    if trimmed {
        if let Some(obj) = val.as_object_mut() {
            obj.insert("sarif_results_truncated".to_string(), json!(true));
        }
        // Metadata insertion could cross `MAX_STRUCTURED_BYTES` by ~32 bytes.
        let runs_len = val
            .get("runs")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        for idx in (0..runs_len).rev() {
            if json_byte_len(&val) <= MAX_STRUCTURED_BYTES {
                break;
            }
            let ptr = format!("/runs/{idx}/results");
            trim_pointer_array_to_fit(&mut val, &ptr, MAX_STRUCTURED_BYTES);
        }
        if json_byte_len(&val) > MAX_STRUCTURED_BYTES {
            trim_pointer_array_to_fit(&mut val, "/runs", MAX_STRUCTURED_BYTES);
        }
    }
    if json_byte_len(&val) > MAX_STRUCTURED_BYTES {
        if let Some(obj) = val.as_object_mut() {
            obj.insert("sarif_results_truncated".to_string(), json!(true));
        }
        val = enforce_payload_budget(val);
        if let Some(obj) = val.as_object_mut()
            && !obj.contains_key("sarif_results_truncated")
        {
            obj.insert("sarif_results_truncated".to_string(), json!(true));
            if json_byte_len(&val) > MAX_STRUCTURED_BYTES {
                val = enforce_payload_budget(val);
            }
        }
        trimmed = true;
    }
    (val, trimmed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn session_cache_uses_true_lru_on_insert_lookup_and_ui_resolve() {
        let mut cache = SessionCache::default();
        let mk_paths = |i: usize| {
            (
                PathBuf::from(format!("/tmp/lru-state-{i:02}")),
                PathBuf::from(format!("/tmp/lru-repo-{i:02}")),
            )
        };

        for i in 0..MAX_CACHE_ENTRIES {
            let (sd, proj) = mk_paths(i);
            cache.insert_payload(
                &sd,
                Some(&proj),
                false,
                &json!({
                    "ok": true,
                    "project": proj,
                    "state_dir": sd,
                    "findings": [{ "id": format!("id-{i}"), "rule_id": format!("r-{i}"), "file": "a.rs" }]
                }),
            );
        }

        // Touch entry 0 via `resolve_for_ui` so entry 1 becomes least recently used.
        let (sd0, proj0) = mk_paths(0);
        let hit0 = cache
            .resolve_for_ui(Some(&sd0), Some(&proj0), "findings")
            .unwrap();
        assert_eq!(
            hit0.scan_or_gate.as_ref().unwrap()["findings"][0]["id"],
            "id-0"
        );

        // Insert entry MAX_CACHE_ENTRIES -> evicts entry 1, preserving touched entry 0.
        let (sd_next, proj_next) = mk_paths(MAX_CACHE_ENTRIES);
        cache.insert_payload(
            &sd_next,
            Some(&proj_next),
            false,
            &json!({
                "ok": true,
                "project": proj_next,
                "state_dir": sd_next,
                "findings": [{ "id": "id-next", "rule_id": "r-next", "file": "b.rs" }]
            }),
        );
        let (sd1, _) = mk_paths(1);
        assert!(cache.lookup_rule_and_file(&sd1, "id-1").is_none());
        assert_eq!(
            cache.lookup_rule_and_file(&sd0, "id-0"),
            Some(("r-0".to_string(), "a.rs".to_string()))
        );

        // Touch entry 2 via `lookup_rule_and_file`, then insert one more -> evicts entry 3, keeps entry 2.
        let (sd2, proj2) = mk_paths(2);
        let (sd3, _) = mk_paths(3);
        let (sd_extra, proj_extra) = mk_paths(MAX_CACHE_ENTRIES + 1);
        assert!(cache.lookup_rule_and_file(&sd2, "id-2").is_some());
        cache.insert_payload(
            &sd_extra,
            Some(&proj_extra),
            false,
            &json!({
                "ok": true,
                "project": proj_extra,
                "state_dir": sd_extra,
                "findings": [{ "id": "id-extra", "rule_id": "r-extra", "file": "c.rs" }]
            }),
        );
        assert!(cache.lookup_rule_and_file(&sd3, "id-3").is_none());
        // `resolve_for_ui` for evicted `sd3` falls back to `latest_scan_key` (`sd_extra`), never returning `sd3`.
        assert_eq!(
            cache
                .resolve_for_ui(Some(&sd3), None, "findings")
                .unwrap()
                .state_dir,
            sd_extra.display().to_string()
        );
        assert!(
            cache
                .resolve_for_ui(Some(&sd2), Some(&proj2), "findings")
                .is_some()
        );
    }

    #[test]
    fn filter_findings_payload_includes_full_severity_counts_across_truncation() {
        let payload = json!({
            "ok": true,
            "findings": [
                { "id": "f1", "severity": "critical" },
                { "id": "f2", "severity": "HIGH" },
                { "id": "f3", "severity": "high" },
                { "id": "f4", "severity": "medium" },
                { "id": "f5", "severity": "low" },
                { "id": "f6", "severity": "info" }
            ]
        });
        let expected_counts = json!({
            "critical": 1,
            "high": 2,
            "medium": 1,
            "low": 1,
            "info": 1
        });

        let summary = filter_findings_payload(payload.clone(), &json!({ "summary_only": true }));
        assert_eq!(summary["findings"], json!([]));
        assert_eq!(summary["total_findings"], 6);
        assert_eq!(summary["returned_findings"], 0);
        assert_eq!(summary["truncated"], true);
        assert_eq!(summary["severity_counts"], expected_counts);

        let paged = filter_findings_payload(
            payload.clone(),
            &json!({ "min_severity": "high", "limit": 1, "offset": 1 }),
        );
        assert_eq!(paged["findings"].as_array().unwrap().len(), 1);
        assert_eq!(paged["findings"][0]["id"], "f2");
        assert_eq!(paged["total_findings"], 6);
        assert_eq!(paged["filtered_findings"], 3);
        assert_eq!(paged["returned_findings"], 1);
        assert_eq!(paged["severity_counts"], expected_counts);

        let full = filter_findings_payload(payload, &json!({}));
        assert_eq!(full["severity_counts"], expected_counts);

        let huge_findings: Vec<Value> = (0..1800)
            .map(|i| {
                let sev = match i % 5 {
                    0 => "critical",
                    1 => "high",
                    2 => "medium",
                    3 => "low",
                    _ => "info",
                };
                json!({
                    "id": format!("f-{i}"),
                    "severity": sev,
                    "evidence": "e".repeat(700)
                })
            })
            .collect();
        let budgeted =
            filter_findings_payload(json!({ "ok": true, "findings": huge_findings }), &json!({}));
        assert!(serde_json::to_vec(&budgeted).unwrap().len() <= MAX_STRUCTURED_BYTES);
        assert_eq!(budgeted["truncated"], true);
        assert_eq!(budgeted["total_findings"], 1800);
        assert!(budgeted["returned_findings"].as_u64().unwrap() < 1800);
        assert_eq!(
            budgeted["severity_counts"],
            json!({ "critical": 360, "high": 360, "medium": 360, "low": 360, "info": 360 })
        );
    }

    #[test]
    fn budget_preserves_patch_diff_and_shrinks_nested_framework_controls() {
        let huge_diff = format!(
            "--- a/src/lib.rs\n+++ b/src/lib.rs\n{}",
            "+x".repeat(450_000)
        );
        let capped_top = enforce_payload_budget(json!({
            "ok": true,
            "patch_diff": huge_diff
        }));
        assert!(serde_json::to_vec(&capped_top).unwrap().len() <= MAX_STRUCTURED_BYTES);
        assert_eq!(capped_top["truncated"], true);
        let diff_str = capped_top["patch_diff"].as_str().unwrap();
        assert!(diff_str.contains("truncated to fit 768 KiB MCP budget"));
        assert!(diff_str.len() > 100_000);

        let half_diff = "d".repeat(500_000);
        let capped_both = enforce_payload_budget(json!({
            "ok": true,
            "patch_diff": half_diff.clone(),
            "patch": {
                "patch_id": "p-1",
                "patch_diff": half_diff
            }
        }));
        assert!(serde_json::to_vec(&capped_both).unwrap().len() <= MAX_STRUCTURED_BYTES);
        assert_eq!(capped_both["truncated"], true);
        assert!(capped_both["patch_diff"].as_str().unwrap().len() > 100_000);
        assert!(capped_both["patch"]["patch_diff"].as_str().unwrap().len() > 100_000);

        let make_controls = |prefix: &str, count: usize| -> Vec<Value> {
            (0..count)
                .map(|i| {
                    json!({
                        "control_id": format!("{prefix}-{i}"),
                        "status": "gap",
                        "description": "c".repeat(700)
                    })
                })
                .collect()
        };
        let cw_capped = enforce_payload_budget(json!({
            "ok": true,
            "kind": "compliance-crosswalk",
            "frameworks": [
                {
                    "id": "nist_ssdf",
                    "title": "NIST SSDF SP 800-218",
                    "readiness_pct": 55.0,
                    "controls": make_controls("SSDF", 800)
                },
                {
                    "id": "pci_dss_v4",
                    "title": "PCI-DSS v4.0",
                    "readiness_pct": 70.0,
                    "controls": make_controls("PCI", 800)
                }
            ]
        }));
        assert!(serde_json::to_vec(&cw_capped).unwrap().len() <= MAX_STRUCTURED_BYTES);
        assert_eq!(cw_capped["truncated"], true);
        let fws = cw_capped["frameworks"].as_array().unwrap();
        assert_eq!(fws.len(), 2);
        assert_eq!(fws[0]["id"], "nist_ssdf");
        assert_eq!(fws[1]["id"], "pci_dss_v4");
        assert!(!fws[0]["controls"].as_array().unwrap().is_empty());
        assert!(!fws[1]["controls"].as_array().unwrap().is_empty());
        assert_eq!(cw_capped["total_controls"], 1600);
        assert!(cw_capped["returned_controls"].as_u64().unwrap() < 1600);
    }

    #[test]
    fn filter_named_array_payload_handles_nested_crosswalk_and_legacy_shapes() {
        let nested = json!({
            "ok": true,
            "kind": "compliance-crosswalk",
            "frameworks": [
                {
                    "id": "nist_ssdf",
                    "title": "NIST SSDF",
                    "readiness_pct": 60.0,
                    "controls": [
                        { "control_id": "PO.1.1" },
                        { "control_id": "PO.1.2" },
                        { "control_id": "PO.1.3" }
                    ]
                },
                {
                    "id": "soc2",
                    "title": "SOC 2",
                    "readiness_pct": 80.0,
                    "controls": [
                        { "control_id": "CC6.1" },
                        { "control_id": "CC6.2" }
                    ]
                }
            ]
        });

        let paged = filter_named_array_payload(
            nested.clone(),
            "controls",
            &json!({ "limit": 2, "offset": 2 }),
        );
        assert_eq!(paged["total_controls"], 5);
        assert_eq!(paged["returned_controls"], 2);
        assert_eq!(paged["offset"], 2);
        assert_eq!(paged["truncated"], true);
        assert_eq!(
            paged["frameworks"][0]["controls"],
            json!([{ "control_id": "PO.1.3" }])
        );
        assert_eq!(
            paged["frameworks"][1]["controls"],
            json!([{ "control_id": "CC6.1" }])
        );
        assert_eq!(paged["frameworks"][0]["readiness_pct"], 60.0);

        let summary =
            filter_named_array_payload(nested, "controls", &json!({ "summary_only": true }));
        assert_eq!(summary["total_controls"], 5);
        assert_eq!(summary["returned_controls"], 0);
        assert_eq!(summary["summary_only"], true);
        assert_eq!(summary["truncated"], true);
        assert_eq!(summary["frameworks"][0]["controls"], json!([]));
        assert_eq!(summary["frameworks"][1]["controls"], json!([]));

        let legacy_top = filter_named_array_payload(
            json!({
                "ok": true,
                "controls": [
                    { "control_id": "C1" },
                    { "control_id": "C2" },
                    { "control_id": "C3" }
                ]
            }),
            "controls",
            &json!({ "limit": 1, "offset": 1 }),
        );
        assert_eq!(legacy_top["total_controls"], 3);
        assert_eq!(legacy_top["returned_controls"], 1);
        assert_eq!(legacy_top["controls"], json!([{ "control_id": "C2" }]));

        let legacy_obj = filter_named_array_payload(
            json!({ "ok": true, "frameworks": { "nist_ssdf": 10, "asvs_v5": 12 } }),
            "controls",
            &json!({ "summary_only": true }),
        );
        assert_eq!(legacy_obj["frameworks"]["asvs_v5"], 12);
    }

    #[test]
    fn utc_iso_formatter_and_project_scoped_cache_and_crosswalk_versions() {
        assert_eq!(format_unix_secs_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_secs_utc(1_709_210_096), "2024-02-29T12:34:56Z");

        let mut cache = SessionCache::default();
        let sd_a = PathBuf::from("/tmp/sd-proj-a");
        let proj_a = PathBuf::from("/tmp/proj-a");
        let sd_b = PathBuf::from("/tmp/sd-proj-b");
        let proj_b = PathBuf::from("/tmp/proj-b");

        cache.insert_with_kind(
            &sd_a,
            Some(&proj_a),
            CacheKind::Scan,
            &json!({
                "ok": true,
                "project": proj_a,
                "findings": [{ "id": "fa-1", "rule_id": "r.a", "file": "a.rs", "severity": "high" }]
            }),
        );
        // Gate without `findings` preserves scan findings while populating separate `gate`.
        cache.insert_with_kind(
            &sd_a,
            Some(&proj_a),
            CacheKind::Gate,
            &json!({
                "ok": false,
                "exit_code": 2,
                "gate_passed": false,
                "blocked": true,
                "decision": "blocked",
                "violations": [{ "rule": "fail_on_high", "count": 1 }]
            }),
        );
        // Portfolio only for proj_b must NOT satisfy `findings` nor cross-match proj_a.
        cache.insert_with_kind(
            &sd_b,
            Some(&proj_b),
            CacheKind::Portfolio,
            &json!({
                "ok": true,
                "projects_total": 1,
                "projects": [{ "path": proj_b, "open_findings": 0 }]
            }),
        );

        // Explicit `proj_b` query for `findings` returns None (never silently returns proj_a).
        assert!(
            cache
                .resolve_for_ui_with_options(Some(&sd_b), Some(&proj_b), "findings", None, false)
                .is_none()
        );
        // Mismatched `(sd_a, proj_b)` is also rejected.
        assert!(
            cache
                .resolve_for_ui_with_options(Some(&sd_a), Some(&proj_b), "findings", None, false)
                .is_none()
        );
        // Exact `(None, proj_a)` resolves `sd_a` with preserved scan + gate + source_tool.
        let hit_a = cache
            .resolve_for_ui_with_options(None, Some(&proj_a), "findings", None, false)
            .unwrap();
        assert_eq!(hit_a.state_dir, sd_a.display().to_string());
        assert_eq!(hit_a.scan_source_tool.as_deref(), Some("appsec_scan"));
        assert_eq!(
            hit_a.scan_or_gate.as_ref().unwrap()["findings"][0]["id"],
            "fa-1"
        );
        let summary = build_compact_gate_summary(
            hit_a.gate.as_ref().unwrap(),
            hit_a.gate_cached_at.as_deref(),
        );
        assert_eq!(summary["blocked"], true);
        assert_eq!(summary["exit_code"], 2);
        assert_eq!(summary["violations_count"], 1);
        assert!(summary["cached_at"].as_str().is_some());

        // Fallback when neither project nor state_dir is provided returns `latest_scan_key` (`sd_a`).
        let fallback = cache
            .resolve_for_ui_with_options(None, None, "findings", None, true)
            .unwrap();
        assert_eq!(fallback.state_dir, sd_a.display().to_string());

        // Crosswalk caching by `(state_dir, standard_version)` keeps both v4 and v5 independently.
        cache.insert_with_kind(
            &sd_a,
            Some(&proj_a),
            CacheKind::Crosswalk("asvs_v4"),
            &json!({ "ok": true, "standard_version": "asvs_v4", "summary": { "readiness_pct": 55.0 } }),
        );
        cache.insert_with_kind(
            &sd_a,
            Some(&proj_a),
            CacheKind::Crosswalk("asvs_v5"),
            &json!({ "ok": true, "standard_version": "asvs_v5", "summary": { "readiness_pct": 62.5 } }),
        );
        let cw_hit = cache
            .resolve_for_ui_with_options(
                Some(&sd_a),
                Some(&proj_a),
                "crosswalk",
                Some("asvs_v4"),
                false,
            )
            .unwrap();
        assert_eq!(
            cw_hit.available_crosswalk_versions(),
            vec!["asvs_v4".to_string(), "asvs_v5".to_string()]
        );
        assert_eq!(
            cw_hit.crosswalks["asvs_v4"].payload["summary"]["readiness_pct"],
            55.0
        );
        assert_eq!(
            cw_hit.crosswalks["asvs_v5"].payload["summary"]["readiness_pct"],
            62.5
        );
    }

    #[test]
    fn enforce_payload_budget_preserves_secret_receipts_counts_and_slices_by_reference() {
        let receipts: Vec<Value> = (0..1500)
            .map(|i| {
                json!({
                    "path": format!("secrets/file_{i}.env"),
                    "line": i + 1,
                    "key_name": "API_SECRET",
                    "snippet": "s".repeat(700)
                })
            })
            .collect();
        let capped = enforce_payload_budget(json!({
            "ok": true,
            "secret_audit": {
                "receipts": receipts
            }
        }));
        assert!(serde_json::to_vec(&capped).unwrap().len() <= MAX_STRUCTURED_BYTES);
        assert_eq!(capped["truncated"], true);
        assert_eq!(capped["ui_page_available"], true);
        assert_eq!(capped["total_receipts"], 1500);
        assert_eq!(capped["secret_audit"]["receipts_count"], 1500);
        assert_eq!(capped["secret_audit"]["total_receipts"], 1500);
        let kept = capped["secret_audit"]["receipts"].as_array().unwrap().len();
        assert!(kept > 0 && kept < 1500);
        assert_eq!(capped["returned_receipts"], kept);
        assert_eq!(capped["secret_audit"]["returned_receipts"], kept);

        // `with_cached_entry_for_ui` inspects cached entries by reference and resolves available versions.
        let sd = PathBuf::from("/tmp/wave4-ref-slice-state");
        let proj = PathBuf::from("/tmp/wave4-ref-slice-proj");
        cache_tool_payload(
            &sd,
            Some(&proj),
            CacheKind::Crosswalk("asvs_v4"),
            &json!({ "ok": true, "standard_version": "asvs_v4", "controls": [{ "control_id": "C1" }] }),
        );
        let (hit_sd, hit_avail) = with_cached_entry_for_ui(
            Some(&sd),
            Some(&proj),
            "crosswalk",
            Some("asvs_v4"),
            false,
            |entry, avail| (entry.map(|e| e.state_dir.clone()), avail.to_vec()),
        );
        assert_eq!(hit_sd.as_deref(), Some("/tmp/wave4-ref-slice-state"));
        assert_eq!(hit_avail, vec!["asvs_v4".to_string()]);

        let (miss_present, miss_avail) = with_cached_entry_for_ui(
            Some(&sd),
            Some(&proj),
            "crosswalk",
            Some("asvs_v5"),
            false,
            |entry, avail| (entry.is_some(), avail.to_vec()),
        );
        assert!(!miss_present);
        assert_eq!(miss_avail, vec!["asvs_v4".to_string()]);
    }

    #[test]
    fn enforce_payload_budget_handles_object_map_feeds_from_sync_threat_intel() {
        // 1. Nested oversized arrays inside object-map `feeds` shrink while preserving all 3 feed keys.
        let huge_entries: Vec<Value> = (0..1800)
            .map(|i| json!({ "cve": format!("CVE-2025-{i:04}"), "note": "x".repeat(600) }))
            .collect();
        let nested_feeds_capped = enforce_payload_budget(json!({
            "ok": true,
            "preset": "offline",
            "total_kev": 1800,
            "total_epss": 24,
            "total_osv": 16,
            "feeds": {
                "cisa_kev": { "feed_name": "cisa_kev", "record_count": 1800, "entries": huge_entries },
                "first_epss": { "feed_name": "first_epss", "record_count": 24, "status": "ok" },
                "osv_dev": { "feed_name": "osv_dev", "record_count": 16, "status": "ok" }
            }
        }));
        assert!(serde_json::to_vec(&nested_feeds_capped).unwrap().len() <= MAX_STRUCTURED_BYTES);
        assert_eq!(nested_feeds_capped["truncated"], true);
        assert_eq!(nested_feeds_capped["total_feeds"], 3);
        assert_eq!(nested_feeds_capped["returned_feeds"], 3);
        let feeds_obj = nested_feeds_capped["feeds"].as_object().unwrap();
        assert!(feeds_obj.contains_key("cisa_kev"));
        assert!(feeds_obj.contains_key("first_epss"));
        assert!(feeds_obj.contains_key("osv_dev"));
        assert!(feeds_obj["cisa_kev"]["entries"].as_array().unwrap().len() < 1800);

        // 2. Oversized string field (e.g. `error`) inside object-map `feeds` is truncated without dropping feeds.
        let str_feeds_capped = enforce_payload_budget(json!({
            "ok": true,
            "feeds": {
                "cisa_kev": { "feed_name": "cisa_kev", "error": "e".repeat(900_000) },
                "first_epss": { "feed_name": "first_epss", "status": "ok" }
            }
        }));
        assert!(serde_json::to_vec(&str_feeds_capped).unwrap().len() <= MAX_STRUCTURED_BYTES);
        assert_eq!(str_feeds_capped["truncated"], true);
        assert_eq!(str_feeds_capped["total_feeds"], 2);
        assert_eq!(str_feeds_capped["returned_feeds"], 2);
        assert!(
            str_feeds_capped["feeds"]["cisa_kev"]["error"]
                .as_str()
                .unwrap()
                .contains("truncated to fit 768 KiB MCP budget")
        );

        // 3. Large map with thousands of feed keys stays under budget with `total_feeds` / `returned_feeds`.
        let mut many_feeds = Map::new();
        for i in 0..1600 {
            many_feeds.insert(
                format!("feed_{i:04}"),
                json!({ "feed_name": format!("feed_{i:04}"), "detail": "d".repeat(650) }),
            );
        }
        let many_capped = enforce_payload_budget(json!({
            "ok": true,
            "feeds": Value::Object(many_feeds)
        }));
        assert!(serde_json::to_vec(&many_capped).unwrap().len() <= MAX_STRUCTURED_BYTES);
        assert_eq!(many_capped["truncated"], true);
        assert_eq!(many_capped["total_feeds"], 1600);
        let kept = many_capped["feeds"].as_object().unwrap().len();
        assert!(kept > 0 && kept < 1600);
        assert_eq!(many_capped["returned_feeds"], kept);

        // 4. Small object-map `feeds` is preserved intact when another unrelated array blows the budget.
        let big_other: Vec<Value> = (0..1800)
            .map(|i| json!({ "id": i, "blob": "z".repeat(600) }))
            .collect();
        let unrelated_capped = enforce_payload_budget(json!({
            "ok": true,
            "feeds": {
                "cisa_kev": { "feed_name": "cisa_kev", "status": "ok" },
                "first_epss": { "feed_name": "first_epss", "status": "ok" }
            },
            "extra_items": big_other
        }));
        assert!(serde_json::to_vec(&unrelated_capped).unwrap().len() <= MAX_STRUCTURED_BYTES);
        assert_eq!(unrelated_capped["truncated"], true);
        assert_eq!(unrelated_capped["feeds"]["cisa_kev"]["status"], "ok");
        assert_eq!(unrelated_capped["feeds"]["first_epss"]["status"], "ok");
    }

    #[test]
    fn nested_portfolio_gaps_fallback_wipe_and_sarif_truncation_preserve_metadata() {
        // 1. Nested `/portfolio/projects` preserves `total_projects` and `returned_projects` on both parent and root.
        let big_projects: Vec<Value> = (0..1500)
            .map(|i| json!({ "path": format!("/repos/p-{i}"), "note": "p".repeat(700) }))
            .collect();
        let port_capped = enforce_payload_budget(json!({
            "ok": true,
            "portfolio": { "projects_total": 1500, "projects": big_projects }
        }));
        assert!(serde_json::to_vec(&port_capped).unwrap().len() <= MAX_STRUCTURED_BYTES);
        assert_eq!(port_capped["truncated"], true);
        assert_eq!(port_capped["total_projects"], 1500);
        assert_eq!(port_capped["portfolio"]["total_projects"], 1500);
        let kept_proj = port_capped["portfolio"]["projects"]
            .as_array()
            .unwrap()
            .len();
        assert!(kept_proj > 0 && kept_proj < 1500);
        assert_eq!(port_capped["returned_projects"], kept_proj);
        assert_eq!(port_capped["portfolio"]["returned_projects"], kept_proj);

        // 2. Nested `/gap_summary/gaps` preserves `total_gaps` and `returned_gaps` and stays under cap.
        let big_gaps: Vec<Value> = (0..1500)
            .map(|i| json!({ "control_id": format!("C-{i}"), "detail": "g".repeat(700) }))
            .collect();
        let gaps_capped = enforce_payload_budget(json!({
            "ok": true,
            "gap_summary": { "gaps": big_gaps }
        }));
        assert!(serde_json::to_vec(&gaps_capped).unwrap().len() <= MAX_STRUCTURED_BYTES);
        assert_eq!(gaps_capped["truncated"], true);
        assert_eq!(gaps_capped["total_gaps"], 1500);
        assert_eq!(gaps_capped["gap_summary"]["total_gaps"], 1500);
        let kept_gaps = gaps_capped["gap_summary"]["gaps"].as_array().unwrap().len();
        assert!(kept_gaps < 1500);
        assert_eq!(gaps_capped["returned_gaps"], kept_gaps);
        assert_eq!(gaps_capped["gap_summary"]["returned_gaps"], kept_gaps);

        // 3. Fallback array wipe clears largest arrays first (leaving small `violations` intact),
        //    tracks every cleared array, and never masks `violations_count` when `violations` itself is wiped.
        let big_deps: Vec<Value> = (0..1500)
            .map(|i| json!({ "pkg": format!("dep-{i}"), "blob": "d".repeat(600) }))
            .collect();
        let big_extra: Vec<Value> = (0..1500)
            .map(|i| json!({ "id": i, "blob": "e".repeat(600) }))
            .collect();
        let gate_multi_capped = enforce_payload_budget(json!({
            "ok": false,
            "blocked": true,
            "violations": [{ "rule": "fail_on_kev" }, { "rule": "fail_on_sla" }],
            "dependencies": big_deps,
            "extra_audit": big_extra
        }));
        assert!(serde_json::to_vec(&gate_multi_capped).unwrap().len() <= MAX_STRUCTURED_BYTES);
        assert_eq!(gate_multi_capped["truncated"], true);
        assert_eq!(gate_multi_capped["violations"].as_array().unwrap().len(), 2);
        assert_eq!(gate_multi_capped["dropped_items"], 3000);
        assert_eq!(gate_multi_capped["dropped_arrays"]["dependencies"], 1500);
        assert_eq!(gate_multi_capped["dropped_arrays"]["extra_audit"], 1500);

        let huge_violations: Vec<Value> = (0..1500)
            .map(|i| json!({ "rule": format!("r-{i}"), "evidence": "v".repeat(700) }))
            .collect();
        let gate_viol_capped = enforce_payload_budget(json!({
            "ok": false,
            "blocked": true,
            "violations": huge_violations
        }));
        assert!(serde_json::to_vec(&gate_viol_capped).unwrap().len() <= MAX_STRUCTURED_BYTES);
        assert_eq!(gate_viol_capped["truncated"], true);
        assert_eq!(gate_viol_capped["violations"], json!([]));
        assert_eq!(gate_viol_capped["violations_count"], 1500);
        assert_eq!(gate_viol_capped["total_violations"], 1500);
        assert_eq!(gate_viol_capped["returned_violations"], 0);
        let summary = build_compact_gate_summary(&gate_viol_capped, None);
        assert_eq!(summary["violations_count"], 1500);

        // 4. `cap_sarif_budget` records `sarif_results_truncated: true` directly in `structuredContent`.
        let huge_sarif_results: Vec<Value> = (0..1400)
            .map(|i| json!({ "ruleId": format!("r.{i}"), "message": { "text": "s".repeat(700) } }))
            .collect();
        let (capped_sarif, trimmed) = cap_sarif_budget(json!({
            "version": "2.1.0",
            "runs": [{ "results": huge_sarif_results }]
        }));
        assert!(trimmed);
        assert_eq!(capped_sarif["sarif_results_truncated"], true);
        assert!(serde_json::to_vec(&capped_sarif).unwrap().len() <= MAX_STRUCTURED_BYTES);
    }

    #[test]
    fn wave7_budget_domain_audit_findings_markdown_report_and_sarif_cache() {
        // 1. `filter_named_array_payload` sets `ui_page_available: true` when slicing `"findings"`.
        let da = filter_named_array_payload(
            json!({
                "ok": true,
                "findings_count": 3,
                "findings": [
                    { "id": "d1", "severity": "critical" },
                    { "id": "d2", "severity": "high" },
                    { "id": "d3", "severity": "low" }
                ]
            }),
            "findings",
            &json!({ "limit": 1, "offset": 0 }),
        );
        assert_eq!(da["total_findings"], 3);
        assert_eq!(da["returned_findings"], 1);
        assert_eq!(da["truncated"], true);
        assert_eq!(da["ui_page_available"], true);

        // 2. Oversized `markdown_report` is truncated within 768 KiB budget.
        let md_capped = enforce_payload_budget(json!({
            "ok": true,
            "markdown_report": "m".repeat(900_000)
        }));
        assert!(serde_json::to_vec(&md_capped).unwrap().len() <= MAX_STRUCTURED_BYTES);
        assert_eq!(md_capped["truncated"], true);
        assert!(
            md_capped["markdown_report"]
                .as_str()
                .unwrap()
                .contains("truncated to fit 768 KiB MCP budget")
        );

        // 3. `CacheKind::Sarif` hydrates `scan_or_gate` if absent, and preserves richer JSON scan if present.
        let mut cache = SessionCache::default();
        let sd = PathBuf::from("/tmp/w7-sarif-sd");
        let proj = PathBuf::from("/tmp/w7-sarif-proj");
        cache.insert_with_kind(
            &sd,
            Some(&proj),
            CacheKind::Sarif,
            &json!({
                "version": "2.1.0",
                "runs": [{
                    "tool": { "driver": { "name": "infra-engine" } },
                    "results": [{
                        "ruleId": "CWE-89",
                        "level": "error",
                        "message": { "text": "SQLi" },
                        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "a.php" }, "region": { "startLine": 12 } } }]
                    }]
                }]
            }),
        );
        let hit1 = cache
            .resolve_for_ui_with_options(Some(&sd), Some(&proj), "findings", None, false)
            .unwrap();
        assert_eq!(hit1.scan_source_tool.as_deref(), Some("appsec_scan_sarif"));
        assert_eq!(
            hit1.scan_or_gate.as_ref().unwrap()["findings"][0]["rule_id"],
            "CWE-89"
        );
        assert_eq!(
            hit1.scan_or_gate.as_ref().unwrap()["findings"][0]["severity"],
            "high"
        );

        cache.insert_with_kind(
            &sd,
            Some(&proj),
            CacheKind::Scan,
            &json!({ "ok": true, "findings": [{ "id": "rich-1", "rule_id": "R1", "severity": "critical" }] }),
        );
        cache.insert_with_kind(
            &sd,
            Some(&proj),
            CacheKind::Sarif,
            &json!({ "version": "2.1.0", "runs": [] }),
        );
        let hit2 = cache
            .resolve_for_ui_with_options(Some(&sd), Some(&proj), "findings", None, false)
            .unwrap();
        assert_eq!(hit2.scan_source_tool.as_deref(), Some("appsec_scan"));
        assert_eq!(
            hit2.scan_or_gate.as_ref().unwrap()["findings"][0]["id"],
            "rich-1"
        );
    }

    #[test]
    fn session_cache_isolates_projects_options_explicit_state_dirs_and_sarif_runs() {
        let mut cache = SessionCache::default();
        let shared_sd = PathBuf::from("/tmp/shared-sd");
        let alt_sd = PathBuf::from("/tmp/alt-sd");
        let proj_a = PathBuf::from("/tmp/iso-proj-a");
        let proj_b = PathBuf::from("/tmp/iso-proj-b");

        // 1. Same shared `state_dir` across two projects keeps scan, gate, and lookup isolated.
        cache.insert_with_kind_scoped(
            &shared_sd,
            Some(&proj_a),
            "",
            CacheKind::Scan,
            &json!({
                "ok": true,
                "project": proj_a,
                "findings": [{ "id": "fa-1", "rule_id": "r.a", "file": "a.rs" }]
            }),
        );
        cache.insert_with_kind_scoped(
            &shared_sd,
            Some(&proj_a),
            "",
            CacheKind::Gate,
            &json!({ "ok": false, "blocked": true }),
        );
        cache.insert_with_kind_scoped(
            &shared_sd,
            Some(&proj_b),
            "",
            CacheKind::Scan,
            &json!({
                "ok": true,
                "project": proj_b,
                "findings": [{ "id": "fb-1", "rule_id": "r.b", "file": "b.rs" }]
            }),
        );
        // `proj_b` on shared_sd must NOT see `proj_a`'s gate or finding ID.
        let hit_b = cache
            .resolve_for_ui_with_options(Some(&shared_sd), Some(&proj_b), "findings", None, false)
            .unwrap();
        assert!(hit_b.gate.is_none());
        assert_eq!(
            hit_b.scan_or_gate.as_ref().unwrap()["findings"][0]["id"],
            "fb-1"
        );
        assert!(
            cache
                .lookup_rule_and_file_for_project(&shared_sd, Some(&proj_b), "fa-1")
                .is_none()
        );
        assert_eq!(
            cache.lookup_rule_and_file_for_project(&shared_sd, Some(&proj_a), "fa-1"),
            Some(("r.a".to_string(), "a.rs".to_string()))
        );

        // 2. Scoped scan (`base=main`) does NOT clobber unfiltered (`""`) scan.
        cache.insert_with_kind_scoped(
            &shared_sd,
            Some(&proj_a),
            "scan:base=main",
            CacheKind::Scan,
            &json!({
                "ok": true,
                "project": proj_a,
                "findings": [{ "id": "fa-diff", "rule_id": "r.diff", "file": "diff.rs" }]
            }),
        );
        let unfilt_key = cache
            .resolve_key_for_ui(
                Some(&shared_sd),
                Some(&proj_a),
                "findings",
                None,
                None,
                true,
                false,
            )
            .unwrap();
        assert_eq!(
            cache.entries[&unfilt_key].scan_or_gate.as_ref().unwrap()["findings"][0]["id"],
            "fa-1"
        );

        // 3. Explicit `alt_sd` must NOT leak `proj_a` from `shared_sd`.
        assert!(
            cache
                .resolve_for_ui_with_options(Some(&alt_sd), Some(&proj_a), "findings", None, false)
                .is_none()
        );

        // 4. Multi-run SARIF generates distinct IDs and refreshes prior SARIF-only summary.
        cache.insert_with_kind_scoped(
            &alt_sd,
            Some(&proj_b),
            "",
            CacheKind::Sarif,
            &json!({
                "version": "2.1.0",
                "runs": [
                    { "tool": { "driver": { "name": "t1" } }, "results": [{ "ruleId": "R1" }] },
                    { "tool": { "driver": { "name": "t2" } }, "results": [{ "ruleId": "R2" }] }
                ]
            }),
        );
        let sarif_hit = cache
            .resolve_for_ui_with_options(Some(&alt_sd), Some(&proj_b), "findings", None, false)
            .unwrap();
        let sarif_findings = sarif_hit.scan_or_gate.as_ref().unwrap()["findings"]
            .as_array()
            .unwrap();
        assert_eq!(sarif_findings[0]["id"], "sarif-0");
        assert_eq!(sarif_findings[1]["id"], "sarif-1");
    }

    #[test]
    fn budget_truncates_large_strings_before_findings_handles_escaping_nested_non_objects_and_meta()
    {
        // 1. Large `markdown_report` (>768 KiB) must be truncated BEFORE wiping `/findings`.
        let small_findings: Vec<Value> = (0..10)
            .map(|i| json!({ "id": format!("f-{i}"), "severity": "high", "message": "x".repeat(200) }))
            .collect();
        let preserved = enforce_payload_budget(json!({
            "ok": true,
            "markdown_report": "m".repeat(850_000),
            "findings": small_findings,
        }));
        assert!(json_byte_len(&preserved) <= MAX_STRUCTURED_BYTES);
        assert_eq!(preserved["findings"].as_array().unwrap().len(), 10);
        assert!(
            preserved["markdown_report"]
                .as_str()
                .unwrap()
                .contains("truncated")
        );

        // 2. JSON-escaping inflation (`\"` doubles length) and oversized nested `summary` object stay <= MAX_STRUCTURED_BYTES.
        let escaped_nested = enforce_payload_budget(json!({
            "ok": true,
            "summary": {
                "blob": "\"".repeat(450_000),
                "extra": (0..2000).map(|i| json!({ "k": i, "v": "\"".repeat(300) })).collect::<Vec<_>>()
            }
        }));
        assert!(json_byte_len(&escaped_nested) <= MAX_STRUCTURED_BYTES);
        assert_eq!(escaped_nested["truncated"], true);

        // 3. Non-object roots stay within MAX_STRUCTURED_BYTES.
        let arr_root = enforce_payload_budget(json!(vec!["z".repeat(1000); 1200]));
        assert!(json_byte_len(&arr_root) <= MAX_STRUCTURED_BYTES);
        let str_root = enforce_payload_budget(json!("s".repeat(900_000)));
        assert!(json_byte_len(&str_root) <= MAX_STRUCTURED_BYTES);

        // 4. Multi-run SARIF + bloated `tool.driver.rules` / `artifacts` stays <= MAX_STRUCTURED_BYTES and preserves run results proportionally.
        let (capped_sarif, trimmed) = cap_sarif_budget(json!({
            "version": "2.1.0",
            "runs": [
                {
                    "tool": { "driver": { "name": "d1", "rules": (0..800).map(|i| json!({"id": i, "text": "r".repeat(600)})).collect::<Vec<_>>() } },
                    "results": (0..100).map(|i| json!({"ruleId": format!("r1.{i}"), "message": {"text": "a".repeat(200)}})).collect::<Vec<_>>()
                },
                {
                    "tool": { "driver": { "name": "d2" } },
                    "artifacts": (0..800).map(|i| json!({"location": {"uri": format!("f/{i}")}, "contents": {"text": "c".repeat(600)}})).collect::<Vec<_>>(),
                    "results": (0..100).map(|i| json!({"ruleId": format!("r2.{i}"), "message": {"text": "b".repeat(200)}})).collect::<Vec<_>>()
                }
            ]
        }));
        assert!(trimmed);
        assert!(json_byte_len(&capped_sarif) <= MAX_STRUCTURED_BYTES);
        assert_eq!(capped_sarif["sarif_results_truncated"], true);

        // 5. `summary_only` stripping non-empty `secret_audit.receipts` on 0 findings sets `truncated: true` & `ui_page_available: true`.
        let zero_findings_receipts = filter_findings_payload(
            json!({
                "ok": true,
                "findings": [],
                "secret_audit": { "receipts": [{ "path": ".env", "line": 1 }] }
            }),
            &json!({ "summary_only": true }),
        );
        assert_eq!(zero_findings_receipts["truncated"], true);
        assert_eq!(zero_findings_receipts["ui_page_available"], true);
        assert_eq!(zero_findings_receipts["total_receipts"], 1);
        assert_eq!(zero_findings_receipts["returned_receipts"], 0);

        // 6. `filter_named_array_payload` emits `filtered_{key}` under `min_severity` and `ui_page_available` for `results`.
        let filtered_results = filter_named_array_payload(
            json!({
                "ok": true,
                "results": [
                    { "id": "1", "severity": "high" },
                    { "id": "2", "severity": "low" }
                ]
            }),
            "results",
            &json!({ "min_severity": "high", "limit": 1 }),
        );
        assert_eq!(filtered_results["filtered_results"], 1);
        assert_eq!(filtered_results["truncated"], true);
        assert_eq!(filtered_results["ui_page_available"], true);

        // 7. Flat `/controls` budget truncation sets `ui_page_available: true`; UI `/items` omits `total_items`.
        let flat_controls = enforce_payload_budget(json!({
            "ok": true,
            "controls": (0..1500).map(|i| json!({ "control_id": format!("C-{i}"), "blob": "c".repeat(700) })).collect::<Vec<_>>()
        }));
        assert_eq!(flat_controls["truncated"], true);
        assert_eq!(flat_controls["ui_page_available"], true);

        let ui_items = enforce_payload_budget(json!({
            "ok": true,
            "cached": true,
            "total": 1000,
            "filtered_total": 1000,
            "returned": 200,
            "items": (0..200).map(|i| json!({ "id": i, "blob": "i".repeat(5000) })).collect::<Vec<_>>()
        }));
        assert!(json_byte_len(&ui_items) <= MAX_STRUCTURED_BYTES);
        assert!(ui_items.get("total_items").is_none());
    }

    #[test]
    fn sarif_multi_run_batch_prune_session_cache_bounds_and_byte_counter() {
        // Multi-run SARIF where each run is under MAX_STRUCTURED_BYTES / 2, plus heavy extensions/notifications.
        let make_blobs = |tag: &str, count: usize| -> Vec<Value> {
            (0..count)
                .map(|i| json!({ "id": format!("{tag}-{i}"), "text": "x".repeat(4096) }))
                .collect()
        };
        let multi_sarif = json!({
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "scanner-a",
                            "notifications": make_blobs("N", 60)
                        },
                        "extensions": [{ "name": "ext-a", "rules": make_blobs("E", 20) }]
                    },
                    "results": [{ "ruleId": "R-0", "message": { "text": "finding 0" } }]
                },
                {
                    "tool": {
                        "driver": { "name": "scanner-b" },
                        "extensions": [{ "name": "ext-b", "rules": make_blobs("EB", 75) }]
                    },
                    "results": [{ "ruleId": "R-1", "message": { "text": "finding 1" } }]
                },
                {
                    "tool": {
                        "driver": { "name": "scanner-c" },
                        "extensions": [{ "name": "ext-c", "rules": make_blobs("EC", 75) }]
                    },
                    "results": [{ "ruleId": "R-2", "message": { "text": "finding 2" } }]
                }
            ]
        });
        let (capped, trimmed) = cap_sarif_budget(multi_sarif);
        assert!(trimmed);
        assert!(json_byte_len(&capped) <= MAX_STRUCTURED_BYTES);
        assert_eq!(capped["sarif_results_truncated"], json!(true));
        let driver0 = capped["runs"][0]["tool"]["driver"].as_object().unwrap();
        assert!(!driver0.contains_key("notifications"));
        assert!(capped["runs"][0]["tool"].get("extensions").is_none());

        // Giant top-level property triggers `enforce_payload_budget` backstop and preserves truncation flag.
        let bloated_sarif = json!({
            "version": "2.1.0",
            "properties": { "mega_blob": "b".repeat(MAX_STRUCTURED_BYTES + 8192) },
            "runs": [{ "tool": { "driver": { "name": "s" } }, "results": [{ "ruleId": "R1" }] }]
        });
        let (capped_bloated, trimmed_bloated) = cap_sarif_budget(bloated_sarif);
        assert!(trimmed_bloated);
        assert!(json_byte_len(&capped_bloated) <= MAX_STRUCTURED_BYTES);
        assert_eq!(capped_bloated["sarif_results_truncated"], json!(true));

        // Batch pruning handles >10k scalar keys cleanly and preserves metadata.
        let mut many_keys = serde_json::Map::new();
        for i in 0..12_000 {
            many_keys.insert(format!("k_{i}"), json!("value-payload"));
        }
        let mut wide = json!({
            "version": "2.1.0",
            "sarif_results_truncated": true,
            "meta": Value::Object(many_keys),
        });
        prune_oversized_nested_fields(&mut wide, 64 * 1024);
        assert!(json_byte_len(&wide) <= 64 * 1024);
        assert_eq!(wide["version"], json!("2.1.0"));
        assert_eq!(wide["sarif_results_truncated"], json!(true));

        // SessionCache crosswalk cap (MAX_CROSSWALKS_PER_ENTRY = 8) & byte bound (MAX_CACHE_TOTAL_BYTES = 64 MiB).
        let mut cache = SessionCache::default();
        let sd = Path::new("/tmp/appsec-cache-state");
        let p0 = Path::new("/tmp/appsec-cache-proj-0");
        for i in 0..10 {
            let std_name = format!("std-{i}");
            cache.insert_with_kind(
                sd,
                Some(p0),
                CacheKind::Crosswalk(&std_name),
                &json!({ "standard": std_name, "frameworks": [{ "id": i }] }),
            );
        }
        let key0 = CacheKey {
            state_dir: cache_path_key(sd),
            project: cache_path_key(p0),
            scope: String::new(),
        };
        let entry0 = cache.entries.get(&key0).unwrap();
        assert!(entry0.crosswalks.len() <= MAX_CROSSWALKS_PER_ENTRY);
        assert!(entry0.crosswalk_order.len() <= MAX_CROSSWALKS_PER_ENTRY);
        assert!(!entry0.crosswalks.contains_key("std-0"));
        assert!(entry0.crosswalks.contains_key("std-9"));

        let big_finding = "F".repeat(12 * 1024);
        let big_payload = json!({
            "findings": vec![json!({ "id": "f", "blob": big_finding }); 1024]
        });
        for idx in 1..=6 {
            let proj_i = PathBuf::from(format!("/tmp/appsec-cache-proj-{idx}"));
            cache.insert_with_kind(sd, Some(&proj_i), CacheKind::Scan, &big_payload);
        }
        assert!(cache.total_bytes <= MAX_CACHE_TOTAL_BYTES);
        assert!(cache.entries.len() < 7);

        // ByteCounter saturating addition near usize::MAX.
        let mut counter = ByteCounter(usize::MAX - 3);
        let written = std::io::Write::write(&mut counter, b"hello world").unwrap();
        assert_eq!(written, 11);
        assert_eq!(counter.0, usize::MAX);
    }
}
