//! True-LRU session cache for UI pagination/lookup, payload filtering, and 768 KiB budget enforcement.

use serde_json::{Map, Value, json};
use std::{
    collections::HashMap,
    path::Path,
    sync::{LazyLock, Mutex},
};

pub(super) const MAX_STRUCTURED_BYTES: usize = 768 * 1024;
pub(super) const MAX_CACHE_ENTRIES: usize = 16;

#[derive(Clone, Default)]
pub(super) struct CachedEntry {
    pub state_dir: String,
    pub project: Option<String>,
    pub scan_or_gate: Option<Value>,
    pub portfolio: Option<Value>,
}

#[derive(Default)]
struct SessionCache {
    order: Vec<String>,
    entries: HashMap<String, CachedEntry>,
    latest_scan_key: Option<String>,
    latest_portfolio_key: Option<String>,
}

static SESSION_CACHE: LazyLock<Mutex<SessionCache>> =
    LazyLock::new(|| Mutex::new(SessionCache::default()));

impl SessionCache {
    fn touch(&mut self, key: &str) {
        if let Some(pos) = self.order.iter().position(|k| k == key) {
            self.order.remove(pos);
        }
        self.order.push(key.to_string());
    }

    fn evict_lru_if_full(&mut self) {
        while self.order.len() >= MAX_CACHE_ENTRIES {
            let oldest = self.order.remove(0);
            self.entries.remove(&oldest);
            if self.latest_scan_key.as_deref() == Some(oldest.as_str()) {
                self.latest_scan_key = None;
            }
            if self.latest_portfolio_key.as_deref() == Some(oldest.as_str()) {
                self.latest_portfolio_key = None;
            }
        }
    }

    fn insert_payload(
        &mut self,
        state_dir: &Path,
        project: Option<&Path>,
        is_portfolio: bool,
        payload: &Value,
    ) {
        let key = state_dir.display().to_string();
        let proj_str = project.map(|p| p.display().to_string());
        if !self.entries.contains_key(&key) {
            self.evict_lru_if_full();
        }
        self.touch(&key);
        let entry = self
            .entries
            .entry(key.clone())
            .or_insert_with(|| CachedEntry {
                state_dir: key.clone(),
                ..CachedEntry::default()
            });
        if proj_str.is_some() {
            entry.project = proj_str;
        } else if entry.project.is_none() {
            entry.project = payload
                .get("project")
                .and_then(Value::as_str)
                .map(str::to_string);
        }
        if is_portfolio {
            entry.portfolio = Some(payload.clone());
            self.latest_portfolio_key = Some(key);
        } else {
            entry.scan_or_gate = Some(payload.clone());
            self.latest_scan_key = Some(key);
        }
    }

    fn lookup_rule_and_file(
        &mut self,
        state_dir: &Path,
        finding_id: &str,
    ) -> Option<(String, String)> {
        let key = state_dir.display().to_string();
        if self.entries.contains_key(&key) {
            self.touch(&key);
        }
        let entry = self.entries.get(&key)?;
        let scan_val = entry.scan_or_gate.as_ref()?;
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
    }

    fn resolve_for_ui(
        &mut self,
        resolved_state: Option<&Path>,
        project: Option<&Path>,
        kind: &str,
    ) -> Option<CachedEntry> {
        let matched_key = resolved_state
            .map(|sd| sd.display().to_string())
            .filter(|k| self.entries.contains_key(k))
            .or_else(|| {
                project.and_then(|proj| {
                    let p_str = proj.display().to_string();
                    self.order.iter().rev().find_map(|k| {
                        let e = self.entries.get(k)?;
                        let has_kind = match kind {
                            "portfolio" => e.portfolio.is_some(),
                            _ => e.scan_or_gate.is_some(),
                        };
                        if has_kind && e.project.as_deref() == Some(p_str.as_str()) {
                            Some(k.clone())
                        } else {
                            None
                        }
                    })
                })
            })
            .or_else(|| {
                if kind == "portfolio" {
                    self.latest_portfolio_key.clone()
                } else {
                    self.latest_scan_key.clone()
                }
            })?;
        self.touch(&matched_key);
        self.entries.get(&matched_key).cloned()
    }
}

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
    finding_id: &str,
) -> Option<(String, String)> {
    let mut cache = SESSION_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    cache.lookup_rule_and_file(state_dir, finding_id)
}

pub(super) fn resolve_cached_entry_for_ui(
    resolved_state: Option<&Path>,
    project: Option<&Path>,
    kind: &str,
) -> Option<CachedEntry> {
    let mut cache = SESSION_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    cache.resolve_for_ui(resolved_state, project, kind)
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

pub(super) fn filter_findings_payload(mut val: Value, args: &Value) -> Value {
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
        .map(|n| n as usize);
    let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;

    let Some(orig_findings) = val.get("findings").and_then(Value::as_array).cloned() else {
        return enforce_payload_budget(val);
    };
    let total_findings = orig_findings.len();
    let has_controls = summary_only || min_sev.is_some() || limit.is_some() || offset > 0;
    if !has_controls {
        return enforce_payload_budget(val);
    }

    let mut filtered: Vec<Value> = if let Some(min_rank) = min_sev {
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

    let (slice, truncated) = if summary_only {
        (Vec::new(), total_findings > 0)
    } else {
        let start = offset.min(filtered_total);
        let end = match limit {
            Some(lim) => start.saturating_add(lim).min(filtered_total),
            None => filtered_total,
        };
        let is_trunc = start > 0 || end < filtered_total || filtered_total < total_findings;
        (filtered.drain(start..end).collect(), is_trunc)
    };
    let returned = slice.len();

    if let Some(obj) = val.as_object_mut() {
        obj.insert("findings".to_string(), Value::Array(slice));
        obj.insert("total_findings".to_string(), json!(total_findings));
        obj.insert("filtered_findings".to_string(), json!(filtered_total));
        obj.insert("returned_findings".to_string(), json!(returned));
        if offset > 0 {
            obj.insert("offset".to_string(), json!(offset));
        }
        if summary_only {
            obj.insert("summary_only".to_string(), json!(true));
            if let Some(sa) = obj.get_mut("secret_audit").and_then(Value::as_object_mut)
                && let Some(receipts) = sa.get("receipts").and_then(Value::as_array)
            {
                let count = receipts.len();
                sa.insert("receipts_count".to_string(), json!(count));
                sa.insert("receipts".to_string(), json!([]));
            }
        }
        obj.insert("truncated".to_string(), json!(truncated));
        if truncated {
            obj.insert("ui_page_available".to_string(), json!(true));
        }
    }

    enforce_payload_budget(val)
}

pub(super) fn filter_named_array_payload(mut val: Value, key: &str, args: &Value) -> Value {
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
        .map(|n| n as usize);
    let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;

    let Some(orig) = val.get(key).and_then(Value::as_array).cloned() else {
        return enforce_payload_budget(val);
    };
    let total = orig.len();
    if !(summary_only || min_sev.is_some() || limit.is_some() || offset > 0) {
        return enforce_payload_budget(val);
    }

    let mut filtered: Vec<Value> = if let Some(min_rank) = min_sev {
        orig.into_iter()
            .filter(|item| {
                let sev = item
                    .get("severity")
                    .or_else(|| item.get("max_severity"))
                    .or_else(|| item.get("risk_level"))
                    .and_then(Value::as_str);
                sev.is_none_or(|s| severity_rank(s) >= min_rank)
            })
            .collect()
    } else {
        orig
    };
    let filtered_total = filtered.len();
    let (slice, truncated) = if summary_only {
        (Vec::new(), total > 0)
    } else {
        let start = offset.min(filtered_total);
        let end = match limit {
            Some(lim) => start.saturating_add(lim).min(filtered_total),
            None => filtered_total,
        };
        (
            filtered.drain(start..end).collect(),
            start > 0 || end < filtered_total || filtered_total < total,
        )
    };
    let returned = slice.len();
    if let Some(obj) = val.as_object_mut() {
        obj.insert(key.to_string(), Value::Array(slice));
        obj.insert(format!("total_{key}"), json!(total));
        obj.insert(format!("returned_{key}"), json!(returned));
        obj.insert("truncated".to_string(), json!(truncated));
        if truncated && key == "projects" {
            obj.insert("ui_page_available".to_string(), json!(true));
        }
    }
    enforce_payload_budget(val)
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
        if serde_json::to_vec(val).is_ok_and(|v| v.len() <= max_bytes) {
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

fn truncate_str_field(obj: &mut Map<String, Value>, field: &str, max_len: usize) {
    if let Some(s) = obj.get(field).and_then(Value::as_str).map(str::to_string)
        && s.len() > max_len
    {
        let suffix = "\n... [truncated to fit 768 KiB MCP budget]";
        let target = max_len.saturating_sub(suffix.len());
        let mut end = target.min(s.len());
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        let prefix = &s[..end];
        obj.insert(field.to_string(), json!(format!("{prefix}{suffix}")));
        obj.insert("truncated".to_string(), json!(true));
    }
}

pub(super) fn enforce_payload_budget(mut val: Value) -> Value {
    if serde_json::to_vec(&val).is_ok_and(|v| v.len() <= MAX_STRUCTURED_BYTES) {
        return val;
    }

    if let Some((total, kept)) = shrink_array_to_budget(&mut val, "/findings", MAX_STRUCTURED_BYTES)
        && kept < total
        && let Some(obj) = val.as_object_mut()
    {
        obj.entry("total_findings").or_insert_with(|| json!(total));
        obj.insert("returned_findings".to_string(), json!(kept));
        obj.insert("truncated".to_string(), json!(true));
        obj.insert("ui_page_available".to_string(), json!(true));
    }
    if serde_json::to_vec(&val).is_ok_and(|v| v.len() <= MAX_STRUCTURED_BYTES) {
        return val;
    }

    for (ptr, key_name, ui_avail) in [
        ("/secret_audit/receipts", "receipts", true),
        ("/projects", "projects", true),
        ("/portfolio/projects", "projects", false),
        ("/checks", "checks", false),
        ("/probes", "probes", false),
        ("/results", "results", false),
        ("/controls", "controls", false),
        ("/items", "items", false),
        ("/feeds", "feeds", false),
    ] {
        if let Some((total, kept)) = shrink_array_to_budget(&mut val, ptr, MAX_STRUCTURED_BYTES)
            && kept < total
            && let Some(obj) = val.as_object_mut()
        {
            if !ptr[1..].contains('/') {
                obj.entry(format!("total_{key_name}"))
                    .or_insert_with(|| json!(total));
                obj.insert(format!("returned_{key_name}"), json!(kept));
            }
            obj.insert("truncated".to_string(), json!(true));
            if ui_avail {
                obj.insert("ui_page_available".to_string(), json!(true));
            }
        }
        if serde_json::to_vec(&val).is_ok_and(|v| v.len() <= MAX_STRUCTURED_BYTES) {
            return val;
        }
    }

    for field in [
        "markdown",
        "template",
        "raw_output",
        "diff",
        "patch",
        "stdout",
        "stderr",
    ] {
        if let Some(obj) = val.as_object_mut() {
            truncate_str_field(obj, field, MAX_STRUCTURED_BYTES / 2);
        }
        if serde_json::to_vec(&val).is_ok_and(|v| v.len() <= MAX_STRUCTURED_BYTES) {
            return val;
        }
    }

    // Final guarantee for arbitrary oversized arrays/strings not matching known keys.
    if let Some(obj) = val.as_object_mut() {
        let keys: Vec<String> = obj.keys().cloned().collect();
        for key in keys {
            if serde_json::to_vec(obj).is_ok_and(|v| v.len() <= MAX_STRUCTURED_BYTES) {
                break;
            }
            let val_ref = &obj[&key];
            if val_ref.is_array() || val_ref.is_object() {
                if let Some(len) = val_ref.as_array().map(Vec::len) {
                    obj.insert(key, json!([]));
                    obj.insert("truncated".to_string(), json!(true));
                    obj.entry("dropped_items").or_insert_with(|| json!(len));
                }
            } else if val_ref.is_string() {
                truncate_str_field(obj, &key, 4096);
            }
        }
    }
    val
}

pub(super) fn cap_sarif_budget(mut val: Value) -> (Value, bool) {
    if serde_json::to_vec(&val).is_ok_and(|v| v.len() <= MAX_STRUCTURED_BYTES) {
        return (val, false);
    }
    let runs_len = val
        .get("runs")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let mut trimmed = false;
    for idx in 0..runs_len {
        let ptr = format!("/runs/{idx}/results");
        if let Some((total, kept)) = shrink_array_to_budget(&mut val, &ptr, MAX_STRUCTURED_BYTES)
            && kept < total
        {
            trimmed = true;
        }
        if serde_json::to_vec(&val).is_ok_and(|v| v.len() <= MAX_STRUCTURED_BYTES) {
            return (val, trimmed);
        }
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
        assert_eq!(hit0.scan_or_gate.unwrap()["findings"][0]["id"], "id-0");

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
}
