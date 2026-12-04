#!/usr/bin/env python3
"""Validate all AppSec Cockpit tri-host manifests, hook schemas, rules, and parity."""

from __future__ import annotations

import ast
import json
import os
import pathlib
import re
import subprocess
import sys

EXPECTED_ANTIGRAVITY_PLUGIN_KEYS = {
    "name",
    "displayName",
    "version",
    "description",
    "logo",
    "suggestedPrompts",
    "author",
    "homepage",
    "repository",
    "disabled",
}

NO_OP_HOOK_SUBCOMMANDS = {
    "pre-subagent",
    "post-write-edit",
    "post-subagent",
    "subagent-stop",
    "stop",
}

VALID_CLAUDE_EVENTS = {
    "SessionStart",
    "UserPromptSubmit",
    "PreToolUse",
    "PostToolUse",
    "SubagentStart",
    "SubagentStop",
    "Stop",
    "Notification",
    "PreCompact",
}

VALID_CODEX_EVENTS = {
    "SessionStart",
    "UserPromptSubmit",
    "PreToolUse",
    "PostToolUse",
    "Stop",
}

VALID_ANTIGRAVITY_EVENTS = {
    "SessionStart",
    "PreToolUse",
    "PostToolUse",
    "PreInvocation",
    "PostInvocation",
    "Stop",
}


def strip_rust_comments_preserving_strings(text: str) -> str:
    """Strip // and nested /* ... */ comments while preserving Rust strings and raw strings."""
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        # Line comment
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        # Block comment (supports nesting)
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth += 1
                    i += 2
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if text[i] == "\n":
                        out.append("\n")
                    i += 1
            out.append(" ")
            continue
        # Raw string literal r"..." / r#"..."# / br"..." / cr#"..."#
        if ch in ("r", "b", "c"):
            j = i
            if text[j] in ("b", "c") and j + 1 < n and text[j + 1] == "r":
                j += 1
            if text[j] == "r":
                k = j + 1
                while k < n and text[k] == "#":
                    k += 1
                if k < n and text[k] == '"' and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
                    hashes = "#" * (k - (j + 1))
                    close_seq = '"' + hashes
                    out.append(text[i : k + 1])
                    i = k + 1
                    end = text.find(close_seq, i)
                    if end == -1:
                        out.append(text[i:])
                        break
                    out.append(text[i : end + len(close_seq)])
                    i = end + len(close_seq)
                    continue
        # Normal string literal "..." (or b"..." / c"...")
        if ch == '"':
            out.append(ch)
            i += 1
            while i < n:
                c = text[i]
                out.append(c)
                if c == "\\":
                    if i + 1 < n:
                        out.append(text[i + 1])
                        i += 2
                    else:
                        i += 1
                    continue
                i += 1
                if c == '"':
                    break
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def extract_rust_delimited_block(clean_text: str, anchor_pattern: str, open_ch: str = "{", close_ch: str = "}") -> str:
    """Extract balanced {...} or [...] block starting at the delimiter matched by anchor_pattern."""
    m = re.search(anchor_pattern, clean_text, re.DOTALL)
    if not m:
        raise AssertionError(f"Unable to locate Rust block matching `{anchor_pattern}`")
    start = m.end() - 1
    if clean_text[start] != open_ch:
        raise AssertionError(f"Anchor `{anchor_pattern}` did not end on `{open_ch}`")
    depth = 0
    n = len(clean_text)
    i = start
    while i < n:
        ch = clean_text[i]
        if ch == '"':
            i += 1
            while i < n:
                if clean_text[i] == "\\":
                    i += 2
                elif clean_text[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
            continue
        if ch == "r":
            k = i + 1
            while k < n and clean_text[k] == "#":
                k += 1
            if k < n and clean_text[k] == '"' and (i == 0 or not (clean_text[i - 1].isalnum() or clean_text[i - 1] == "_")):
                close_seq = '"' + ("#" * (k - (i + 1)))
                end = clean_text.find(close_seq, k + 1)
                if end == -1:
                    break
                i = end + len(close_seq)
                continue
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return clean_text[start + 1 : i]
        i += 1
    raise AssertionError(f"Unterminated Rust `{open_ch}...{close_ch}` block for `{anchor_pattern}`")


def parse_schema_mcp_tools(repo_root: pathlib.Path) -> tuple[list[str], list[str]]:
    schema_path = repo_root / "plugins" / "appsec-cockpit" / "src" / "mcp" / "schema.rs"
    clean = strip_rust_comments_preserving_strings(schema_path.read_text(encoding="utf-8"))
    ui_const_names = (
        "UI_PAGE_TOOL_NAME",
        "UI_STATE_GET_TOOL_NAME",
        "UI_STATE_SET_TOOL_NAME",
        "UI_HISTORY_TOOL_NAME",
    )
    ui_tools: list[str] = []
    for cname in ui_const_names:
        ui_match = re.search(rf'pub\s+const\s+{cname}:\s*&str\s*=\s*"([^"]+)"', clean)
        if not ui_match:
            raise AssertionError(f"Unable to parse {cname} from schema.rs")
        ui_tools.append(ui_match.group(1))
    block = extract_rust_delimited_block(
        clean,
        r"pub\s+fn\s+tools_list\(\)\s*->\s*Vec<Value>\s*\{",
        "{",
        "}",
    )
    model_tools = re.findall(r'name:\s*"(appsec_[a-z0-9_]+)"', block)
    if len(model_tools) != 14 or len(set(model_tools)) != 14:
        raise AssertionError(
            f"Expected 14 unique model MCP tools in schema.rs, found {len(model_tools)}: {model_tools}"
        )
    for cname in ui_const_names:
        if not re.search(rf'\bname:\s*{cname}\b', block):
            raise AssertionError(f"schema.rs tools_list() missing {cname} entry")
    return model_tools, ui_tools


def split_matcher_tokens(matcher: str, rel: str) -> set[str]:
    if not (matcher.startswith("^(") and matcher.endswith(")$")):
        raise AssertionError(f"{rel} matcher must be anchored as `^(...)$`: {matcher!r}")
    inner = matcher[2:-2]
    tokens = {tok.strip() for tok in inner.split("|") if tok.strip()}
    if not tokens:
        raise AssertionError(f"{rel} matcher has no tool tokens: {matcher!r}")
    return tokens


def validate_handler_entry(rel: str, handler: object) -> str:
    if not isinstance(handler, dict):
        raise AssertionError(f"{rel} hook handler must be an object: {handler!r}")
    htype = handler.get("type", "command")
    if htype != "command":
        raise AssertionError(f"{rel} unsupported hook handler type: {htype!r}")
    if "timeout" in handler:
        timeout = handler["timeout"]
        if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout <= 0:
            raise AssertionError(f"{rel} invalid hook timeout: {timeout!r}")
    cmd = handler.get("command", "")
    if not isinstance(cmd, str) or not cmd.strip():
        raise AssertionError(f"{rel} hook handler missing command")
    return cmd


def load_json(repo_root: pathlib.Path, rel: str) -> dict:
    path = repo_root / rel
    if not path.is_file():
        raise AssertionError(f"Missing JSON file: {rel}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise AssertionError(f"Invalid JSON in {rel}: {exc}") from exc
    if not isinstance(data, dict):
        raise AssertionError(f"Expected top-level JSON object in {rel}")
    print(f"[OK] JSON parsed: {rel}")
    return data


def assert_contained_path(
    base: pathlib.Path,
    raw_rel: object,
    ctx: str,
    *,
    require_file: bool = False,
    require_dir: bool = False,
) -> pathlib.Path:
    if not isinstance(raw_rel, str) or not raw_rel.strip():
        raise AssertionError(f"{ctx}: missing relative path")
    p_rel = pathlib.Path(raw_rel)
    if p_rel.is_absolute():
        raise AssertionError(f"{ctx}: path must be relative, got {raw_rel!r}")
    base_resolved = base.resolve()
    resolved = (base / p_rel).resolve()
    try:
        resolved.relative_to(base_resolved)
    except ValueError as exc:
        raise AssertionError(f"{ctx}: path `{raw_rel}` escapes `{base}`") from exc
    if require_file and not resolved.is_file():
        raise AssertionError(f"{ctx}: missing file `{raw_rel}` -> `{resolved}`")
    if require_dir and not resolved.is_dir():
        raise AssertionError(f"{ctx}: missing directory `{raw_rel}` -> `{resolved}`")
    if not (require_file or require_dir) and not resolved.exists():
        raise AssertionError(f"{ctx}: missing path `{raw_rel}` -> `{resolved}`")
    return resolved


def read_cargo_version(repo_root: pathlib.Path) -> str:
    cargo_toml = repo_root / "plugins" / "appsec-cockpit" / "Cargo.toml"
    text = cargo_toml.read_text(encoding="utf-8")
    match = re.search(r'^version\s*=\s*"([^"]+)"', text, re.MULTILINE)
    if not match:
        raise AssertionError("Unable to parse version from plugins/appsec-cockpit/Cargo.toml")
    return match.group(1)


def read_launcher_var(path: pathlib.Path, var_name: str) -> str:
    text = path.read_text(encoding="utf-8")
    match = re.search(rf'^{re.escape(var_name)}="([^"]+)"', text, re.MULTILINE)
    if not match:
        raise AssertionError(f"Unable to parse {var_name} from {path}")
    return match.group(1)


def read_rust_const(path: pathlib.Path, const_name: str) -> str:
    clean = strip_rust_comments_preserving_strings(path.read_text(encoding="utf-8"))
    match = re.search(
        rf'pub\s+const\s+{re.escape(const_name)}:\s*&str\s*=\s*"([^"]+)"',
        clean,
        re.DOTALL,
    )
    if not match:
        raise AssertionError(f"Unable to parse {const_name} from {path}")
    return match.group(1)


def read_launcher_version(path: pathlib.Path) -> str:
    return read_launcher_var(path, "VERSION")


def assert_no_noop_hooks(rel: str, commands: list[str]) -> None:
    for cmd in commands:
        for noop in NO_OP_HOOK_SUBCOMMANDS:
            if re.search(rf"\b{re.escape(noop)}\b", cmd):
                raise AssertionError(f"{rel} still registers no-op handler `{noop}`: {cmd}")


def validate_claude_hooks(data: dict) -> None:
    rel = "plugins/appsec-cockpit/hooks/hooks.json"
    hooks = data.get("hooks")
    if not isinstance(hooks, dict):
        raise AssertionError(f"{rel} missing top-level `hooks`")
    unknown_events = set(hooks.keys()) - VALID_CLAUDE_EVENTS
    if unknown_events:
        raise AssertionError(f"{rel} unknown hook events: {sorted(unknown_events)}")
    for event in ("SessionStart", "UserPromptSubmit", "PreToolUse"):
        if not isinstance(hooks.get(event), list) or not hooks[event]:
            raise AssertionError(f"hooks.json missing `{event}` entries")

    pre = hooks["PreToolUse"]
    matchers = {entry.get("matcher"): entry for entry in pre}
    if "^(Bash)$" not in matchers:
        raise AssertionError("hooks.json PreToolUse missing `^(Bash)$` matcher")
    if "^(Read|Grep|Glob)$" not in matchers:
        raise AssertionError("hooks.json PreToolUse missing `^(Read|Grep|Glob)$` matcher")
    if "^(Write|Edit|MultiEdit|NotebookEdit)$" not in matchers:
        raise AssertionError("hooks.json PreToolUse missing `^(Write|Edit|MultiEdit|NotebookEdit)$` write matcher")
    for m in matchers:
        split_matcher_tokens(m, rel)

    all_cmds: list[str] = []
    for event_name, event_entries in hooks.items():
        if not isinstance(event_entries, list) or not event_entries:
            raise AssertionError(f"{rel} event `{event_name}` must be a non-empty list")
        for group in event_entries:
            group_hooks = group.get("hooks") if isinstance(group, dict) else None
            if not isinstance(group_hooks, list) or not group_hooks:
                raise AssertionError(f"{rel} event `{event_name}` group missing non-empty `hooks` array")
            for handler in group_hooks:
                cmd = validate_handler_entry(rel, handler)
                if "${CLAUDE_PLUGIN_ROOT}" not in cmd:
                    raise AssertionError(f"hooks.json command missing ${{CLAUDE_PLUGIN_ROOT}}: {cmd}")
                all_cmds.append(cmd)
    assert_no_noop_hooks(rel, all_cmds)


def validate_codex_hooks(data: dict) -> None:
    rel = "plugins/appsec-cockpit/hooks/codex-hooks.json"
    hooks = data.get("hooks")
    if not isinstance(hooks, dict):
        raise AssertionError(f"{rel} missing top-level `hooks`")
    unknown_events = set(hooks.keys()) - VALID_CODEX_EVENTS
    if unknown_events:
        raise AssertionError(f"{rel} unknown hook events: {sorted(unknown_events)}")
    for event in ("SessionStart", "UserPromptSubmit", "PreToolUse"):
        if not isinstance(hooks.get(event), list) or not hooks[event]:
            raise AssertionError(f"codex-hooks.json missing `{event}` entries")

    pre = hooks["PreToolUse"]
    matcher_tokens: set[str] = set()
    all_cmds: list[str] = []
    for group in pre:
        matcher = group.get("matcher")
        if not isinstance(matcher, str) or not matcher.strip():
            raise AssertionError("codex-hooks.json PreToolUse group missing non-empty `matcher`")
        matcher_tokens.update(split_matcher_tokens(matcher, rel))
        group_hooks = group.get("hooks")
        if not isinstance(group_hooks, list) or not group_hooks:
            raise AssertionError("codex-hooks.json PreToolUse group missing non-empty `hooks` array")
        for handler in group_hooks:
            cmd = validate_handler_entry(rel, handler)
            if "${PLUGIN_ROOT}" not in cmd:
                raise AssertionError(f"codex-hooks.json command missing ${{PLUGIN_ROOT}}: {cmd}")
            all_cmds.append(cmd)

    for required_tool in (
        "Bash",
        "exec_command",
        "shell",
        "shell_command",
        "local_shell",
        "write_stdin",
        "Read",
        "Grep",
        "Glob",
        "read_file",
        "grep_search",
        "find_by_name",
        "view_file",
        "view_file_outline",
        "view_code_item",
        "grep_files",
        "find_files",
        "list_dir",
        "Edit",
        "MultiEdit",
        "Write",
        "NotebookEdit",
        "apply_patch",
        "write_file",
        "edit_file",
    ):
        if required_tool not in matcher_tokens:
            raise AssertionError(f"codex-hooks.json PreToolUse matchers missing `{required_tool}`")

    for event_name, groups in hooks.items():
        if event_name == "PreToolUse":
            continue
        if not isinstance(groups, list) or not groups:
            raise AssertionError(f"codex-hooks.json `{event_name}` must be a non-empty list")
        for group in groups:
            group_hooks = group.get("hooks") if isinstance(group, dict) else None
            if not isinstance(group_hooks, list) or not group_hooks:
                raise AssertionError(f"codex-hooks.json `{event_name}` group missing non-empty `hooks` array")
            for handler in group_hooks:
                cmd = validate_handler_entry(rel, handler)
                if "${PLUGIN_ROOT}" not in cmd:
                    raise AssertionError(
                        f"codex-hooks.json `{event_name}` command missing ${{PLUGIN_ROOT}}: {cmd}"
                    )
                all_cmds.append(cmd)
    assert_no_noop_hooks(rel, all_cmds)


def validate_antigravity_hooks(data: dict) -> None:
    rel = "antigravity/appsec-cockpit/hooks.json"
    if not data or "hooks" in data:
        raise AssertionError("antigravity/appsec-cockpit/hooks.json must map hook names at top level")
    all_cmds: list[str] = []
    saw_pre = False
    saw_session_start = False
    for hook_name, cfg in data.items():
        if not isinstance(cfg, dict):
            raise AssertionError(f"antigravity hooks.json `{hook_name}` must be an object")
        for key, val in cfg.items():
            if key == "enabled":
                if val is not True:
                    raise AssertionError(f"antigravity hooks.json `{hook_name}.enabled` must be boolean `true`, got {val!r}")
                continue
            if key not in VALID_ANTIGRAVITY_EVENTS:
                raise AssertionError(f"antigravity hooks.json unknown event `{key}`")
            if key == "PreInvocation":
                raise AssertionError(
                    "antigravity hooks.json should not register redundant per-LLM-call `PreInvocation`"
                )
            if not isinstance(val, list) or not val:
                raise AssertionError(f"antigravity hooks.json `{hook_name}.{key}` must be a non-empty list")

        if "SessionStart" in cfg:
            saw_session_start = True
            for h in cfg["SessionStart"]:
                all_cmds.append(validate_handler_entry(rel, h))
        if "PreToolUse" in cfg:
            saw_pre = True
            matcher_tokens: set[str] = set()
            for group in cfg["PreToolUse"]:
                m = group.get("matcher", "")
                if not isinstance(m, str) or not m.strip():
                    raise AssertionError("antigravity hooks.json PreToolUse group missing `matcher`")
                matcher_tokens.update(split_matcher_tokens(m, rel))
                group_hooks = group.get("hooks")
                if not isinstance(group_hooks, list) or not group_hooks:
                    raise AssertionError("antigravity hooks.json PreToolUse group missing non-empty `hooks` array")
                for h in group_hooks:
                    all_cmds.append(validate_handler_entry(rel, h))
            for req in (
                "run_command",
                "send_command_input",
                "read_file",
                "view_file",
                "view_file_outline",
                "view_code_item",
                "grep_search",
                "find_by_name",
                "list_dir",
                "write_to_file",
                "write_file",
                "replace_file_content",
                "edit_file",
                "multi_replace_file_content",
                "notebook_edit",
            ):
                if req not in matcher_tokens:
                    raise AssertionError(f"antigravity hooks.json PreToolUse missing `{req}`")
        for other_event in ("PostToolUse", "PostInvocation", "Stop"):
            if other_event in cfg:
                for entry in cfg[other_event]:
                    if isinstance(entry, dict) and "hooks" in entry:
                        group_hooks = entry["hooks"]
                        if not isinstance(group_hooks, list) or not group_hooks:
                            raise AssertionError(
                                f"antigravity hooks.json `{other_event}` group missing non-empty `hooks` array"
                            )
                        for h in group_hooks:
                            all_cmds.append(validate_handler_entry(rel, h))
                    else:
                        all_cmds.append(validate_handler_entry(rel, entry))
    if not (saw_session_start and saw_pre):
        raise AssertionError("antigravity hooks.json must include SessionStart and PreToolUse")
    for cmd in all_cmds:
        if "${PLUGIN_ROOT}" in cmd or "${CLAUDE_PLUGIN_ROOT}" in cmd:
            raise AssertionError(
                f"antigravity hooks.json command must not rely on unexpanded plugin-root vars: {cmd}"
            )
        if not cmd.startswith("./scripts/run-appsec-cockpit "):
            raise AssertionError(
                f"antigravity hooks.json command must use `./scripts/run-appsec-cockpit ...`: {cmd}"
            )
    assert_no_noop_hooks(rel, all_cmds)


def strip_fenced_code_blocks(text: str) -> str:
    lines: list[str] = []
    fence: str | None = None
    for line in text.splitlines():
        stripped = line.lstrip()
        if fence is None:
            m = re.match(r"^(`{3,}|~{3,})", stripped)
            if m:
                fence = m.group(1)[0]
                continue
            lines.append(line)
        else:
            if stripped.startswith(fence * 3):
                fence = None
    return "\n".join(lines)


def github_heading_slug(title: str) -> str:
    cleaned = title.replace("`", "").strip().lower()
    cleaned = re.sub(r"[^\w\s-]", "", cleaned)
    return cleaned.replace(" ", "-")


def validate_readme_toc_and_links(repo_root: pathlib.Path) -> None:
    readme = repo_root / "README.md"
    text_no_fence = strip_fenced_code_blocks(readme.read_text(encoding="utf-8"))
    headings = {
        github_heading_slug(m.group(1))
        for m in re.finditer(r"^#{1,6}\s+(.+)$", text_no_fence, re.MULTILINE)
    }
    for match in re.finditer(r"\[[^\]]+\]\(#([^)]+)\)", text_no_fence):
        anchor = match.group(1)
        if anchor not in headings:
            raise AssertionError(f"README.md broken TOC/heading anchor `#{anchor}`")

    repo_root_resolved = repo_root.resolve()
    for doc_rel in (
        "README.md",
        "CONTRIBUTING.md",
        "SECURITY.md",
        "CHANGELOG.md",
        "plugins/appsec-cockpit/README.md",
        "antigravity/README.md",
        "antigravity/appsec-cockpit/README.md",
    ):
        doc_path = repo_root / doc_rel
        doc_text = strip_fenced_code_blocks(doc_path.read_text(encoding="utf-8"))
        for m in re.finditer(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]*)?\)", doc_text):
            target = m.group(1).strip()
            if (
                not target
                or target.startswith(("http://", "https://", "mailto:"))
                or "<" in target
            ):
                continue
            resolved = (doc_path.parent / target).resolve()
            try:
                resolved.relative_to(repo_root_resolved)
            except ValueError as exc:
                raise AssertionError(
                    f"{doc_rel} relative link `{target}` escapes repository root"
                ) from exc
            if not resolved.exists():
                raise AssertionError(f"{doc_rel} broken relative link `{target}` -> `{resolved}`")


def validate_release_urls_and_specs(
    repo_root: pathlib.Path,
    launcher_path: pathlib.Path,
    cargo_ver: str,
    launch_cockpit_sha: str,
    launch_engine_sha: str,
) -> None:
    launcher_text = launcher_path.read_text(encoding="utf-8")
    rel_default = read_launcher_var(launcher_path, "RELEASE_URL_DEFAULT")
    if f"/v${{VERSION}}/appsec-cockpit-v${{VERSION}}-" not in rel_default and f"/v{cargo_ver}/appsec-cockpit-v{cargo_ver}-" not in rel_default:
        raise AssertionError(f"{launcher_path}: unexpected RELEASE_URL_DEFAULT: {rel_default}")

    target_urls = [
        rel_default if u == "${RELEASE_URL_DEFAULT}" else u
        for u in re.findall(r'TARGET_RELEASE_URL="([^"]+)"', launcher_text)
        if u
    ]
    if len(target_urls) < 4:
        raise AssertionError(f"{launcher_path}: expected 4 TARGET_RELEASE_URL entries")
    for url in target_urls:
        if not url.startswith("https://"):
            raise AssertionError(f"{launcher_path}: TARGET_RELEASE_URL must be https://: {url}")
        if "/v${VERSION}/appsec-cockpit-v${VERSION}-" not in url:
            raise AssertionError(f"{launcher_path}: TARGET_RELEASE_URL missing versioned archive template: {url}")

    locator_rs = repo_root / "plugins" / "appsec-cockpit" / "src" / "engine" / "locator.rs"
    rust_engine_sha = read_rust_const(locator_rs, "INFRA_ENGINE_SHA256")
    rust_engine_url = read_rust_const(locator_rs, "INFRA_ENGINE_RELEASE_URL")
    if launch_engine_sha != rust_engine_sha:
        raise AssertionError(
            f"INFRA_ENGINE_SHA256 mismatch: launcher ({launch_engine_sha}) != locator.rs ({rust_engine_sha})"
        )
    if not rust_engine_url.startswith("https://") or f"/v{cargo_ver}/infra-engine-v{cargo_ver}-" not in rust_engine_url:
        raise AssertionError(f"locator.rs INFRA_ENGINE_RELEASE_URL `{rust_engine_url}` invalid for v{cargo_ver}")

    clean_loc = strip_rust_comments_preserving_strings(locator_rs.read_text(encoding="utf-8"))
    manifest_block = extract_rust_delimited_block(
        clean_loc,
        r"pub\s+const\s+RELEASE_MANIFEST:\s*&\[ReleaseSpec\]\s*=\s*&\[",
        "[",
        "]",
    )
    spec_pat = re.compile(
        r'ReleaseSpec\s*\{\s*os:\s*"([^"]+)",\s*arch:\s*"([^"]+)",\s*version:\s*"([^"]+)",\s*archive_url:\s*([^,]+),',
        re.DOTALL,
    )
    specs = list(spec_pat.finditer(manifest_block))
    if len(specs) < 4:
        raise AssertionError(f"locator.rs RELEASE_MANIFEST parsed fewer than 4 ReleaseSpec entries ({len(specs)})")
    for m in specs:
        os_name, arch_name, spec_ver, url_expr = m.group(1), m.group(2), m.group(3), m.group(4).strip()
        if spec_ver != cargo_ver:
            raise AssertionError(
                f"locator.rs RELEASE_MANIFEST ({os_name}/{arch_name}) version {spec_ver!r} != Cargo.toml {cargo_ver!r}"
            )
        if url_expr == "INFRA_ENGINE_RELEASE_URL":
            resolved_url = rust_engine_url
        else:
            lit = re.fullmatch(r'"([^"]+)"', url_expr)
            if not lit:
                raise AssertionError(f"locator.rs RELEASE_MANIFEST unexpected archive_url expression: {url_expr}")
            resolved_url = lit.group(1)
        if not resolved_url.startswith("https://") or f"/v{cargo_ver}/infra-engine-v{cargo_ver}-" not in resolved_url:
            raise AssertionError(
                f"locator.rs RELEASE_MANIFEST ({os_name}/{arch_name}) archive_url `{resolved_url}` invalid for v{cargo_ver}"
            )

    build_sh_path = repo_root / "antigravity" / "build-antigravity.sh"
    build_sh_text = build_sh_path.read_text(encoding="utf-8")
    py_match = re.search(r"<<'PY'\n(.*)\nPY\s*$", build_sh_text, re.DOTALL)
    if not py_match:
        raise AssertionError(f"Unable to extract embedded Python from {build_sh_path}")
    try:
        ast.parse(py_match.group(1), filename=str(build_sh_path))
    except SyntaxError as exc:
        raise AssertionError(f"SyntaxError in {build_sh_path} embedded Python: {exc}") from exc

    for expected_entry in (
        f'"appsec-cockpit-v{cargo_ver}-linux-x86_64.tar.gz": "{launch_cockpit_sha}"',
        f'"infra-engine-v{cargo_ver}-linux-x86_64.tar.gz": "{launch_engine_sha}"',
    ):
        if expected_entry not in build_sh_text:
            raise AssertionError(f"antigravity/build-antigravity.sh missing checksum entry: {expected_entry}")


def main() -> int:
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    cargo_ver = read_cargo_version(repo_root)

    manifests = {
        rel: load_json(repo_root, rel)
        for rel in (
            ".claude-plugin/marketplace.json",
            ".agents/plugins/marketplace.json",
            "antigravity/marketplace.json",
            "plugins/appsec-cockpit/.claude-plugin/plugin.json",
            "plugins/appsec-cockpit/.codex-plugin/plugin.json",
            "plugins/appsec-cockpit/.mcp.json",
            "plugins/appsec-cockpit/.codex-mcp.json",
            "plugins/appsec-cockpit/hooks/hooks.json",
            "plugins/appsec-cockpit/hooks/codex-hooks.json",
            "antigravity/appsec-cockpit/plugin.json",
            "antigravity/appsec-cockpit/mcp_config.json",
            "antigravity/appsec-cockpit/hooks.json",
        )
    }

    claude_mkt = manifests[".claude-plugin/marketplace.json"]
    if "dual-compatible" in json.dumps(claude_mkt).lower():
        raise AssertionError(".claude-plugin/marketplace.json must not say `dual-compatible`")
    claude_plugins = claude_mkt.get("plugins")
    if not isinstance(claude_plugins, list) or not claude_plugins:
        raise AssertionError(".claude-plugin/marketplace.json missing `plugins` array")
    claude_mkt_entry = claude_plugins[0]
    if claude_mkt_entry.get("name") != "appsec-cockpit":
        raise AssertionError(".claude-plugin/marketplace.json plugin name must be `appsec-cockpit`")
    if not str(claude_mkt_entry.get("description", "")).strip():
        raise AssertionError(".claude-plugin/marketplace.json missing plugin description")
    if claude_mkt_entry.get("version") != cargo_ver:
        raise AssertionError(".claude-plugin/marketplace.json version mismatch")
    if claude_mkt_entry.get("category") != "security":
        raise AssertionError(".claude-plugin/marketplace.json category must be `security`")
    assert_contained_path(
        repo_root,
        claude_mkt_entry.get("source"),
        ".claude-plugin/marketplace.json source",
        require_dir=True,
    )

    codex_mkt = manifests[".agents/plugins/marketplace.json"]
    codex_plugins = codex_mkt.get("plugins")
    if not isinstance(codex_plugins, list) or not codex_plugins:
        raise AssertionError(".agents/plugins/marketplace.json missing `plugins` array")
    codex_entry = codex_plugins[0]
    if codex_entry.get("name") != "appsec-cockpit":
        raise AssertionError(".agents/plugins/marketplace.json plugin name must be `appsec-cockpit`")
    if "authentication" in codex_entry.get("policy", {}):
        raise AssertionError(".agents/plugins/marketplace.json must not set policy.authentication")
    if codex_entry.get("policy", {}).get("installation") != "AVAILABLE":
        raise AssertionError(".agents/plugins/marketplace.json expected policy.installation == AVAILABLE")
    if codex_entry.get("category") != "security":
        raise AssertionError(".agents/plugins/marketplace.json category must be `security`")
    assert_contained_path(
        repo_root,
        codex_entry.get("source", {}).get("path"),
        ".agents/plugins/marketplace.json source.path",
        require_dir=True,
    )

    agy_mkt = manifests["antigravity/marketplace.json"]
    if not str(agy_mkt.get("owner", {}).get("name", "")).strip():
        raise AssertionError("antigravity/marketplace.json missing owner.name")
    if not str(agy_mkt.get("owner", {}).get("url", "")).startswith("https://"):
        raise AssertionError("antigravity/marketplace.json missing owner.url")
    agy_plugins = agy_mkt.get("plugins")
    if not isinstance(agy_plugins, list) or not agy_plugins:
        raise AssertionError("antigravity/marketplace.json missing `plugins` array")
    agy_entry = agy_plugins[0]
    if agy_entry.get("name") != "appsec-cockpit":
        raise AssertionError("antigravity/marketplace.json plugin name must be `appsec-cockpit`")
    if not str(agy_entry.get("description", "")).strip():
        raise AssertionError("antigravity/marketplace.json missing description")
    for field in ("homepage", "repository"):
        if not str(agy_entry.get(field, "")).startswith("https://"):
            raise AssertionError(f"antigravity/marketplace.json missing `{field}`")
    if agy_entry.get("version") != cargo_ver:
        raise AssertionError("antigravity/marketplace.json version mismatch")
    if agy_entry.get("category") != "security":
        raise AssertionError("antigravity/marketplace.json category must be `security`")
    if agy_entry.get("source", {}).get("source") != "url":
        raise AssertionError("antigravity/marketplace.json source.source must be `url`")
    sha = agy_entry.get("source", {}).get("sha256", "")
    if not re.fullmatch(r"[0-9a-f]{64}", sha):
        raise AssertionError(f"antigravity/marketplace.json invalid sha256: {sha!r}")
    agy_url = str(agy_entry.get("source", {}).get("url", ""))
    if not agy_url.startswith("https://") or f"/v{cargo_ver}/" not in agy_url:
        raise AssertionError(f"antigravity/marketplace.json source.url `{agy_url}` invalid for v{cargo_ver}")

    claude_plug = manifests["plugins/appsec-cockpit/.claude-plugin/plugin.json"]
    if claude_plug.get("name") != "appsec-cockpit":
        raise AssertionError("plugins/appsec-cockpit/.claude-plugin/plugin.json name must be `appsec-cockpit`")
    if claude_plug.get("version") != cargo_ver:
        raise AssertionError("plugins/appsec-cockpit/.claude-plugin/plugin.json version mismatch")
    if not str(claude_plug.get("description", "")).strip():
        raise AssertionError("plugins/appsec-cockpit/.claude-plugin/plugin.json missing description")
    if not str(claude_plug.get("author", {}).get("name", "")).strip():
        raise AssertionError("plugins/appsec-cockpit/.claude-plugin/plugin.json missing author.name")
    for field in ("homepage", "repository"):
        if not str(claude_plug.get(field, "")).startswith("https://"):
            raise AssertionError(f"plugins/appsec-cockpit/.claude-plugin/plugin.json missing `{field}`")

    codex_plug = manifests["plugins/appsec-cockpit/.codex-plugin/plugin.json"]
    codex_dir = repo_root / "plugins" / "appsec-cockpit"
    if codex_plug.get("name") != "appsec-cockpit":
        raise AssertionError("plugins/appsec-cockpit/.codex-plugin/plugin.json name must be `appsec-cockpit`")
    if codex_plug.get("version") != cargo_ver:
        raise AssertionError("plugins/appsec-cockpit/.codex-plugin/plugin.json version mismatch")
    if not str(codex_plug.get("description", "")).strip():
        raise AssertionError("plugins/appsec-cockpit/.codex-plugin/plugin.json missing description")
    codex_iface = codex_plug.get("interface", {})
    if codex_iface.get("category") != "security":
        raise AssertionError(".codex-plugin/plugin.json interface.category must be `security`")
    for key in ("displayName", "shortDescription", "longDescription"):
        if not str(codex_iface.get(key, "")).strip():
            raise AssertionError(f".codex-plugin/plugin.json missing interface.{key}")
    long_desc = codex_iface.get("longDescription", "")
    if "dual-compatible" in long_desc.lower():
        raise AssertionError(".codex-plugin/plugin.json must not say `dual-compatible`")
    if "subagent" in long_desc.lower():
        raise AssertionError(".codex-plugin/plugin.json must not falsely claim Codex subagents")
    for prompt in codex_iface.get("defaultPrompt", []):
        if "/appsec-cockpit" in prompt:
            raise AssertionError(".codex-plugin/plugin.json defaultPrompt must not use Claude `/appsec-cockpit` syntax")
    assert_contained_path(codex_dir, codex_plug.get("skills"), ".codex-plugin/plugin.json skills", require_dir=True)
    for rel_key in ("mcpServers", "hooks"):
        assert_contained_path(
            codex_dir,
            codex_plug.get(rel_key),
            f".codex-plugin/plugin.json {rel_key}",
            require_file=True,
        )
    for asset_key in ("composerIcon", "logo"):
        assert_contained_path(
            codex_dir,
            codex_iface.get(asset_key),
            f".codex-plugin/plugin.json interface.{asset_key}",
            require_file=True,
        )

    claude_mcp = manifests["plugins/appsec-cockpit/.mcp.json"]["mcpServers"]["appsec-cockpit"]
    if "${CLAUDE_PLUGIN_ROOT}" not in claude_mcp.get("command", "") or claude_mcp.get("args") != ["mcp"]:
        raise AssertionError("plugins/appsec-cockpit/.mcp.json invalid configuration")

    codex_mcp = manifests["plugins/appsec-cockpit/.codex-mcp.json"]["mcpServers"]["appsec-cockpit"]
    if (
        codex_mcp.get("command") != "./scripts/run-appsec-cockpit"
        or codex_mcp.get("cwd") != "."
        or codex_mcp.get("args") != ["mcp"]
    ):
        raise AssertionError("plugins/appsec-cockpit/.codex-mcp.json invalid configuration")

    agy_plug = manifests["antigravity/appsec-cockpit/plugin.json"]
    agy_dir = repo_root / "antigravity" / "appsec-cockpit"
    unknown_keys = set(agy_plug.keys()) - EXPECTED_ANTIGRAVITY_PLUGIN_KEYS
    if unknown_keys:
        raise AssertionError(f"antigravity/appsec-cockpit/plugin.json has unsupported keys: {sorted(unknown_keys)}")
    if agy_plug.get("name") != "appsec-cockpit":
        raise AssertionError("antigravity/appsec-cockpit/plugin.json name must be `appsec-cockpit`")
    for req_str in ("displayName", "description"):
        if not isinstance(agy_plug.get(req_str), str) or not agy_plug[req_str].strip():
            raise AssertionError(f"antigravity/appsec-cockpit/plugin.json missing `{req_str}`")
    if agy_plug.get("version") != cargo_ver:
        raise AssertionError("antigravity/appsec-cockpit/plugin.json version mismatch")
    if agy_plug.get("disabled") is not False:
        raise AssertionError("antigravity/appsec-cockpit/plugin.json `disabled` must be boolean `false`")
    agy_author = agy_plug.get("author")
    if (
        not isinstance(agy_author, dict)
        or not str(agy_author.get("name", "")).strip()
        or not str(agy_author.get("url", "")).startswith("https://")
    ):
        raise AssertionError("antigravity/appsec-cockpit/plugin.json invalid `author` object")
    for field in ("homepage", "repository"):
        if not str(agy_plug.get(field, "")).startswith("https://"):
            raise AssertionError(f"antigravity/appsec-cockpit/plugin.json missing `{field}`")
    logo_rel = agy_plug.get("logo")
    if not isinstance(logo_rel, str) or not logo_rel.endswith((".svg", ".png")):
        raise AssertionError("antigravity/appsec-cockpit/plugin.json logo must be .svg or .png")
    assert_contained_path(agy_dir, logo_rel, "antigravity/appsec-cockpit/plugin.json logo", require_file=True)
    prompts = agy_plug.get("suggestedPrompts", [])
    if not isinstance(prompts, list) or not prompts or len(prompts) > 3 or any(not isinstance(p, str) or not p.strip() for p in prompts):
        raise AssertionError("antigravity/appsec-cockpit/plugin.json suggestedPrompts invalid")

    agy_mcp = manifests["antigravity/appsec-cockpit/mcp_config.json"]["mcpServers"]["appsec-cockpit"]
    if agy_mcp.get("command") != "${PLUGIN_ROOT}/scripts/run-appsec-cockpit" or "cwd" in agy_mcp:
        raise AssertionError(
            "antigravity/appsec-cockpit/mcp_config.json must use `${PLUGIN_ROOT}/scripts/run-appsec-cockpit` without `cwd`"
        )
    if agy_mcp.get("args") != ["mcp"]:
        raise AssertionError("antigravity/appsec-cockpit/mcp_config.json args must be [\"mcp\"]")

    validate_claude_hooks(manifests["plugins/appsec-cockpit/hooks/hooks.json"])
    validate_codex_hooks(manifests["plugins/appsec-cockpit/hooks/codex-hooks.json"])
    validate_antigravity_hooks(manifests["antigravity/appsec-cockpit/hooks.json"])
    print("[OK] Hook schemas and matchers validated across Claude, Codex, and Antigravity")

    expected_mcp_tools, ui_helper_tools = parse_schema_mcp_tools(repo_root)
    ui_rs = repo_root / "plugins" / "appsec-cockpit" / "src" / "mcp" / "ui.rs"
    ui_resource_uri = read_rust_const(ui_rs, "UI_RESOURCE_URI")
    agents_md = repo_root / "antigravity" / "appsec-cockpit" / "rules" / "AGENTS.md"
    agents_bytes = agents_md.read_bytes()
    if len(agents_bytes) > 24000:
        raise AssertionError(f"AGENTS.md exceeds 24000-byte limit ({len(agents_bytes)} bytes)")
    agents_text = agents_bytes.decode("utf-8")
    if agents_text.startswith("---"):
        raise AssertionError("antigravity/appsec-cockpit/rules/AGENTS.md must not contain YAML frontmatter")
    for tool in [*expected_mcp_tools, *ui_helper_tools]:
        if tool not in agents_text:
            raise AssertionError(f"AGENTS.md missing MCP tool `{tool}`")
    if ui_resource_uri not in agents_text:
        raise AssertionError(f"AGENTS.md missing `{ui_resource_uri}`")
    print("[OK] antigravity/appsec-cockpit/rules/AGENTS.md lists all 18 schema.rs MCP tools & MCP App URI")

    p_launch = repo_root / "plugins" / "appsec-cockpit" / "scripts" / "run-appsec-cockpit"
    a_launch = repo_root / "antigravity" / "appsec-cockpit" / "scripts" / "run-appsec-cockpit"
    if p_launch.read_bytes() != a_launch.read_bytes():
        raise AssertionError("Launcher scripts differ between plugins/ and antigravity/")
    for script in (p_launch, a_launch, repo_root / "antigravity" / "build-antigravity.sh"):
        if not os.access(script, os.X_OK):
            raise AssertionError(f"Script is not executable: {script}")
        subprocess.run(["bash", "-n", str(script)], check=True)
        if script.name == "run-appsec-cockpit" and read_launcher_version(script) != cargo_ver:
            raise AssertionError(f"Launcher VERSION mismatch in {script}")

    launch_cockpit_sha = read_launcher_var(p_launch, "APPSEC_COCKPIT_SHA256")
    launch_engine_sha = read_launcher_var(p_launch, "INFRA_ENGINE_SHA256")
    validate_release_urls_and_specs(repo_root, p_launch, cargo_ver, launch_cockpit_sha, launch_engine_sha)

    readme_text = (repo_root / "README.md").read_text(encoding="utf-8")
    agy_readme_text = (repo_root / "antigravity" / "README.md").read_text(encoding="utf-8")
    for sha_label, sha_val in (
        ("APPSEC_COCKPIT_SHA256", launch_cockpit_sha),
        ("INFRA_ENGINE_SHA256", launch_engine_sha),
        ("antigravity/marketplace.json sha256", sha),
    ):
        if sha_val not in readme_text:
            raise AssertionError(f"README.md missing {sha_label} ({sha_val})")
    if sha not in agy_readme_text:
        raise AssertionError(f"antigravity/README.md missing antigravity/marketplace.json sha256 ({sha})")
    print("[OK] Shell scripts syntax-checked, embedded Python AST checked, and launcher/manifest/SHA-256 parity verified")

    p_logo = (repo_root / "plugins" / "appsec-cockpit" / "assets" / "logo.svg").read_bytes()
    a_logo = (repo_root / "antigravity" / "appsec-cockpit" / "assets" / "logo.svg").read_bytes()
    if p_logo != a_logo:
        raise AssertionError("logo.svg differs between plugins/ and antigravity/")

    root_lic = (repo_root / "LICENSE").read_bytes()
    p_lic = (repo_root / "plugins" / "appsec-cockpit" / "LICENSE").read_bytes()
    a_lic = (repo_root / "antigravity" / "appsec-cockpit" / "LICENSE").read_bytes()
    if not (root_lic == p_lic == a_lic):
        raise AssertionError("LICENSE differs across root, plugins/appsec-cockpit/, and antigravity/appsec-cockpit/")

    p_gi = (repo_root / "plugins" / "appsec-cockpit" / ".gitignore").read_bytes()
    a_gi = (repo_root / "antigravity" / "appsec-cockpit" / ".gitignore").read_bytes()
    if p_gi != a_gi:
        raise AssertionError(".gitignore differs between plugins/appsec-cockpit/ and antigravity/appsec-cockpit/")

    validate_readme_toc_and_links(repo_root)
    print("[OK] README TOC anchors and relative markdown links verified")

    sync_script = repo_root / "scripts" / "sync-skills.py"
    if not sync_script.is_file():
        raise AssertionError(f"Missing required script: {sync_script}")
    subprocess.run([sys.executable, str(sync_script), "--check"], cwd=repo_root, check=True)
    print("[OK] scripts/sync-skills.py --check passed")

    print("All manifest, hook, rule, and script checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
