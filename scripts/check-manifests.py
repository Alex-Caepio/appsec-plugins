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

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover
    tomllib = None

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


def read_cargo_metadata(repo_root: pathlib.Path) -> tuple[str, str, str]:
    cargo_toml = repo_root / "plugins" / "appsec-cockpit" / "Cargo.toml"
    text = cargo_toml.read_text(encoding="utf-8")
    if tomllib is not None:
        data = tomllib.loads(text)
        pkg = data.get("package")
        if not isinstance(pkg, dict):
            raise AssertionError("plugins/appsec-cockpit/Cargo.toml missing [package] table")
        ver = pkg.get("version")
        rust_ver = pkg.get("rust-version")
        lic = pkg.get("license")
    else:
        in_pkg = False
        pkg_lines: list[str] = []
        for line in text.splitlines():
            s = line.strip()
            if s.startswith("[") and s.endswith("]"):
                in_pkg = s == "[package]"
                continue
            if in_pkg:
                pkg_lines.append(line)
        pkg_text = "\n".join(pkg_lines)
        vm = re.search(r'^version\s*=\s*"([^"]+)"', pkg_text, re.MULTILINE)
        rm = re.search(r'^rust-version\s*=\s*"([^"]+)"', pkg_text, re.MULTILINE)
        lm = re.search(r'^license\s*=\s*"([^"]+)"', pkg_text, re.MULTILINE)
        ver = vm.group(1) if vm else None
        rust_ver = rm.group(1) if rm else None
        lic = lm.group(1) if lm else None
    for field, val in (("version", ver), ("rust-version", rust_ver), ("license", lic)):
        if not isinstance(val, str) or not val.strip():
            raise AssertionError(f"plugins/appsec-cockpit/Cargo.toml [package].{field} invalid: {val!r}")
    return ver, rust_ver, lic


def read_cargo_version(repo_root: pathlib.Path) -> str:
    ver, _, _ = read_cargo_metadata(repo_root)
    return ver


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


HOOK_LIFECYCLE_SUBCOMMANDS = {
    "session-start",
    "user-prompt",
    "pre-bash",
    "pre-read-edit",
    "pre-write-edit",
}


def _assert_hook_subcommand(rel: str, cmd: str, host: str, expected_sub: str) -> None:
    pat = rf'(?:^|\s|"|\')hook\s+{re.escape(host)}\s+{re.escape(expected_sub)}(?:\s|"|\'|$)'
    if not re.search(pat, cmd):
        raise AssertionError(f"{rel} command must invoke `hook {host} {expected_sub}`: {cmd}")
    for other in HOOK_LIFECYCLE_SUBCOMMANDS:
        if other != expected_sub and re.search(rf"\b{re.escape(other)}\b", cmd):
            raise AssertionError(
                f"{rel} command for `{expected_sub}` must not reference `{other}`: {cmd}"
            )


def _validate_pre_tool_groups(
    rel: str,
    pre_groups: object,
    role_specs: list[tuple[str, set[str], bool]],
    host: str,
    validate_cmd_fn,
    all_cmds: list[str],
) -> None:
    if not isinstance(pre_groups, list) or len(pre_groups) != len(role_specs):
        raise AssertionError(
            f"{rel} PreToolUse must have exactly {len(role_specs)} matcher groups"
        )
    seen_matchers: set[str] = set()
    matched_roles: set[str] = set()
    for group in pre_groups:
        if not isinstance(group, dict):
            raise AssertionError(f"{rel} PreToolUse group must be an object: {group!r}")
        matcher = group.get("matcher")
        if not isinstance(matcher, str) or not matcher.strip():
            raise AssertionError(f"{rel} PreToolUse group missing non-empty `matcher`")
        if matcher in seen_matchers:
            raise AssertionError(f"{rel} duplicate PreToolUse matcher `{matcher}`")
        seen_matchers.add(matcher)
        tokens = split_matcher_tokens(matcher, rel)

        group_hooks = group.get("hooks")
        if not isinstance(group_hooks, list) or not group_hooks:
            raise AssertionError(f"{rel} PreToolUse group `{matcher}` missing non-empty `hooks` array")

        matching_roles = [
            (sub, req_tokens, exact)
            for sub, req_tokens, exact in role_specs
            if req_tokens & tokens
        ]
        if len(matching_roles) != 1:
            raise AssertionError(
                f"{rel} PreToolUse matcher `{matcher}` does not map cleanly to one hook subcommand role"
            )
        sub, req_tokens, exact = matching_roles[0]
        if sub in matched_roles:
            raise AssertionError(f"{rel} duplicate PreToolUse group for subcommand `{sub}`")
        matched_roles.add(sub)
        missing = req_tokens - tokens
        if missing:
            raise AssertionError(
                f"{rel} PreToolUse `{sub}` matcher missing required tool(s): {sorted(missing)}"
            )
        if exact and tokens != req_tokens:
            raise AssertionError(
                f"{rel} PreToolUse `{sub}` matcher expected exact tools {sorted(req_tokens)}, got {sorted(tokens)}"
            )

        for handler in group_hooks:
            cmd = validate_handler_entry(rel, handler)
            validate_cmd_fn(cmd, is_pre=True)
            _assert_hook_subcommand(rel, cmd, host, sub)
            all_cmds.append(cmd)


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

    def validate_claude_cmd(cmd: str, *, is_pre: bool = False) -> None:
        if '"${CLAUDE_PLUGIN_ROOT}/scripts/run-appsec-cockpit"' not in cmd and "${CLAUDE_PLUGIN_ROOT}/scripts/run-appsec-cockpit" not in cmd:
            raise AssertionError(
                f"hooks.json command missing ${{CLAUDE_PLUGIN_ROOT}}/scripts/run-appsec-cockpit: {cmd}"
            )

    all_cmds: list[str] = []
    _validate_pre_tool_groups(
        rel,
        hooks["PreToolUse"],
        [
            ("pre-bash", {"Bash"}, True),
            ("pre-read-edit", {"Read", "Grep", "Glob"}, True),
            ("pre-write-edit", {"Write", "Edit", "MultiEdit", "NotebookEdit"}, True),
        ],
        "claude",
        validate_claude_cmd,
        all_cmds,
    )

    event_sub_map = {
        "SessionStart": "session-start",
        "UserPromptSubmit": "user-prompt",
    }
    for event_name, event_entries in hooks.items():
        if event_name == "PreToolUse":
            continue
        if not isinstance(event_entries, list) or not event_entries:
            raise AssertionError(f"{rel} event `{event_name}` must be a non-empty list")
        for group in event_entries:
            group_hooks = group.get("hooks") if isinstance(group, dict) else None
            if not isinstance(group_hooks, list) or not group_hooks:
                raise AssertionError(f"{rel} event `{event_name}` group missing non-empty `hooks` array")
            for handler in group_hooks:
                cmd = validate_handler_entry(rel, handler)
                validate_claude_cmd(cmd, is_pre=False)
                if event_name in event_sub_map:
                    _assert_hook_subcommand(rel, cmd, "claude", event_sub_map[event_name])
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

    def validate_codex_cmd(cmd: str, *, is_pre: bool = False) -> None:
        if "${PLUGIN_ROOT}/scripts/run-appsec-cockpit" not in cmd:
            raise AssertionError(f"codex-hooks.json command missing ${{PLUGIN_ROOT}}: {cmd}")
        if "${CODEX_PLUGIN_ROOT}/scripts/run-appsec-cockpit" not in cmd:
            raise AssertionError(f"codex-hooks.json command missing ${{CODEX_PLUGIN_ROOT}}: {cmd}")
        if is_pre:
            if (
                "hookSpecificOutput" not in cmd
                or "permissionDecision" not in cmd
                or "deny" not in cmd
                or "exit 0" not in cmd
            ):
                raise AssertionError(
                    f"codex-hooks.json PreToolUse fallback must emit fail-closed deny JSON and exit 0: {cmd}"
                )

    all_cmds: list[str] = []
    _validate_pre_tool_groups(
        rel,
        hooks["PreToolUse"],
        [
            (
                "pre-bash",
                {"Bash", "exec_command", "shell", "shell_command", "local_shell", "write_stdin", "terminal", "command"},
                False,
            ),
            (
                "pre-read-edit",
                {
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
                },
                False,
            ),
            (
                "pre-write-edit",
                {
                    "Edit",
                    "MultiEdit",
                    "Write",
                    "NotebookEdit",
                    "apply_patch",
                    "write_file",
                    "edit_file",
                    "multi_edit",
                    "notebook_edit",
                },
                False,
            ),
        ],
        "codex",
        validate_codex_cmd,
        all_cmds,
    )

    event_sub_map = {
        "SessionStart": "session-start",
        "UserPromptSubmit": "user-prompt",
    }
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
                validate_codex_cmd(cmd, is_pre=False)
                if event_name in event_sub_map:
                    _assert_hook_subcommand(rel, cmd, "codex", event_sub_map[event_name])
                all_cmds.append(cmd)
    assert_no_noop_hooks(rel, all_cmds)


def validate_antigravity_hooks(data: dict) -> None:
    rel = "antigravity/appsec-cockpit/hooks.json"
    if not data or "hooks" in data:
        raise AssertionError("antigravity/appsec-cockpit/hooks.json must map hook names at top level")

    def validate_agy_cmd(cmd: str, *, is_pre: bool = False) -> None:
        if "${PLUGIN_ROOT}" in cmd or "${CLAUDE_PLUGIN_ROOT}" in cmd:
            raise AssertionError(
                f"antigravity hooks.json command must not rely on unexpanded plugin-root vars: {cmd}"
            )
        if not cmd.startswith("./scripts/run-appsec-cockpit "):
            raise AssertionError(
                f"antigravity hooks.json command must use `./scripts/run-appsec-cockpit ...`: {cmd}"
            )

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
                cmd = validate_handler_entry(rel, h)
                validate_agy_cmd(cmd, is_pre=False)
                _assert_hook_subcommand(rel, cmd, "antigravity", "session-start")
                all_cmds.append(cmd)
        if "PreToolUse" in cfg:
            saw_pre = True
            _validate_pre_tool_groups(
                rel,
                cfg["PreToolUse"],
                [
                    ("pre-bash", {"run_command", "run_workflow", "send_command_input", "manage_task"}, False),
                    (
                        "pre-read-edit",
                        {
                            "read_file",
                            "view_file",
                            "view_file_outline",
                            "view_code_item",
                            "grep_search",
                            "find_by_name",
                            "list_dir",
                        },
                        False,
                    ),
                    (
                        "pre-write-edit",
                        {
                            "write_to_file",
                            "write_file",
                            "replace_file_content",
                            "edit_file",
                            "multi_replace_file_content",
                            "notebook_edit",
                        },
                        False,
                    ),
                ],
                "antigravity",
                validate_agy_cmd,
                all_cmds,
            )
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
                            cmd = validate_handler_entry(rel, h)
                            validate_agy_cmd(cmd, is_pre=False)
                            all_cmds.append(cmd)
                    else:
                        cmd = validate_handler_entry(rel, entry)
                        validate_agy_cmd(cmd, is_pre=False)
                        all_cmds.append(cmd)
    if not (saw_session_start and saw_pre):
        raise AssertionError("antigravity hooks.json must include SessionStart and PreToolUse")
    assert_no_noop_hooks(rel, all_cmds)


def _match_opening_fence(line: str) -> tuple[str, int] | None:
    stripped = line.lstrip(" \t")
    m = re.match(r"^(`{3,}|~{3,})(.*)$", stripped)
    if not m:
        return None
    fence_seq = m.group(1)
    fence_char = fence_seq[0]
    info = m.group(2)
    if fence_char == "`" and "`" in info:
        return None
    return fence_char, len(fence_seq)


def _is_closing_fence(line: str, fence_char: str, fence_len: int) -> bool:
    stripped = line.lstrip(" \t").rstrip(" \t\r\n")
    return len(stripped) >= fence_len and all(ch == fence_char for ch in stripped)


def strip_fenced_code_blocks(text: str) -> str:
    lines: list[str] = []
    fence: tuple[str, int] | None = None
    for line in text.splitlines():
        if fence is None:
            opened = _match_opening_fence(line)
            if opened is not None:
                fence = opened
                continue
            lines.append(line)
        else:
            if _is_closing_fence(line, fence[0], fence[1]):
                fence = None
    return "\n".join(lines)


def _strip_code_spans_and_fences(text: str) -> str:
    no_fence = strip_fenced_code_blocks(text)
    return re.sub(r"(`+)[^\n]*?\1", "", no_fence)


def github_heading_slugs(text: str) -> set[str]:
    no_fence = strip_fenced_code_blocks(text)
    counts: dict[str, int] = {}
    slugs: set[str] = set()
    for m in re.finditer(r"^#{1,6}\s+(.+)$", no_fence, re.MULTILINE):
        cleaned = m.group(1).replace("`", "").strip().lower()
        cleaned = re.sub(r"[^\w\s-]", "", cleaned)
        base = cleaned.replace(" ", "-")
        idx = counts.get(base, 0)
        counts[base] = idx + 1
        slugs.add(base if idx == 0 else f"{base}-{idx}")
    return slugs


def _parse_markdown_link_dest(raw_dest: str) -> str:
    s = raw_dest.strip()
    if s.startswith("<"):
        end_angle = s.find(">")
        if end_angle != -1:
            return s[1:end_angle].strip()
    m = re.match(r'^(\S+)(?:\s+(?:"[^"]*"|\'[^\']*\'|\([^)]*\)))?\s*$', s)
    if m:
        return m.group(1)
    return s


def validate_readme_toc_and_links(repo_root: pathlib.Path) -> None:
    repo_root_resolved = repo_root.resolve()
    doc_rels = (
        "README.md",
        "CONTRIBUTING.md",
        "SECURITY.md",
        "CHANGELOG.md",
        "plugins/appsec-cockpit/README.md",
        "antigravity/README.md",
        "antigravity/appsec-cockpit/README.md",
    )
    slug_cache: dict[pathlib.Path, set[str]] = {}
    for doc_rel in doc_rels:
        doc_path = repo_root / doc_rel
        if not doc_path.is_file():
            raise AssertionError(f"Missing required documentation file: {doc_rel}")
        raw_doc = doc_path.read_text(encoding="utf-8")
        slug_cache[doc_path.resolve()] = github_heading_slugs(raw_doc)

    for doc_rel in doc_rels:
        doc_path = repo_root / doc_rel
        doc_cleaned = _strip_code_spans_and_fences(doc_path.read_text(encoding="utf-8"))
        for m in re.finditer(r"\[[^\]]+\]\(([^)\n]+)\)", doc_cleaned):
            dest = _parse_markdown_link_dest(m.group(1))
            if not dest or dest.startswith(("http://", "https://", "mailto:", "file://")) or "<" in dest:
                continue
            target, has_hash, anchor = dest.partition("#")
            if not target and has_hash:
                if anchor and anchor not in slug_cache[doc_path.resolve()]:
                    raise AssertionError(f"{doc_rel} broken heading anchor `#{anchor}`")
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
            if has_hash and anchor and resolved.is_file() and resolved.suffix == ".md":
                if resolved not in slug_cache:
                    slug_cache[resolved] = github_heading_slugs(resolved.read_text(encoding="utf-8"))
                if anchor not in slug_cache[resolved]:
                    raise AssertionError(f"{doc_rel} broken markdown anchor `{target}#{anchor}`")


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
        r'ReleaseSpec\s*\{\s*os:\s*"([^"]+)",\s*arch:\s*"([^"]+)",\s*version:\s*"([^"]+)",\s*archive_url:\s*([^,]+),\s*archive_sha256:\s*([^,]+),',
        re.DOTALL,
    )
    specs = list(spec_pat.finditer(manifest_block))
    if len(specs) < 4:
        raise AssertionError(f"locator.rs RELEASE_MANIFEST parsed fewer than 4 ReleaseSpec entries ({len(specs)})")
    saw_linux_x86_64 = False
    for m in specs:
        os_name, arch_name, spec_ver, url_expr, sha_expr = (
            m.group(1),
            m.group(2),
            m.group(3),
            m.group(4).strip(),
            m.group(5).strip(),
        )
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
        if sha_expr == "Some(INFRA_ENGINE_SHA256)":
            resolved_sha: str | None = rust_engine_sha
        elif sha_expr == "None":
            resolved_sha = None
        else:
            sha_lit = re.fullmatch(r'Some\("([0-9a-f]{64})"\)', sha_expr)
            if not sha_lit:
                raise AssertionError(
                    f"locator.rs RELEASE_MANIFEST ({os_name}/{arch_name}) invalid archive_sha256 expression: {sha_expr}"
                )
            resolved_sha = sha_lit.group(1)
        if os_name == "linux" and arch_name == "x86_64":
            saw_linux_x86_64 = True
            if resolved_sha != rust_engine_sha:
                raise AssertionError(
                    f"locator.rs RELEASE_MANIFEST linux/x86_64 archive_sha256 {resolved_sha!r} != INFRA_ENGINE_SHA256"
                )
    if not saw_linux_x86_64:
        raise AssertionError("locator.rs RELEASE_MANIFEST missing linux/x86_64 entry")

    build_sh_path = repo_root / "antigravity" / "build-antigravity.sh"
    build_sh_text = build_sh_path.read_text(encoding="utf-8")
    py_match = re.search(r"<<'PY'\n(.*)\nPY\s*$", build_sh_text, re.DOTALL)
    if not py_match:
        raise AssertionError(f"Unable to extract embedded Python from {build_sh_path}")
    try:
        build_tree = ast.parse(py_match.group(1), filename=str(build_sh_path))
    except SyntaxError as exc:
        raise AssertionError(f"SyntaxError in {build_sh_path} embedded Python: {exc}") from exc

    known_tarballs: dict | None = None
    for node in build_tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "KNOWN_TARBALL_SHA256":
                    known_tarballs = ast.literal_eval(node.value)
                    break
    if not isinstance(known_tarballs, dict):
        raise AssertionError(f"Unable to evaluate KNOWN_TARBALL_SHA256 dict from {build_sh_path}")

    for tar_key, expected_sha in (
        (f"appsec-cockpit-v{cargo_ver}-linux-x86_64.tar.gz", launch_cockpit_sha),
        (f"infra-engine-v{cargo_ver}-linux-x86_64.tar.gz", launch_engine_sha),
    ):
        if known_tarballs.get(tar_key) != expected_sha:
            raise AssertionError(
                f"antigravity/build-antigravity.sh KNOWN_TARBALL_SHA256[{tar_key!r}] != {expected_sha!r}"
            )


def _assert_author_obj(obj: object, ctx: str) -> dict:
    if not isinstance(obj, dict):
        raise AssertionError(f"{ctx} must be an object")
    if not isinstance(obj.get("name"), str) or not obj["name"].strip():
        raise AssertionError(f"{ctx} missing `name`")
    if not isinstance(obj.get("url"), str) or not obj["url"].startswith("https://"):
        raise AssertionError(f"{ctx} missing `https://` `url`")
    return obj


def main() -> int:
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    cargo_ver, _, cargo_license = read_cargo_metadata(repo_root)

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

    claude_plug = manifests["plugins/appsec-cockpit/.claude-plugin/plugin.json"]
    if claude_plug.get("name") != "appsec-cockpit":
        raise AssertionError("plugins/appsec-cockpit/.claude-plugin/plugin.json name must be `appsec-cockpit`")
    if claude_plug.get("version") != cargo_ver:
        raise AssertionError("plugins/appsec-cockpit/.claude-plugin/plugin.json version mismatch")
    if not isinstance(claude_plug.get("description"), str) or not claude_plug["description"].strip():
        raise AssertionError("plugins/appsec-cockpit/.claude-plugin/plugin.json missing description")
    claude_author = _assert_author_obj(
        claude_plug.get("author"),
        "plugins/appsec-cockpit/.claude-plugin/plugin.json author",
    )
    if claude_plug.get("license") != cargo_license:
        raise AssertionError(
            f"plugins/appsec-cockpit/.claude-plugin/plugin.json license {claude_plug.get('license')!r} != Cargo.toml {cargo_license!r}"
        )
    claude_keywords = claude_plug.get("keywords")
    if not isinstance(claude_keywords, list) or not claude_keywords or any(
        not isinstance(k, str) or not k.strip() for k in claude_keywords
    ):
        raise AssertionError("plugins/appsec-cockpit/.claude-plugin/plugin.json invalid `keywords`")
    for field in ("homepage", "repository"):
        if not isinstance(claude_plug.get(field), str) or not claude_plug[field].startswith("https://"):
            raise AssertionError(f"plugins/appsec-cockpit/.claude-plugin/plugin.json missing `{field}`")

    claude_mkt = manifests[".claude-plugin/marketplace.json"]
    if "dual-compatible" in json.dumps(claude_mkt).lower():
        raise AssertionError(".claude-plugin/marketplace.json must not say `dual-compatible`")
    if claude_mkt.get("$schema") != "https://anthropic.com/claude-code/marketplace.schema.json":
        raise AssertionError(".claude-plugin/marketplace.json invalid `$schema`")
    if not isinstance(claude_mkt.get("name"), str) or not claude_mkt["name"].strip():
        raise AssertionError(".claude-plugin/marketplace.json missing top-level `name`")
    if not isinstance(claude_mkt.get("description"), str) or not claude_mkt["description"].strip():
        raise AssertionError(".claude-plugin/marketplace.json missing top-level `description`")
    _assert_author_obj(claude_mkt.get("owner"), ".claude-plugin/marketplace.json owner")
    claude_plugins = claude_mkt.get("plugins")
    if not isinstance(claude_plugins, list) or len(claude_plugins) != 1 or not isinstance(claude_plugins[0], dict):
        raise AssertionError(".claude-plugin/marketplace.json must contain exactly 1 plugin object")
    claude_mkt_entry = claude_plugins[0]
    if claude_mkt_entry.get("name") != claude_plug.get("name"):
        raise AssertionError(".claude-plugin/marketplace.json plugin name must match plugin.json")
    if not isinstance(claude_mkt_entry.get("description"), str) or not claude_mkt_entry["description"].strip():
        raise AssertionError(".claude-plugin/marketplace.json missing plugin description")
    if claude_mkt_entry.get("version") != cargo_ver:
        raise AssertionError(".claude-plugin/marketplace.json version mismatch")
    if claude_mkt_entry.get("category") != "security":
        raise AssertionError(".claude-plugin/marketplace.json category must be `security`")
    mkt_author = _assert_author_obj(
        claude_mkt_entry.get("author"),
        ".claude-plugin/marketplace.json plugins[0].author",
    )
    if mkt_author != claude_author:
        raise AssertionError(".claude-plugin/marketplace.json author != .claude-plugin/plugin.json author")
    assert_contained_path(
        repo_root,
        claude_mkt_entry.get("source"),
        ".claude-plugin/marketplace.json source",
        require_dir=True,
    )

    codex_mkt = manifests[".agents/plugins/marketplace.json"]
    if not isinstance(codex_mkt.get("name"), str) or not codex_mkt["name"].strip():
        raise AssertionError(".agents/plugins/marketplace.json missing top-level `name`")
    codex_mkt_iface = codex_mkt.get("interface")
    if not isinstance(codex_mkt_iface, dict) or not isinstance(codex_mkt_iface.get("displayName"), str) or not codex_mkt_iface["displayName"].strip():
        raise AssertionError(".agents/plugins/marketplace.json missing interface.displayName")
    codex_plugins = codex_mkt.get("plugins")
    if not isinstance(codex_plugins, list) or len(codex_plugins) != 1 or not isinstance(codex_plugins[0], dict):
        raise AssertionError(".agents/plugins/marketplace.json must contain exactly 1 plugin object")
    codex_entry = codex_plugins[0]
    if codex_entry.get("name") != "appsec-cockpit":
        raise AssertionError(".agents/plugins/marketplace.json plugin name must be `appsec-cockpit`")
    codex_policy = codex_entry.get("policy")
    if not isinstance(codex_policy, dict):
        raise AssertionError(".agents/plugins/marketplace.json missing `policy` object")
    if "authentication" in codex_policy:
        raise AssertionError(".agents/plugins/marketplace.json must not set policy.authentication")
    if codex_policy.get("installation") != "AVAILABLE":
        raise AssertionError(".agents/plugins/marketplace.json expected policy.installation == AVAILABLE")
    if codex_entry.get("category") != "security":
        raise AssertionError(".agents/plugins/marketplace.json category must be `security`")
    codex_src = codex_entry.get("source")
    if not isinstance(codex_src, dict) or codex_src.get("source") != "local":
        raise AssertionError(".agents/plugins/marketplace.json source.source must be `local`")
    assert_contained_path(
        repo_root,
        codex_src.get("path"),
        ".agents/plugins/marketplace.json source.path",
        require_dir=True,
    )

    agy_mkt = manifests["antigravity/marketplace.json"]
    if not isinstance(agy_mkt.get("name"), str) or not agy_mkt["name"].strip():
        raise AssertionError("antigravity/marketplace.json missing top-level `name`")
    _assert_author_obj(agy_mkt.get("owner"), "antigravity/marketplace.json owner")
    agy_plugins = agy_mkt.get("plugins")
    if not isinstance(agy_plugins, list) or len(agy_plugins) != 1 or not isinstance(agy_plugins[0], dict):
        raise AssertionError("antigravity/marketplace.json must contain exactly 1 plugin object")
    agy_entry = agy_plugins[0]
    if agy_entry.get("name") != "appsec-cockpit":
        raise AssertionError("antigravity/marketplace.json plugin name must be `appsec-cockpit`")
    if not isinstance(agy_entry.get("description"), str) or not agy_entry["description"].strip():
        raise AssertionError("antigravity/marketplace.json missing description")
    for field in ("homepage", "repository"):
        if not isinstance(agy_entry.get(field), str) or not agy_entry[field].startswith("https://"):
            raise AssertionError(f"antigravity/marketplace.json missing `{field}`")
    if agy_entry.get("version") != cargo_ver:
        raise AssertionError("antigravity/marketplace.json version mismatch")
    if agy_entry.get("category") != "security":
        raise AssertionError("antigravity/marketplace.json category must be `security`")
    agy_src = agy_entry.get("source")
    if not isinstance(agy_src, dict) or agy_src.get("source") != "url":
        raise AssertionError("antigravity/marketplace.json source.source must be `url`")
    sha = agy_src.get("sha256", "")
    if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha):
        raise AssertionError(f"antigravity/marketplace.json invalid sha256: {sha!r}")
    agy_url = str(agy_src.get("url", ""))
    if (
        not agy_url.startswith("https://")
        or f"/v{cargo_ver}/" not in agy_url
        or not agy_url.endswith("/appsec-cockpit-antigravity.zip")
    ):
        raise AssertionError(f"antigravity/marketplace.json source.url `{agy_url}` invalid for v{cargo_ver}")

    codex_plug = manifests["plugins/appsec-cockpit/.codex-plugin/plugin.json"]
    codex_dir = repo_root / "plugins" / "appsec-cockpit"
    if codex_plug.get("name") != "appsec-cockpit":
        raise AssertionError("plugins/appsec-cockpit/.codex-plugin/plugin.json name must be `appsec-cockpit`")
    if codex_plug.get("version") != cargo_ver:
        raise AssertionError("plugins/appsec-cockpit/.codex-plugin/plugin.json version mismatch")
    if not isinstance(codex_plug.get("description"), str) or not codex_plug["description"].strip():
        raise AssertionError("plugins/appsec-cockpit/.codex-plugin/plugin.json missing description")
    codex_author = _assert_author_obj(
        codex_plug.get("author"),
        "plugins/appsec-cockpit/.codex-plugin/plugin.json author",
    )
    if codex_author != claude_author:
        raise AssertionError(".codex-plugin/plugin.json author != .claude-plugin/plugin.json author")
    for field in ("homepage", "repository"):
        if codex_plug.get(field) != claude_plug.get(field):
            raise AssertionError(f".codex-plugin/plugin.json `{field}` != .claude-plugin/plugin.json `{field}`")
    if codex_plug.get("license") != cargo_license:
        raise AssertionError(".codex-plugin/plugin.json license != Cargo.toml license")
    if codex_plug.get("keywords") != claude_keywords:
        raise AssertionError(".codex-plugin/plugin.json keywords != .claude-plugin/plugin.json keywords")

    codex_iface = codex_plug.get("interface")
    if not isinstance(codex_iface, dict):
        raise AssertionError(".codex-plugin/plugin.json missing `interface` object")
    if codex_iface.get("category") != "security":
        raise AssertionError(".codex-plugin/plugin.json interface.category must be `security`")
    for key in ("displayName", "shortDescription", "longDescription", "developerName"):
        if not isinstance(codex_iface.get(key), str) or not codex_iface[key].strip():
            raise AssertionError(f".codex-plugin/plugin.json missing interface.{key}")
    caps = codex_iface.get("capabilities")
    if not isinstance(caps, list) or not caps or any(not isinstance(c, str) or not c.strip() for c in caps):
        raise AssertionError(".codex-plugin/plugin.json invalid interface.capabilities")
    brand_color = codex_iface.get("brandColor", "")
    if not isinstance(brand_color, str) or not re.fullmatch(r"#[0-9A-Fa-f]{6}", brand_color):
        raise AssertionError(f".codex-plugin/plugin.json invalid interface.brandColor: {brand_color!r}")
    long_desc = codex_iface["longDescription"]
    if "dual-compatible" in long_desc.lower():
        raise AssertionError(".codex-plugin/plugin.json must not say `dual-compatible`")
    if "subagent" in long_desc.lower():
        raise AssertionError(".codex-plugin/plugin.json must not falsely claim Codex subagents")
    def_prompts = codex_iface.get("defaultPrompt")
    if (
        not isinstance(def_prompts, list)
        or not def_prompts
        or len(def_prompts) > 3
        or any(not isinstance(p, str) or not p.strip() for p in def_prompts)
    ):
        raise AssertionError(".codex-plugin/plugin.json interface.defaultPrompt must be 1-3 non-empty strings")
    for prompt in def_prompts:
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

    for mcp_rel in (
        "plugins/appsec-cockpit/.mcp.json",
        "plugins/appsec-cockpit/.codex-mcp.json",
        "antigravity/appsec-cockpit/mcp_config.json",
    ):
        servers = manifests[mcp_rel].get("mcpServers")
        if not isinstance(servers, dict) or set(servers.keys()) != {"appsec-cockpit"} or not isinstance(servers["appsec-cockpit"], dict):
            raise AssertionError(f"{mcp_rel} mcpServers must define exactly `appsec-cockpit`")

    claude_mcp = manifests["plugins/appsec-cockpit/.mcp.json"]["mcpServers"]["appsec-cockpit"]
    if (
        claude_mcp.get("command") != "${CLAUDE_PLUGIN_ROOT}/scripts/run-appsec-cockpit"
        or claude_mcp.get("args") != ["mcp"]
    ):
        raise AssertionError("plugins/appsec-cockpit/.mcp.json invalid configuration")

    codex_mcp = manifests["plugins/appsec-cockpit/.codex-mcp.json"]["mcpServers"]["appsec-cockpit"]
    codex_timeout = codex_mcp.get("tool_timeout_sec")
    if (
        codex_mcp.get("command") != "./scripts/run-appsec-cockpit"
        or codex_mcp.get("cwd") != "."
        or codex_mcp.get("args") != ["mcp"]
        or isinstance(codex_timeout, bool)
        or not isinstance(codex_timeout, int)
        or codex_timeout <= 0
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
    agy_author = _assert_author_obj(agy_plug.get("author"), "antigravity/appsec-cockpit/plugin.json author")
    if agy_author != claude_author:
        raise AssertionError("antigravity/appsec-cockpit/plugin.json author != .claude-plugin/plugin.json author")
    for field in ("homepage", "repository"):
        if agy_plug.get(field) != claude_plug.get(field):
            raise AssertionError(f"antigravity/appsec-cockpit/plugin.json `{field}` != .claude-plugin/plugin.json `{field}`")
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
    all_18_tools = [*expected_mcp_tools, *ui_helper_tools]
    for doc_rel_tools in (
        "antigravity/appsec-cockpit/rules/AGENTS.md",
        "plugins/appsec-cockpit/skills/appsec-cockpit/references/audit-standards.md",
        "README.md",
        "plugins/appsec-cockpit/README.md",
        "antigravity/appsec-cockpit/README.md",
    ):
        doc_txt = (repo_root / doc_rel_tools).read_text(encoding="utf-8")
        for tool in all_18_tools:
            if tool not in doc_txt:
                raise AssertionError(f"{doc_rel_tools} missing MCP tool `{tool}`")
        if ui_resource_uri not in doc_txt:
            raise AssertionError(f"{doc_rel_tools} missing `{ui_resource_uri}`")
    print("[OK] AGENTS.md, audit-standards.md, and READMEs list all 18 schema.rs MCP tools & MCP App URI")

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
