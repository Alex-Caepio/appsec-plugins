#!/usr/bin/env python3
"""Validate all AppSec Cockpit tri-host manifests, hook schemas, rules, and parity."""

from __future__ import annotations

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

EXPECTED_MCP_TOOLS = [
    "appsec_status",
    "appsec_ensure_engine",
    "appsec_scan",
    "appsec_domain_audit",
    "appsec_redteam",
    "appsec_crosswalk",
    "appsec_sarif",
    "appsec_verify_fix",
    "appsec_remediate",
    "appsec_gate",
    "appsec_portfolio",
    "appsec_sync_threat_intel",
    "appsec_ci_init",
    "appsec_cockpit_url",
    "appsec_cockpit_stop",
]

NO_OP_HOOK_SUBCOMMANDS = {
    "pre-subagent",
    "post-write-edit",
    "post-subagent",
    "subagent-stop",
    "stop",
}

VALID_ANTIGRAVITY_EVENTS = {
    "SessionStart",
    "PreToolUse",
    "PostToolUse",
    "PreInvocation",
    "PostInvocation",
    "Stop",
}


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
    text = path.read_text(encoding="utf-8")
    match = re.search(rf'pub\s+const\s+{re.escape(const_name)}:\s*&str\s*=\s*"([^"]+)"', text, re.DOTALL)
    if not match:
        # Handle multi-line Rust const string declarations.
        match = re.search(
            rf'pub\s+const\s+{re.escape(const_name)}:\s*&str\s*=\s*\n?\s*"([^"]+)"',
            text,
            re.MULTILINE,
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
    hooks = data.get("hooks")
    if not isinstance(hooks, dict):
        raise AssertionError("plugins/appsec-cockpit/hooks/hooks.json missing top-level `hooks`")
    for event in ("SessionStart", "UserPromptSubmit", "PreToolUse"):
        if not isinstance(hooks.get(event), list) or not hooks[event]:
            raise AssertionError(f"hooks.json missing `{event}` entries")

    pre = hooks["PreToolUse"]
    matchers = {entry.get("matcher"): entry for entry in pre}
    if "Bash" not in matchers:
        raise AssertionError("hooks.json PreToolUse missing `Bash` matcher")
    if "Read|Grep|Glob" not in matchers:
        raise AssertionError("hooks.json PreToolUse missing `Read|Grep|Glob` matcher")
    if "Write|Edit|MultiEdit|NotebookEdit" not in matchers:
        raise AssertionError("hooks.json PreToolUse missing write matcher")

    all_cmds: list[str] = []
    for event_entries in hooks.values():
        for group in event_entries:
            for handler in group.get("hooks", []):
                cmd = handler.get("command", "")
                if "${CLAUDE_PLUGIN_ROOT}" not in cmd:
                    raise AssertionError(f"hooks.json command missing ${{CLAUDE_PLUGIN_ROOT}}: {cmd}")
                all_cmds.append(cmd)
    assert_no_noop_hooks("plugins/appsec-cockpit/hooks/hooks.json", all_cmds)


def validate_codex_hooks(data: dict) -> None:
    hooks = data.get("hooks")
    if not isinstance(hooks, dict):
        raise AssertionError("plugins/appsec-cockpit/hooks/codex-hooks.json missing top-level `hooks`")
    for event in ("SessionStart", "UserPromptSubmit", "PreToolUse"):
        if not isinstance(hooks.get(event), list) or not hooks[event]:
            raise AssertionError(f"codex-hooks.json missing `{event}` entries")

    pre = hooks["PreToolUse"]
    matchers = []
    all_cmds: list[str] = []
    for group in pre:
        matcher = group.get("matcher")
        if not isinstance(matcher, str) or not matcher.strip():
            raise AssertionError("codex-hooks.json PreToolUse group missing non-empty `matcher`")
        matchers.append(matcher)
        for handler in group.get("hooks", []):
            cmd = handler.get("command", "")
            if "${PLUGIN_ROOT}" not in cmd:
                raise AssertionError(f"codex-hooks.json command missing ${{PLUGIN_ROOT}}: {cmd}")
            all_cmds.append(cmd)

    joined_matchers = "|".join(matchers)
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
        "Edit",
        "MultiEdit",
        "Write",
        "NotebookEdit",
        "apply_patch",
    ):
        if required_tool not in joined_matchers:
            raise AssertionError(f"codex-hooks.json PreToolUse matchers missing `{required_tool}`")

    for event in ("SessionStart", "UserPromptSubmit"):
        for group in hooks[event]:
            for handler in group.get("hooks", []):
                all_cmds.append(handler.get("command", ""))
    assert_no_noop_hooks("plugins/appsec-cockpit/hooks/codex-hooks.json", all_cmds)


def validate_antigravity_hooks(data: dict) -> None:
    if not data or "hooks" in data:
        raise AssertionError("antigravity/appsec-cockpit/hooks.json must map hook names at top level")
    all_cmds: list[str] = []
    saw_pre = False
    saw_session_start = False
    for hook_name, cfg in data.items():
        if not isinstance(cfg, dict):
            raise AssertionError(f"antigravity hooks.json `{hook_name}` must be an object")
        for key in cfg:
            if key == "enabled":
                continue
            if key not in VALID_ANTIGRAVITY_EVENTS:
                raise AssertionError(f"antigravity hooks.json unknown event `{key}`")
            if key == "PreInvocation":
                raise AssertionError(
                    "antigravity hooks.json should not register redundant per-LLM-call `PreInvocation`"
                )
        if isinstance(cfg.get("SessionStart"), list) and cfg["SessionStart"]:
            saw_session_start = True
            for h in cfg["SessionStart"]:
                all_cmds.append(h.get("command", ""))
        if isinstance(cfg.get("PreToolUse"), list) and cfg["PreToolUse"]:
            saw_pre = True
            matchers = []
            for group in cfg["PreToolUse"]:
                m = group.get("matcher", "")
                if not isinstance(m, str) or not m.strip():
                    raise AssertionError("antigravity hooks.json PreToolUse group missing `matcher`")
                matchers.append(m)
                for h in group.get("hooks", []):
                    all_cmds.append(h.get("command", ""))
            joined = "|".join(matchers)
            for req in (
                "run_command",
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
                if req not in joined:
                    raise AssertionError(f"antigravity hooks.json PreToolUse missing `{req}`")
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
    assert_no_noop_hooks("antigravity/appsec-cockpit/hooks.json", all_cmds)


def github_heading_slug(title: str) -> str:
    cleaned = title.replace("`", "").strip().lower()
    cleaned = re.sub(r"[^\w\s-]", "", cleaned)
    return cleaned.replace(" ", "-")


def validate_readme_toc_and_links(repo_root: pathlib.Path) -> None:
    readme = repo_root / "README.md"
    text = readme.read_text(encoding="utf-8")
    headings = {
        github_heading_slug(m.group(1))
        for m in re.finditer(r"^#{1,6}\s+(.+)$", text, re.MULTILINE)
    }
    for match in re.finditer(r"\[[^\]]+\]\(#([^)]+)\)", text):
        anchor = match.group(1)
        if anchor not in headings:
            raise AssertionError(f"README.md broken TOC/heading anchor `#{anchor}`")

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
        doc_text = doc_path.read_text(encoding="utf-8")
        for m in re.finditer(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]*)?\)", doc_text):
            target = m.group(1).strip()
            if (
                not target
                or target.startswith(("http://", "https://", "mailto:"))
                or "<" in target
            ):
                continue
            resolved = (doc_path.parent / target).resolve()
            if not resolved.exists():
                raise AssertionError(f"{doc_rel} broken relative link `{target}` -> `{resolved}`")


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
    if claude_mkt["plugins"][0].get("version") != cargo_ver:
        raise AssertionError(".claude-plugin/marketplace.json version mismatch")
    if claude_mkt["plugins"][0].get("category") != "security":
        raise AssertionError(".claude-plugin/marketplace.json category must be `security`")
    if not (repo_root / claude_mkt["plugins"][0]["source"]).is_dir():
        raise AssertionError(".claude-plugin/marketplace.json source dir missing")

    codex_mkt = manifests[".agents/plugins/marketplace.json"]
    codex_entry = codex_mkt["plugins"][0]
    if "authentication" in codex_entry.get("policy", {}):
        raise AssertionError(".agents/plugins/marketplace.json must not set policy.authentication")
    if codex_entry.get("policy", {}).get("installation") != "AVAILABLE":
        raise AssertionError(".agents/plugins/marketplace.json expected policy.installation == AVAILABLE")
    if codex_entry.get("category") != "security":
        raise AssertionError(".agents/plugins/marketplace.json category must be `security`")
    if not (repo_root / codex_entry["source"]["path"]).is_dir():
        raise AssertionError(".agents/plugins/marketplace.json source.path dir missing")

    agy_mkt = manifests["antigravity/marketplace.json"]
    if not agy_mkt.get("owner", {}).get("url", "").startswith("https://"):
        raise AssertionError("antigravity/marketplace.json missing owner.url")
    agy_entry = agy_mkt["plugins"][0]
    for field in ("homepage", "repository"):
        if not str(agy_entry.get(field, "")).startswith("https://"):
            raise AssertionError(f"antigravity/marketplace.json missing `{field}`")
    if agy_entry.get("version") != cargo_ver:
        raise AssertionError("antigravity/marketplace.json version mismatch")
    if agy_entry.get("category") != "security":
        raise AssertionError("antigravity/marketplace.json category must be `security`")
    sha = agy_entry.get("source", {}).get("sha256", "")
    if not re.fullmatch(r"[0-9a-f]{64}", sha):
        raise AssertionError(f"antigravity/marketplace.json invalid sha256: {sha!r}")
    agy_url = str(agy_entry.get("source", {}).get("url", ""))
    if f"/v{cargo_ver}/" not in agy_url:
        raise AssertionError(f"antigravity/marketplace.json source.url `{agy_url}` missing `/v{cargo_ver}/`")

    claude_plug = manifests["plugins/appsec-cockpit/.claude-plugin/plugin.json"]
    if claude_plug.get("version") != cargo_ver:
        raise AssertionError("plugins/appsec-cockpit/.claude-plugin/plugin.json version mismatch")

    codex_plug = manifests["plugins/appsec-cockpit/.codex-plugin/plugin.json"]
    if codex_plug.get("version") != cargo_ver:
        raise AssertionError("plugins/appsec-cockpit/.codex-plugin/plugin.json version mismatch")
    codex_iface = codex_plug.get("interface", {})
    long_desc = codex_iface.get("longDescription", "")
    if "dual-compatible" in long_desc.lower():
        raise AssertionError(".codex-plugin/plugin.json must not say `dual-compatible`")
    if "subagent" in long_desc.lower():
        raise AssertionError(".codex-plugin/plugin.json must not falsely claim Codex subagents")
    for prompt in codex_iface.get("defaultPrompt", []):
        if "/appsec-cockpit" in prompt:
            raise AssertionError(".codex-plugin/plugin.json defaultPrompt must not use Claude `/appsec-cockpit` syntax")
    for rel_key in ("skills", "mcpServers", "hooks"):
        target = repo_root / "plugins" / "appsec-cockpit" / codex_plug[rel_key]
        if not target.exists():
            raise AssertionError(f".codex-plugin/plugin.json missing target for `{rel_key}`: {target}")
    for asset_key in ("composerIcon", "logo"):
        asset_path = repo_root / "plugins" / "appsec-cockpit" / codex_iface[asset_key]
        if not asset_path.is_file():
            raise AssertionError(f".codex-plugin/plugin.json missing `{asset_key}` file: {asset_path}")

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
    unknown_keys = set(agy_plug.keys()) - EXPECTED_ANTIGRAVITY_PLUGIN_KEYS
    if unknown_keys:
        raise AssertionError(f"antigravity/appsec-cockpit/plugin.json has unsupported keys: {sorted(unknown_keys)}")
    if agy_plug.get("name") != "appsec-cockpit":
        raise AssertionError("antigravity/appsec-cockpit/plugin.json name must be `appsec-cockpit`")
    if agy_plug.get("version") != cargo_ver:
        raise AssertionError("antigravity/appsec-cockpit/plugin.json version mismatch")
    for field in ("homepage", "repository"):
        if not str(agy_plug.get(field, "")).startswith("https://"):
            raise AssertionError(f"antigravity/appsec-cockpit/plugin.json missing `{field}`")
    if not (repo_root / "antigravity" / "appsec-cockpit" / agy_plug["logo"]).is_file():
        raise AssertionError("antigravity/appsec-cockpit/plugin.json logo missing")
    prompts = agy_plug.get("suggestedPrompts", [])
    if len(prompts) > 3 or any(not isinstance(p, str) or not p.strip() for p in prompts):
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

    agents_md = repo_root / "antigravity" / "appsec-cockpit" / "rules" / "AGENTS.md"
    agents_bytes = agents_md.read_bytes()
    if len(agents_bytes) > 24000:
        raise AssertionError(f"AGENTS.md exceeds 24000-byte limit ({len(agents_bytes)} bytes)")
    agents_text = agents_bytes.decode("utf-8")
    if agents_text.startswith("---"):
        raise AssertionError("antigravity/appsec-cockpit/rules/AGENTS.md must not contain YAML frontmatter")
    for tool in EXPECTED_MCP_TOOLS:
        if tool not in agents_text:
            raise AssertionError(f"AGENTS.md missing MCP tool `{tool}`")
    if "ui://appsec-cockpit/cockpit.html" not in agents_text:
        raise AssertionError("AGENTS.md missing `ui://appsec-cockpit/cockpit.html`")
    print("[OK] antigravity/appsec-cockpit/rules/AGENTS.md lists all 15 MCP tools & MCP App URI")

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

    # Verify cross-file release checksum and URL consistency across launcher, Rust core, packager, and README.
    launch_cockpit_sha = read_launcher_var(p_launch, "APPSEC_COCKPIT_SHA256")
    launch_engine_sha = read_launcher_var(p_launch, "INFRA_ENGINE_SHA256")
    locator_rs = repo_root / "plugins" / "appsec-cockpit" / "src" / "engine" / "locator.rs"
    rust_engine_sha = read_rust_const(locator_rs, "INFRA_ENGINE_SHA256")
    rust_engine_url = read_rust_const(locator_rs, "INFRA_ENGINE_RELEASE_URL")
    if launch_engine_sha != rust_engine_sha:
        raise AssertionError(
            f"INFRA_ENGINE_SHA256 mismatch: launcher ({launch_engine_sha}) != locator.rs ({rust_engine_sha})"
        )
    if f"/v{cargo_ver}/" not in rust_engine_url:
        raise AssertionError(f"locator.rs INFRA_ENGINE_RELEASE_URL `{rust_engine_url}` missing `/v{cargo_ver}/`")
    build_sh_text = (repo_root / "antigravity" / "build-antigravity.sh").read_text(encoding="utf-8")
    for expected_entry in (
        f'"appsec-cockpit-v{cargo_ver}-linux-x86_64.tar.gz": "{launch_cockpit_sha}"',
        f'"infra-engine-v{cargo_ver}-linux-x86_64.tar.gz": "{launch_engine_sha}"',
    ):
        if expected_entry not in build_sh_text:
            raise AssertionError(f"antigravity/build-antigravity.sh missing checksum entry: {expected_entry}")
    readme_text = (repo_root / "README.md").read_text(encoding="utf-8")
    for sha_label, sha_val in (
        ("APPSEC_COCKPIT_SHA256", launch_cockpit_sha),
        ("INFRA_ENGINE_SHA256", launch_engine_sha),
    ):
        if sha_val not in readme_text:
            raise AssertionError(f"README.md missing {sha_label} ({sha_val})")
    print("[OK] Shell scripts syntax-checked and launcher/SHA-256 parity verified")

    p_logo = (repo_root / "plugins" / "appsec-cockpit" / "assets" / "logo.svg").read_bytes()
    a_logo = (repo_root / "antigravity" / "appsec-cockpit" / "assets" / "logo.svg").read_bytes()
    if p_logo != a_logo:
        raise AssertionError("logo.svg differs between plugins/ and antigravity/")

    validate_readme_toc_and_links(repo_root)
    print("[OK] README TOC anchors and relative markdown links verified")

    sync_script = repo_root / "scripts" / "sync-skills.py"
    if sync_script.is_file():
        subprocess.run([sys.executable, str(sync_script), "--check"], cwd=repo_root, check=True)
        print("[OK] scripts/sync-skills.py --check passed")
    else:
        print("[INFO] scripts/sync-skills.py not present in this workspace; skipped skill sync check")

    print("All manifest, hook, rule, and script checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
