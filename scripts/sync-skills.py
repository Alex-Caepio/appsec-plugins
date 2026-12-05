#!/usr/bin/env python3
"""Canonical skill/agent parity generator and validator for AppSec Cockpit.

Derives `antigravity/appsec-cockpit/{skills,agents}` deterministically from
`plugins/appsec-cockpit/{skills,agents}` while validating YAML frontmatter,
host tool-custody rules, relative reference links, and schema/jargon hygiene
across Claude Code, Codex CLI, and Antigravity.

Usage:
  python3 scripts/sync-skills.py --sync   # Regenerate antigravity/{skills,agents}
  python3 scripts/sync-skills.py --check  # Verify parity & contracts (CI mode)
"""

from __future__ import annotations

import argparse
import difflib
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

try:
    import yaml as _pyyaml  # type: ignore
except ImportError:  # pragma: no cover - stdlib fallback always active
    _pyyaml = None


EXPECTED_NAMES = (
    "ai-mcp-security",
    "appsec-cockpit",
    "authz-idor-matrix",
    "business-logic-race",
    "crypto-secrets-audit",
    "iac-cicd-supply-chain",
    "owasp-asvs-wstg",
    "pr-security-review",
    "taint-sink-audit",
    "threat-model",
    "variant-rule-author",
)

# Agents allowed online lookups (`WebFetch`/`WebSearch` in Claude, `search_web` in Antigravity).
# All 11 read-only audit agents operate deterministically offline via MCP/local inspection.
ONLINE_INTEL_AGENTS: frozenset[str] = frozenset()

IGNORED_SKILL_NAMES = {".DS_Store", "__pycache__", ".git"}
IGNORED_SKILL_SUFFIXES = (".pyc", ".pyo", ".bak", ".swp")

# Exact relative files synced 1:1 from plugins/appsec-cockpit/ -> antigravity/appsec-cockpit/.
SHARED_FILES_TO_SYNC: tuple[tuple[str, int], ...] = (
    ("scripts/run-appsec-cockpit", 0o755),
    ("assets/logo.svg", 0o644),
    ("LICENSE", 0o644),
    (".gitignore", 0o644),
)

ANTIGRAVITY_FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("unset `${PLUGIN_ROOT}/scripts/run-appsec-cockpit` in Antigravity docs", re.compile(r"\$\{PLUGIN_ROOT\}/scripts/run-appsec-cockpit")),
    ("Claude-only `${CLAUDE_PLUGIN_ROOT}` variable in Antigravity docs", re.compile(r"\$\{CLAUDE_PLUGIN_ROOT\}")),
    ("nonexistent Antigravity subagent tool `grep_search`", re.compile(r"`grep_search`")),
    ("nonexistent Antigravity subagent tool `replace_file_content`", re.compile(r"`replace_file_content`")),
    ("nonexistent Antigravity subagent tool `multi_replace_file_content`", re.compile(r"`multi_replace_file_content`")),
    ("nonexistent Antigravity subagent tool `write_to_file`", re.compile(r"`write_to_file`")),
    ("nonexistent Antigravity subagent tool `view_file`", re.compile(r"`view_file`")),
    ("nonexistent Antigravity subagent tool `list_dir`", re.compile(r"`list_dir`")),
    ("Claude-only `Edit` tool token in Antigravity docs", re.compile(r"`Edit`")),
    ("Claude-only `MultiEdit` tool token in Antigravity docs", re.compile(r"`MultiEdit`")),
    ("Claude-only `NotebookEdit` tool token in Antigravity docs", re.compile(r"`NotebookEdit`")),
    ("Claude-only `Write` tool token in Antigravity docs", re.compile(r"`Write`")),
    ("Claude-only `Read` tool token in Antigravity docs", re.compile(r"`Read`")),
    ("Claude-only `Glob` tool token in Antigravity docs", re.compile(r"`Glob`")),
    ("Claude-only `Grep` tool token in Antigravity docs", re.compile(r"`Grep`")),
    ("Claude-only `Bash` tool token in Antigravity docs", re.compile(r"`Bash`")),
    ("Claude-only `Agent` tool token in Antigravity docs", re.compile(r"`Agent`")),
    ("Claude-only `WebFetch` tool token in Antigravity docs", re.compile(r"`WebFetch`")),
    ("Claude-only `WebSearch` tool token in Antigravity docs", re.compile(r"`WebSearch`")),
    ("Claude-only `allowed-tools` frontmatter reference in Antigravity docs", re.compile(r"`allowed-tools`")),
)

DOC_FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("leaked `<target>/tasks/` jargon", re.compile(r"<target>/tasks/")),
    ("leaked `<target>/specs/` jargon", re.compile(r"<target>/specs/")),
    ("leaked internal `P0-P7` phase range", re.compile(r"\bP0\s*[–-]\s*P7\b")),
    ("double-nested `$APPSEC_STATE_DIR/projects/` path", re.compile(r"\$APPSEC_STATE_DIR/projects/")),
    ("nonexistent `standard_version` parameter", re.compile(r"\bstandard_version\b")),
    ("nonexistent `rule_file` MCP parameter", re.compile(r"\brule_file\b")),
    ("nonexistent `dast-probe` claim", re.compile(r"\bdast-probe\b")),
    (
        "nonexistent OCI/ELF claim on `appsec_domain_audit`",
        re.compile(r"appsec_domain_audit[^\n]*\bOCI/ELF\b"),
    ),
)

FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = DOC_FORBIDDEN_PATTERNS + (
    ("leaked `system.json` jargon", re.compile(r"(?:\.ai-system/)?\bsystem\.json\b")),
    (
        "CWD-fragile `./scripts/run-appsec-cockpit` command",
        re.compile(r"(?<!\})\./scripts/run-appsec-cockpit"),
    ),
)

YAML_BOOL_OR_NULL = {"true", "false", "yes", "no", "on", "off", "null", "~"}


def _strip_yaml_inline_comment(raw: str) -> str:
    """Strip an unquoted YAML `# comment` outside quotes and inline lists."""
    quote: str | None = None
    escaped = False
    bracket_depth = 0
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if ch == "\\" and quote == '"':
            escaped = True
            i += 1
            continue
        if quote == "'":
            if ch == "'":
                if i + 1 < n and raw[i + 1] == "'":
                    i += 2
                    continue
                quote = None
            i += 1
            continue
        if quote == '"':
            if ch == '"':
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
        elif ch == "[":
            bracket_depth += 1
        elif ch == "]" and bracket_depth > 0:
            bracket_depth -= 1
        elif ch == "#" and bracket_depth == 0 and (i == 0 or raw[i - 1].isspace()):
            return raw[:i].rstrip()
        i += 1
    return raw


def parse_scalar(raw: str) -> Any:
    """Parse a single-line YAML scalar (string, bool, null, number, inline list) in pure stdlib."""
    s = _strip_yaml_inline_comment(raw).strip()
    if s == "" or s.lower() in ("null", "~"):
        return None
    s_lc = s.lower()
    if s_lc in ("true", "yes", "on"):
        return True
    if s_lc in ("false", "no", "off"):
        return False
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        items: list[Any] = []
        buf: list[str] = []
        quote: str | None = None
        escaped = False
        i = 0
        while i < len(inner):
            ch = inner[i]
            if escaped:
                buf.append(ch)
                escaped = False
            elif ch == "\\" and quote == '"':
                buf.append(ch)
                escaped = True
            elif quote == "'":
                if ch == "'" and i + 1 < len(inner) and inner[i + 1] == "'":
                    buf.append("''")
                    i += 2
                    continue
                if ch == "'":
                    quote = None
                buf.append(ch)
            elif quote == '"':
                if ch == '"':
                    quote = None
                buf.append(ch)
            elif ch in ('"', "'"):
                quote = ch
                buf.append(ch)
            elif ch == ",":
                item_raw = "".join(buf).strip()
                if not item_raw:
                    raise ValueError(f"Empty item in inline YAML list: {raw}")
                items.append(parse_scalar(item_raw))
                buf = []
            else:
                buf.append(ch)
            i += 1
        if quote is not None:
            raise ValueError(f"Unterminated quote in inline YAML list: {raw}")
        tail = "".join(buf).strip()
        if tail:
            items.append(parse_scalar(tail))
        return items
    if s.startswith("["):
        raise ValueError(f"Unterminated inline YAML list: {raw}")
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        inner = s[1:-1]
        out: list[str] = []
        i = 0
        while i < len(inner):
            ch = inner[i]
            if ch == "\\":
                if i + 1 >= len(inner):
                    raise ValueError(f"Trailing backslash in YAML string: {raw}")
                nxt = inner[i + 1]
                escapes = {'"': '"', "\\": "\\", "n": "\n", "t": "\t", "r": "\r"}
                out.append(escapes.get(nxt, nxt))
                i += 2
            elif ch == '"':
                raise ValueError(f"Unescaped double quote inside YAML string: {raw}")
            else:
                out.append(ch)
                i += 1
        return "".join(out)
    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        inner = s[1:-1]
        out_sq: list[str] = []
        i = 0
        while i < len(inner):
            if inner[i] == "'":
                if i + 1 < len(inner) and inner[i + 1] == "'":
                    out_sq.append("'")
                    i += 2
                    continue
                raise ValueError(f"Unescaped single quote inside YAML string: {raw}")
            out_sq.append(inner[i])
            i += 1
        return "".join(out_sq)
    if re.fullmatch(r"[+-]?\d+", s):
        return int(s)
    if re.fullmatch(r"[+-]?(?:\d+\.\d*|\.\d+)(?:[eE][+-]?\d+)?", s):
        return float(s)
    if ": " in s or s.endswith(":") or s.startswith(('"', "'", "-", "?", "{", "}", "]", "*", "&", "!", "|", ">", "%", "@", "`")):
        raise ValueError(f"Unquoted YAML scalar contains ambiguous `:` or indicator: {raw}")
    return s


def _parse_block_scalar(lines: list[str], start_idx: int, spec: str) -> tuple[str, int]:
    """Parse a YAML `|` or `>` multiline block scalar starting after the header line."""
    folded = spec.startswith(">")
    chomp = spec[1:]
    block_lines: list[str] = []
    block_indent: int | None = None
    idx = start_idx
    while idx < len(lines):
        raw_line = lines[idx]
        if not raw_line.strip():
            block_lines.append("")
            idx += 1
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if block_indent is None:
            if indent == 0:
                break
            block_indent = indent
        elif indent < block_indent:
            break
        block_lines.append(raw_line[block_indent:])
        idx += 1

    trailing_newlines = 0
    while block_lines and block_lines[-1] == "":
        block_lines.pop()
        trailing_newlines += 1

    if folded:
        paragraphs: list[str] = []
        cur: list[str] = []
        for bl in block_lines:
            if bl == "":
                paragraphs.append(" ".join(cur))
                cur = []
            else:
                cur.append(bl)
        if cur or not paragraphs:
            paragraphs.append(" ".join(cur))
        text = "\n".join(paragraphs)
    else:
        text = "\n".join(block_lines)

    if chomp == "-":
        return text, idx
    if chomp == "+":
        return text + ("\n" * (1 + trailing_newlines)), idx
    return (text + "\n" if text else ""), idx


def split_frontmatter(text: str, path: Path) -> tuple[dict[str, Any], str]:
    """Extract and validate YAML frontmatter + markdown body."""
    norm = text.replace("\r\n", "\n")
    if not norm.startswith("---\n"):
        raise ValueError(f"{path}: missing opening YAML frontmatter `---`")
    end_idx = norm.find("\n---\n", 4)
    if end_idx != -1:
        fm_raw = norm[4:end_idx]
        body = norm[end_idx + 5 :]
    elif norm.endswith("\n---"):
        fm_raw = norm[4:-4]
        body = ""
    else:
        raise ValueError(f"{path}: missing closing YAML frontmatter `---`")

    if _pyyaml is not None:
        try:
            pyyaml_loaded = _pyyaml.safe_load(fm_raw)
        except _pyyaml.YAMLError as exc:
            raise ValueError(f"{path}: invalid YAML frontmatter: {exc}") from exc
        if not isinstance(pyyaml_loaded, dict):
            raise ValueError(f"{path}: PyYAML did not parse frontmatter as mapping")
        return dict(pyyaml_loaded), body

    parsed: dict[str, Any] = {}
    lines = fm_raw.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        lineno = i + 2
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        if line[0].isspace():
            raise ValueError(f"{path}:{lineno}: unexpected indentation `{line}`")
        if ":" not in line:
            raise ValueError(f"{path}:{lineno}: invalid frontmatter line `{line}`")
        key, val = line.split(":", 1)
        key = key.strip()
        if not key:
            raise ValueError(f"{path}:{lineno}: empty YAML key")
        val_clean = _strip_yaml_inline_comment(val).strip()

        if val_clean in ("|", "|-", "|+", ">", ">-", ">+"):
            parsed[key], i = _parse_block_scalar(lines, i + 1, val_clean)
            continue

        if val_clean == "":
            # Check for block list (`- item`) on subsequent lines.
            items: list[Any] = []
            j = i + 1
            saw_list_item = False
            while j < len(lines):
                sub = lines[j]
                sub_stripped = sub.strip()
                if not sub_stripped or sub_stripped.startswith("#"):
                    j += 1
                    continue
                if re.match(r"^[ \t]*-(?:\s|$)", sub):
                    saw_list_item = True
                    item_raw = re.sub(r"^[ \t]*-", "", sub, count=1).strip()
                    items.append(parse_scalar(item_raw))
                    j += 1
                    continue
                break
            if saw_list_item:
                parsed[key] = items
                i = j
                continue
            parsed[key] = None
            i += 1
            continue

        parsed[key] = parse_scalar(val)
        i += 1
    return parsed, body


def yaml_double_quote(value: str) -> str:
    """Render a scalar string as a cleanly escaped single-line double-quoted YAML string."""
    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\t", "\\t")
        .replace("\n", " ")
        .replace("\r", "")
        .strip()
    )
    return f'"{escaped}"'


def _scalar_needs_quoting(s: str) -> bool:
    if not s or s != s.strip():
        return True
    if s[0] in ("-", "?"):
        return True
    if s.lower() in YAML_BOOL_OR_NULL:
        return True
    if re.fullmatch(r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?", s):
        return True
    if any(
        c in s
        for c in (":", '"', "'", "#", "[", "]", "{", "}", "*", "&", "!", "|", ">", "%", "@", "`", ",", "\n", "\r", "\t")
    ):
        return True
    return False


def render_frontmatter(fields: list[tuple[str, Any]]) -> str:
    """Serialize ordered frontmatter fields deterministically."""
    lines = ["---"]
    for key, val in fields:
        if isinstance(val, bool):
            lines.append(f"{key}: {'true' if val else 'false'}")
        elif isinstance(val, list):
            rendered_items = [
                yaml_double_quote(str(x)) if _scalar_needs_quoting(str(x)) else str(x)
                for x in val
            ]
            lines.append(f"{key}: [{', '.join(rendered_items)}]")
        else:
            s = str(val)
            if key in {"description", "argument-hint"} or _scalar_needs_quoting(s):
                lines.append(f"{key}: {yaml_double_quote(s)}")
            else:
                lines.append(f"{key}: {s}")
    lines.append("---")
    return "\n".join(lines) + "\n"


def split_csv_tools(raw: Any) -> list[str]:
    if isinstance(raw, list):
        return [str(x).strip() for x in raw if str(x).strip()]
    if isinstance(raw, str):
        return [part.strip() for part in raw.split(",") if part.strip()]
    return []


def _match_opening_fence(line: str) -> tuple[str, int] | None:
    stripped = line.lstrip(" \t")
    m = re.match(r"^(`{3,}|~{3,})(.*)$", stripped)
    if not m:
        return None
    fence_seq = m.group(1)
    fence_char = fence_seq[0]
    info = m.group(2)
    # Per CommonMark, backtick fence info strings cannot contain backticks (so ```foo``` is inline code).
    if fence_char == "`" and "`" in info:
        return None
    return fence_char, len(fence_seq)


def _is_closing_fence(line: str, fence_char: str, fence_len: int) -> bool:
    stripped = line.lstrip(" \t").rstrip("\r\n")
    if len(stripped) < fence_len:
        return False
    stripped_right = stripped.rstrip(" \t")
    return len(stripped_right) >= fence_len and all(ch == fence_char for ch in stripped_right)


def strip_fenced_code_blocks(text: str) -> str:
    """Remove fenced code blocks while keeping outside text intact."""
    out: list[str] = []
    fence: tuple[str, int] | None = None
    for line in text.splitlines(keepends=True):
        if fence is None:
            opened = _match_opening_fence(line)
            if opened is not None:
                fence = opened
                continue
            out.append(line)
        else:
            if _is_closing_fence(line, fence[0], fence[1]):
                fence = None
    return "".join(out)


def transform_outside_fenced_code(text: str, transform_fn) -> str:
    """Apply `transform_fn` strictly to markdown segments outside fenced code blocks."""
    out: list[str] = []
    prose_buf: list[str] = []
    fence: tuple[str, int] | None = None
    for line in text.splitlines(keepends=True):
        if fence is None:
            opened = _match_opening_fence(line)
            if opened is not None:
                if prose_buf:
                    out.append(transform_fn("".join(prose_buf)))
                    prose_buf = []
                fence = opened
                out.append(line)
            else:
                prose_buf.append(line)
        else:
            out.append(line)
            if _is_closing_fence(line, fence[0], fence[1]):
                fence = None
    if prose_buf:
        out.append(transform_fn("".join(prose_buf)))
    return "".join(out)


def _rewrite_antigravity_prose(prose: str) -> str:
    replacements = (
        (
            "(since `appsec-cockpit` `SKILL.md` omits `Edit` and audit subagents disallow edits)",
            "(since read-only audit skills and subagents disallow target edits)",
        ),
        (
            "(audit subagents disallow edits, and `skills/appsec-cockpit/SKILL.md` omits `Edit` from `allowed-tools` to enforce read-only audit custody)",
            "(audit skills and subagents disallow target edits to enforce read-only audit custody)",
        ),
        (
            "`skills/appsec-cockpit/SKILL.md` omits `Edit` from `allowed-tools`",
            "read-only audit skills and subagents disallow target edits",
        ),
        ("skills, agents, and commands", "skills and agents"),
        ("${CLAUDE_PLUGIN_ROOT}", "<plugin-root>"),
        ("(`Edit` / `Write`)", "(`edit_file` / `write_file`)"),
        ("(`Edit` / `edit_file` / `write_file`)", "(`edit_file` / `write_file`)"),
        ("(`Edit` / `edit_file`)", "(`edit_file` / `write_file`)"),
        ("(`Edit` / `edit_file` ", "(`edit_file` / `write_file` "),
        ("`Grep` / `rg`", "`rg` via `run_command`"),
        ("`Edit`", "`edit_file`"),
        ("`MultiEdit`", "`edit_file`"),
        ("`NotebookEdit`", "`edit_file`"),
        ("`Write`", "`write_file`"),
        ("`Read`", "`read_file`"),
        ("`Glob`", "`find_by_name`"),
        ("`Grep`", "`rg` via `run_command`"),
        ("`Bash`", "`run_command`"),
        ("`Agent`", "`invoke_subagent`"),
        ("`WebSearch`", "`search_web`"),
        ("`WebFetch`", "web fetch"),
        ("`allowed-tools`", "tool restrictions"),
    )
    adapted = prose
    for old, new in replacements:
        adapted = adapted.replace(old, new)
    return adapted


def adapt_body_for_antigravity(body: str) -> str:
    """Adapt Claude-oriented tool names/UI notes cleanly for Antigravity outside code blocks."""
    return transform_outside_fenced_code(body, _rewrite_antigravity_prose)


def derive_antigravity_skill(fm: dict[str, Any], body: str) -> str:
    """Derive Antigravity SKILL.md (keeps name + description + Antigravity-adapted body)."""
    header = render_frontmatter(
        [
            ("name", fm["name"]),
            ("description", fm["description"]),
        ]
    )
    return header + adapt_body_for_antigravity(body)


def derive_antigravity_agent(name: str, fm: dict[str, Any], body: str) -> str:
    """Derive Antigravity agent markdown from Claude agent definition."""
    disallowed = set(split_csv_tools(fm.get("disallowedTools", "")))
    tools = ["read_file", "write_file"]
    if "Bash" not in disallowed:
        tools.append("run_command")
    if "WebSearch" not in disallowed and "WebFetch" not in disallowed:
        tools.append("search_web")

    adapted = adapt_body_for_antigravity(body).replace("\r\n", "\n")
    skill_rel = f"../skills/{name}/SKILL.md"
    if skill_rel not in adapted:
        if "## Instructions\n" not in adapted:
            raise ValueError(f"Agent `{name}` missing `## Instructions` heading for skill link injection")
        adapted = adapted.replace(
            "## Instructions\n",
            f"## Instructions\n\n0. Load [{name} SKILL.md]({skill_rel}) before executing.\n",
            1,
        )

    header = render_frontmatter(
        [
            ("name", fm["name"]),
            ("description", fm["description"]),
            ("subagent", True),
            ("mainAgent", False),
            ("tools", tools),
        ]
    )
    return header + adapted


def validate_forbidden_content(
    text: str,
    rel_path: str,
    errors: list[str],
    patterns: tuple[tuple[str, re.Pattern[str]], ...] = FORBIDDEN_PATTERNS,
    *,
    ignore_fenced_code: bool = False,
) -> None:
    target_text = strip_fenced_code_blocks(text) if ignore_fenced_code else text
    for label, pattern in patterns:
        if pattern.search(target_text):
            errors.append(f"{rel_path}: contains {label}")


def _strip_code_spans_and_fences(text: str) -> str:
    no_fence = strip_fenced_code_blocks(text)
    return re.sub(r"(`+)[^\n]*?\1", "", no_fence)


def _github_heading_slugs(text: str) -> set[str]:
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


def _assert_no_symlink_components(path: Path, root: Path) -> None:
    """Reject symlinks on every component strictly beneath `root` and ensure containment."""
    root_resolved = root.resolve()
    try:
        rel = path.relative_to(root)
    except ValueError as exc:
        raise ValueError(f"{path}: path must reside under `{root}`") from exc
    cur = root
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"{cur}: symlink path component is not allowed")
    try:
        path.resolve().relative_to(root_resolved)
    except ValueError as exc:
        raise ValueError(f"{path}: resolved path escapes `{root}`") from exc


def _parse_markdown_link_dest(raw_dest: str) -> str:
    s = raw_dest.strip()
    if s.startswith("<"):
        end_angle = s.find(">")
        if end_angle != -1:
            return s[1:end_angle].strip()
    # Strip optional trailing title (`"title"`, `'title'`, `(title)`).
    m = re.match(r'^(\S+)(?:\s+(?:"[^"]*"|\'[^\']*\'|\([^)]*\)))?\s*$', s)
    if m:
        return m.group(1)
    return s


def validate_markdown_links(
    text: str,
    file_path: Path,
    allowed_root: Path,
    errors: list[str],
    *,
    anchor_cache: dict[Path, set[str]] | None = None,
) -> None:
    """Verify local relative markdown links & `#anchors` resolve safely inside `allowed_root`."""
    cleaned = _strip_code_spans_and_fences(text)
    cache = anchor_cache if anchor_cache is not None else {}
    allowed_resolved = allowed_root.resolve()
    link_re = re.compile(r"\[[^\]]+\]\(([^)\n]+)\)")
    for match in link_re.finditer(cleaned):
        dest = _parse_markdown_link_dest(match.group(1))
        if not dest or dest.startswith(("http://", "https://", "mailto:", "file://")):
            continue
        target, has_hash, anchor = dest.partition("#")
        if not target and has_hash:
            if file_path not in cache:
                cache[file_path] = _github_heading_slugs(text)
            if anchor and anchor not in cache[file_path]:
                errors.append(f"{file_path}: broken markdown heading anchor `#{anchor}`")
            continue
        candidate = file_path.parent / target
        resolved = candidate.resolve()
        try:
            resolved.relative_to(allowed_resolved)
        except ValueError:
            errors.append(f"{file_path}: relative link `{target}` escapes `{allowed_root}`")
            continue
        try:
            _assert_no_symlink_components(resolved, allowed_resolved)
        except ValueError as exc:
            errors.append(f"{file_path}: relative link `{target}` traverses symlink: {exc}")
            continue
        if not resolved.exists():
            errors.append(f"{file_path}: broken relative link `{target}` -> `{resolved}`")
            continue
        if has_hash and anchor and resolved.is_file() and resolved.suffix == ".md":
            if resolved not in cache:
                cache[resolved] = _github_heading_slugs(resolved.read_text(encoding="utf-8"))
            if anchor not in cache[resolved]:
                errors.append(f"{file_path}: broken markdown anchor `{target}#{anchor}`")


def _is_ignored_skill_item(rel_parts: tuple[str, ...]) -> bool:
    if any(part in IGNORED_SKILL_NAMES for part in rel_parts):
        return True
    name = rel_parts[-1]
    return name.endswith(IGNORED_SKILL_SUFFIXES)


def validate_sources(
    repo_root: Path,
) -> tuple[dict[Path, bytes], dict[Path, int], dict[str, bool], list[str]]:
    """Validate canonical `plugins/` files and compute expected `antigravity/` outputs & modes."""
    errors: list[str] = []
    expected_outputs: dict[Path, bytes] = {}
    mode_map: dict[Path, int] = {}
    agent_bash_allowed: dict[str, bool] = {}

    plugins_base = repo_root / "plugins" / "appsec-cockpit"
    agy_base = repo_root / "antigravity" / "appsec-cockpit"

    for base_dir in (plugins_base, agy_base):
        try:
            _assert_no_symlink_components(base_dir, repo_root)
        except ValueError as exc:
            errors.append(str(exc))
            return expected_outputs, mode_map, agent_bash_allowed, errors

    plugins_skills_dir = plugins_base / "skills"
    plugins_agents_dir = plugins_base / "agents"
    plugins_commands_dir = plugins_base / "commands"
    agy_skills_dir = agy_base / "skills"
    agy_agents_dir = agy_base / "agents"

    for canon_dir in (plugins_skills_dir, plugins_agents_dir, plugins_commands_dir):
        try:
            _assert_no_symlink_components(canon_dir, repo_root)
        except ValueError as exc:
            errors.append(str(exc))
            return expected_outputs, mode_map, agent_bash_allowed, errors
        if not canon_dir.is_dir():
            errors.append(f"Missing canonical directory: {canon_dir}")
            return expected_outputs, mode_map, agent_bash_allowed, errors

    # 1. Validate canonical skills & compute derived Antigravity skill trees.
    skill_dirs: list[Path] = []
    for p in sorted(plugins_skills_dir.iterdir()):
        if p.is_symlink():
            errors.append(f"{p}: symlink skill directory is not allowed")
        elif p.is_dir():
            skill_dirs.append(p)
    found_skills = [p.name for p in skill_dirs]
    if tuple(found_skills) != EXPECTED_NAMES:
        errors.append(
            f"Expected 11 skills {list(EXPECTED_NAMES)}, found {found_skills} in {plugins_skills_dir}"
        )

    skill_hints: dict[str, str] = {}
    for skill_name in found_skills:
        src_skill_dir = plugins_skills_dir / skill_name
        dst_skill_dir = agy_skills_dir / skill_name
        src_skill_md = src_skill_dir / "SKILL.md"
        if src_skill_md.is_symlink():
            errors.append(f"{src_skill_md}: symlink SKILL.md is not allowed")
            continue
        if not src_skill_md.is_file():
            errors.append(f"Missing {src_skill_md}")
            continue

        raw_skill = src_skill_md.read_text(encoding="utf-8")
        try:
            fm, body = split_frontmatter(raw_skill, src_skill_md)
        except ValueError as exc:
            errors.append(str(exc))
            continue

        if fm.get("name") != skill_name:
            errors.append(f"{src_skill_md}: frontmatter name `{fm.get('name')}` != `{skill_name}`")
        desc = fm.get("description")
        if not isinstance(desc, str) or not desc.strip():
            errors.append(f"{src_skill_md}: missing non-empty `description`")
        elif "don't use" not in desc.lower() and "do not use" not in desc.lower():
            errors.append(
                f"{src_skill_md}: description should include explicit negative boundary (`Don't use ...`)"
            )
        skill_hint = fm.get("argument-hint")
        if isinstance(skill_hint, str) and skill_hint.strip():
            skill_hints[skill_name] = skill_hint.strip()

        allowed_tools = fm.get("allowed-tools")
        if not isinstance(allowed_tools, str) or not allowed_tools.strip():
            errors.append(f"{src_skill_md}: missing `allowed-tools` in canonical Claude skill")
        else:
            tool_set = set(split_csv_tools(allowed_tools))
            for forbidden_edit in ("Edit", "MultiEdit", "NotebookEdit"):
                if forbidden_edit in tool_set:
                    errors.append(
                        f"{src_skill_md}: `allowed-tools` must not pre-approve `{forbidden_edit}`"
                    )

        if skill_name == "appsec-cockpit" and "## Specialized Audit Workflows" not in body:
            errors.append(f"{src_skill_md}: missing `## Specialized Audit Workflows` routing table")
        if "state_dir" not in body:
            errors.append(f"{src_skill_md}: must reference concrete `state_dir` from appsec_status/appsec_scan")

        validate_forbidden_content(raw_skill, str(src_skill_md.relative_to(repo_root)), errors)
        validate_markdown_links(body, src_skill_md, plugins_skills_dir, errors)

        expected_outputs[dst_skill_dir / "SKILL.md"] = derive_antigravity_skill(fm, body).encode("utf-8")
        mode_map[dst_skill_dir / "SKILL.md"] = 0o644

        # Walk skill directory without following symlinks (`os.walk(..., followlinks=False)`).
        for dirpath_str, dirnames, filenames in os.walk(src_skill_dir, followlinks=False):
            dirpath = Path(dirpath_str)
            clean_dirnames: list[str] = []
            for dname in sorted(dirnames):
                sub_dir = dirpath / dname
                rel_dir = sub_dir.relative_to(src_skill_dir)
                if _is_ignored_skill_item(rel_dir.parts):
                    continue
                if sub_dir.is_symlink():
                    errors.append(f"{sub_dir}: symlink inside skill directory is not allowed")
                    continue
                clean_dirnames.append(dname)
            dirnames[:] = clean_dirnames

            for fname in sorted(filenames):
                item = dirpath / fname
                if item == src_skill_md:
                    continue
                rel = item.relative_to(src_skill_dir)
                if _is_ignored_skill_item(rel.parts):
                    continue
                if item.is_symlink():
                    errors.append(f"{item}: symlink inside skill directory is not allowed")
                    continue
                if not item.is_file():
                    continue
                data = item.read_bytes()
                if item.suffix == ".md":
                    txt = data.decode("utf-8")
                    validate_forbidden_content(txt, str(item.relative_to(repo_root)), errors)
                    validate_markdown_links(txt, item, plugins_skills_dir, errors)
                    data = adapt_body_for_antigravity(txt).encode("utf-8")
                dst_item = dst_skill_dir / rel
                expected_outputs[dst_item] = data
                if os.access(item, os.X_OK):
                    mode_map[dst_item] = 0o755
                else:
                    mode_map[dst_item] = 0o644

    # 2. Validate canonical Claude agents & compute derived Antigravity agents.
    agent_files: list[Path] = []
    for p in sorted(plugins_agents_dir.glob("*.md")):
        if p.is_symlink():
            errors.append(f"{p}: symlink agent file is not allowed")
        else:
            agent_files.append(p)
    found_agents = [p.stem for p in agent_files]
    if tuple(found_agents) != EXPECTED_NAMES:
        errors.append(
            f"Expected 11 agents {list(EXPECTED_NAMES)}, found {found_agents} in {plugins_agents_dir}"
        )

    for agent_name in found_agents:
        src_agent = plugins_agents_dir / f"{agent_name}.md"
        dst_agent = agy_agents_dir / f"{agent_name}.md"
        raw_agent = src_agent.read_text(encoding="utf-8")
        try:
            fm, body = split_frontmatter(raw_agent, src_agent)
        except ValueError as exc:
            errors.append(str(exc))
            continue

        if fm.get("name") != agent_name:
            errors.append(f"{src_agent}: frontmatter name `{fm.get('name')}` != `{agent_name}`")
        if not isinstance(fm.get("description"), str) or not fm["description"].strip():
            errors.append(f"{src_agent}: missing `description`")

        disallowed = set(split_csv_tools(fm.get("disallowedTools", "")))
        agent_bash_allowed[agent_name] = "Bash" not in disallowed
        for required_block in ("Edit", "MultiEdit", "NotebookEdit"):
            if required_block not in disallowed:
                errors.append(
                    f"{src_agent}: `disallowedTools` must block `{required_block}` for read-only custody"
                )
        if agent_name not in ONLINE_INTEL_AGENTS:
            for net_tool in ("WebFetch", "WebSearch"):
                if net_tool not in disallowed:
                    errors.append(
                        f"{src_agent}: offline/deterministic agent must disallow `{net_tool}`"
                    )

        for heading in ("### Context Summary", "### Next Steps"):
            if heading not in body:
                errors.append(f"{src_agent}: missing output template heading `{heading}`")

        validate_forbidden_content(raw_agent, str(src_agent.relative_to(repo_root)), errors)
        validate_markdown_links(body, src_agent, plugins_base, errors)
        try:
            expected_outputs[dst_agent] = derive_antigravity_agent(agent_name, fm, body).encode("utf-8")
            mode_map[dst_agent] = 0o644
        except ValueError as exc:
            errors.append(str(exc))

    # 3. Validate Claude Code commands/*.md.
    command_files: list[Path] = []
    for p in sorted(plugins_commands_dir.glob("*.md")):
        if p.is_symlink():
            errors.append(f"{p}: symlink command file is not allowed")
        else:
            command_files.append(p)
    found_commands = [p.stem for p in command_files]
    if tuple(found_commands) != EXPECTED_NAMES:
        errors.append(
            f"Expected 11 commands {list(EXPECTED_NAMES)}, found {found_commands} in {plugins_commands_dir}"
        )

    for cmd_name in found_commands:
        cmd_path = plugins_commands_dir / f"{cmd_name}.md"
        raw_cmd = cmd_path.read_text(encoding="utf-8")
        try:
            fm, cmd_body = split_frontmatter(raw_cmd, cmd_path)
        except ValueError as exc:
            errors.append(str(exc))
            continue
        if fm.get("name") != cmd_name:
            errors.append(f"{cmd_path}: frontmatter name `{fm.get('name')}` != `{cmd_name}`")
        if not isinstance(fm.get("description"), str) or not fm["description"].strip():
            errors.append(f"{cmd_path}: missing `description`")
        hint = fm.get("argument-hint")
        if not isinstance(hint, str) or not hint.strip():
            errors.append(f"{cmd_path}: missing `argument-hint`")
        elif hint.startswith('"') and hint.endswith('"'):
            errors.append(f"{cmd_path}: double-escaped `argument-hint` ({hint!r})")
        elif cmd_name in skill_hints and hint.strip() != skill_hints[cmd_name]:
            errors.append(
                f"{cmd_path}: `argument-hint` {hint!r} != skill `argument-hint` {skill_hints[cmd_name]!r}"
            )
        if "allowed-tools" in fm:
            cmd_tools = set(split_csv_tools(fm.get("allowed-tools", "")))
            for forbidden_tool in ("Edit", "MultiEdit", "NotebookEdit", "WebFetch", "WebSearch"):
                if forbidden_tool in cmd_tools:
                    errors.append(
                        f"{cmd_path}: `allowed-tools` must not pre-approve `{forbidden_tool}`"
                    )
        if cmd_name == "ai-mcp-security" and "stdio_allowlist" not in raw_cmd:
            errors.append(f"{cmd_path}: must prompt for `stdio_allowlist` when `--probe-live` is used")
        validate_forbidden_content(raw_cmd, str(cmd_path.relative_to(repo_root)), errors)
        validate_markdown_links(cmd_body, cmd_path, plugins_base, errors)

    # 4. Validate Antigravity rules/AGENTS.md and repository docs against forbidden jargon/links.
    agents_md = agy_base / "rules" / "AGENTS.md"
    try:
        _assert_no_symlink_components(agents_md, repo_root)
    except ValueError as exc:
        errors.append(str(exc))
    else:
        if not agents_md.is_file():
            errors.append(f"Missing required Antigravity rule file: {agents_md.relative_to(repo_root)}")
        else:
            agents_txt = agents_md.read_text(encoding="utf-8")
            validate_forbidden_content(agents_txt, str(agents_md.relative_to(repo_root)), errors)
            validate_markdown_links(agents_txt, agents_md, agy_base, errors)

    for doc_rel in (
        "README.md",
        "plugins/appsec-cockpit/README.md",
        "antigravity/README.md",
        "antigravity/appsec-cockpit/README.md",
    ):
        doc_path = repo_root / doc_rel
        try:
            _assert_no_symlink_components(doc_path, repo_root)
        except ValueError as exc:
            errors.append(str(exc))
            continue
        if not doc_path.is_file():
            errors.append(f"Missing required documentation file: {doc_rel}")
            continue
        validate_forbidden_content(
            doc_path.read_text(encoding="utf-8"),
            doc_rel,
            errors,
            patterns=DOC_FORBIDDEN_PATTERNS,
        )

    return expected_outputs, mode_map, agent_bash_allowed, errors


def validate_sources_shared_files(
    repo_root: Path,
    expected_outputs: dict[Path, bytes],
    mode_map: dict[Path, int],
    errors: list[str],
) -> None:
    """Validate and include shared non-skill files synced 1:1 to antigravity/."""
    plugins_base = repo_root / "plugins" / "appsec-cockpit"
    agy_base = repo_root / "antigravity" / "appsec-cockpit"

    root_license = repo_root / "LICENSE"
    plugin_license = plugins_base / "LICENSE"
    for lic in (root_license, plugin_license):
        try:
            _assert_no_symlink_components(lic, repo_root)
        except ValueError as exc:
            errors.append(str(exc))
            return
    if not root_license.is_file():
        errors.append("Missing root LICENSE")
    elif not plugin_license.is_file():
        errors.append("Missing plugins/appsec-cockpit/LICENSE")
    elif root_license.read_bytes() != plugin_license.read_bytes():
        errors.append("plugins/appsec-cockpit/LICENSE differs from root LICENSE")

    for rel_str, mode in SHARED_FILES_TO_SYNC:
        src = plugins_base / rel_str
        dst = agy_base / rel_str
        try:
            _assert_no_symlink_components(src, repo_root)
            _assert_no_symlink_components(dst, repo_root)
        except ValueError as exc:
            errors.append(str(exc))
            continue
        if not src.is_file():
            errors.append(f"Missing canonical shared file: {src.relative_to(repo_root)}")
            continue
        if (mode & 0o111) and not os.access(src, os.X_OK):
            errors.append(f"Canonical shared script is not executable: {src.relative_to(repo_root)}")
        expected_outputs[dst] = src.read_bytes()
        mode_map[dst] = mode


def _collect_managed_state(
    repo_root: Path,
    agy_base: Path,
) -> tuple[set[Path], set[Path], list[str]]:
    """Collect existing files and subdirs under managed Antigravity dirs without following symlinks."""
    existing_files: set[Path] = set()
    existing_dirs: set[Path] = set()
    symlink_errors: list[str] = []

    try:
        _assert_no_symlink_components(agy_base, repo_root)
    except ValueError as exc:
        symlink_errors.append(str(exc))
        return existing_files, existing_dirs, symlink_errors

    for sub in ("skills", "agents", "scripts", "assets"):
        root = agy_base / sub
        if root.is_symlink():
            symlink_errors.append(f"Refusing symlinked managed directory: {root.relative_to(repo_root)}")
            continue
        if not root.exists():
            continue
        if not root.is_dir():
            symlink_errors.append(f"Managed path is not a directory: {root.relative_to(repo_root)}")
            continue
        for dirpath_str, dirnames, filenames in os.walk(root, followlinks=False):
            dirpath = Path(dirpath_str)
            clean_dirnames: list[str] = []
            for dname in sorted(dirnames):
                dpath = dirpath / dname
                if dpath.is_symlink():
                    symlink_errors.append(
                        f"Refusing symlinked Antigravity directory: {dpath.relative_to(repo_root)}"
                    )
                    continue
                existing_dirs.add(dpath)
                clean_dirnames.append(dname)
            dirnames[:] = clean_dirnames
            for fname in sorted(filenames):
                fpath = dirpath / fname
                if fpath.is_symlink():
                    symlink_errors.append(
                        f"Refusing symlinked Antigravity file: {fpath.relative_to(repo_root)}"
                    )
                elif fpath.is_file():
                    existing_files.add(fpath)
    return existing_files, existing_dirs, symlink_errors


def _expected_managed_dirs(agy_base: Path, expected_outputs: dict[Path, bytes]) -> set[Path]:
    managed_roots = {agy_base / sub for sub in ("skills", "agents", "scripts", "assets")}
    expected_dirs: set[Path] = set()
    for path in expected_outputs:
        cur = path.parent
        while cur != agy_base and cur != cur.parent:
            expected_dirs.add(cur)
            if cur in managed_roots:
                break
            cur = cur.parent
    return expected_dirs - managed_roots


def _validate_derived_output_content(
    repo_root: Path,
    path: Path,
    content_bytes: bytes,
    agent_bash_allowed: dict[str, bool],
    errors: list[str],
    *,
    check_links_on_disk: bool,
) -> None:
    agy_base = repo_root / "antigravity" / "appsec-cockpit"
    rel = path.relative_to(repo_root)
    if path.suffix == ".md" and (
        path.is_relative_to(agy_base / "skills") or path.is_relative_to(agy_base / "agents")
    ):
        text = content_bytes.decode("utf-8", errors="replace")
        validate_forbidden_content(
            text,
            str(rel),
            errors,
            patterns=ANTIGRAVITY_FORBIDDEN_PATTERNS,
            ignore_fenced_code=True,
        )
        if check_links_on_disk:
            validate_markdown_links(text, path, agy_base, errors)

    if path.is_relative_to(agy_base / "agents"):
        try:
            fm, body = split_frontmatter(content_bytes.decode("utf-8"), path)
        except ValueError as exc:
            errors.append(str(exc))
            return
        if fm.get("subagent") is not True or fm.get("mainAgent") is not False:
            errors.append(f"{rel}: expected subagent=true and mainAgent=false")
        tools = fm.get("tools", [])
        if not isinstance(tools, list) or "write_file" not in tools:
            errors.append(f"{rel}: Antigravity agent `tools` must include `write_file`")
        if "manage_task" in tools:
            errors.append(f"{rel}: Antigravity agent `tools` must omit `manage_task`")
        if path.stem in agent_bash_allowed:
            if agent_bash_allowed[path.stem] and "run_command" not in tools:
                errors.append(f"{rel}: shell-enabled agent expected `run_command` in `tools`")
            if not agent_bash_allowed[path.stem] and "run_command" in tools:
                errors.append(f"{rel}: Bash-disallowed agent must not include `run_command` in `tools`")
        if path.stem in ONLINE_INTEL_AGENTS and "search_web" not in tools:
            errors.append(f"{rel}: online-intel agent expected `search_web` in `tools`")
        if path.stem not in ONLINE_INTEL_AGENTS and "search_web" in tools:
            errors.append(f"{rel}: offline agent must not include `search_web` in `tools`")
        for heading in ("### Context Summary", "### Next Steps"):
            if heading not in body:
                errors.append(f"{rel}: missing `{heading}` template")
        skill_ptr = f"../skills/{path.stem}/SKILL.md"
        if skill_ptr not in body:
            errors.append(f"{rel}: Antigravity agent must link `{skill_ptr}`")


def validate_expected_antigravity_outputs(
    repo_root: Path,
    expected_outputs: dict[Path, bytes],
    agent_bash_allowed: dict[str, bool],
    errors: list[str],
) -> None:
    """Validate derived Antigravity outputs in memory before touching disk."""
    for path in sorted(expected_outputs):
        _validate_derived_output_content(
            repo_root,
            path,
            expected_outputs[path],
            agent_bash_allowed,
            errors,
            check_links_on_disk=False,
        )


def validate_antigravity_live_outputs(
    repo_root: Path,
    expected_outputs: dict[Path, bytes],
    mode_map: dict[Path, int],
    agent_bash_allowed: dict[str, bool],
    errors: list[str],
) -> None:
    """Validate derived Antigravity files on disk against schema + parity expectations."""
    agy_base = repo_root / "antigravity" / "appsec-cockpit"
    existing_files, existing_dirs, symlink_errors = _collect_managed_state(repo_root, agy_base)
    errors.extend(symlink_errors)
    expected_set = set(expected_outputs.keys())

    stale_files = sorted(existing_files - expected_set)
    for stale in stale_files:
        errors.append(f"Stale Antigravity file not present in canonical source: {stale.relative_to(repo_root)}")

    expected_dirs = _expected_managed_dirs(agy_base, expected_outputs)
    for stale_dir in sorted(existing_dirs - expected_dirs):
        errors.append(
            f"Stale Antigravity directory not present in canonical source: {stale_dir.relative_to(repo_root)}"
        )

    for path in sorted(expected_set):
        rel = path.relative_to(repo_root)
        expected_bytes = expected_outputs[path]
        try:
            _assert_no_symlink_components(path, repo_root)
        except ValueError as exc:
            errors.append(str(exc))
            continue
        if not path.is_file():
            errors.append(f"Missing derived Antigravity file: {rel}")
            continue

        actual_bytes = path.read_bytes()
        if actual_bytes != expected_bytes:
            diff = "".join(
                difflib.unified_diff(
                    actual_bytes.decode("utf-8", errors="replace").splitlines(keepends=True),
                    expected_bytes.decode("utf-8", errors="replace").splitlines(keepends=True),
                    fromfile=f"a/{rel}",
                    tofile=f"expected/{rel}",
                    n=2,
                )
            )
            errors.append(f"Parity drift in {rel}:\n{diff}")

        req_mode = mode_map.get(path)
        if req_mode is not None:
            actual_mode = path.lstat().st_mode & 0o777
            want_exec = (req_mode & 0o111) != 0
            has_exec = (actual_mode & 0o111) != 0
            if (actual_mode & 0o002) != 0 or has_exec != want_exec or (actual_mode & 0o700) != (req_mode & 0o700):
                errors.append(f"{rel}: unexpected permission mode {oct(actual_mode)} (expected {oct(req_mode)})")

        _validate_derived_output_content(
            repo_root,
            path,
            actual_bytes,
            agent_bash_allowed,
            errors,
            check_links_on_disk=True,
        )


def _atomic_write_bytes(path: Path, content: bytes, mode: int) -> None:
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=path.parent,
            prefix=f".{path.name}.tmp.",
            delete=False,
        ) as tf:
            tmp_path = Path(tf.name)
            tf.write(content)
            tf.flush()
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def apply_sync(
    repo_root: Path, expected_outputs: dict[Path, bytes], mode_map: dict[Path, int]
) -> tuple[int, int]:
    """Write expected Antigravity files and prune stale files/dirs in managed directories."""
    agy_base = repo_root / "antigravity" / "appsec-cockpit"
    written = 0
    removed = 0

    existing_files, existing_dirs, symlink_errors = _collect_managed_state(repo_root, agy_base)
    if symlink_errors:
        raise ValueError("; ".join(symlink_errors))
    for path in sorted(expected_outputs):
        _assert_no_symlink_components(path, repo_root)

    agy_resolved = agy_base.resolve()
    managed_roots = {agy_base / sub for sub in ("skills", "agents", "scripts", "assets")}
    expected_set = set(expected_outputs.keys())

    for stale in sorted(existing_files - expected_set):
        _assert_no_symlink_components(stale, repo_root)
        stale.resolve().relative_to(agy_resolved)
        stale.unlink()
        removed += 1

    expected_dirs = _expected_managed_dirs(agy_base, expected_outputs)
    for stale_dir in sorted(existing_dirs - expected_dirs, reverse=True):
        if stale_dir in managed_roots:
            continue
        _assert_no_symlink_components(stale_dir, repo_root)
        stale_dir.resolve().relative_to(agy_resolved)
        try:
            stale_dir.rmdir()
        except OSError:
            pass

    for path, content in sorted(expected_outputs.items()):
        _assert_no_symlink_components(path, repo_root)
        path.parent.mkdir(parents=True, exist_ok=True)
        _assert_no_symlink_components(path, repo_root)
        path.parent.resolve().relative_to(agy_resolved)

        req_mode = mode_map.get(path, 0o644)
        changed = not path.is_file() or path.read_bytes() != content
        if changed:
            _atomic_write_bytes(path, content, req_mode)
            written += 1
        else:
            current_mode = path.lstat().st_mode & 0o777
            if current_mode != req_mode:
                os.chmod(path, req_mode)
                written += 1

    return written, removed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Sync and validate AppSec Cockpit skills/agents parity across plugins/ and antigravity/."
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--sync", action="store_true", help="Generate antigravity/ skills and agents from plugins/.")
    mode.add_argument("--check", action="store_true", help="Verify parity and frontmatter/schema contracts without writing.")
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root directory (defaults to parent of scripts/).",
    )
    args = parser.parse_args(argv)
    repo_root = args.root.resolve()

    expected_outputs, mode_map, agent_bash_allowed, errors = validate_sources(repo_root)
    validate_sources_shared_files(repo_root, expected_outputs, mode_map, errors)
    validate_expected_antigravity_outputs(repo_root, expected_outputs, agent_bash_allowed, errors)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    if args.sync:
        try:
            written, removed = apply_sync(repo_root, expected_outputs, mode_map)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        post_errors: list[str] = []
        validate_antigravity_live_outputs(
            repo_root, expected_outputs, mode_map, agent_bash_allowed, post_errors
        )
        if post_errors:
            for err in post_errors:
                print(f"ERROR: {err}", file=sys.stderr)
            return 1
        print(
            f"sync-skills: synced {len(expected_outputs)} Antigravity files "
            f"(updated={written}, removed={removed})."
        )
        return 0

    validate_antigravity_live_outputs(
        repo_root, expected_outputs, mode_map, agent_bash_allowed, errors
    )
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(
        f"sync-skills --check: OK ({len(EXPECTED_NAMES)} skills, "
        f"{len(EXPECTED_NAMES)} agents, {len(EXPECTED_NAMES)} commands, "
        f"{len(expected_outputs)} synced Antigravity files)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
