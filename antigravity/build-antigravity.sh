#!/usr/bin/env bash
set -euo pipefail
unset CDPATH

SCRIPT_DIR="$(cd -- "$(dirname "${BASH_SOURCE[0]}")" >/dev/null && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." >/dev/null && pwd)"

exec python3 - "${REPO_ROOT}" "$@" <<'PY'
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import pathlib
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile

PLUGIN_NAME = "appsec-cockpit"
FIXED_ZIP_TIME = (2026, 1, 1, 0, 0, 0)
SKIP_NAMES = {".DS_Store", "__pycache__", ".gitignore"}
DEFAULT_IGNORED_DIRS = {".git", "target", ".build", ".appsec-audit", ".appsec-state", "appsec-state"}
DEFAULT_IGNORED_GLOBS = ("*.tar.gz", "*.zip", "*.swp", "*.bak")

KNOWN_TARBALL_SHA256 = {
    "appsec-cockpit-v0.1.1-linux-x86_64.tar.gz": "775de0f3025b9b43d8e92bbea342bc61b51a5c6149746b2b0481178b33a199e7",
    "infra-engine-v0.1.1-linux-x86_64.tar.gz": "a8054d5c8086c1a8ae8a7ca2b8b148bbbd18dc9b27c29b2f8b1862a96cd0e37a",
    # Populate checksums below as multi-target release tarballs are published:
    # "appsec-cockpit-v0.1.1-linux-aarch64.tar.gz": "...",
    # "appsec-cockpit-v0.1.1-darwin-arm64.tar.gz": "...",
    # "appsec-cockpit-v0.1.1-darwin-x86_64.tar.gz": "...",
}


def detect_host_target() -> str:
    sys_name = platform.system().lower()
    machine = platform.machine().lower()
    os_part = {"linux": "linux", "darwin": "darwin"}.get(sys_name, sys_name)
    arch_part = {
        "x86_64": "x86_64",
        "amd64": "x86_64",
        "aarch64": "aarch64",
        "arm64": "arm64" if os_part == "darwin" else "aarch64",
    }.get(machine, machine)
    return f"{os_part}-{arch_part}"


def parse_args(argv):
    parser = argparse.ArgumentParser(
        prog="build-antigravity.sh",
        description="Install self-contained Antigravity AppSec Cockpit extension and/or build reproducible release .zip archives.",
    )
    parser.add_argument(
        "--install",
        nargs="?",
        const="__DEFAULT__",
        default=None,
        metavar="DIR",
        help="Install extension into DIR (defaults to ~/.gemini/config/plugins). Never modifies config.json.",
    )
    parser.add_argument(
        "--dist-dir",
        nargs="?",
        const="__DEFAULT__",
        default=None,
        metavar="DIR",
        help="Write reproducible target-qualified and compatibility .zip archives plus SHA256SUMS.txt into DIR (defaults to <repo>/dist).",
    )
    parser.add_argument(
        "--plugin",
        action="append",
        choices=[PLUGIN_NAME],
        help="Optional plugin filter (defaults to appsec-cockpit).",
    )
    parser.add_argument(
        "--target",
        default=detect_host_target(),
        metavar="OS-ARCH",
        help="Target triple label for output archive naming (default: auto-detected host OS-ARCH).",
    )
    parser.add_argument(
        "--compat-zip",
        action="store_true",
        help="Force emitting the un-qualified appsec-cockpit-antigravity.zip compatibility copy (enabled by default only for linux-x86_64).",
    )
    parser.add_argument(
        "--no-compat-zip",
        action="store_true",
        help="Skip emitting the un-qualified appsec-cockpit-antigravity.zip compatibility copy.",
    )
    parser.add_argument(
        "--no-build",
        action="store_true",
        help="Disable automatic `cargo build --release --locked` fallback for appsec-cockpit.",
    )
    parser.add_argument(
        "--appsec-cockpit-bin",
        default=None,
        metavar="PATH",
        help="Explicit path to compiled appsec-cockpit binary.",
    )
    parser.add_argument(
        "--infra-engine-bin",
        default=None,
        metavar="PATH",
        help="Explicit path to compiled infra-engine binary.",
    )
    parser.add_argument(
        "--appsec-cockpit-sha256",
        default=None,
        metavar="HEX",
        help="Optional expected SHA-256 hex digest for the resolved appsec-cockpit binary.",
    )
    parser.add_argument(
        "--infra-engine-sha256",
        default=None,
        metavar="HEX",
        help="Optional expected SHA-256 hex digest for the resolved infra-engine binary.",
    )
    parser.add_argument(
        "--allow-path-fallback",
        action="store_true",
        help="Allow resolving unverified binaries from $PATH when explicit/local/tarball candidates are absent.",
    )
    parser.add_argument(
        "--skip-exec-check",
        action="store_true",
        help="Skip executing packaged binaries to verify `--version` / `appsec` support (useful for cross-target packaging).",
    )
    parser.add_argument(
        "--verify-marketplace-sha256",
        action="store_true",
        help="Fail if the generated compatibility .zip SHA-256 does not match antigravity/marketplace.json.",
    )
    args = parser.parse_args(argv)
    if args.install is None and args.dist_dir is None:
        args.dist_dir = "__DEFAULT__"
    return args


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _path_platform_tags(clean_name: str) -> tuple[str | None, str | None]:
    parts = [tok for tok in re.split(r"[^a-z0-9]+", clean_name.lower()) if tok]
    os_tag = None
    arch_tag = None
    for tok in parts:
        if tok == "linux":
            os_tag = "linux"
        elif tok in ("darwin", "macos"):
            os_tag = "darwin"
        elif tok == "windows":
            os_tag = "windows"
        elif tok in ("x86_64", "amd64", "x64"):
            arch_tag = "x86_64"
        elif tok in ("aarch64", "arm64"):
            arch_tag = "aarch64"
    return os_tag, arch_tag


def _target_os_arch(target: str) -> tuple[str, str]:
    t = target.lower()
    want_os = t.split("-", 1)[0] if "-" in t else t
    want_arch = t.split("-", 1)[1] if "-" in t else ""
    if want_arch == "arm64":
        want_arch = "aarch64"
    elif want_arch == "amd64":
        want_arch = "x86_64"
    return want_os, want_arch


def parse_checksum_entry(
    contents: str,
    target_names: list[str],
    target: str,
    *,
    allow_bare: bool = False,
) -> str | None:
    want_os, want_arch = _target_os_arch(target)
    fallback: str | None = None
    saw_platform_qualified = False

    for raw_line in contents.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if not parts:
            continue
        digest = parts[0].lstrip("\\").lower()
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            continue
        if len(parts) == 1:
            if allow_bare and fallback is None:
                fallback = digest
            continue
        raw_name = parts[-1].lstrip("*").replace("\\", "/")
        while raw_name.startswith("./") or raw_name.startswith("/"):
            if raw_name.startswith("./"):
                raw_name = raw_name[2:]
            else:
                raw_name = raw_name[1:]
        if not any(raw_name == t or raw_name.endswith(f"/{t}") for t in target_names):
            continue
        eos, earch = _path_platform_tags(raw_name)
        if eos is not None or earch is not None:
            saw_platform_qualified = True
            if (eos is None or eos == want_os) and (earch is None or earch == want_arch):
                return digest
        elif fallback is None:
            fallback = digest
    if saw_platform_qualified:
        return None
    return fallback


def load_sha256sums(sums_path: pathlib.Path) -> dict[str, str]:
    sums: dict[str, str] = {}
    if sums_path.is_symlink() or not sums_path.is_file():
        return sums
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 2:
            digest = parts[0].lstrip("\\").lower()
            if re.fullmatch(r"[0-9a-f]{64}", digest):
                filename = parts[-1].lstrip("*").replace("\\", "/")
                sums[pathlib.PurePosixPath(filename).name] = digest
    return sums


def verify_candidate_sidecar(
    bin_path: pathlib.Path,
    bin_name: str,
    data: bytes,
    target: str,
    *,
    require_sidecar: bool,
) -> None:
    digest = sha256_bytes(data)
    sidecar = pathlib.Path(f"{bin_path}.sha256")
    if sidecar.is_symlink():
        raise ValueError(f"Refusing symlinked SHA-256 sidecar: {sidecar}")
    if sidecar.exists():
        if not sidecar.is_file():
            raise ValueError(f"Invalid non-regular SHA-256 sidecar: {sidecar}")
        expected = parse_checksum_entry(
            sidecar.read_text(encoding="utf-8"),
            [bin_name],
            target,
            allow_bare=True,
        )
        if expected is None:
            raise ValueError(f"Missing or invalid {bin_name} entry in sidecar {sidecar}")
        if digest != expected:
            raise ValueError(
                f"SHA-256 verification failed for {bin_path} against {sidecar}: "
                f"expected {expected}, got {digest}"
            )
        return

    for sums_name in ("SHA256SUMS.txt", "SHA256SUMS"):
        sums_path = bin_path.parent / sums_name
        if sums_path.is_symlink():
            raise ValueError(f"Refusing symlinked checksum manifest: {sums_path}")
        if sums_path.exists():
            if not sums_path.is_file():
                raise ValueError(f"Invalid non-regular checksum manifest: {sums_path}")
            expected = parse_checksum_entry(
                sums_path.read_text(encoding="utf-8"),
                [bin_name],
                target,
                allow_bare=False,
            )
            if expected is None:
                raise ValueError(f"Missing or invalid {bin_name} entry in {sums_path}")
            if digest != expected:
                raise ValueError(
                    f"SHA-256 verification failed for {bin_path} against {sums_path}: "
                    f"expected {expected}, got {digest}"
                )
            return

    if require_sidecar:
        raise ValueError(
            f"Missing SHA-256 sidecar or SHA256SUMS.txt for local/cached {bin_name}: {bin_path}"
        )


def read_tar_member(tar_path: pathlib.Path, bin_name: str, expected_tar_sha256: str | None):
    if tar_path.is_symlink() or not tar_path.is_file():
        return None
    raw_tar = tar_path.read_bytes()
    actual_tar_sha256 = sha256_bytes(raw_tar)
    if expected_tar_sha256 is not None and actual_tar_sha256 != expected_tar_sha256.lower():
        raise ValueError(
            f"SHA-256 verification failed for archive {tar_path.name}: "
            f"expected {expected_tar_sha256.lower()}, got {actual_tar_sha256}"
        )
    with tarfile.open(tar_path, "r:gz") as tf:
        members = tf.getmembers()
        for member in members:
            norm = member.name.replace("\\", "/")
            if norm.startswith("/") or ".." in pathlib.PurePosixPath(norm).parts or re.match(r"^[A-Za-z]:", norm):
                raise ValueError(f"Unsafe path in archive {tar_path.name}: {member.name!r}")
            if member.issym() or member.islnk():
                raise ValueError(f"Refusing link member in archive {tar_path.name}: {member.name!r}")
            if not (member.isfile() or member.isdir()):
                raise ValueError(f"Refusing non-regular member in archive {tar_path.name}: {member.name!r}")
        for member in members:
            norm = member.name.replace("\\", "/")
            if member.isfile() and pathlib.PurePosixPath(norm).name == bin_name:
                f = tf.extractfile(member)
                if f is not None:
                    return f.read()
    return None


def check_binary_target_arch(
    bin_name: str,
    data: bytes,
    target: str,
    *,
    allow_shebang: bool = False,
) -> None:
    if len(data) < 4:
        raise ValueError(f"Packaged binary '{bin_name}' is truncated ({len(data)} bytes).")
    # Portable script wrappers (#!) are accepted only for explicit CLI/env test overrides.
    if data[:2] == b"#!":
        if not allow_shebang:
            raise ValueError(
                f"Refusing unverified script wrapper (#!) for '{bin_name}' (pass explicit --*-bin if intended)."
            )
        return
    # ELF binary
    if data[:4] == b"\x7fELF":
        if not target.startswith("linux-"):
            raise ValueError(f"Packaged '{bin_name}' is Linux ELF, incompatible with target '{target}'.")
        if len(data) < 20 or data[5] != 1:
            raise ValueError(f"Packaged '{bin_name}' has unsupported ELF encoding for '{target}'.")
        e_machine = int.from_bytes(data[18:20], "little")
        expected_machine = {"linux-x86_64": 0x3E, "linux-aarch64": 0xB7}.get(target)
        if expected_machine is None or e_machine != expected_machine:
            raise ValueError(
                f"Packaged '{bin_name}' ELF e_machine=0x{e_machine:x} does not match target '{target}'."
            )
        return
    # Mach-O 64-bit LE
    if data[:4] == b"\xcf\xfa\xed\xfe":
        if not target.startswith("darwin-") or len(data) < 8:
            raise ValueError(f"Packaged '{bin_name}' is Darwin Mach-O, incompatible with target '{target}'.")
        cputype = int.from_bytes(data[4:8], "little")
        expected_cpu = {"darwin-x86_64": 0x01000007, "darwin-arm64": 0x0100000C}.get(target)
        if expected_cpu is None or cputype != expected_cpu:
            raise ValueError(
                f"Packaged '{bin_name}' Mach-O cputype=0x{cputype:x} does not match target '{target}'."
            )
        return
    # Mach-O universal/fat binary (disambiguate from Java .class 0xcafebabe via nfat_arch + fat_arch cputypes)
    if data[:4] in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"):
        if not target.startswith("darwin-") or len(data) < 8:
            raise ValueError(f"Packaged '{bin_name}' is universal Mach-O/0xcafebabe, incompatible with target '{target}'.")
        endian = "big" if data[:4] == b"\xca\xfe\xba\xbe" else "little"
        nfat_arch = int.from_bytes(data[4:8], endian)
        if nfat_arch < 1 or nfat_arch > 32 or len(data) < 8 + 20 * nfat_arch:
            raise ValueError(
                f"Packaged '{bin_name}' has invalid Mach-O fat header (nfat_arch={nfat_arch}) for '{target}'."
            )
        expected_cpu = {"darwin-x86_64": 0x01000007, "darwin-arm64": 0x0100000C}.get(target)
        cpus = [
            int.from_bytes(data[8 + idx * 20 : 12 + idx * 20], endian)
            for idx in range(nfat_arch)
        ]
        if expected_cpu is None or expected_cpu not in cpus:
            raise ValueError(
                f"Packaged '{bin_name}' universal Mach-O lacks slice for target '{target}' (cpus={[hex(c) for c in cpus]})."
            )
        return
    if data[:4] in (b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce"):
        if not target.startswith("darwin-"):
            raise ValueError(f"Packaged '{bin_name}' is Darwin Mach-O, incompatible with target '{target}'.")
        return
    # PE / Windows
    if data[:2] == b"MZ":
        if not target.startswith("windows-"):
            raise ValueError(f"Packaged '{bin_name}' is Windows PE, incompatible with target '{target}'.")
        if len(data) < 64:
            raise ValueError(f"Packaged '{bin_name}' has truncated PE header.")
        pe_offset = int.from_bytes(data[60:64], "little")
        if pe_offset + 6 > len(data) or data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
            raise ValueError(f"Packaged '{bin_name}' has invalid PE signature.")
        machine = int.from_bytes(data[pe_offset + 4 : pe_offset + 6], "little")
        expected_pe = {"windows-x86_64": 0x8664, "windows-aarch64": 0xAA64}.get(target)
        if expected_pe is None or machine != expected_pe:
            raise ValueError(
                f"Packaged '{bin_name}' PE Machine=0x{machine:x} does not match target '{target}'."
            )
        return
    raise ValueError(f"Unrecognized executable binary format for '{bin_name}' (target '{target}').")


def check_binary_capability(
    bin_name: str,
    data: bytes,
    run_exec_check: bool,
    target: str,
    expected_version: str,
    *,
    allow_shebang: bool = False,
) -> None:
    if not data:
        raise ValueError(f"Packaged binary '{bin_name}' is empty.")
    check_binary_target_arch(bin_name, data, target, allow_shebang=allow_shebang)
    if not run_exec_check:
        return
    with tempfile.TemporaryDirectory(prefix="agy-verify-") as tmpdir:
        tmp_bin = pathlib.Path(tmpdir) / bin_name
        tmp_bin.write_bytes(data)
        os.chmod(tmp_bin, 0o755)
        stem = bin_name[:-4] if bin_name.endswith(".exe") else bin_name
        try:
            if stem == "appsec-cockpit":
                proc = subprocess.run(
                    [str(tmp_bin), "--version"],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                combined = proc.stdout + proc.stderr
                ver_re = rf"(?<!\d){re.escape(expected_version)}(?!\d)"
                if proc.returncode != 0 or "appsec-cockpit" not in combined or not re.search(ver_re, combined):
                    raise RuntimeError(
                        f"Packaged appsec-cockpit failed `--version` check for v{expected_version} "
                        f"(exit {proc.returncode}): {combined.strip()}"
                    )
            elif stem == "infra-engine":
                proc = subprocess.run(
                    [str(tmp_bin), "--help"],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                combined = f"{proc.stdout}\n{proc.stderr}"
                tokens = re.split(r"[^a-zA-Z0-9_-]+", combined)
                if proc.returncode != 0 or "appsec" not in tokens:
                    raise RuntimeError(
                        f"Packaged infra-engine does not advertise the `appsec` subcommand (exit {proc.returncode})."
                    )
        except PermissionError as exc:
            raise RuntimeError(
                f"Failed executing temporary binary {tmp_bin} ({exc}); "
                "if TMPDIR is mounted noexec, set TMPDIR to an executable directory."
            ) from exc


def binary_is_stale_against_sources(repo_root: pathlib.Path, bin_path: pathlib.Path) -> bool:
    if not bin_path.is_file() or bin_path.is_symlink():
        return True
    bin_mtime = bin_path.stat().st_mtime
    pkg_dir = repo_root / "plugins" / "appsec-cockpit"
    watch = [pkg_dir / "Cargo.toml", pkg_dir / "Cargo.lock", pkg_dir / "build.rs"]
    src_dir = pkg_dir / "src"
    if src_dir.is_dir() and not src_dir.is_symlink():
        for dirpath_str, dirnames, filenames in os.walk(src_dir, followlinks=False):
            dirpath = pathlib.Path(dirpath_str)
            dirnames[:] = [d for d in dirnames if not (dirpath / d).is_symlink()]
            for fname in filenames:
                p = dirpath / fname
                if p.is_file() and not p.is_symlink():
                    watch.append(p)
    return any(p.is_file() and not p.is_symlink() and p.stat().st_mtime > bin_mtime for p in watch)


def find_cargo_bin() -> str | None:
    which = shutil.which("cargo")
    if which:
        return which
    cargo_home = pathlib.Path(os.environ.get("CARGO_HOME") or (pathlib.Path.home() / ".cargo"))
    exe = ".exe" if platform.system().lower().startswith("win") else ""
    cand = cargo_home / "bin" / f"cargo{exe}"
    return str(cand) if cand.is_file() and os.access(cand, os.X_OK) else None


def try_cargo_build_cockpit(repo_root: pathlib.Path, exe_suffix: str = "") -> pathlib.Path | None:
    pkg_dir = repo_root / "plugins" / "appsec-cockpit"
    manifest = pkg_dir / "Cargo.toml"
    target_dir = pkg_dir / "target"
    release_dir = target_dir / "release"
    if target_dir.is_symlink() or release_dir.is_symlink():
        raise ValueError(f"Refusing symlinked Cargo target directory under {target_dir}")
    cargo_bin = find_cargo_bin()
    if not manifest.is_file() or cargo_bin is None:
        return None
    cmd = [cargo_bin, "build", "--manifest-path", str(manifest), "--release", "--locked"]
    offline_env = os.environ.get("APPSEC_OFFLINE", "").strip().lower()
    if offline_env in {"1", "true", "yes", "on"}:
        cmd.append("--offline")
    clean_env = os.environ.copy()
    for var in (
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "CARGO_TARGET_DIR",
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "RUSTC",
        "CARGO_BUILD_RUSTC",
        "CARGO_BUILD_RUSTC_WRAPPER",
        "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
        "CARGO_BUILD_TARGET_DIR",
        "CARGO_BUILD_TARGET",
        "CARGO_BUILD_RUSTFLAGS",
    ):
        clean_env.pop(var, None)
    print(f"Building appsec-cockpit from source: {' '.join(cmd)}")
    subprocess.run(cmd, cwd=pkg_dir, env=clean_env, check=True)
    if target_dir.is_symlink() or release_dir.is_symlink():
        raise ValueError(f"Refusing symlinked Cargo target directory under {target_dir}")
    built = release_dir / f"appsec-cockpit{exe_suffix}"
    return built if built.is_file() and not built.is_symlink() else None


def _path_without_binary(raw_path: str, names: tuple[str, ...]) -> str:
    kept: list[str] = []
    for entry in raw_path.split(os.pathsep):
        if not entry:
            continue
        p = pathlib.Path(entry)
        if not p.is_dir():
            continue
        if any((p / name).exists() for name in names):
            continue
        kept.append(entry)
    return os.pathsep.join(kept)


def ensure_engine_via_cockpit(
    cockpit_bytes: bytes,
    cached_bin_dir: pathlib.Path,
    target: str,
    *,
    allow_path_fallback: bool = False,
) -> tuple[pathlib.Path, bool] | None:
    offline_env = os.environ.get("APPSEC_OFFLINE", "").strip().lower()
    if offline_env in {"1", "true", "yes", "on"}:
        return None
    exe_suffix = ".exe" if target.startswith("windows-") else ""
    with tempfile.TemporaryDirectory(prefix="agy-ensure-engine-") as tmpdir:
        stage_bin_dir = pathlib.Path(tmpdir) / "bin"
        stage_bin_dir.mkdir(mode=0o700)
        tmp_cockpit = stage_bin_dir / f"appsec-cockpit{exe_suffix}"
        tmp_cockpit.write_bytes(cockpit_bytes)
        os.chmod(tmp_cockpit, 0o755)
        clean_env = os.environ.copy()
        for var in (
            "PLUGIN_ROOT",
            "APPSEC_PLUGIN_ROOT",
            "CLAUDE_PLUGIN_ROOT",
            "ANTIGRAVITY_PLUGIN_ROOT",
            "CODEX_PLUGIN_ROOT",
            "APPSEC_INFRA_ENGINE",
            "APPSEC_INFRA_ENGINE_URL",
        ):
            clean_env.pop(var, None)
        if not allow_path_fallback:
            clean_env["PATH"] = _path_without_binary(
                clean_env.get("PATH", ""),
                ("infra-engine", "infra-engine.exe", "infra-engine.cmd", "infra-engine.bat"),
            )
        try:
            proc = subprocess.run(
                [str(tmp_cockpit), "ensure-engine", "--json"],
                capture_output=True,
                text=True,
                env=clean_env,
                timeout=180,
            )
        except PermissionError as exc:
            raise RuntimeError(
                f"Failed executing temporary binary {tmp_cockpit} ({exc}); "
                "if TMPDIR is mounted noexec, set TMPDIR to an executable directory."
            ) from exc
        if proc.returncode != 0:
            return None
        try:
            info = json.loads(proc.stdout)
        except json.JSONDecodeError:
            info = {}
        source = info.get("source")
        if source == "path_env" and not allow_path_fallback:
            return None
        ep = info.get("engine_path")
        if isinstance(ep, str):
            p = pathlib.Path(ep)
            if not p.is_symlink() and p.is_file():
                need_sidecar = not (source == "path_env" and allow_path_fallback)
                return p, need_sidecar
    cand = cached_bin_dir / f"infra-engine{exe_suffix}"
    return (cand, True) if not cand.is_symlink() and cand.is_file() else None


def resolve_binary_bytes(
    bin_name: str,
    explicit_cli: str | None,
    explicit_cli_flag: str,
    env_var: str,
    candidate_paths: list[pathlib.Path],
    tar_paths: list[pathlib.Path],
    dist_sums: dict[str, str],
    expected_bin_sha256: str | None,
    run_exec_check: bool,
    target: str,
    expected_version: str,
    *,
    require_candidate_sidecar: bool = False,
    unverified_paths: set[pathlib.Path] | None = None,
    allow_path_fallback: bool = False,
    cargo_fallback_fn=None,
    prefer_cargo_rebuild: bool = False,
) -> tuple[bytes, str, str]:
    explicit_specs: list[tuple[str, str]] = []
    if explicit_cli is not None:
        explicit_specs.append((explicit_cli_flag, explicit_cli))
    else:
        env_val = os.environ.get(env_var)
        if env_val:
            explicit_specs.append((env_var, env_val))

    def finalize(
        data: bytes,
        source: str,
        *,
        allow_shebang: bool = False,
    ) -> tuple[bytes, str, str]:
        digest = sha256_bytes(data)
        if expected_bin_sha256 is not None and digest != expected_bin_sha256.lower():
            raise ValueError(
                f"SHA-256 verification failed for {bin_name} ({source}): "
                f"expected {expected_bin_sha256.lower()}, got {digest}"
            )
        check_binary_capability(
            bin_name,
            data,
            run_exec_check,
            target,
            expected_version,
            allow_shebang=allow_shebang,
        )
        return data, source, digest

    for label, raw_override in explicit_specs:
        if not raw_override.strip():
            raise ValueError(f"Explicit {label} path must not be empty.")
        path = pathlib.Path(raw_override).expanduser()
        if path.is_symlink():
            raise ValueError(f"Explicit {label} path must not be a symlink: {path}")
        if not path.is_file():
            raise FileNotFoundError(
                f"Explicit {label} path does not exist or is not a regular file: {path}"
            )
        data = path.read_bytes()
        sidecar = pathlib.Path(f"{path}.sha256")
        if sidecar.is_symlink() or sidecar.exists():
            verify_candidate_sidecar(path, bin_name, data, target, require_sidecar=False)
        return finalize(data, str(path), allow_shebang=True)

    if prefer_cargo_rebuild and cargo_fallback_fn is not None:
        built_res = cargo_fallback_fn()
        built = built_res[0] if isinstance(built_res, tuple) else built_res
        if built is not None and built.is_file() and not built.is_symlink():
            return finalize(built.read_bytes(), str(built), allow_shebang=False)

    unverified_set = unverified_paths or set()
    for path in candidate_paths:
        if path.is_symlink():
            raise ValueError(f"Refusing symlinked candidate binary for {bin_name}: {path}")
        if path.is_file():
            data = path.read_bytes()
            try:
                check_binary_target_arch(bin_name, data, target, allow_shebang=False)
            except ValueError:
                # Skip wrong-architecture host binaries when cross-targeting unless explicitly specified.
                if target != detect_host_target():
                    continue
                raise
            need_sidecar = (
                require_candidate_sidecar
                and expected_bin_sha256 is None
                and path not in unverified_set
            )
            verify_candidate_sidecar(
                path,
                bin_name,
                data,
                target,
                require_sidecar=need_sidecar,
            )
            return finalize(data, str(path), allow_shebang=False)

    for tar_path in tar_paths:
        known_tar = KNOWN_TARBALL_SHA256.get(tar_path.name)
        dist_tar = dist_sums.get(tar_path.name)
        if known_tar is not None and dist_tar is not None and known_tar.lower() != dist_tar.lower():
            raise ValueError(
                f"SHA-256 conflict between dist/SHA256SUMS.txt ({dist_tar}) and pinned KNOWN_TARBALL_SHA256 ({known_tar}) for {tar_path.name}"
            )
        expected_tar = known_tar or dist_tar
        if expected_tar is None:
            raise ValueError(
                f"Refusing unverified archive {tar_path} without SHA256SUMS.txt or pinned digest."
            )
        data = read_tar_member(tar_path, bin_name, expected_tar)
        if data is not None:
            return finalize(data, f"{tar_path}!{bin_name}", allow_shebang=False)

    if cargo_fallback_fn is not None:
        built_res = cargo_fallback_fn()
        if isinstance(built_res, tuple):
            built, need_fb_sidecar = built_res
        else:
            built, need_fb_sidecar = built_res, True
        if built is not None and built.is_file() and not built.is_symlink():
            data = built.read_bytes()
            if require_candidate_sidecar and expected_bin_sha256 is None and built not in unverified_set:
                verify_candidate_sidecar(
                    built,
                    bin_name,
                    data,
                    target,
                    require_sidecar=need_fb_sidecar,
                )
            return finalize(data, str(built), allow_shebang=False)

    if allow_path_fallback or expected_bin_sha256 is not None:
        which_path = shutil.which(bin_name)
        if which_path:
            p = pathlib.Path(which_path)
            if p.is_symlink():
                raise ValueError(f"Refusing symlinked $PATH binary for {bin_name}: {p}")
            if p.is_file():
                return finalize(p.read_bytes(), str(p), allow_shebang=False)

    searched = ", ".join(str(p) for p in candidate_paths + tar_paths)
    raise FileNotFoundError(f"Missing compiled binary '{bin_name}'. Checked: {searched}")


def _assert_no_symlink_under(path: pathlib.Path, root: pathlib.Path) -> None:
    rel = path.relative_to(root)
    cur = root
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"Refusing symlink path component: {cur}")


def validate_antigravity_manifests(repo_root: pathlib.Path, name: str) -> tuple[str, dict]:
    ext_dir = repo_root / "antigravity" / name
    plugin_json_path = ext_dir / "plugin.json"
    mcp_json_path = ext_dir / "mcp_config.json"
    hooks_json_path = ext_dir / "hooks.json"
    marketplace_path = repo_root / "antigravity" / "marketplace.json"
    agents_md_path = ext_dir / "rules" / "AGENTS.md"
    launcher_path = ext_dir / "scripts" / "run-appsec-cockpit"
    canon_launcher_path = repo_root / "plugins" / name / "scripts" / "run-appsec-cockpit"
    cargo_toml_path = repo_root / "plugins" / name / "Cargo.toml"

    for req_path in (
        ext_dir,
        plugin_json_path,
        mcp_json_path,
        hooks_json_path,
        marketplace_path,
        agents_md_path,
        launcher_path,
    ):
        _assert_no_symlink_under(req_path, repo_root)

    plugin_meta = json.loads(plugin_json_path.read_text(encoding="utf-8"))
    mcp_meta = json.loads(mcp_json_path.read_text(encoding="utf-8"))
    hooks_meta = json.loads(hooks_json_path.read_text(encoding="utf-8"))
    market_meta = json.loads(marketplace_path.read_text(encoding="utf-8"))

    if plugin_meta.get("name") != name:
        raise ValueError(f"{plugin_json_path}: expected name '{name}', got {plugin_meta.get('name')!r}")
    plugin_ver = plugin_meta.get("version")
    if not isinstance(plugin_ver, str) or not plugin_ver.strip():
        raise ValueError(f"{plugin_json_path}: missing or invalid `version`")

    if "mcpServers" not in mcp_meta or not mcp_meta["mcpServers"]:
        raise ValueError(f"{mcp_json_path}: missing mcpServers")
    if not isinstance(hooks_meta, dict) or not hooks_meta:
        raise ValueError(f"{hooks_json_path}: expected non-empty hook object")

    logo_rel = plugin_meta.get("logo")
    if not isinstance(logo_rel, str) or not logo_rel.strip():
        raise ValueError(f"{plugin_json_path}: missing `logo`")
    logo_rel_path = pathlib.Path(logo_rel)
    if logo_rel_path.is_absolute():
        raise ValueError(f"{plugin_json_path}: `logo` must be a relative path, got {logo_rel!r}")
    if not logo_rel.endswith((".svg", ".png")):
        raise ValueError(f"{plugin_json_path}: `logo` must be .svg or .png, got {logo_rel!r}")
    logo_path = (ext_dir / logo_rel_path).resolve()
    logo_path.relative_to(ext_dir.resolve())
    _assert_no_symlink_under(logo_path, ext_dir.resolve())
    if not logo_path.is_file():
        raise ValueError(f"{plugin_json_path}: missing logo asset '{logo_rel}'")

    if not agents_md_path.is_file():
        raise ValueError(f"Missing Antigravity rule file: {agents_md_path}")
    agents_bytes = agents_md_path.read_bytes()
    if len(agents_bytes) > 24000:
        raise ValueError(f"{agents_md_path}: exceeds 24000-byte limit ({len(agents_bytes)} bytes)")
    if agents_bytes.decode("utf-8").startswith("---"):
        raise ValueError(f"{agents_md_path}: must not contain YAML frontmatter")

    if not launcher_path.is_file() or not os.access(launcher_path, os.X_OK):
        raise ValueError(f"Missing or non-executable launcher: {launcher_path}")
    if canon_launcher_path.is_file() and launcher_path.read_bytes() != canon_launcher_path.read_bytes():
        raise ValueError(f"Launcher parity drift between {canon_launcher_path} and {launcher_path}")

    launch_ver_m = re.search(r'^VERSION="([^"]+)"', launcher_path.read_text(encoding="utf-8"), re.MULTILINE)
    if not launch_ver_m or launch_ver_m.group(1) != plugin_ver:
        raise ValueError(
            f"Version mismatch between {plugin_json_path} ({plugin_ver!r}) and {launcher_path} ({launch_ver_m.group(1) if launch_ver_m else None!r})"
        )
    if cargo_toml_path.is_file() and not cargo_toml_path.is_symlink():
        cargo_ver_m = re.search(r'^version\s*=\s*"([^"]+)"', cargo_toml_path.read_text(encoding="utf-8"), re.MULTILINE)
        if not cargo_ver_m or cargo_ver_m.group(1) != plugin_ver:
            raise ValueError(
                f"Version mismatch between {plugin_json_path} ({plugin_ver!r}) and {cargo_toml_path} ({cargo_ver_m.group(1) if cargo_ver_m else None!r})"
            )

    sync_script = repo_root / "scripts" / "sync-skills.py"
    if sync_script.is_file():
        subprocess.run([sys.executable, str(sync_script), "--check"], cwd=repo_root, check=True)

    owner = market_meta.get("owner")
    if not isinstance(owner, dict) or not str(owner.get("name", "")).strip() or not str(owner.get("url", "")).startswith("https://"):
        raise ValueError(f"{marketplace_path}: missing valid `owner` object")

    market_entry = next(
        (p for p in market_meta.get("plugins", []) if isinstance(p, dict) and p.get("name") == name),
        None,
    )
    if market_entry is None:
        raise ValueError(f"{marketplace_path}: missing plugin entry for '{name}'")
    market_ver = market_entry.get("version")
    if not isinstance(market_ver, str) or not market_ver.strip() or market_ver != plugin_ver:
        raise ValueError(
            f"Version mismatch between {plugin_json_path} ({plugin_ver!r}) "
            f"and {marketplace_path} ({market_ver!r})"
        )
    src_obj = market_entry.get("source")
    if (
        not isinstance(src_obj, dict)
        or src_obj.get("source") != "url"
        or not str(src_obj.get("url", "")).startswith("https://")
        or not re.fullmatch(r"[0-9a-f]{64}", str(src_obj.get("sha256", "")))
    ):
        raise ValueError(f"{marketplace_path}: invalid plugin `source` object")
    return plugin_ver, market_entry


def load_gitignore_rules(gitignore_path: pathlib.Path) -> tuple[set[str], list[str], set[str]]:
    dir_names = set(DEFAULT_IGNORED_DIRS)
    glob_patterns = list(DEFAULT_IGNORED_GLOBS)
    negated_names: set[str] = set()
    if not gitignore_path.is_file() or gitignore_path.is_symlink():
        return dir_names, glob_patterns, negated_names
    for raw_line in gitignore_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip().replace("\\", "/")
        if not line or line.startswith("#"):
            continue
        if line.startswith("!"):
            negated_names.add(line[1:].lstrip("/"))
            continue
        if line.endswith("/"):
            dir_names.add(line.rstrip("/").lstrip("/"))
        else:
            glob_patterns.append(line.lstrip("/"))
    return dir_names, glob_patterns, negated_names


def is_ignored_entry(
    rel_parts: tuple[str, ...],
    rel_posix: str,
    ignored_dirs: set[str],
    ignored_globs: list[str],
    negated_names: set[str] | None = None,
) -> bool:
    if any(part in SKIP_NAMES or part in ignored_dirs for part in rel_parts[:-1]):
        return True
    name = rel_parts[-1]
    if name in SKIP_NAMES or name in ignored_dirs:
        return True
    if negated_names and (rel_posix in negated_names or name in negated_names):
        return False
    for pat in ignored_globs:
        if "/" in pat:
            if fnmatch.fnmatchcase(rel_posix, pat):
                return True
        elif fnmatch.fnmatchcase(name, pat):
            return True
    return False


def collect_plugin_entries(
    repo_root: pathlib.Path,
    name: str,
    version: str,
    args,
    search_dist_dir: pathlib.Path | None = None,
):
    src_dir = repo_root / "antigravity" / name
    _assert_no_symlink_under(src_dir, repo_root)
    if not src_dir.is_dir():
        raise FileNotFoundError(f"Missing Antigravity extension directory: {src_dir}")

    ignored_dirs, ignored_globs, negated_names = load_gitignore_rules(src_dir / ".gitignore")
    entries: list[tuple[str, bytes, bool]] = []
    for dirpath_str, dirnames, filenames in os.walk(src_dir, followlinks=False):
        dirpath = pathlib.Path(dirpath_str)
        clean_dirnames: list[str] = []
        for dname in sorted(dirnames):
            dpath = dirpath / dname
            rel_d = dpath.relative_to(src_dir)
            rel_d_posix = rel_d.as_posix()
            if rel_d_posix == "bin" or rel_d_posix.startswith("bin/"):
                continue
            if is_ignored_entry(rel_d.parts, rel_d_posix, ignored_dirs, ignored_globs, negated_names):
                continue
            if dpath.is_symlink():
                raise ValueError(f"Refusing symlink inside Antigravity plugin tree: {dpath}")
            clean_dirnames.append(dname)
        dirnames[:] = clean_dirnames

        for fname in sorted(filenames):
            path = dirpath / fname
            rel_path = path.relative_to(src_dir)
            rel = rel_path.as_posix()
            if rel.startswith("bin/"):
                continue
            if is_ignored_entry(rel_path.parts, rel, ignored_dirs, ignored_globs, negated_names):
                continue
            if path.is_symlink():
                raise ValueError(f"Refusing symlink inside Antigravity plugin tree: {path}")
            if not path.is_file():
                continue
            is_exec = rel.startswith(("scripts/", "bin/")) or (
                rel.startswith("skills/") and "/scripts/" in rel
            )
            entries.append((rel, path.read_bytes(), is_exec))

    search_dirs: list[pathlib.Path] = []
    if search_dist_dir is not None:
        search_dirs.append(search_dist_dir)
    default_dist = repo_root / "dist"
    if default_dist not in search_dirs:
        search_dirs.append(default_dist)

    dist_sums: dict[str, str] = {}
    for d in reversed(search_dirs):
        dist_sums.update(load_sha256sums(d / "SHA256SUMS.txt"))

    data_home = pathlib.Path(os.environ.get("XDG_DATA_HOME") or (pathlib.Path.home() / ".local" / "share"))
    cached_bin_dir = data_home / "appsec-cockpit" / f"v{version}" / "bin"
    run_exec_check = (not args.skip_exec_check) and (args.target == detect_host_target())

    cockpit_tars: list[pathlib.Path] = []
    engine_tars: list[pathlib.Path] = []
    cockpit_tar_name = f"appsec-cockpit-v{version}-{args.target}.tar.gz"
    engine_tar_name = f"infra-engine-v{version}-{args.target}.tar.gz"
    for d in search_dirs:
        if d.is_dir():
            cand_c = d / cockpit_tar_name
            if cand_c.is_file() and cand_c not in cockpit_tars:
                cockpit_tars.append(cand_c)
            cand_e = d / engine_tar_name
            if cand_e.is_file() and cand_e not in engine_tars:
                engine_tars.append(cand_e)

    exe_suffix = ".exe" if args.target.startswith("windows-") else ""
    pkg_dir = repo_root / "plugins" / "appsec-cockpit"
    target_dir = pkg_dir / "target"
    release_dir = target_dir / "release"
    if target_dir.is_symlink() or release_dir.is_symlink():
        raise ValueError(f"Refusing symlinked Cargo target directory under {target_dir}")
    target_release_bin = release_dir / f"appsec-cockpit{exe_suffix}"
    can_build_host = (not args.no_build) and (args.target == detect_host_target())
    is_stale_release = binary_is_stale_against_sources(repo_root, target_release_bin)
    prefer_rebuild = can_build_host and is_stale_release
    if (
        args.appsec_cockpit_bin is None
        and not os.environ.get("APPSEC_COCKPIT_BIN")
        and args.target == detect_host_target()
        and target_release_bin.is_file()
        and not target_release_bin.is_symlink()
        and is_stale_release
        and (args.no_build or find_cargo_bin() is None)
    ):
        print(
            f"Warning: {target_release_bin} is stale against Cargo/src files and cannot be rebuilt "
            "(cargo unavailable or --no-build set).",
            file=sys.stderr,
        )

    cockpit_bin_name = f"appsec-cockpit{exe_suffix}"
    cockpit_bytes, cockpit_src, cockpit_sha = resolve_binary_bytes(
        cockpit_bin_name,
        args.appsec_cockpit_bin,
        "--appsec-cockpit-bin",
        "APPSEC_COCKPIT_BIN",
        [
            target_release_bin,
            repo_root / "plugins" / "appsec-cockpit" / "bin" / cockpit_bin_name,
            src_dir / "bin" / cockpit_bin_name,
            cached_bin_dir / cockpit_bin_name,
        ],
        cockpit_tars,
        dist_sums,
        args.appsec_cockpit_sha256,
        run_exec_check,
        args.target,
        version,
        require_candidate_sidecar=True,
        unverified_paths={target_release_bin},
        allow_path_fallback=args.allow_path_fallback,
        cargo_fallback_fn=(lambda: try_cargo_build_cockpit(repo_root, exe_suffix)) if can_build_host else None,
        prefer_cargo_rebuild=prefer_rebuild,
    )
    entries.append((f"bin/{cockpit_bin_name}", cockpit_bytes, True))

    engine_bin_name = f"infra-engine{exe_suffix}"
    engine_fallback_fn = (
        (
            lambda: ensure_engine_via_cockpit(
                cockpit_bytes,
                cached_bin_dir,
                args.target,
                allow_path_fallback=args.allow_path_fallback,
            )
        )
        if can_build_host
        else None
    )
    engine_bytes, engine_src, engine_sha = resolve_binary_bytes(
        engine_bin_name,
        args.infra_engine_bin,
        "--infra-engine-bin",
        "APPSEC_INFRA_ENGINE",
        [
            repo_root / "plugins" / "appsec-cockpit" / "bin" / engine_bin_name,
            src_dir / "bin" / engine_bin_name,
            cached_bin_dir / engine_bin_name,
        ],
        engine_tars,
        dist_sums,
        args.infra_engine_sha256,
        run_exec_check,
        args.target,
        version,
        require_candidate_sidecar=True,
        allow_path_fallback=args.allow_path_fallback,
        cargo_fallback_fn=engine_fallback_fn,
    )
    entries.append((f"bin/{engine_bin_name}", engine_bytes, True))
    bin_sums = f"{cockpit_sha}  {cockpit_bin_name}\n{engine_sha}  {engine_bin_name}\n".encode("utf-8")
    entries.append(("bin/SHA256SUMS.txt", bin_sums, False))

    entries.sort(key=lambda item: item[0])
    print(f"Bundled {name}: bin/{cockpit_bin_name} <- {cockpit_src} (sha256={cockpit_sha})")
    print(f"Bundled {name}: bin/{engine_bin_name} <- {engine_src} (sha256={engine_sha})")
    return entries


def _remove_path(path: pathlib.Path) -> None:
    if path.is_symlink():
        path.unlink()
    elif path.is_dir():
        shutil.rmtree(path)
    elif path.exists():
        path.unlink()


def install_plugin(dest_root: pathlib.Path, name: str, entries):
    dest_root.mkdir(parents=True, exist_ok=True)
    target = dest_root / name
    staging = dest_root / f".{name}.staging.{os.getpid()}"
    backup = dest_root / f".{name}.backup.{os.getpid()}"
    _remove_path(staging)
    _remove_path(backup)
    staging.mkdir(parents=True)
    had_backup = False
    try:
        for rel, data, is_exec in entries:
            dst = staging / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(data)
            os.chmod(dst, 0o755 if is_exec else 0o644)
        if target.is_symlink() or target.exists():
            target.rename(backup)
            had_backup = True
        try:
            staging.rename(target)
        except Exception:
            if had_backup and (backup.is_symlink() or backup.exists()) and not target.is_symlink() and not target.exists():
                try:
                    backup.rename(target)
                except Exception:
                    pass
            raise
        if had_backup:
            _remove_path(backup)
    finally:
        _remove_path(staging)
    print(f"Installed {name} -> {target}")


def write_reproducible_zip(archive: pathlib.Path, entries) -> tuple[pathlib.Path, str, int]:
    staging = archive.parent / f".{archive.name}.tmp.{os.getpid()}"
    try:
        with zipfile.ZipFile(staging, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for rel, data, is_exec in entries:
                zinfo = zipfile.ZipInfo(rel, date_time=FIXED_ZIP_TIME)
                zinfo.create_system = 3  # Unix permissions
                mode = 0o100755 if is_exec else 0o100644
                zinfo.external_attr = mode << 16
                zinfo.compress_type = zipfile.ZIP_DEFLATED
                zf.writestr(zinfo, data)
        staging.replace(archive)
    finally:
        if staging.exists():
            staging.unlink()

    digest = sha256_bytes(archive.read_bytes())
    size = archive.stat().st_size
    print(f"{digest}  {archive.name} ({size} bytes)")
    return archive, digest, size


def copy_file_atomic(src: pathlib.Path, dst: pathlib.Path) -> None:
    staging = dst.parent / f".{dst.name}.tmp.{os.getpid()}"
    try:
        staging.write_bytes(src.read_bytes())
        staging.replace(dst)
    finally:
        if staging.exists():
            staging.unlink()


def write_sha256sums(dist_dir: pathlib.Path) -> pathlib.Path:
    artifacts = sorted(
        p
        for p in dist_dir.iterdir()
        if p.is_file() and (p.name.endswith(".zip") or p.name.endswith(".tar.gz"))
    )
    lines = [f"{sha256_bytes(p.read_bytes())}  {p.name}\n" for p in artifacts]
    sums_path = dist_dir / "SHA256SUMS.txt"
    staging = dist_dir / f".SHA256SUMS.txt.tmp.{os.getpid()}"
    try:
        staging.write_text("".join(lines), encoding="utf-8")
        staging.replace(sums_path)
    finally:
        if staging.exists():
            staging.unlink()
    print(f"Wrote {sums_path} ({len(lines)} entries)")
    return sums_path


def main():
    repo_root = pathlib.Path(sys.argv[1])
    args = parse_args(sys.argv[2:])
    selected = args.plugin if args.plugin else [PLUGIN_NAME]

    install_dir = None
    if args.install is not None:
        install_dir = (
            pathlib.Path.home() / ".gemini" / "config" / "plugins"
            if args.install == "__DEFAULT__"
            else pathlib.Path(args.install).expanduser()
        )

    dist_dir = None
    if args.dist_dir is not None:
        dist_dir = (
            repo_root / "dist"
            if args.dist_dir == "__DEFAULT__"
            else pathlib.Path(args.dist_dir).expanduser()
        )

    for name in selected:
        version, market_entry = validate_antigravity_manifests(repo_root, name)
        entries = collect_plugin_entries(repo_root, name, version, args, dist_dir)
        if install_dir is not None:
            install_plugin(install_dir, name, entries)
        if dist_dir is not None:
            dist_dir.mkdir(parents=True, exist_ok=True)
            qualified_zip = dist_dir / f"{name}-antigravity-{args.target}.zip"
            _, digest, _ = write_reproducible_zip(qualified_zip, entries)
            emit_compat = (not args.no_compat_zip) and (args.compat_zip or args.target == "linux-x86_64")
            if emit_compat:
                compat_zip = dist_dir / f"{name}-antigravity.zip"
                copy_file_atomic(qualified_zip, compat_zip)
                print(f"{digest}  {compat_zip.name} ({compat_zip.stat().st_size} bytes)")
            if args.verify_marketplace_sha256:
                if args.target != "linux-x86_64" or not emit_compat:
                    raise ValueError(
                        "--verify-marketplace-sha256 is only valid for linux-x86_64 with compatibility zip enabled."
                    )
            expected_market_sha = str(market_entry.get("source", {}).get("sha256", "")).lower()
            if expected_market_sha and expected_market_sha != digest and (args.verify_marketplace_sha256 or emit_compat):
                msg = (
                    f"Note: antigravity/marketplace.json source.sha256 ({expected_market_sha}) "
                    f"differs from newly built archive ({digest})."
                )
                if args.verify_marketplace_sha256:
                    raise ValueError(msg)
                print(msg)
            write_sha256sums(dist_dir)


if __name__ == "__main__":
    main()
PY
