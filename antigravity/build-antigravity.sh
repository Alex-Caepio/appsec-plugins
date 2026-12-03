#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

exec python3 - "${REPO_ROOT}" "$@" <<'PY'
import argparse
import hashlib
import json
import os
import pathlib
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile

PLUGIN_NAME = "appsec-cockpit"
FIXED_ZIP_TIME = (2026, 1, 1, 0, 0, 0)
SKIP_NAMES = {".DS_Store", "__pycache__", ".gitignore"}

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


def load_sha256sums(sums_path: pathlib.Path) -> dict[str, str]:
    sums: dict[str, str] = {}
    if not sums_path.is_file():
        return sums
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 2 and len(parts[0]) == 64:
            filename = parts[-1].lstrip("*")
            sums[pathlib.Path(filename).name] = parts[0].lower()
    return sums


def read_tar_member(tar_path: pathlib.Path, bin_name: str, expected_tar_sha256: str | None):
    if not tar_path.is_file():
        return None
    raw_tar = tar_path.read_bytes()
    actual_tar_sha256 = sha256_bytes(raw_tar)
    if expected_tar_sha256 is not None and actual_tar_sha256 != expected_tar_sha256.lower():
        raise ValueError(
            f"SHA-256 verification failed for archive {tar_path.name}: "
            f"expected {expected_tar_sha256.lower()}, got {actual_tar_sha256}"
        )
    with tarfile.open(tar_path, "r:gz") as tf:
        for member in tf.getmembers():
            if member.isfile() and pathlib.Path(member.name).name == bin_name:
                f = tf.extractfile(member)
                if f is not None:
                    return f.read()
    return None


def check_binary_target_arch(bin_name: str, data: bytes, target: str) -> None:
    if len(data) < 4:
        raise ValueError(f"Packaged binary '{bin_name}' is truncated ({len(data)} bytes).")
    # Portable script wrappers (#!) are accepted for local/CI test harnesses.
    if data[:2] == b"#!":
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
    if data[:4] in (b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce", b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"):
        if not target.startswith("darwin-"):
            raise ValueError(f"Packaged '{bin_name}' is Darwin Mach-O, incompatible with target '{target}'.")
        return
    # PE / Windows
    if data[:2] == b"MZ":
        if not target.startswith("windows-"):
            raise ValueError(f"Packaged '{bin_name}' is Windows PE, incompatible with target '{target}'.")
        return
    raise ValueError(f"Unrecognized executable binary format for '{bin_name}' (target '{target}').")


def check_binary_capability(
    bin_name: str,
    data: bytes,
    run_exec_check: bool,
    target: str,
    expected_version: str,
) -> None:
    if not data:
        raise ValueError(f"Packaged binary '{bin_name}' is empty.")
    check_binary_target_arch(bin_name, data, target)
    if not run_exec_check:
        return
    with tempfile.TemporaryDirectory(prefix="agy-verify-") as tmpdir:
        tmp_bin = pathlib.Path(tmpdir) / bin_name
        tmp_bin.write_bytes(data)
        os.chmod(tmp_bin, 0o755)
        stem = bin_name[:-4] if bin_name.endswith(".exe") else bin_name
        if stem == "appsec-cockpit":
            proc = subprocess.run(
                [str(tmp_bin), "--version"],
                capture_output=True,
                text=True,
                timeout=15,
            )
            combined = proc.stdout + proc.stderr
            if proc.returncode != 0 or "appsec-cockpit" not in combined or expected_version not in combined:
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
            combined = (proc.stdout + "\n" + proc.stderr).lower()
            if proc.returncode != 0 or "appsec" not in combined:
                raise RuntimeError(
                    f"Packaged infra-engine does not advertise the `appsec` subcommand (exit {proc.returncode})."
                )


def binary_is_stale_against_sources(repo_root: pathlib.Path, bin_path: pathlib.Path) -> bool:
    if not bin_path.is_file():
        return True
    bin_mtime = bin_path.stat().st_mtime
    pkg_dir = repo_root / "plugins" / "appsec-cockpit"
    watch = [pkg_dir / "Cargo.toml", pkg_dir / "Cargo.lock"]
    src_dir = pkg_dir / "src"
    if src_dir.is_dir():
        watch.extend(p for p in src_dir.rglob("*") if p.is_file())
    return any(p.is_file() and p.stat().st_mtime > bin_mtime for p in watch)


def find_cargo_bin() -> str | None:
    which = shutil.which("cargo")
    if which:
        return which
    cargo_home = pathlib.Path(os.environ.get("CARGO_HOME") or (pathlib.Path.home() / ".cargo"))
    cand = cargo_home / "bin" / "cargo"
    return str(cand) if cand.is_file() and os.access(cand, os.X_OK) else None


def try_cargo_build_cockpit(repo_root: pathlib.Path) -> pathlib.Path | None:
    manifest = repo_root / "plugins" / "appsec-cockpit" / "Cargo.toml"
    cargo_bin = find_cargo_bin()
    if not manifest.is_file() or cargo_bin is None:
        return None
    cmd = [cargo_bin, "build", "--manifest-path", str(manifest), "--release", "--locked"]
    offline_env = os.environ.get("APPSEC_OFFLINE", "").strip().lower()
    if offline_env in {"1", "true", "yes", "on"}:
        cmd.append("--offline")
    print(f"Building appsec-cockpit from source: {' '.join(cmd)}")
    subprocess.run(cmd, check=True)
    built = repo_root / "plugins" / "appsec-cockpit" / "target" / "release" / "appsec-cockpit"
    return built if built.is_file() else None


def ensure_engine_via_cockpit(cockpit_bytes: bytes, cached_bin_dir: pathlib.Path) -> pathlib.Path | None:
    offline_env = os.environ.get("APPSEC_OFFLINE", "").strip().lower()
    if offline_env in {"1", "true", "yes", "on"}:
        return None
    with tempfile.TemporaryDirectory(prefix="agy-ensure-engine-") as tmpdir:
        tmp_cockpit = pathlib.Path(tmpdir) / "appsec-cockpit"
        tmp_cockpit.write_bytes(cockpit_bytes)
        os.chmod(tmp_cockpit, 0o755)
        proc = subprocess.run(
            [str(tmp_cockpit), "ensure-engine", "--json"],
            capture_output=True,
            text=True,
            timeout=180,
        )
        if proc.returncode != 0:
            return None
        try:
            info = json.loads(proc.stdout)
        except json.JSONDecodeError:
            info = {}
        ep = info.get("engine_path")
        if isinstance(ep, str) and pathlib.Path(ep).is_file():
            return pathlib.Path(ep)
    cand = cached_bin_dir / "infra-engine"
    return cand if cand.is_file() else None


def resolve_binary_bytes(
    bin_name: str,
    explicit_cli: str | None,
    env_var: str,
    candidate_paths: list[pathlib.Path],
    tar_paths: list[pathlib.Path],
    dist_sums: dict[str, str],
    expected_bin_sha256: str | None,
    run_exec_check: bool,
    target: str,
    expected_version: str,
    cargo_fallback_fn=None,
    prefer_cargo_rebuild: bool = False,
) -> tuple[bytes, str, str]:
    explicit_paths: list[pathlib.Path] = []
    if explicit_cli:
        explicit_paths.append(pathlib.Path(explicit_cli).expanduser())
    env_val = os.environ.get(env_var)
    if env_val:
        explicit_paths.append(pathlib.Path(env_val).expanduser())

    def finalize(data: bytes, source: str) -> tuple[bytes, str, str]:
        digest = sha256_bytes(data)
        if expected_bin_sha256 is not None and digest != expected_bin_sha256.lower():
            raise ValueError(
                f"SHA-256 verification failed for {bin_name} ({source}): "
                f"expected {expected_bin_sha256.lower()}, got {digest}"
            )
        check_binary_capability(bin_name, data, run_exec_check, target, expected_version)
        return data, source, digest

    for path in explicit_paths:
        if path.is_file():
            return finalize(path.read_bytes(), str(path))

    if prefer_cargo_rebuild and cargo_fallback_fn is not None:
        built = cargo_fallback_fn()
        if built is not None and built.is_file():
            return finalize(built.read_bytes(), str(built))

    for path in candidate_paths:
        if path.is_file():
            data = path.read_bytes()
            try:
                return finalize(data, str(path))
            except ValueError:
                # Skip wrong-architecture host binaries when cross-targeting unless explicitly specified.
                if target != detect_host_target():
                    continue
                raise

    for tar_path in tar_paths:
        expected_tar = dist_sums.get(tar_path.name) or KNOWN_TARBALL_SHA256.get(tar_path.name)
        data = read_tar_member(tar_path, bin_name, expected_tar)
        if data is not None:
            return finalize(data, f"{tar_path}!{bin_name}")

    if cargo_fallback_fn is not None:
        built = cargo_fallback_fn()
        if built is not None and built.is_file():
            return finalize(built.read_bytes(), str(built))

    which_path = shutil.which(bin_name)
    if which_path:
        p = pathlib.Path(which_path)
        if p.is_file():
            return finalize(p.read_bytes(), str(p))

    searched = ", ".join(str(p) for p in explicit_paths + candidate_paths + tar_paths)
    raise FileNotFoundError(f"Missing compiled binary '{bin_name}'. Checked: {searched}")


def validate_antigravity_manifests(repo_root: pathlib.Path, name: str) -> tuple[str, dict]:
    ext_dir = repo_root / "antigravity" / name
    plugin_json_path = ext_dir / "plugin.json"
    mcp_json_path = ext_dir / "mcp_config.json"
    hooks_json_path = ext_dir / "hooks.json"
    marketplace_path = repo_root / "antigravity" / "marketplace.json"
    agents_md_path = ext_dir / "rules" / "AGENTS.md"
    launcher_path = ext_dir / "scripts" / "run-appsec-cockpit"
    canon_launcher_path = repo_root / "plugins" / name / "scripts" / "run-appsec-cockpit"

    plugin_meta = json.loads(plugin_json_path.read_text(encoding="utf-8"))
    mcp_meta = json.loads(mcp_json_path.read_text(encoding="utf-8"))
    hooks_meta = json.loads(hooks_json_path.read_text(encoding="utf-8"))
    market_meta = json.loads(marketplace_path.read_text(encoding="utf-8"))

    if plugin_meta.get("name") != name:
        raise ValueError(f"{plugin_json_path}: expected name '{name}', got {plugin_meta.get('name')!r}")
    if "mcpServers" not in mcp_meta or not mcp_meta["mcpServers"]:
        raise ValueError(f"{mcp_json_path}: missing mcpServers")
    if not isinstance(hooks_meta, dict) or not hooks_meta:
        raise ValueError(f"{hooks_json_path}: expected non-empty hook object")
    logo_rel = plugin_meta.get("logo")
    if logo_rel and not (ext_dir / logo_rel).is_file():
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

    sync_script = repo_root / "scripts" / "sync-skills.py"
    if sync_script.is_file():
        subprocess.run([sys.executable, str(sync_script), "--check"], cwd=repo_root, check=True)

    market_entry = next(
        (p for p in market_meta.get("plugins", []) if p.get("name") == name),
        None,
    )
    if market_entry is None:
        raise ValueError(f"{marketplace_path}: missing plugin entry for '{name}'")
    if market_entry.get("version") != plugin_meta.get("version"):
        raise ValueError(
            f"Version mismatch between {plugin_json_path} ({plugin_meta.get('version')}) "
            f"and {marketplace_path} ({market_entry.get('version')})"
        )
    return str(plugin_meta.get("version", "0.1.1")), market_entry


def collect_plugin_entries(
    repo_root: pathlib.Path,
    name: str,
    version: str,
    args,
    search_dist_dir: pathlib.Path | None = None,
):
    src_dir = repo_root / "antigravity" / name
    if not src_dir.is_dir():
        raise FileNotFoundError(f"Missing Antigravity extension directory: {src_dir}")

    entries: list[tuple[str, bytes, bool]] = []
    for path in sorted(src_dir.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_NAMES or part == ".git" for part in path.parts):
            continue
        if path.name.endswith(".bak"):
            continue
        rel = path.relative_to(src_dir).as_posix()
        if rel.startswith("bin/"):
            continue
        is_exec = rel.startswith("scripts/") or os.access(path, os.X_OK)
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
    target_release_bin = repo_root / "plugins" / "appsec-cockpit" / "target" / "release" / f"appsec-cockpit{exe_suffix}"
    can_build_host = (not args.no_build) and (args.target == detect_host_target())
    prefer_rebuild = can_build_host and binary_is_stale_against_sources(repo_root, target_release_bin)

    cockpit_bin_name = f"appsec-cockpit{exe_suffix}"
    cockpit_bytes, cockpit_src, cockpit_sha = resolve_binary_bytes(
        cockpit_bin_name,
        args.appsec_cockpit_bin,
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
        cargo_fallback_fn=(lambda: try_cargo_build_cockpit(repo_root)) if can_build_host else None,
        prefer_cargo_rebuild=prefer_rebuild,
    )
    entries.append((f"bin/{cockpit_bin_name}", cockpit_bytes, True))

    engine_bin_name = f"infra-engine{exe_suffix}"
    engine_fallback_fn = (
        (lambda: ensure_engine_via_cockpit(cockpit_bytes, cached_bin_dir))
        if can_build_host
        else None
    )
    engine_bytes, engine_src, engine_sha = resolve_binary_bytes(
        engine_bin_name,
        args.infra_engine_bin,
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
        cargo_fallback_fn=engine_fallback_fn,
    )
    entries.append((f"bin/{engine_bin_name}", engine_bytes, True))
    bin_sums = f"{cockpit_sha}  {cockpit_bin_name}\n{engine_sha}  {engine_bin_name}\n".encode("utf-8")
    entries.append(("bin/SHA256SUMS.txt", bin_sums, False))

    entries.sort(key=lambda item: item[0])
    print(f"Bundled {name}: bin/{cockpit_bin_name} <- {cockpit_src} (sha256={cockpit_sha})")
    print(f"Bundled {name}: bin/{engine_bin_name} <- {engine_src} (sha256={engine_sha})")
    return entries


def install_plugin(dest_root: pathlib.Path, name: str, entries):
    dest_root.mkdir(parents=True, exist_ok=True)
    target = dest_root / name
    staging = dest_root / f".{name}.staging.{os.getpid()}"
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)
    try:
        for rel, data, is_exec in entries:
            dst = staging / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(data)
            os.chmod(dst, 0o755 if is_exec else 0o644)
        if target.exists():
            shutil.rmtree(target)
        staging.rename(target)
    finally:
        if staging.exists():
            shutil.rmtree(staging)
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


def write_sha256sums(dist_dir: pathlib.Path) -> pathlib.Path:
    artifacts = sorted(
        p
        for p in dist_dir.iterdir()
        if p.is_file() and (p.name.endswith(".zip") or p.name.endswith(".tar.gz"))
    )
    lines = [f"{sha256_bytes(p.read_bytes())}  {p.name}\n" for p in artifacts]
    sums_path = dist_dir / "SHA256SUMS.txt"
    sums_path.write_text("".join(lines), encoding="utf-8")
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
                compat_zip.write_bytes(qualified_zip.read_bytes())
                print(f"{digest}  {compat_zip.name} ({compat_zip.stat().st_size} bytes)")
            expected_market_sha = str(market_entry.get("source", {}).get("sha256", "")).lower()
            if expected_market_sha and expected_market_sha != digest:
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
