#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

exec python3 - "${REPO_ROOT}" "$@" <<'PY'
import argparse
import hashlib
import os
import pathlib
import shutil
import sys
import tarfile
import zipfile

PLUGIN_NAME = "appsec-cockpit"
FIXED_ZIP_TIME = (2026, 1, 1, 0, 0, 0)
SKIP_NAMES = {".DS_Store", "__pycache__"}


def parse_args(argv):
    parser = argparse.ArgumentParser(
        prog="build-antigravity.sh",
        description="Install self-contained Antigravity AppSec Cockpit extension and/or build reproducible release .zip archive.",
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
        help="Write reproducible appsec-cockpit-antigravity.zip archive into DIR (defaults to <repo>/dist when --install is omitted or flag has no value).",
    )
    parser.add_argument(
        "--plugin",
        action="append",
        choices=[PLUGIN_NAME],
        help="Optional plugin filter (defaults to appsec-cockpit).",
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
    args = parser.parse_args(argv)
    if args.install is None and args.dist_dir is None:
        args.dist_dir = "__DEFAULT__"
    return args


def read_tar_member(tar_path: pathlib.Path, bin_name: str):
    if not tar_path.is_file():
        return None
    with tarfile.open(tar_path, "r:gz") as tf:
        for member in tf.getmembers():
            if member.isfile() and pathlib.Path(member.name).name == bin_name:
                f = tf.extractfile(member)
                if f is not None:
                    return f.read()
    return None


def resolve_binary_bytes(
    bin_name: str,
    explicit_cli: str | None,
    env_var: str,
    candidate_paths: list[pathlib.Path],
    tar_globs: list[pathlib.Path],
) -> tuple[bytes, str]:
    candidates: list[pathlib.Path] = []
    if explicit_cli:
        candidates.append(pathlib.Path(explicit_cli).expanduser())
    env_val = os.environ.get(env_var)
    if env_val:
        candidates.append(pathlib.Path(env_val).expanduser())
    candidates.extend(candidate_paths)

    for path in candidates:
        if path.is_file():
            return path.read_bytes(), str(path)

    for tar_path in tar_globs:
        data = read_tar_member(tar_path, bin_name)
        if data is not None:
            return data, f"{tar_path}!{bin_name}"

    which_path = shutil.which(bin_name)
    if which_path:
        p = pathlib.Path(which_path)
        if p.is_file():
            return p.read_bytes(), str(p)

    searched = ", ".join(str(p) for p in candidates + tar_globs)
    raise FileNotFoundError(f"Missing compiled binary '{bin_name}'. Checked: {searched}")


def collect_plugin_entries(
    repo_root: pathlib.Path,
    name: str,
    appsec_cockpit_cli: str | None,
    infra_engine_cli: str | None,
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

    dist_dir = repo_root / "dist"
    cockpit_bytes, cockpit_src = resolve_binary_bytes(
        "appsec-cockpit",
        appsec_cockpit_cli,
        "APPSEC_COCKPIT_BIN",
        [
            repo_root / "plugins" / "appsec-cockpit" / "bin" / "appsec-cockpit",
            repo_root / "plugins" / "appsec-cockpit" / "target" / "release" / "appsec-cockpit",
            src_dir / "bin" / "appsec-cockpit",
        ],
        sorted(dist_dir.glob("appsec-cockpit-*.tar.gz")) if dist_dir.is_dir() else [],
    )
    entries.append(("bin/appsec-cockpit", cockpit_bytes, True))

    engine_bytes, engine_src = resolve_binary_bytes(
        "infra-engine",
        infra_engine_cli,
        "APPSEC_INFRA_ENGINE",
        [
            repo_root / "plugins" / "appsec-cockpit" / "bin" / "infra-engine",
            src_dir / "bin" / "infra-engine",
            pathlib.Path("/home/aliaksei/Desktop/AI-Infrastructure/runtime-rust/target/release/infra-engine"),
        ],
        sorted(dist_dir.glob("infra-engine-*.tar.gz")) if dist_dir.is_dir() else [],
    )
    entries.append(("bin/infra-engine", engine_bytes, True))

    entries.sort(key=lambda item: item[0])
    print(f"Bundled {name}: bin/appsec-cockpit <- {cockpit_src}")
    print(f"Bundled {name}: bin/infra-engine <- {engine_src}")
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


def build_zip(dist_dir: pathlib.Path, name: str, entries):
    dist_dir.mkdir(parents=True, exist_ok=True)
    archive = dist_dir / f"{name}-antigravity.zip"
    staging = dist_dir / f".{name}-antigravity.zip.tmp.{os.getpid()}"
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

    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    size = archive.stat().st_size
    print(f"{digest}  {archive.name} ({size} bytes)")
    return archive, digest, size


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
        entries = collect_plugin_entries(
            repo_root,
            name,
            args.appsec_cockpit_bin,
            args.infra_engine_bin,
        )
        if install_dir is not None:
            install_plugin(install_dir, name, entries)
        if dist_dir is not None:
            build_zip(dist_dir, name, entries)


if __name__ == "__main__":
    main()
PY
