#!/usr/bin/env python3
"""Build the pinned lutaml-rs Python extension, stage a package dir, and run run.py."""
import os
import pathlib
import shutil
import subprocess
import sys
import sysconfig
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]


def library_name() -> str:
    if sys.platform == "darwin":
        return "lib_lutaml_native.dylib"
    if os.name == "nt":
        return "_lutaml_native.dll"
    return "lib_lutaml_native.so"


def main() -> int:
    rs = pathlib.Path(os.environ.get("LUTAML_RS_PATH", "")).resolve()
    if not rs.is_dir():
        print("set LUTAML_RS_PATH to a lutaml-rs checkout", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="lutaml-testsuite-py-") as temp:
        build = pathlib.Path(temp)
        target = build / "target"
        env = os.environ.copy()
        env["CARGO_TARGET_DIR"] = str(target)
        subprocess.run(
            ["cargo", "build", "--locked", "--manifest-path", str(rs / "ext/python/Cargo.toml")],
            check=True,
            env=env,
        )
        suffix = sysconfig.get_config_var("EXT_SUFFIX") or ".so"
        package = build / "pkg" / "lutaml"
        shutil.copytree(rs / "ext/python/python/lutaml", package)
        shutil.copy2(target / "debug" / library_name(), package / f"_lutaml_native{suffix}")
        env["PYTHONPATH"] = str(build / "pkg")
        return subprocess.run(
            [sys.executable, str(ROOT / "runners/python/run.py")], env=env
        ).returncode


if __name__ == "__main__":
    raise SystemExit(main())
