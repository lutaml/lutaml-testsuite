#!/usr/bin/env python3
"""Run the shared testsuite against the Python lutaml-rs extension.

Emits a lutaml-runner-result-v1 record on standard output and, when
LUTAML_RUNNER_RESULT is set, to that file for tools/conformance_report.py.
"""

from __future__ import annotations

import json
import os
import pathlib
import platform
import sys
from typing import Any, Dict, List, Optional

ROOT = pathlib.Path(__file__).resolve().parents[2]
RUNNER_SCHEMA = "lutaml-runner-result-v1"


def normalize_os() -> str:
    system = platform.system().lower()
    if system == "linux":
        return "linux"
    if system == "darwin":
        return "macos"
    if system == "windows":
        return "windows"
    return "other"


def normalize_arch() -> str:
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64", "x64"):
        return "x86_64"
    if machine in ("arm64", "aarch64"):
        return "arm64"
    return machine or "unknown"


def env_option(name: str) -> Optional[str]:
    value = os.environ.get(name)
    return value if value else None


class Runner:
    def __init__(self) -> None:
        self.results: List[Dict[str, Any]] = []
        self.failures: List[str] = []

    def check(self, check_id: str, condition: bool, message: str) -> bool:
        status = "PASS" if condition else "FAIL"
        self.results.append({"id": check_id, "status": status})
        if not condition:
            self.failures.append("%s: %s" % (check_id, message))
        return bool(condition)


def main() -> int:
    try:
        import lutaml
    except ImportError as error:
        print(
            f"FAIL: python lutaml extension not importable: {error}",
            file=sys.stderr,
        )
        return 2

    runner = Runner()
    try:
        interop = json.loads(
            (ROOT / "corpus/lml_conformance/ruby_portable_interop.json").read_text()
        )
        bundle_text = json.dumps(interop["bundle"])
        bundle = lutaml.PortableBundle.load(bundle_text)
        runner.check(
            "portable_interop.root_id",
            bundle.id == "Interop::Rec@default",
            "interop root model id",
        )
        runner.check(
            "portable_interop.roots",
            bundle.roots == ["Interop::Rec@default"],
            "interop roots",
        )
        runner.check(
            "portable_interop.version",
            bundle.version == 1,
            "interop bundle version",
        )
        runner.check(
            "portable_interop.checksum",
            bundle.checksum
            == "sha256:cca9fd7d46fb033b11b761bd930acf1186572d58bab3d3bdc91311c9cb13ea32",
            "interop bundle checksum",
        )
        try:
            bundle.verify_checksum(bundle.checksum)
            runner.check(
                "portable_interop.verify_checksum",
                True,
                "interop bundle checksum verification",
            )
        except Exception as error:  # pragma: no cover - depends on extension
            runner.check(
                "portable_interop.verify_checksum",
                False,
                "interop bundle checksum verification: %s" % error,
            )

        shop = (ROOT / "corpus/lml/shop/shop.lml").read_text()
        compiled = lutaml.compile(shop)
        names = (
            compiled.class_names()
            if callable(compiled.class_names)
            else compiled.class_names
        )
        runner.check(
            "lml.shop.classes",
            "Item" in names and "Bin" in names,
            "shop classes compiled",
        )
        runner.check(
            "lml.shop.item_class",
            hasattr(compiled, "Item"),
            "shop Item class accessible",
        )

        kv_source = (ROOT / "corpus/lml/kv_model.lml").read_text()
        expected = (ROOT / "corpus/lml/kv_model.expected.json").read_text().strip()
        kv = lutaml.compile(kv_source)
        person = kv.Person.from_json(expected)
        runner.check(
            "lml.kv.hydrate",
            person.name == "Ada" and person.count == 2,
            "kv model hydration",
        )
        runner.check(
            "lml.kv.json",
            person.to_json() == expected,
            "kv model JSON emission",
        )
    except Exception as error:
        runner.failures.append(
            "runner error: %s: %s" % (type(error).__name__, error)
        )

    status = "PASS" if not runner.failures else "FAIL"
    payload = {
        "runner_schema": RUNNER_SCHEMA,
        "schema_version": 1,
        "runtime": "python",
        "runtime_version": platform.python_version(),
        "package": "lutaml",
        "package_version": str(getattr(lutaml, "__version__", "unknown")),
        "platform": {
            "os": normalize_os(),
            "arch": normalize_arch(),
            "os_version": env_option("ImageOS"),
            "label": env_option("LUTAML_PLATFORM_LABEL"),
        },
        "suite": {
            "manifest_suite": 1,
            "source_revision": env_option("GITHUB_SHA"),
        },
        "profiles": [],
        "status": status,
        "checks": len(runner.results),
        "results": runner.results,
        "cases": [],
        "errors": runner.failures,
    }
    text = json.dumps(payload)
    result_path = env_option("LUTAML_RUNNER_RESULT")
    if result_path:
        destination = pathlib.Path(result_path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        with open(destination, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(payload, indent=2) + "\n")
    print(text)
    return 0 if status == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
