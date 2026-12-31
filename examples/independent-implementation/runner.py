#!/usr/bin/env python3
"""Example independent implementation of the LML core conformance profile.

This script is documentation and a worked example, not a LutaML runtime. It
reads the pinned corpus directly (``corpus/lml_conformance/core``), executes
the five core cases with a stdlib-only model driven by the corpus schema, and
emits a ``lutaml-runner-result-v1`` record. Feed the record to
``tools/conformance_report.py certify`` to receive a conformance result.

    python3 examples/independent-implementation/runner.py --result result.json
    python3 tools/conformance_report.py certify --results result.json
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import sys
import xml.etree.ElementTree as ElementTree
from typing import Any, Dict, List, Optional, Tuple

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEFAULT_CORE_DIR = os.path.join(
    ROOT, "corpus", "lml_conformance", "core"
)
DECIMAL_INTEGER = re.compile(r"^-?(?:0|[1-9][0-9]*)$")


class InvalidDocument(Exception):
    """Raised when an input document cannot be parsed under the declaration."""


def _normalize_os() -> str:
    system = platform.system().lower()
    if system == "linux":
        return "linux"
    if system == "darwin":
        return "macos"
    if system == "windows":
        return "windows"
    return "other"


def _normalize_arch() -> str:
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64", "x64"):
        return "x86_64"
    if machine in ("arm64", "aarch64"):
        return "arm64"
    return machine or "unknown"


def _escape_text(value: str) -> str:
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def _escape_attribute(value: str) -> str:
    return _escape_text(value).replace('"', "&quot;")


class SchemaModel:
    """A minimal model driven by one LML declaration in the corpus schema."""

    def __init__(self, model_id: str, definition: Dict[str, Any]):
        self.model_id = model_id
        self.attributes = {
            item["name"]: item for item in definition.get("attributes", [])
        }
        mappings = definition.get("mappings", {})
        self.json_rules = mappings.get("json", {}).get("rules", [])
        self.xml_mapping = mappings.get("xml", {})

    def _type_name(self, attribute: str) -> Optional[str]:
        attribute_type = self.attributes[attribute].get("type", {})
        return attribute_type.get("name")

    def _cast(self, attribute: str, value: Any) -> Any:
        if value is None:
            return None
        type_name = self._type_name(attribute)
        if type_name == "integer":
            if isinstance(value, bool):
                raise InvalidDocument("boolean is not an integer")
            if isinstance(value, int):
                return value
            if isinstance(value, str) and DECIMAL_INTEGER.match(value):
                return int(value, 10)
            raise InvalidDocument("invalid integer value")
        if type_name == "boolean":
            if isinstance(value, bool):
                return value
            if isinstance(value, str) and value in ("true", "false"):
                return value == "true"
            raise InvalidDocument("invalid boolean value")
        if type_name == "string":
            if not isinstance(value, str):
                raise InvalidDocument("invalid string value")
            return value
        return value

    def _normalized(self, record: Dict[str, Any]) -> Dict[str, Any]:
        data: Dict[str, Any] = {}
        for name in self.attributes:
            value = record.get(name)
            if isinstance(value, int) and not isinstance(value, bool):
                data[name] = str(value)
            else:
                data[name] = value
        return data

    def from_json(self, text: str) -> Dict[str, Any]:
        try:
            document = json.loads(text)
        except ValueError as error:
            raise InvalidDocument("invalid JSON") from error
        if not isinstance(document, dict):
            raise InvalidDocument("JSON root must be an object")
        record: Dict[str, Any] = {name: None for name in self.attributes}
        for rule in self.json_rules:
            key = rule["key"][0]
            attribute = rule["to"]
            if key in document:
                record[attribute] = self._cast(attribute, document[key])
        return record

    def to_json(self, record: Dict[str, Any], portable: bool) -> str:
        ordered: Dict[str, Any] = {}
        for rule in self.json_rules:
            key = rule["key"][0]
            attribute = rule["to"]
            value = record.get(attribute)
            if value is None:
                continue
            if portable and isinstance(value, int) and not isinstance(value, bool):
                ordered[key] = str(value)
            else:
                ordered[key] = value
        return json.dumps(ordered, ensure_ascii=False, separators=(",", ":"))

    def from_xml(self, text: str) -> Dict[str, Any]:
        try:
            root = ElementTree.fromstring(text)
        except ElementTree.ParseError as error:
            raise InvalidDocument("invalid XML") from error
        expected_root = self.xml_mapping.get("root", {}).get("element")
        if expected_root and root.tag != expected_root:
            raise InvalidDocument("unexpected root element")
        record: Dict[str, Any] = {name: None for name in self.attributes}
        for rule in self.xml_mapping.get("rules", []):
            attribute = rule["to"]
            name = rule["name"][0]
            kind = rule["kind"]
            if kind == "attribute":
                raw = root.attrib.get(name)
            elif kind == "element":
                child = root.find(name)
                raw = child.text if child is not None else None
            else:
                continue
            if raw is not None:
                record[attribute] = self._cast(attribute, raw)
        return record

    def to_xml(self, record: Dict[str, Any]) -> str:
        root_name = self.xml_mapping.get("root", {}).get("element", "root")
        attributes: List[Tuple[str, str]] = []
        elements: List[Tuple[str, str]] = []
        for rule in self.xml_mapping.get("rules", []):
            attribute = rule["to"]
            name = rule["name"][0]
            value = record.get(attribute)
            if value is None:
                continue
            if isinstance(value, bool):
                text = "true" if value else "false"
            else:
                text = str(value)
            if rule["kind"] == "attribute":
                attributes.append((name, text))
            elif rule["kind"] == "element":
                elements.append((name, text))
        attribute_text = "".join(
            ' %s="%s"' % (name, _escape_attribute(value))
            for name, value in attributes
        )
        lines = ["<%s%s>" % (root_name, attribute_text)]
        for name, value in elements:
            lines.append("  <%s>%s</%s>" % (name, _escape_text(value), name))
        lines.append("</%s>" % root_name)
        return "\n".join(lines)


def _compare_event(
    case: Dict[str, Any], output: str, data: Dict[str, Any]
) -> Optional[str]:
    if data != case["expected_data"]:
        return "typed data mismatch"
    comparison = case["comparison"]
    expected = case["expected_output"]
    if comparison == "data":
        try:
            return None if json.loads(output) == json.loads(expected) else "output mismatch"
        except ValueError:
            return "output is not JSON"
    if comparison == "bytes":
        return None if output == expected else "output mismatch"
    if comparison == "xml_tree":
        normalized = lambda text: re.sub(r">\s+<", "><", text).strip()
        return None if normalized(output) == normalized(expected) else "output mismatch"
    return "unknown comparison %r" % comparison


def _execute_case(
    case: Dict[str, Any],
    models: Dict[str, SchemaModel],
) -> Tuple[str, Optional[str], Optional[str]]:
    model_id = case["model_id"]
    model = models.get(model_id)
    if model is None:
        return "FAIL", None, "unknown model id %s" % model_id
    fmt = case["format"]
    profile = case.get("wire_profile")
    try:
        if case.get("expected_error"):
            try:
                if fmt == "json":
                    model.from_json(case["input"])
                elif fmt == "xml":
                    model.from_xml(case["input"])
                else:
                    raise InvalidDocument("unsupported format")
                actual_error = None
            except InvalidDocument:
                actual_error = {
                    "reason": "invalid_document",
                    "model_id": model_id,
                    "format": fmt,
                    "location": "/input",
                }
            if actual_error == case["expected_error"]:
                return "PASS", "invalid_document", None
            return "FAIL", None, "error mismatch: %r" % actual_error
        if profile == "portable-exact-json-v1":
            parsed = json.loads(case["input"])
            count = parsed.get("count")
            if not isinstance(count, str) or not DECIMAL_INTEGER.match(count):
                return (
                    "FAIL",
                    None,
                    "portable integer requires decimal string",
                )
        if fmt == "json":
            record = model.from_json(case["input"])
            output = model.to_json(record, portable=profile == "portable-exact-json-v1")
        elif fmt == "xml":
            record = model.from_xml(case["input"])
            output = model.to_xml(record)
        else:
            return "FAIL", None, "unsupported format %s" % fmt
        data = model._normalized(record)
        mismatch = _compare_event(case, output, data)
        if mismatch:
            return "FAIL", None, mismatch
        return "PASS", None, None
    except InvalidDocument as error:
        return "FAIL", None, "unexpected refusal: %s" % error


def run(core_dir: str) -> Dict[str, Any]:
    with open(os.path.join(core_dir, "index.json"), encoding="utf-8") as handle:
        index = json.load(handle)
    with open(os.path.join(core_dir, "schema.json"), encoding="utf-8") as handle:
        schema = json.load(handle)
    models = {
        model_id: SchemaModel(model_id, definition)
        for model_id, definition in schema.get("models", {}).items()
    }
    cases: List[Dict[str, Any]] = []
    results: List[Dict[str, Any]] = []
    for case in index["cases"]:
        status, reason, detail = _execute_case(case, models)
        case_result: Dict[str, Any] = {"id": case["id"], "status": status}
        if reason is not None:
            case_result["reason"] = reason
        if detail:
            case_result["detail"] = detail
        cases.append(case_result)
        results.append(
            {"id": case["id"], "status": status, **({"detail": detail} if detail else {})}
        )
    failed = [item for item in cases if item["status"] == "FAIL"]
    declared_versions = sorted(index.get("target_profiles", {}).get("ruby", []))
    return {
        "runner_schema": "lutaml-runner-result-v1",
        "schema_version": 1,
        "runtime": "python-stdlib-example",
        "runtime_version": platform.python_version(),
        "package": "example-independent-implementation",
        "package_version": "1.0.0",
        "platform": {
            "os": _normalize_os(),
            "arch": _normalize_arch(),
            "os_version": platform.release() or None,
            "label": None,
        },
        "suite": {"manifest_suite": 1, "source_revision": None},
        "profiles": declared_versions,
        "status": "FAIL" if failed else "PASS",
        "checks": len(results),
        "results": results,
        "cases": cases,
        "errors": [
            "%s: %s" % (item["id"], item.get("detail", "failed"))
            for item in failed
        ],
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--core-dir",
        default=DEFAULT_CORE_DIR,
        help="Path to corpus/lml_conformance/core",
    )
    parser.add_argument(
        "--result", help="Write the runner-result JSON to this file."
    )
    args = parser.parse_args(argv)
    record = run(args.core_dir)
    text = json.dumps(record, indent=2, ensure_ascii=False) + "\n"
    if args.result:
        directory = os.path.dirname(os.path.abspath(args.result))
        if directory and not os.path.isdir(directory):
            os.makedirs(directory, exist_ok=True)
        with open(args.result, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
    else:
        sys.stdout.write(text)
    return 0 if record["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
