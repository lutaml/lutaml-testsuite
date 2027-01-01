"""Load and normalize optional report inputs (runner results, laws, benchmarks)."""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional, Sequence

from .corpus import (
    CorpusError,
    canonical_json,
    parse_parity_inventory,
    sha256_bytes,
)
from .schema import SchemaStore

LAW_ORDER = (
    "get_put",
    "put_get",
    "put_put",
    "edit_aware_put",
    "complement_stability",
)

RUNNER_SCHEMA_NAME = "runner-result.schema.json"
LENS_LAW_SCHEMA_NAME = "lens-law-result.schema.json"
BENCHMARK_SCHEMA_NAME = "benchmark-result.schema.json"
CERTIFICATION_SCHEMA_NAME = "certification.schema.json"
REPORT_SCHEMA_NAME = "conformance-report.schema.json"


def _file_sha256(path: str) -> str:
    with open(path, "rb") as handle:
        return sha256_bytes(handle.read())


def read_json_file(path: str) -> Any:
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except OSError as error:
        raise CorpusError("cannot read %s: %s" % (path, error)) from error
    except ValueError as error:
        raise CorpusError("invalid JSON in %s: %s" % (path, error)) from error


def load_validated(path: str, schema_name: str, store: SchemaStore) -> Any:
    data = read_json_file(path)
    errors = store.validate(data, schema_name)
    if errors:
        raise CorpusError(
            "%s does not satisfy %s: %s"
            % (path, schema_name, "; ".join(errors[:10]))
        )
    return data


def expand_result_paths(paths: Sequence[str]) -> List[str]:
    files: List[str] = []
    for raw in paths:
        path = os.path.abspath(raw)
        if os.path.isdir(path):
            for directory, _subdirs, filenames in os.walk(path):
                for filename in filenames:
                    if filename.endswith(".json"):
                        files.append(os.path.join(directory, filename))
        elif os.path.isfile(path):
            files.append(path)
        else:
            raise CorpusError("runner result path not found: %s" % raw)
    unique = sorted(set(files))
    if not unique:
        raise CorpusError(
            "no runner result JSON files found in: %s" % ", ".join(paths)
        )
    return unique


def _record_sort_key(record: Dict[str, Any]) -> Any:
    platform = record["platform"]
    return (
        record["runtime"],
        record["package"],
        record["package_version"],
        record["runtime_version"],
        platform["os"],
        platform["arch"],
        platform.get("os_version") or "",
        platform.get("label") or "",
        record["status"],
        record["checks"],
        canonical_json(record),
    )


def load_runner_results(
    paths: Sequence[str], store: SchemaStore
) -> List[Dict[str, Any]]:
    """Validate and deterministically order runner-result records."""
    files = expand_result_paths(paths)
    records: List[Dict[str, Any]] = []
    seen = set()
    for path in files:
        record = load_validated(path, RUNNER_SCHEMA_NAME, store)
        if record["checks"] != len(record["results"]):
            raise CorpusError(
                "%s: checks=%d but results has %d entries"
                % (path, record["checks"], len(record["results"]))
            )
        case_ids = [case["id"] for case in record.get("cases", [])]
        if len(case_ids) != len(set(case_ids)):
            raise CorpusError("%s: duplicate case ids in cases" % path)
        key = canonical_json(record)
        if key in seen:
            continue
        seen.add(key)
        records.append(record)
    records.sort(key=_record_sort_key)
    return records


def unavailable_lens_laws(reason: str) -> Dict[str, Any]:
    return {
        "status": "unavailable",
        "reason": reason,
        "source": None,
        "laws": [],
        "summary": {
            "total": 0,
            "pass": 0,
            "fail": 0,
            "empty": 0,
            "asserted": 0,
            "opted_out": 0,
        },
        "results": [],
    }


def load_lens_laws(path: str, store: SchemaStore) -> Dict[str, Any]:
    data = load_validated(path, LENS_LAW_SCHEMA_NAME, store)
    results = []
    summary = {"total": 0, "pass": 0, "fail": 0, "empty": 0, "asserted": 0, "opted_out": 0}
    for entry in data["results"]:
        if entry["failures"]:
            status = "fail"
        elif entry["asserted"] + entry["opted_out"] > 0:
            status = "pass"
        else:
            status = "empty"
        result = {
            "runtime": entry.get("runtime", data["runtime"]),
            "lane": entry["lane"],
            "format": entry.get("format"),
            "law": entry["law"],
            "asserted": entry["asserted"],
            "opted_out": entry["opted_out"],
            "failures": list(entry["failures"]),
            "status": status,
        }
        results.append(result)
        summary["total"] += 1
        summary[status] += 1
        summary["asserted"] += entry["asserted"]
        summary["opted_out"] += entry["opted_out"]
    results.sort(key=lambda item: (item["runtime"], item["lane"], item["law"]))
    present = {item["law"] for item in results}
    return {
        "status": "reported",
        "reason": None,
        "source": {
            "path": path,
            "sha256": _file_sha256(path),
        },
        "laws": [law for law in LAW_ORDER if law in present],
        "summary": summary,
        "results": results,
    }


def unavailable_benchmarks(reason: str) -> Dict[str, Any]:
    return {
        "status": "unavailable",
        "reason": reason,
        "source": None,
        "methodology": None,
        "harness": None,
        "inputs": [],
        "results": [],
    }


def load_benchmarks(path: str, store: SchemaStore) -> Dict[str, Any]:
    data = load_validated(path, BENCHMARK_SCHEMA_NAME, store)
    inputs = sorted(data["inputs"], key=lambda item: item["id"])
    return {
        "status": "reported",
        "reason": None,
        "source": {
            "path": path,
            "sha256": _file_sha256(path),
        },
        "methodology": data.get("methodology"),
        "harness": data.get("harness"),
        "inputs": inputs,
        "results": list(data["results"]),
    }


def unavailable_parity_inventory(
    expected: Dict[str, str], reason: str
) -> Dict[str, Any]:
    return {
        "status": "unavailable",
        "reason": reason,
        "expected": expected,
        "source": None,
        "schema_version": None,
        "baseline": None,
        "counts": None,
        "features": [],
    }


def load_parity_inventory(
    path: str, expected: Dict[str, str]
) -> Dict[str, Any]:
    try:
        with open(path, "rb") as handle:
            raw = handle.read()
        text = raw.decode("utf-8")
    except OSError as error:
        raise CorpusError("cannot read %s: %s" % (path, error)) from error
    except UnicodeDecodeError as error:
        raise CorpusError("%s is not UTF-8: %s" % (path, error)) from error
    parsed = parse_parity_inventory(text)
    features = [
        {
            "id": feature["id"],
            "area": feature["area"],
            "status": feature["status"],
            "open_task": feature["open_task"],
        }
        for feature in parsed["features"]
    ]
    return {
        "status": "reported",
        "reason": None,
        "expected": expected,
        "source": {"path": path, "sha256": sha256_bytes(raw)},
        "schema_version": parsed["schema_version"],
        "baseline": parsed["baseline"],
        "counts": parsed["counts"],
        "features": features,
    }
