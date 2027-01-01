"""Cross-runtime parity harness: coverage, differential replay, promotion evidence.

The harness consumes the reviewed lutaml-rs parity inventory, the
testsuite-owned feature coverage map, optional runtime observations, and emits
deterministic machine-readable reports. Nothing is estimated: a case that was
not observed is recorded as unavailable or skipped with an explicit reason and
never counted as passing.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ElementTree
from collections import Counter
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .corpus import (
    CorpusError,
    canonical_json,
    load_inventory_pin,
    parse_parity_inventory,
    sha256_bytes,
)
from .schema import SchemaStore, json_equal

COVERAGE_REPORT_SCHEMA = "lutaml-feature-coverage-v1"
PARITY_REPORT_SCHEMA = "lutaml-parity-harness-report-v1"
OBSERVATION_SCHEMA = "lutaml-case-observation-v1"
NATIVE_LANE_SCHEMA = "lutaml-native-lane-diff-v1"
PROMOTION_SCHEMA = "lutaml-promotion-evidence-v1"
COVERAGE_MAP_SCHEMA = "lutaml-feature-coverage-map-v1"

COVERAGE_REPORT_SCHEMA_NAME = "feature-coverage.schema.json"
PARITY_REPORT_SCHEMA_NAME = "parity-harness-report.schema.json"
OBSERVATION_SCHEMA_NAME = "case-observation.schema.json"
NATIVE_LANE_SCHEMA_NAME = "native-lane-diff.schema.json"
PROMOTION_SCHEMA_NAME = "promotion-evidence.schema.json"

BOUNDARY_KINDS = ("ruby-host-only", "exporter-refusal", "tracked-gap", "missing")
RUNTIMES = ("ruby", "rust")
KV_LANES = ("kv-json", "kv-yaml", "kv-toml", "kv-hash")
FUTURE_LANES = ("xml", "streaming", "lml", "grammar", "canon")
REQUIRED_NATIVE_LANES = KV_LANES + FUTURE_LANES
EXPECTED_INVENTORY_FEATURES = 115

# Legacy core/preservation case associations, mirrored from the reviewed
# lutaml-rs parity harness (tests/support/parity.rs, legacy_tags).
LEGACY_CASE_TAGS: Dict[Tuple[str, str], Tuple[str, ...]] = {
    ("core", "core-json"): ("format.json", "type.integer", "type.string", "type.boolean"),
    ("core", "core-json-portable-exact"): (
        "format.json",
        "type.integer",
        "type.string",
        "type.boolean",
    ),
    ("core", "core-json-invalid"): ("format.json", "validation"),
    ("core", "core-xml-tree"): ("format.xml", "type.integer", "type.string", "type.boolean"),
    ("core", "core-xml-bytes"): ("format.xml", "type.integer", "type.string", "type.boolean"),
    ("preservation", "namespace-tree"): ("format.xml", "xml.namespaces"),
    ("preservation", "namespace-bytes"): ("format.xml", "xml.namespaces"),
    ("preservation", "mixed-order-tree"): ("format.xml", "xml.mixed", "xml.ordered"),
    ("preservation", "mixed-order-bytes"): ("format.xml", "xml.mixed", "xml.ordered"),
    ("preservation", "ordered-tree"): ("format.xml", "xml.ordered"),
    ("preservation", "ordered-bytes"): ("format.xml", "xml.ordered"),
    ("preservation", "cdata-bytes"): ("format.xml", "xml.cdata"),
    ("preservation", "state-absent"): (
        "defaults",
        "render-default",
        "render-nil",
        "render-empty",
        "value-policy",
        "collections",
    ),
    ("preservation", "state-empty"): (
        "defaults",
        "render-default",
        "render-nil",
        "render-empty",
        "value-policy",
        "collections",
    ),
    ("preservation", "state-null"): (
        "defaults",
        "render-nil",
        "render-empty",
        "value-policy",
        "collections",
    ),
    ("preservation", "state-explicit-default"): (
        "defaults",
        "render-nil",
        "render-empty",
        "value-policy",
        "collections",
    ),
    ("preservation", "cardinality-valid"): ("collections", "validation"),
    ("preservation", "cardinality-invalid"): ("collections", "validation"),
    ("preservation", "cardinality-missing"): ("collections", "validation"),
    ("preservation", "typed-enum-valid"): ("validation", "type.integer", "type.boolean"),
    ("preservation", "typed-enum-invalid"): ("validation", "type.integer", "type.boolean"),
    ("preservation", "imported-context"): ("register",),
}


def _read_json(path: str) -> Any:
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except OSError as error:
        raise CorpusError("cannot read %s: %s" % (path, error)) from error
    except ValueError as error:
        raise CorpusError("invalid JSON in %s: %s" % (path, error)) from error


def _read_text(path: str) -> str:
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read()
    except OSError as error:
        raise CorpusError("cannot read %s: %s" % (path, error)) from error
    except UnicodeDecodeError as error:
        raise CorpusError("%s is not UTF-8: %s" % (path, error)) from error


def _sha256_file(path: str) -> str:
    with open(path, "rb") as handle:
        return sha256_bytes(handle.read())


def _relative(root: str, path: str) -> str:
    try:
        relative = os.path.relpath(os.path.abspath(path), os.path.abspath(root))
    except ValueError:
        return os.path.abspath(path)
    if relative.startswith(".."):
        return os.path.abspath(path)
    return relative.replace(os.sep, "/")


def output_sha256(output: Any) -> Optional[str]:
    """Digest canonical bytes of an observation output.

    Text outputs hash their UTF-8 bytes; non-text JSON outputs hash the
    key-sorted compact JSON spelling so the digest is deterministic.
    """
    if output is None:
        return None
    if isinstance(output, str):
        data = output.encode("utf-8")
    else:
        data = canonical_json(output).encode("utf-8")
    return sha256_bytes(data)


def _load_schema(root: str, schema_dir: Optional[str] = None) -> SchemaStore:
    return SchemaStore(schema_dir or os.path.join(root, "schema"))


def _inventory_path(root: str, explicit: Optional[str]) -> str:
    if explicit:
        path = explicit
        if not os.path.isabs(path):
            candidate = os.path.join(root, path)
            path = candidate if os.path.exists(candidate) else path
        if not os.path.isfile(path):
            raise CorpusError("parity inventory not found: %s" % explicit)
        return path
    env_path = os.environ.get("LUTAML_RS_INVENTORY")
    if env_path:
        if not os.path.isfile(env_path):
            raise CorpusError("parity inventory not found: %s" % env_path)
        return env_path
    candidate = os.path.join(root, ".lutaml-rs-inventory", "docs", "parity", "inventory.yaml")
    if os.path.isfile(candidate):
        return candidate
    raise CorpusError(
        "parity inventory not supplied (--parity-inventory PATH); expected "
        "docs/parity/inventory.yaml from the pinned lutaml-rs revision"
    )


def _coverage_map_path(root: str, explicit: Optional[str]) -> str:
    path = explicit or os.path.join(root, "corpus", "parity_coverage.json")
    if not os.path.isabs(path):
        candidate = os.path.join(root, path)
        if os.path.exists(candidate):
            path = candidate
    if not os.path.isfile(path):
        raise CorpusError("feature coverage map not found: %s" % path)
    return path


# -- inventory and coverage ------------------------------------------------


def load_inventory(root: str, inventory_path: Optional[str] = None) -> Dict[str, Any]:
    path = _inventory_path(root, inventory_path)
    with open(path, "rb") as handle:
        raw = handle.read()
    text = raw.decode("utf-8")
    parsed = parse_parity_inventory(text)
    return {
        "path": path,
        "sha256": sha256_bytes(raw),
        "parsed": parsed,
    }


def _validate_coverage_inventory(
    root: str,
    coverage: Dict[str, Any],
    inventory_parsed: Dict[str, Any],
    inventory_sha256: str,
    errors: List[str],
) -> None:
    metadata = coverage.get("inventory")
    if not isinstance(metadata, dict):
        errors.append("coverage map has no inventory metadata")
        return
    pin = load_inventory_pin(root)
    if pin is not None:
        for key in ("repository", "path", "revision", "sha256"):
            if metadata.get(key) != pin.get(key):
                errors.append(
                    "coverage inventory %s %r does not match testsuite pin %r"
                    % (key, metadata.get(key), pin.get(key))
                )
        if pin.get("feature_count") is not None and metadata.get("feature_count") != pin.get("feature_count"):
            errors.append(
                "coverage inventory feature_count %r does not match pin %r"
                % (metadata.get("feature_count"), pin.get("feature_count"))
            )
    expected_sha = metadata.get("sha256")
    if isinstance(expected_sha, str) and expected_sha != inventory_sha256:
        errors.append(
            "supplied inventory checksum %s does not match coverage pin %s"
            % (inventory_sha256, expected_sha)
        )
    feature_count = metadata.get("feature_count")
    if feature_count != len(inventory_parsed["features"]):
        errors.append(
            "coverage inventory feature_count %r does not match parsed inventory %d"
            % (feature_count, len(inventory_parsed["features"]))
        )
    if feature_count != EXPECTED_INVENTORY_FEATURES:
        errors.append(
            "expected %d inventory feature rows, got %r"
            % (EXPECTED_INVENTORY_FEATURES, feature_count)
        )
    baseline = metadata.get("baseline")
    if isinstance(baseline, dict):
        for key in ("ruby_commit", "rust_main_commit"):
            if key in inventory_parsed["baseline"] and baseline.get(key) != inventory_parsed["baseline"].get(key):
                errors.append(
                    "coverage baseline %s %r does not match inventory %r"
                    % (key, baseline.get(key), inventory_parsed["baseline"].get(key))
                )


def load_parity_program(root: str) -> Dict[str, Any]:
    """Load the parity-program package descriptors and normalize every case."""
    packages_path = os.path.join(root, "corpus", "parity_program", "packages.json")
    data = _read_json(packages_path)
    packages = data.get("packages")
    if not isinstance(packages, list) or not packages:
        raise CorpusError("packages.json has no packages")
    descriptors: List[Dict[str, Any]] = []
    cases: Dict[str, Dict[str, Any]] = {}
    for package in packages:
        name = package.get("name")
        prefix = package.get("prefix") or name
        if not isinstance(name, str) or not name:
            raise CorpusError("packages.json entry without a name")
        bundle_entry = package.get("bundle")
        if not isinstance(bundle_entry, dict) or not isinstance(bundle_entry.get("file"), str):
            raise CorpusError("package %s has no bundle file" % name)
        bundle_path = os.path.join(root, bundle_entry["file"])
        bundle_document = _read_json(bundle_path)
        bundle_key = bundle_entry.get("key")
        if bundle_key:
            bundle = bundle_document.get(bundle_key)
            if not isinstance(bundle, dict):
                raise CorpusError("package %s bundle key %r is not an object" % (name, bundle_key))
        else:
            bundle = bundle_document
            if not isinstance(bundle, dict):
                raise CorpusError("package %s bundle is not an object" % name)
        adapter = package.get("adapter")
        substitutions: Dict[str, str] = {}
        if adapter == "type-substitutions":
            raw_substitutions = bundle.get("type_substitutions")
            if not isinstance(raw_substitutions, dict):
                raise CorpusError("package %s declares no type_substitutions" % name)
            substitutions = dict(raw_substitutions)
            bundle = {key: value for key, value in bundle.items() if key != "type_substitutions"}
        cases_entry = package.get("cases")
        if not isinstance(cases_entry, dict) or not isinstance(cases_entry.get("file"), str):
            raise CorpusError("package %s has no cases file" % name)
        cases_path = os.path.join(root, cases_entry["file"])
        cases_document = _read_json(cases_path)
        raw_cases: List[Dict[str, Any]]
        supplemental = bool(cases_entry.get("filter_package"))
        if supplemental:
            raw_list = cases_document.get("cases")
            if not isinstance(raw_list, list):
                raise CorpusError("package %s supplemental cases file is malformed" % name)
            raw_cases = [
                item
                for item in raw_list
                if isinstance(item, dict) and item.get("package") == cases_entry["filter_package"]
            ]
        else:
            case_key = cases_entry.get("key")
            raw_cases = (
                cases_document.get(case_key) if case_key else cases_document.get("cases")
            )
            if not isinstance(raw_cases, list):
                raise CorpusError("package %s cases key is not a list" % name)
        descriptor = {
            "name": name,
            "prefix": prefix,
            "bundle_file": _relative(root, bundle_path),
            "cases_file": _relative(root, cases_path),
            "adapter": adapter,
            "namespace": package.get("namespace"),
            "substitutions": substitutions,
            "package_source_revision": None,
        }
        descriptors.append(descriptor)
        for raw in raw_cases:
            if not isinstance(raw, dict):
                continue
            if supplemental:
                canonical_id = raw.get("id")
                declared_tags = list(raw.get("feature_ids") or [])
                normalized = dict(raw)
            else:
                raw_id = raw.get("id")
                if not isinstance(raw_id, str) or not raw_id:
                    raise CorpusError("package %s has a case without an id" % name)
                canonical_id = "%s/%s" % (prefix, raw_id)
                declared_tags = list(raw.get("feature_ids") or [])
                if adapter == "model-choices":
                    expected = raw.get("expected") or {}
                    normalized = {
                        "id": canonical_id,
                        "model_id": raw["model_id"],
                        "format": "json",
                        "comparison": "data",
                        "wire_profile": "ruby-native-v1",
                        "data_profile": "exact-values-decimal-v1",
                        "input": canonical_json(raw.get("input")),
                        "expected_data": [
                            expected.get("json_input"),
                            expected.get("json_roundtrip"),
                        ],
                        "expected_output": canonical_json(expected.get("json_wire")),
                        "expected_error": None,
                        "feature_ids": ["choice"],
                    }
                    declared_tags = ["choice"]
                else:
                    normalized = {
                        "id": canonical_id,
                        "model_id": raw.get("model_id"),
                        "format": raw.get("format"),
                        "comparison": raw.get("comparison"),
                        "wire_profile": raw.get("wire_profile"),
                        "data_profile": raw.get("data_profile"),
                        "input": raw.get("input"),
                        "expected_data": raw.get("expected_data"),
                        "expected_output": raw.get("expected_output"),
                        "expected_error": raw.get("expected_error"),
                        "source_revision": raw.get("source_revision"),
                    }
                    normalized["id"] = canonical_id
            if not isinstance(canonical_id, str) or not canonical_id:
                raise CorpusError("package %s has a case without an id" % name)
            if canonical_id in cases:
                raise CorpusError("duplicate parity case id %s" % canonical_id)
            normalized["id"] = canonical_id
            normalized["package"] = name
            normalized["package_prefix"] = prefix
            normalized["feature_ids"] = declared_tags
            normalized["fixture"] = descriptor["cases_file"]
            normalized["bundle_fixture"] = descriptor["bundle_file"]
            normalized["adapter"] = adapter
            normalized["substitutions"] = substitutions if adapter == "type-substitutions" else None
            cases[canonical_id] = normalized
    return {
        "path": _relative(root, packages_path),
        "sha256": _sha256_file(packages_path),
        "descriptors": descriptors,
        "cases": cases,
    }


def _expected_case_tags(package: str, case_id: str) -> Optional[List[str]]:
    """Return the reviewed feature tags for a case, when defined upstream."""
    if package in ("core", "preservation"):
        pair = (package, case_id)
        if pair in LEGACY_CASE_TAGS:
            return list(LEGACY_CASE_TAGS[pair])
        return None
    if package == "model-choices":
        return ["choice"]
    if package == "polymorphic-kennel":
        return ["polymorphism", "collections"]
    if package == "collection-sorting":
        return ["collections.sorting"]
    if package == "register-resolution":
        if case_id.startswith("register-"):
            return ["register"]
        if case_id.startswith("namespace-"):
            return ["namespace"]
        return None
    if package == "type-substitution":
        return ["type-substitution"]
    return None


def _inverted_case_tags(features: Dict[str, Any]) -> Dict[str, List[str]]:
    by_case: Dict[str, List[str]] = {}
    for feature_id, entry in features.items():
        if not isinstance(entry, dict) or entry.get("disposition") != "differential":
            continue
        cases = entry.get("cases")
        if not isinstance(cases, list):
            continue
        for case_id in cases:
            if isinstance(case_id, str):
                by_case.setdefault(case_id, []).append(feature_id)
    return {case_id: sorted(set(tags)) for case_id, tags in by_case.items()}


def load_parity_refusals(root: str) -> List[Dict[str, Any]]:
    parity_index = _read_json(
        os.path.join(root, "corpus", "lml_conformance", "parity", "index.json")
    )
    entries = []
    for entry in parity_index.get("refused") or []:
        if not isinstance(entry, dict):
            continue
        entries.append(
            {
                "feature_id": entry.get("feature_id"),
                "reason": entry.get("reason"),
                "detail": entry.get("detail", ""),
                "model_id": entry.get("model_id"),
            }
        )
    entries.sort(
        key=lambda item: (
            item["feature_id"] or "",
            item["reason"] or "",
            item["model_id"] or "",
            item["detail"],
        )
    )
    return entries


def validate_coverage(
    root: str,
    inventory_path: Optional[str] = None,
    coverage_path: Optional[str] = None,
    schema_dir: Optional[str] = None,
) -> Tuple[Dict[str, Any], List[str]]:
    """Validate the feature coverage map against the pinned inventory and corpus."""
    root = os.path.abspath(root)
    inventory = load_inventory(root, inventory_path)
    parsed = inventory["parsed"]
    map_path = _coverage_map_path(root, coverage_path)
    with open(map_path, "rb") as handle:
        raw_map = handle.read()
    coverage = json.loads(raw_map.decode("utf-8"))
    errors: List[str] = []
    store = _load_schema(root, schema_dir)
    schema_errors = store.validate(coverage, "feature-coverage-map.schema.json")
    errors.extend("coverage map schema: %s" % error for error in schema_errors)
    if not isinstance(coverage, dict):
        return {
            "coverage": {},
            "inventory": inventory,
            "map_path": map_path,
            "map_sha256": sha256_bytes(raw_map),
            "errors": ["coverage map is not an object"],
            "catalogue": {"descriptors": [], "cases": {}},
        }, errors
    _validate_coverage_inventory(
        root, coverage, parsed, inventory["sha256"], errors
    )
    features_map = coverage.get("features")
    if not isinstance(features_map, dict):
        features_map = {}
        errors.append("coverage map has no features object")
    inventory_ids = {feature["id"] for feature in parsed["features"]}
    inventory_by_id = {feature["id"]: feature for feature in parsed["features"]}
    map_ids = set(features_map)
    for feature_id in sorted(inventory_ids - map_ids):
        errors.append("untracked inventory feature: %s" % feature_id)
    for feature_id in sorted(map_ids - inventory_ids):
        errors.append("coverage feature is not in the inventory: %s" % feature_id)
    catalogue = load_parity_program(root)
    case_catalogue = catalogue["cases"]
    inverted = _inverted_case_tags(features_map)
    for case_id in sorted(set(inverted) - set(case_catalogue)):
        errors.append(
            "coverage references unknown differential case: %s" % case_id
        )
    for case_id in sorted(set(case_catalogue) - set(inverted)):
        errors.append(
            "differential case is not tagged by any feature: %s" % case_id
        )
    refused = load_parity_refusals(root)
    refused_by_feature: Dict[str, List[Dict[str, Any]]] = {}
    for entry in refused:
        refused_by_feature.setdefault(entry["feature_id"], []).append(entry)
        if entry["feature_id"] not in inventory_ids:
            errors.append(
                "parity refusal references unknown feature: %s" % entry["feature_id"]
            )
    parity_index = _read_json(
        os.path.join(root, "corpus", "lml_conformance", "parity", "index.json")
    )
    for case in parity_index.get("cases") or []:
        for feature_id in case.get("feature_ids") or []:
            if feature_id not in inventory_ids:
                errors.append(
                    "parity case %s tags unknown feature: %s"
                    % (case.get("id"), feature_id)
                )
    declared_feature_ids = {
        "parity": {
            case["id"]: set(case.get("feature_ids") or [])
            for case in parity_index.get("cases") or []
        },
        "builtin-scalars": {},
        "builtin-parity": {},
    }
    for case_id, case in case_catalogue.items():
        declared = set(case.get("feature_ids") or [])
        if declared and any(tag not in inventory_ids for tag in declared):
            unknown = sorted(tag for tag in declared if tag not in inventory_ids)
            errors.append(
                "differential case %s tags unknown feature(s): %s"
                % (case_id, ", ".join(unknown))
            )
            continue
        expected = _expected_case_tags(case["package"], case.get("case_id") or case_id.split("/", 1)[-1])
        if case["package"] == "parity":
            expected = sorted(declared) if declared else expected
        if expected is None:
            if declared:
                expected = sorted(declared)
            else:
                errors.append(
                    "differential case has no reviewed feature association: %s" % case_id
                )
                continue
        actual = set(inverted.get(case_id, []))
        if actual != set(expected):
            missing = sorted(set(expected) - actual)
            extra = sorted(actual - set(expected))
            detail = []
            if missing:
                detail.append("missing feature tags %s" % ", ".join(missing))
            if extra:
                detail.append("unexpected feature tags %s" % ", ".join(extra))
            errors.append(
                "differential case %s tag mismatch: %s" % (case_id, "; ".join(detail))
            )
    for feature_id, entry in sorted(features_map.items()):
        if feature_id not in inventory_by_id:
            continue
        if not isinstance(entry, dict):
            errors.append("coverage entry for %s is not an object" % feature_id)
            continue
        disposition = entry.get("disposition")
        if disposition == "differential":
            cases = entry.get("cases")
            if not isinstance(cases, list) or not cases:
                errors.append(
                    "differential feature %s has no named cases" % feature_id
                )
            continue
        if disposition != "boundary":
            errors.append(
                "feature %s has unknown disposition %r" % (feature_id, disposition)
            )
            continue
        kind = entry.get("kind")
        reason = entry.get("reason")
        owner = entry.get("owner_reference")
        if kind not in BOUNDARY_KINDS:
            errors.append("feature %s has unknown boundary kind %r" % (feature_id, kind))
        if not isinstance(reason, str) or not reason.strip():
            errors.append("boundary feature %s has no reason" % feature_id)
        if not isinstance(owner, str) or not owner.strip():
            errors.append("boundary feature %s has no owner_reference" % feature_id)
        row = inventory_by_id[feature_id]
        status = row["status"]
        tracking = row.get("tracking_issue")
        if kind == "ruby-host-only":
            if status != "ruby-host-only":
                errors.append(
                    "boundary feature %s is ruby-host-only but inventory status is %r"
                    % (feature_id, status)
                )
            if tracking and owner != tracking:
                errors.append(
                    "boundary feature %s owner_reference %r does not match inventory tracking_issue %r"
                    % (feature_id, owner, tracking)
                )
        elif kind == "missing":
            if status != "missing":
                errors.append(
                    "boundary feature %s is missing but inventory status is %r"
                    % (feature_id, status)
                )
        elif kind == "exporter-refusal":
            if feature_id not in refused_by_feature:
                errors.append(
                    "exporter-refusal feature %s has no parity refusal entry"
                    % feature_id
                )
            else:
                reasons = {item["reason"] for item in refused_by_feature[feature_id]}
                recorded = entry.get("refusal_reason")
                recorded_set = (
                    {part.strip() for part in recorded.split(",") if part.strip()}
                    if isinstance(recorded, str)
                    else set()
                )
                if recorded_set != reasons:
                    errors.append(
                        "exporter-refusal feature %s refusal_reason %r does not match %r"
                        % (feature_id, recorded, sorted(reasons))
                    )
                if isinstance(reason, str) and not any(
                    reason_part in reason for reason_part in sorted(reasons)
                ):
                    errors.append(
                        "exporter-refusal feature %s reason does not name %s"
                        % (feature_id, ", ".join(sorted(reasons)))
                    )
        elif kind == "tracked-gap":
            if status not in ("partial", "missing"):
                errors.append(
                    "tracked-gap feature %s has inventory status %r" % (feature_id, status)
                )
            if tracking and owner != tracking:
                errors.append(
                    "tracked-gap feature %s owner_reference %r does not match inventory tracking_issue %r"
                    % (feature_id, owner, tracking)
                )
    return {
        "coverage": coverage,
        "inventory": inventory,
        "map_path": map_path,
        "map_sha256": sha256_bytes(raw_map),
        "errors": errors,
        "catalogue": catalogue,
        "refused": refused,
    }, errors


def build_coverage_report(
    root: str,
    inventory_path: Optional[str] = None,
    coverage_path: Optional[str] = None,
    schema_dir: Optional[str] = None,
) -> Dict[str, Any]:
    root = os.path.abspath(root)
    validated, errors = validate_coverage(root, inventory_path, coverage_path, schema_dir)
    coverage = validated["coverage"]
    inventory = validated["inventory"]
    parsed = inventory["parsed"]
    inventory_by_id = {feature["id"]: feature for feature in parsed["features"]}
    features_map = coverage.get("features") if isinstance(coverage, dict) else {}
    if not isinstance(features_map, dict):
        features_map = {}
    catalogue = validated["catalogue"]
    case_tags = _inverted_case_tags(features_map)
    features_out = []
    for feature_id in sorted(inventory_by_id):
        row = inventory_by_id[feature_id]
        entry = features_map.get(feature_id, {})
        if not isinstance(entry, dict):
            entry = {}
        disposition = entry.get("disposition")
        if disposition not in ("differential", "boundary"):
            disposition = None
        boundary = None
        if disposition == "boundary":
            boundary = {
                "kind": entry.get("kind") if isinstance(entry.get("kind"), str) else None,
                "reason": entry.get("reason") if isinstance(entry.get("reason"), str) else None,
                "owner_reference": entry.get("owner_reference") if isinstance(entry.get("owner_reference"), str) else None,
                "refusal_reason": entry.get("refusal_reason") if isinstance(entry.get("refusal_reason"), str) else None,
            }
        raw_cases = entry.get("cases")
        cases = [case for case in raw_cases if isinstance(case, str)] if isinstance(raw_cases, list) else []
        features_out.append(
            {
                "id": feature_id,
                "area": row["area"],
                "inventory_status": row["status"],
                "disposition": disposition,
                "cases": cases,
                "boundary": boundary,
                "tracking_issue": row.get("tracking_issue"),
            }
        )
    cases_out = []
    for case_id in sorted(catalogue["cases"]):
        case = catalogue["cases"][case_id]
        cases_out.append(
            {
                "id": case_id,
                "package": case["package"],
                "format": case.get("format"),
                "comparison": case.get("comparison"),
                "feature_ids": case_tags.get(case_id, []),
                "fixture": case.get("fixture"),
                "bundle_fixture": case.get("bundle_fixture"),
            }
        )
    boundary_kinds: Counter = Counter()
    status_counts: Counter = Counter()
    area_counts: Counter = Counter()
    differential = 0
    boundary_total = 0
    for feature in features_out:
        status_counts[feature["inventory_status"]] += 1
        area_counts[feature["area"]] += 1
        if feature["disposition"] == "differential":
            differential += 1
        elif feature["disposition"] == "boundary":
            boundary_total += 1
            boundary_kinds[feature["boundary"]["kind"]] += 1
    pin = load_inventory_pin(root)
    inventory_section = {
        "repository": coverage.get("inventory", {}).get("repository"),
        "path": coverage.get("inventory", {}).get("path"),
        "revision": coverage.get("inventory", {}).get("revision"),
        "sha256": inventory["sha256"],
        "feature_count": len(parsed["features"]),
        "schema_version": parsed["schema_version"],
        "baseline": parsed["baseline"],
        "pin_revision": pin["revision"] if pin else None,
        "pin_sha256": pin["sha256"] if pin else None,
    }
    report = {
        "coverage_schema": COVERAGE_REPORT_SCHEMA,
        "schema_version": 1,
        "inventory": inventory_section,
        "coverage_map": {
            "path": _relative(root, validated["map_path"]),
            "sha256": validated["map_sha256"],
        },
        "summary": {
            "total": len(features_out),
            "differential": differential,
            "boundary": boundary_total,
            "by_boundary_kind": {
                kind: boundary_kinds[kind] for kind in sorted(boundary_kinds)
            },
            "by_inventory_status": {
                status: status_counts[status] for status in sorted(status_counts)
            },
            "by_area": {area: area_counts[area] for area in sorted(area_counts)},
            "cases": len(cases_out),
            "tagged_cases": len(
                [case for case in cases_out if case["feature_ids"]]
            ),
            "refusals": len(validated.get("refused") or []),
            "errors": len(errors),
        },
        "features": features_out,
        "cases": cases_out,
        "errors": sorted(errors),
    }
    store = _load_schema(root, schema_dir)
    schema_errors = store.validate(report, COVERAGE_REPORT_SCHEMA_NAME)
    if schema_errors:
        raise CorpusError(
            "generated coverage report violates %s: %s"
            % (COVERAGE_REPORT_SCHEMA_NAME, "; ".join(schema_errors[:10]))
        )
    return report


# -- observations and differential comparison ------------------------------


def _expand_json_paths(paths: Sequence[str]) -> List[str]:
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
            raise CorpusError("observation path not found: %s" % raw)
    return sorted(set(files))


def normalize_error(value: Any, runtime: Optional[str] = None) -> Dict[str, Any]:
    if isinstance(value, dict):
        reason = value.get("reason")
        if isinstance(reason, dict):
            reason = reason.get("code") or canonical_json(reason)
        error_class = value.get("class")
        if error_class is None:
            error_class = "ContractError" if runtime == "rust" else None
        return {
            "reason": reason,
            "model_id": value.get("model_id"),
            "format": value.get("format"),
            "location": value.get("location"),
            "class": error_class,
            "detail": value.get("detail"),
        }
    return {
        "reason": str(value) if value is not None else None,
        "model_id": None,
        "format": None,
        "location": None,
        "class": None,
        "detail": None,
    }


def normalize_observation_case(item: Dict[str, Any], runtime: str) -> Dict[str, Any]:
    status = item.get("status")
    output = item.get("output")
    error = item.get("error")
    skip_reason = item.get("skip_reason")
    if status in ("observed", "error"):
        if error is not None:
            normalized_error = normalize_error(error, runtime)
            return {
                "status": "error",
                "output": None,
                "output_sha256": None,
                "data": None,
                "error": normalized_error,
                "skip_reason": None,
            }
        return {
            "status": "observed",
            "output": output,
            "output_sha256": item.get("output_sha256") or output_sha256(output),
            "data": item.get("data"),
            "error": None,
            "skip_reason": None,
        }
    return {
        "status": "skipped",
        "output": None,
        "output_sha256": None,
        "data": None,
        "error": None,
        "skip_reason": skip_reason or "case was skipped without a recorded reason",
    }


def adapt_rust_parity_report(
    path: str,
    package_version: str = "unknown",
    runtime_version: str = "unknown",
) -> Dict[str, Any]:
    """Convert a lutaml-rs target/parity/report.json into an observation doc."""
    data = _read_json(path)
    if not isinstance(data, dict) or not isinstance(data.get("cases"), list):
        raise CorpusError("Rust parity report %s has no cases array" % path)
    cases = []
    for row in data["cases"]:
        if not isinstance(row, dict):
            raise CorpusError("Rust parity report has a non-object case row")
        case_id = row.get("id")
        if not isinstance(case_id, str) or not case_id:
            raise CorpusError("Rust parity report has a case without an id")
        actual = row.get("actual")
        if row.get("executed") is True and isinstance(actual, dict):
            if actual.get("error") is not None:
                cases.append(
                    {
                        "id": case_id,
                        "status": "error",
                        "output": None,
                        "output_sha256": None,
                        "data": None,
                        "error": normalize_error(actual["error"], "rust"),
                        "skip_reason": None,
                    }
                )
            else:
                output = actual.get("output")
                cases.append(
                    {
                        "id": case_id,
                        "status": "observed",
                        "output": output,
                        "output_sha256": output_sha256(output),
                        "data": actual.get("data"),
                        "error": None,
                        "skip_reason": None,
                    }
                )
        else:
            cases.append(
                {
                    "id": case_id,
                    "status": "skipped",
                    "output": None,
                    "output_sha256": None,
                    "error": None,
                    "skip_reason": row.get("detail") or "case was not executed",
                }
            )
    cases.sort(key=lambda item: item["id"])
    provenance = data.get("provenance") if isinstance(data.get("provenance"), dict) else {}
    revision = provenance.get("rust_revision")
    if not isinstance(revision, str) or not revision:
        revision = None
    return {
        "observation_schema": OBSERVATION_SCHEMA,
        "schema_version": 1,
        "runtime": "rust",
        "runtime_version": runtime_version,
        "package": "lutaml-rs",
        "package_version": package_version,
        "platform": None,
        "source_revision": revision,
        "provenance": {
            "kind": "parity-report-adapter",
            "path": path,
            "sha256": _sha256_file(path),
        },
        "cases": cases,
    }


def load_observations(
    root: str,
    paths: Sequence[str],
    runtime: str,
    store: SchemaStore,
) -> List[Dict[str, Any]]:
    documents = []
    for path in _expand_json_paths(paths):
        data = _read_json(path)
        errors = store.validate(data, OBSERVATION_SCHEMA_NAME)
        if errors:
            raise CorpusError(
                "%s does not satisfy %s: %s"
                % (path, OBSERVATION_SCHEMA_NAME, "; ".join(errors[:10]))
            )
        if data["runtime"] != runtime:
            raise CorpusError(
                "%s declares runtime %r, expected %r"
                % (path, data["runtime"], runtime)
            )
        data["_source"] = {
            "path": _relative(root, path),
            "sha256": _sha256_file(path),
        }
        documents.append(data)
    if not documents:
        raise CorpusError("no observation JSON files found in: %s" % ", ".join(paths))
    documents.sort(
        key=lambda item: (
            item["runtime"],
            item.get("package") or "",
            item.get("package_version") or "",
            item.get("runtime_version") or "",
            canonical_json(item),
        )
    )
    return documents


def build_oracle_observation(root: str) -> Dict[str, Any]:
    """Build the Ruby oracle observation from the pinned corpus goldens.

    The corpus expected outputs and errors are the Ruby baseline oracle
    (generated by the pinned Ruby reference implementation and pinned by the
    corpus manifests). This observation is the Ruby side of the differential
    when no live Ruby replay observation is supplied; its provenance kind is
    ``oracle-fixture`` and live observations take precedence when present.
    """
    catalogue = load_parity_program(os.path.abspath(root))
    rows = []
    for case_id in sorted(catalogue["cases"]):
        case = catalogue["cases"][case_id]
        expected_error = case.get("expected_error")
        if expected_error is not None:
            error = normalize_error(expected_error, None)
            if not error.get("class"):
                ruby_errors = expected_error.get("ruby_errors") if isinstance(expected_error, dict) else None
                if isinstance(ruby_errors, list) and ruby_errors:
                    error["class"] = ruby_errors[0]
                elif isinstance(expected_error, dict) and expected_error.get("ruby_exception"):
                    error["class"] = expected_error.get("ruby_exception")
                else:
                    error["class"] = "Lutaml::Model::Error"
            rows.append(
                {
                    "id": case_id,
                    "status": "error",
                    "output": None,
                    "output_sha256": None,
                    "data": None,
                    "error": error,
                    "skip_reason": None,
                }
            )
            continue
        output = case.get("expected_output")
        row = {
            "id": case_id,
            "status": "observed",
            "output": output,
            "output_sha256": output_sha256(output),
            "error": None,
            "skip_reason": None,
        }
        if case.get("expected_data") is not None:
            row["data"] = case["expected_data"]
        rows.append(row)
    return {
        "observation_schema": OBSERVATION_SCHEMA,
        "schema_version": 1,
        "runtime": "ruby",
        "runtime_version": "oracle",
        "package": "lutaml-oracle",
        "package_version": "ruby-oracle-corpus",
        "platform": None,
        "source_revision": None,
        "provenance": {"kind": "oracle-fixture", "path": None, "sha256": None},
        "cases": rows,
    }


def _observation_lookup_any(
    preferred_documents: Sequence[Dict[str, Any]],
    fallback_documents: Sequence[Dict[str, Any]],
    case_id: str,
) -> Tuple[
    Optional[Dict[str, Any]],
    Optional[str],
    List[Dict[str, Any]],
    Optional[str],
    bool,
]:
    for documents in (preferred_documents, fallback_documents):
        if not documents:
            continue
        result = _observation_lookup(documents, case_id)
        if result[0] is not None or result[4] or result[1] != "no observation for case":
            return result
    return _observation_lookup([], case_id)


def _run_ruby_replay(
    root: str,
    ruby_executable: str = "ruby",
    timeout: int = 300,
    packages: Optional[Sequence[str]] = None,
    ruby_revision: Optional[str] = None,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Run runners/ruby/replay.rb and return its observation document."""
    root = os.path.abspath(root)
    candidate = ruby_executable or "ruby"
    resolved = (
        candidate
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK)
        else shutil.which(candidate)
    )
    if not resolved:
        return None, "ruby executable not found: %s" % candidate
    script = os.path.join(root, "runners", "ruby", "replay.rb")
    if not os.path.isfile(script):
        return None, "ruby replay script not found: %s" % script
    environment = os.environ.copy()
    if ruby_revision:
        environment["LUTAML_RUBY_REVISION"] = ruby_revision
    with tempfile.TemporaryDirectory(prefix="lutaml-parity-") as directory:
        output_path = os.path.join(directory, "ruby-observation.json")
        command = [resolved, script, "--observations", output_path]
        if packages:
            command.extend(["--packages", *packages])
        try:
            completed = subprocess.run(
                command,
                cwd=root,
                capture_output=True,
                text=True,
                timeout=timeout,
                env=environment,
            )
        except subprocess.TimeoutExpired:
            return None, "ruby replay runner timed out after %d seconds" % timeout
        if not os.path.isfile(output_path):
            lines = (completed.stderr or completed.stdout or "").strip().splitlines()
            detail = lines[-1] if lines else "no output"
            return None, "ruby replay runner produced no observation (exit %d): %s" % (
                completed.returncode,
                detail,
            )
        try:
            document = _read_json(output_path)
        except CorpusError as error:
            return None, "ruby replay observation is not valid JSON: %s" % error
        return document, None


def _xml_name(tag: str) -> List[str]:
    if tag.startswith("{"):
        namespace, local = tag[1:].split("}", 1)
        return [namespace, local]
    return ["", tag]


def xml_tree(text: str) -> Any:
    """Expanded-names-text-v1 XML tree used for xml_tree comparisons."""
    try:
        root = ElementTree.fromstring(text)
    except ElementTree.ParseError as error:
        raise CorpusError("invalid XML in xml_tree comparison: %s" % error) from error

    def convert(element: ElementTree.Element) -> Any:
        attributes = sorted(
            [[_xml_name(name), value] for name, value in element.attrib.items()],
            key=canonical_json,
        )
        children: List[Any] = []

        def append_text(value: Optional[str]) -> None:
            if not value:
                return
            if children and isinstance(children[-1], str):
                children[-1] += value
            else:
                children.append(value)

        append_text(element.text)
        for child in element:
            children.append(convert(child))
            append_text(child.tail)
        return [_xml_name(element.tag), attributes, children]

    return convert(root)


def _outputs_equal(case: Dict[str, Any], left: Any, right: Any) -> bool:
    if left is None or right is None:
        return False
    mode = case.get("comparison")
    if mode == "bytes":
        if isinstance(left, str) and isinstance(right, str):
            return left.encode("utf-8") == right.encode("utf-8")
        return json_equal(left, right)
    if mode == "xml_tree":
        if not isinstance(left, str) or not isinstance(right, str):
            return False
        try:
            return json_equal(xml_tree(left), xml_tree(right))
        except CorpusError:
            return False
    if mode == "data":
        if case.get("format") == "json":
            if isinstance(left, str) and isinstance(right, str):
                try:
                    return json_equal(json.loads(left), json.loads(right))
                except ValueError:
                    return left == right
            return json_equal(left, right)
        return json_equal(left, right) if isinstance(left, (dict, list)) or isinstance(right, (dict, list)) else left == right
    return left == right


def _error_matches_expected(error: Dict[str, Any], expected: Dict[str, Any]) -> bool:
    for key in ("reason", "model_id", "format", "location"):
        if key in expected and expected[key] is not None:
            if error.get(key) != expected[key]:
                return False
    return True


def _error_projection(error: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if error is None:
        return None
    return {
        "reason": error.get("reason"),
        "model_id": error.get("model_id"),
        "format": error.get("format"),
        "location": error.get("location"),
    }


def _observation_lookup(
    documents: Sequence[Dict[str, Any]], case_id: str
) -> Tuple[
    Optional[Dict[str, Any]],
    Optional[str],
    List[Dict[str, Any]],
    Optional[str],
    bool,
]:
    """Resolve one runtime's observation for a case.

    Returns (representative_observation, absent_reason, sources, detail,
    explicit_skip).
    """
    matching = []
    for document in documents:
        for item in document.get("cases") or []:
            if item.get("id") == case_id:
                matching.append((document, normalize_observation_case(item, document["runtime"])))
                break
    if not matching:
        return None, "no observation for case", [], None, False
    present = [
        (document, observation)
        for document, observation in matching
        if observation["status"] in ("observed", "error")
    ]
    if not present:
        reason = matching[0][1]["skip_reason"]
        return None, reason, [], None, True
    sources = [
        {
            "runtime": document["runtime"],
            "runtime_version": document.get("runtime_version"),
            "package": document.get("package"),
            "package_version": document.get("package_version"),
            "source_revision": document.get("source_revision"),
            "provenance_kind": (document.get("provenance") or {}).get("kind"),
        }
        for document, _ in present
    ]
    representative = present[0][1]
    if len(present) > 1:
        base = canonical_json(
            {
                "status": representative["status"],
                "output": representative["output"],
                "data": representative.get("data"),
                "error": _error_projection(representative["error"]),
            }
        )
        for _document, observation in present[1:]:
            other = canonical_json(
                {
                    "status": observation["status"],
                    "output": observation["output"],
                    "data": observation.get("data"),
                    "error": _error_projection(observation["error"]),
                }
            )
            if other != base:
                return (
                    None,
                    "inconsistent observations across %d %s documents"
                    % (len(present), documents[0]["runtime"] if documents else "runtime"),
                    sources,
                    "observations disagree for %s" % case_id,
                    False,
                )
    return representative, None, sources, None, False


def compare_case(
    case: Dict[str, Any],
    ruby_observation: Optional[Dict[str, Any]],
    rust_observation: Optional[Dict[str, Any]],
    ruby_absent_reason: Optional[str],
    rust_absent_reason: Optional[str],
) -> Dict[str, Any]:
    feature_ids = list(case.get("feature_ids") or [])
    result: Dict[str, Any] = {
        "id": case["id"],
        "package": case.get("package"),
        "format": case.get("format"),
        "comparison": case.get("comparison"),
        "feature_ids": feature_ids,
        "status": "unavailable",
        "ruby": {"observed": ruby_observation is not None},
        "rust": {"observed": rust_observation is not None},
        "comparison_detail": {
            "mode": case.get("comparison"),
            "ruby_matches_rust": None,
            "ruby_matches_oracle": None,
            "rust_matches_oracle": None,
            "data_compared": False,
            "error_class_match": None,
        },
        "detail": None,
        "skip_reason": None,
    }
    if ruby_observation is None or rust_observation is None:
        reasons = []
        if ruby_observation is None:
            reasons.append("ruby: %s" % (ruby_absent_reason or "not observed"))
            result["ruby"]["reason"] = ruby_absent_reason or "not observed"
        if rust_observation is None:
            reasons.append("rust: %s" % (rust_absent_reason or "not observed"))
            result["rust"]["reason"] = rust_absent_reason or "not observed"
        result["skip_reason"] = "; ".join(reasons)
        result["detail"] = result["skip_reason"]
        result["status"] = "unavailable"
        return result
    for runtime, observation in (("ruby", ruby_observation), ("rust", rust_observation)):
        record = result[runtime]
        record["status"] = observation["status"]
        if observation.get("output_sha256"):
            record["output_sha256"] = observation["output_sha256"]
        if observation.get("error"):
            record["error_reason"] = observation["error"].get("reason")
            record["error_class"] = observation["error"].get("class")
    expected_error = case.get("expected_error")
    if expected_error is not None:
        expectations = []
        for label, observation in (
            ("ruby", ruby_observation),
            ("rust", rust_observation),
        ):
            if observation["status"] != "error":
                expectations.append("%s did not report an error" % label)
            elif not _error_matches_expected(observation["error"], expected_error):
                expectations.append(
                    "%s error %s does not match expected %s"
                    % (
                        label,
                        canonical_json(_error_projection(observation["error"])),
                        canonical_json(_error_projection(normalize_error(expected_error))),
                    )
                )
        ruby_error = _error_projection(ruby_observation.get("error"))
        rust_error = _error_projection(rust_observation.get("error"))
        class_match = (
            ruby_observation["error"].get("class") == rust_observation["error"].get("class")
            if ruby_observation.get("error") and rust_observation.get("error")
            else None
        )
        result["comparison_detail"]["error_class_match"] = class_match
        result["comparison_detail"]["ruby_matches_rust"] = ruby_error == rust_error
        result["comparison_detail"]["ruby_matches_oracle"] = (
            ruby_observation["status"] == "error"
            and _error_matches_expected(ruby_observation["error"], expected_error)
        )
        result["comparison_detail"]["rust_matches_oracle"] = (
            rust_observation["status"] == "error"
            and _error_matches_expected(rust_observation["error"], expected_error)
        )
        if ruby_error != rust_error:
            expectations.append(
                "ruby error %s differs from rust error %s"
                % (canonical_json(ruby_error), canonical_json(rust_error))
            )
        if expectations:
            result["status"] = "failed"
            result["detail"] = "; ".join(expectations)
        else:
            result["status"] = "passing"
        return result
    # Success expectation: both runtimes must produce output.
    failures = []
    for label, observation in (("ruby", ruby_observation), ("rust", rust_observation)):
        if observation["status"] == "error":
            failures.append(
                "%s reported unexpected error %s"
                % (label, canonical_json(_error_projection(observation["error"])))
            )
        elif observation.get("output") is None:
            failures.append("%s produced no output" % label)
    ruby_output = ruby_observation.get("output")
    rust_output = rust_observation.get("output")
    expected_output = case.get("expected_output")
    ruby_matches_oracle = None
    rust_matches_oracle = None
    ruby_matches_rust = None
    if not failures:
        ruby_matches_rust = _outputs_equal(case, ruby_output, rust_output)
        if expected_output is not None:
            ruby_matches_oracle = _outputs_equal(case, ruby_output, expected_output)
            rust_matches_oracle = _outputs_equal(case, rust_output, expected_output)
            if not ruby_matches_oracle:
                failures.append("ruby output does not match corpus oracle")
            if not rust_matches_oracle:
                failures.append("rust output does not match corpus oracle")
        if not ruby_matches_rust:
            failures.append("ruby output differs from rust output")
        expected_data = case.get("expected_data")
        if expected_data is not None:
            data_checked = False
            for label, observation in (("ruby", ruby_observation), ("rust", rust_observation)):
                data = observation.get("data")
                if data is not None:
                    data_checked = True
                    if not json_equal(data, expected_data):
                        failures.append("%s data does not match corpus oracle" % label)
            result["comparison_detail"]["data_compared"] = data_checked
    result["comparison_detail"]["ruby_matches_rust"] = ruby_matches_rust
    result["comparison_detail"]["ruby_matches_oracle"] = ruby_matches_oracle
    result["comparison_detail"]["rust_matches_oracle"] = rust_matches_oracle
    if failures:
        result["status"] = "failed"
        result["detail"] = "; ".join(failures)
    else:
        result["status"] = "passing"
    return result


def _observation_summary(
    documents: Sequence[Dict[str, Any]], supplied: bool, reason: Optional[str]
) -> Dict[str, Any]:
    if not supplied:
        return {
            "supplied": False,
            "reason": reason,
            "source_revision": None,
            "documents": [],
        }
    docs = []
    revisions = set()
    for document in documents:
        revision = document.get("source_revision")
        if revision:
            revisions.add(revision)
        docs.append(
            {
                "runtime": document["runtime"],
                "runtime_version": document.get("runtime_version"),
                "package": document.get("package"),
                "package_version": document.get("package_version"),
                "source_revision": revision,
                "provenance": document.get("provenance"),
                "source": document.get("_source"),
                "cases": len(document.get("cases") or []),
            }
        )
    source_revision = None
    if len(revisions) == 1:
        source_revision = next(iter(revisions))
    elif len(revisions) > 1:
        source_revision = "conflicting"
    return {
        "supplied": True,
        "reason": None,
        "source_revision": source_revision,
        "documents": docs,
    }


def build_differential_report(
    root: str,
    inventory_path: Optional[str] = None,
    coverage_path: Optional[str] = None,
    ruby_observations: Optional[Sequence[str]] = None,
    rust_observations: Optional[Sequence[str]] = None,
    rust_parity_report: Optional[str] = None,
    rust_parity_reports: Optional[Sequence[str]] = None,
    ruby_observation_docs: Optional[Sequence[Dict[str, Any]]] = None,
    rust_observation_docs: Optional[Sequence[Dict[str, Any]]] = None,
    ruby_unavailable_reason: Optional[str] = None,
    rust_unavailable_reason: Optional[str] = None,
    rust_package_version: str = "unknown",
    rust_runtime_version: str = "unknown",
    source_revision: Optional[str] = None,
    generated_at: Optional[str] = None,
    schema_dir: Optional[str] = None,
) -> Dict[str, Any]:
    root = os.path.abspath(root)
    store = _load_schema(root, schema_dir)
    validated, coverage_errors = validate_coverage(
        root, inventory_path, coverage_path, schema_dir
    )
    coverage = validated["coverage"]
    inventory = validated["inventory"]
    parsed_inventory = inventory["parsed"]
    inventory_by_id = {
        feature["id"]: feature for feature in parsed_inventory["features"]
    }
    catalogue = validated["catalogue"]
    case_catalogue = catalogue["cases"]
    case_tags = _inverted_case_tags(coverage.get("features", {}))
    ruby_docs: List[Dict[str, Any]] = []
    rust_docs: List[Dict[str, Any]] = []
    errors: List[str] = list(coverage_errors)
    if ruby_observation_docs:
        for document in ruby_observation_docs:
            if document.get("runtime") != "ruby":
                errors.append("supplied Ruby observation declares runtime %r" % document.get("runtime"))
                continue
            schema_errors = store.validate(document, OBSERVATION_SCHEMA_NAME)
            if schema_errors:
                errors.append(
                    "Ruby observation violates %s: %s"
                    % (OBSERVATION_SCHEMA_NAME, "; ".join(schema_errors[:10]))
                )
                continue
            ruby_docs.append(document)
    if rust_observation_docs:
        for document in rust_observation_docs:
            if document.get("runtime") != "rust":
                errors.append("supplied Rust observation declares runtime %r" % document.get("runtime"))
                continue
            schema_errors = store.validate(document, OBSERVATION_SCHEMA_NAME)
            if schema_errors:
                errors.append(
                    "Rust observation violates %s: %s"
                    % (OBSERVATION_SCHEMA_NAME, "; ".join(schema_errors[:10]))
                )
                continue
            rust_docs.append(document)
    if ruby_observations:
        try:
            ruby_docs = load_observations(root, ruby_observations, "ruby", store)
        except CorpusError as error:
            errors.append(str(error))
            ruby_unavailable_reason = str(error)
    if rust_observations:
        try:
            rust_docs = load_observations(root, rust_observations, "rust", store)
        except CorpusError as error:
            errors.append(str(error))
            rust_unavailable_reason = str(error)
    report_paths = list(rust_parity_reports or [])
    if rust_parity_report:
        report_paths.append(rust_parity_report)
    for report_path in report_paths:
        try:
            document = adapt_rust_parity_report(
                report_path, rust_package_version, rust_runtime_version
            )
            document["provenance"]["path"] = _relative(root, report_path)
            schema_errors = store.validate(document, OBSERVATION_SCHEMA_NAME)
            if schema_errors:
                raise CorpusError(
                    "adapted Rust parity report violates %s: %s"
                    % (OBSERVATION_SCHEMA_NAME, "; ".join(schema_errors[:10]))
                )
            rust_docs.append(document)
        except CorpusError as error:
            errors.append(str(error))
            rust_unavailable_reason = str(error)
    if not ruby_docs and not ruby_unavailable_reason:
        ruby_unavailable_reason = "no ruby observations supplied (--ruby-observations or --run-ruby)"
    if not rust_docs and not rust_unavailable_reason:
        rust_unavailable_reason = (
            "no rust observations supplied (--rust-observations or --rust-parity-report)"
        )
    rust_docs.sort(key=lambda item: canonical_json(item))
    ruby_docs.sort(key=lambda item: canonical_json(item))
    ruby_oracle_docs = [
        document
        for document in ruby_docs
        if (document.get("provenance") or {}).get("kind") == "oracle-fixture"
    ]
    ruby_live_docs = [
        document
        for document in ruby_docs
        if (document.get("provenance") or {}).get("kind") != "oracle-fixture"
    ]
    case_results = []
    for case_id in sorted(case_catalogue):
        case = case_catalogue[case_id]
        ruby_obs, ruby_reason, ruby_sources, ruby_detail, ruby_skipped = _observation_lookup_any(
            ruby_live_docs, ruby_oracle_docs, case_id
        )
        rust_obs, rust_reason, rust_sources, rust_detail, rust_skipped = _observation_lookup(
            rust_docs, case_id
        )
        if ruby_docs and ruby_obs is None and ruby_reason == "no observation for case":
            ruby_reason = "no ruby observation for case"
        if rust_docs and rust_obs is None and rust_reason == "no observation for case":
            rust_reason = "no rust observation for case"
        result = compare_case(case, ruby_obs, rust_obs, ruby_reason, rust_reason)
        if result["status"] == "unavailable" and ruby_skipped and rust_skipped:
            result["status"] = "skipped"
        result["feature_ids"] = case_tags.get(case_id, [])
        if ruby_detail:
            result["ruby"]["detail"] = ruby_detail
        if rust_detail:
            result["rust"]["detail"] = rust_detail
        result["ruby"]["sources"] = ruby_sources
        result["rust"]["sources"] = rust_sources
        result["fixture"] = case.get("fixture")
        result["bundle_fixture"] = case.get("bundle_fixture")
        case_results.append(result)
    case_by_id = {result["id"]: result for result in case_results}
    features_map = coverage.get("features", {})
    features_out = []
    feature_counts: Counter = Counter()
    case_counts: Counter = Counter(result["status"] for result in case_results)
    for feature_id in sorted(inventory_by_id):
        row = inventory_by_id[feature_id]
        entry = features_map.get(feature_id, {})
        if not isinstance(entry, dict):
            entry = {}
        disposition = entry.get("disposition")
        record: Dict[str, Any] = {
            "id": feature_id,
            "area": row["area"],
            "inventory_status": row["status"],
            "disposition": disposition,
            "status": "uncovered",
            "cases": list(entry.get("cases") or []),
            "case_statuses": {},
            "failing_cases": [],
            "unavailable_cases": [],
            "fixtures": [],
            "boundary": None,
        }
        if disposition == "boundary":
            record["status"] = "boundary"
            record["boundary"] = {
                "kind": entry.get("kind"),
                "reason": entry.get("reason"),
                "owner_reference": entry.get("owner_reference"),
                "refusal_reason": entry.get("refusal_reason"),
            }
            feature_counts["boundary"] += 1
            features_out.append(record)
            continue
        if disposition == "differential":
            statuses = Counter()
            fixtures = set()
            for case_id in record["cases"]:
                result = case_by_id.get(case_id)
                if result is None:
                    statuses["missing"] += 1
                    record["unavailable_cases"].append(
                        {"id": case_id, "status": "missing", "detail": "case is not in the differential catalogue"}
                    )
                    continue
                statuses[result["status"]] += 1
                if result["status"] == "failed":
                    record["failing_cases"].append(
                        {"id": case_id, "detail": result.get("detail")}
                    )
                elif result["status"] != "passing":
                    record["unavailable_cases"].append(
                        {
                            "id": case_id,
                            "status": result["status"],
                            "detail": result.get("detail"),
                        }
                    )
                for key in ("fixture", "bundle_fixture"):
                    if result.get(key):
                        fixtures.add(result[key])
            record["case_statuses"] = {
                key: statuses[key] for key in sorted(statuses)
            }
            record["fixtures"] = sorted(fixtures)
            if statuses.get("failed") or statuses.get("missing"):
                record["status"] = "failed"
            elif (
                statuses.get("passing", 0) == len(record["cases"])
                and record["cases"]
            ):
                record["status"] = "passing"
            else:
                record["status"] = "incomplete"
            feature_counts[record["status"]] += 1
        features_out.append(record)
    refused = validated.get("refused") or []
    refusals_out = [
        {
            "feature_id": entry["feature_id"],
            "reason": entry["reason"],
            "detail": entry["detail"],
            "model_id": entry["model_id"],
            "source": "corpus/lml_conformance/parity/index.json",
            "status": "declared",
            "evidence": "parity-exporter-refusal",
        }
        for entry in refused
    ]
    gate_failures: List[str] = []
    for error in errors:
        gate_failures.append("coverage: %s" % error)
    for result in case_results:
        if result["status"] == "failed":
            gate_failures.append("case %s failed: %s" % (result["id"], result["detail"]))
    for feature in features_out:
        if feature["disposition"] == "differential" and feature["status"] != "passing":
            gate_failures.append(
                "feature %s is %s (%d of %d cases passing)"
                % (
                    feature["id"],
                    feature["status"],
                    feature["case_statuses"].get("passing", 0),
                    len(feature["cases"]),
                )
            )
    observations = {
        "ruby": _observation_summary(
            ruby_docs, bool(ruby_docs), None if ruby_docs else ruby_unavailable_reason
        ),
        "rust": _observation_summary(
            rust_docs, bool(rust_docs), None if rust_docs else rust_unavailable_reason
        ),
    }
    if (
        case_counts.get("failed")
        or errors
        or any(feature["status"] == "failed" for feature in features_out)
    ):
        overall = "failed"
    elif all(
        feature["disposition"] == "boundary" or feature["status"] == "passing"
        for feature in features_out
    ):
        overall = "passing"
    else:
        overall = "incomplete"
    manifest = _read_json(os.path.join(root, "manifest.json"))
    report = {
        "report_schema": PARITY_REPORT_SCHEMA,
        "schema_version": 1,
        "suite": {
            "name": "lutaml-testsuite",
            "manifest_suite": manifest.get("suite"),
            "source_revision": source_revision or os.environ.get("GITHUB_SHA") or None,
            "generated_at": generated_at,
        },
        "inventory": {
            "repository": coverage.get("inventory", {}).get("repository"),
            "path": coverage.get("inventory", {}).get("path"),
            "revision": coverage.get("inventory", {}).get("revision"),
            "sha256": inventory["sha256"],
            "feature_count": len(parsed_inventory["features"]),
            "baseline": parsed_inventory["baseline"],
        },
        "coverage": {
            "path": _relative(root, validated["map_path"]),
            "sha256": validated["map_sha256"],
            "summary": {
                "total": len(features_out),
                "differential": sum(
                    1 for feature in features_out if feature["disposition"] == "differential"
                ),
                "boundary": sum(
                    1 for feature in features_out if feature["disposition"] == "boundary"
                ),
            },
            "errors": sorted(coverage_errors),
        },
        "observations": observations,
        "summary": {
            "features": {
                "total": len(features_out),
                "differential_passing": sum(
                    1
                    for feature in features_out
                    if feature["disposition"] == "differential"
                    and feature["status"] == "passing"
                ),
                "differential_failed": sum(
                    1
                    for feature in features_out
                    if feature["disposition"] == "differential"
                    and feature["status"] == "failed"
                ),
                "differential_incomplete": sum(
                    1
                    for feature in features_out
                    if feature["disposition"] == "differential"
                    and feature["status"] == "incomplete"
                ),
                "boundary": sum(
                    1 for feature in features_out if feature["disposition"] == "boundary"
                ),
            },
            "cases": {
                "total": len(case_results),
                "passing": case_counts.get("passing", 0),
                "failed": case_counts.get("failed", 0),
                "unavailable": case_counts.get("unavailable", 0),
                "skipped": case_counts.get("skipped", 0),
            },
            "refusals": len(refusals_out),
            "gate_failures": len(gate_failures),
        },
        "cases": case_results,
        "features": features_out,
        "refusals": refusals_out,
        "status": overall,
        "gate_failures": sorted(gate_failures),
        "errors": sorted(errors),
    }
    schema_errors = store.validate(report, PARITY_REPORT_SCHEMA_NAME)
    if schema_errors:
        raise CorpusError(
            "generated parity harness report violates %s: %s"
            % (PARITY_REPORT_SCHEMA_NAME, "; ".join(schema_errors[:10]))
        )
    return report


def build_differential_runner_result(
    report: Dict[str, Any], package_version: str = "1"
) -> Dict[str, Any]:
    """Build a lutaml-runner-result-v1 compatibility view of a parity report."""
    results = []
    cases = []
    failures = []
    for case in report["cases"]:
        passed = case["status"] == "passing"
        status = "PASS" if passed else "FAIL"
        detail = None
        if not passed:
            detail = case.get("detail") or case["status"]
            failures.append("%s: %s" % (case["id"], detail))
        result = {"id": case["id"], "status": status}
        if detail:
            result["detail"] = detail
        results.append(result)
        case_entry = {"id": case["id"], "status": status}
        if detail:
            case_entry["detail"] = detail
        error = case.get("ruby", {}).get("error_reason")
        if error and case.get("ruby", {}).get("status") == "error":
            case_entry["reason"] = error
        cases.append(case_entry)
    record = {
        "runner_schema": "lutaml-runner-result-v1",
        "schema_version": 1,
        "runtime": "differential",
        "runtime_version": "testsuite",
        "package": "lutaml-testsuite",
        "package_version": package_version,
        "platform": {
            "os": "other",
            "arch": "other",
            "os_version": None,
            "label": None,
        },
        "suite": {
            "manifest_suite": report["suite"].get("manifest_suite") or 1,
            "source_revision": report["suite"].get("source_revision"),
        },
        "profiles": [],
        "status": "PASS" if not failures else "FAIL",
        "checks": len(results),
        "results": results,
        "cases": cases,
        "errors": failures,
    }
    return record


# -- native lane differential ----------------------------------------------


def synthesize_native_skip(reason: str) -> Dict[str, Any]:
    lanes = []
    for lane in KV_LANES:
        lanes.append(
            {
                "lane": lane,
                "format": lane.split("-", 1)[1],
                "status": "skipped",
                "reason": reason,
                "cases": [],
            }
        )
    for lane in FUTURE_LANES:
        lanes.append(
            {
                "lane": lane,
                "format": "lml" if lane == "lml" else None,
                "status": "unavailable",
                "reason": "native lane unavailable: %s" % reason,
                "cases": [],
            }
        )
    return {
        "native_lane_diff_schema": NATIVE_LANE_SCHEMA,
        "schema_version": 1,
        "runtime": "ruby",
        "runtime_version": None,
        "package": "lutaml",
        "package_version": None,
        "platform": None,
        "extension": {
            "loaded": False,
            "version": None,
            "load_error": reason,
            "plan_path_compatible": False,
            "capabilities": [],
        },
        "lanes": lanes,
        "status": "skipped",
        "errors": [],
    }


def run_native_lane_diff(
    root: str,
    ruby_executable: Optional[str] = None,
    script: Optional[str] = None,
    timeout: int = 120,
) -> Tuple[Dict[str, Any], Optional[str]]:
    root = os.path.abspath(root)
    candidate = ruby_executable or "ruby"
    resolved = candidate if os.path.isfile(candidate) and os.access(candidate, os.X_OK) else shutil.which(candidate)
    if not resolved:
        return synthesize_native_skip(
            "ruby executable not found: %s" % candidate
        ), "ruby executable not found: %s" % candidate
    script_path = script or os.path.join(root, "runners", "ruby", "native_lane_diff.rb")
    if not os.path.isabs(script_path):
        candidate_script = os.path.join(root, script_path)
        script_path = candidate_script if os.path.isfile(candidate_script) else script_path
    if not os.path.isfile(script_path):
        raise CorpusError("native lane differential script not found: %s" % script_path)
    try:
        completed = subprocess.run(
            [resolved, script_path],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return synthesize_native_skip(
            "ruby native lane differential timed out after %d seconds" % timeout
        ), "timeout"
    stdout = completed.stdout.strip()
    if stdout:
        try:
            document = json.loads(stdout)
        except ValueError as error:
            return synthesize_native_skip(
                "ruby native lane differential emitted invalid JSON: %s" % error
            ), "invalid-json"
        if isinstance(document, dict) and document.get("native_lane_diff_schema") == NATIVE_LANE_SCHEMA:
            return document, None
    stderr = completed.stderr.strip().splitlines()
    detail = stderr[-1] if stderr else "no output"
    return synthesize_native_skip(
        "ruby native lane differential failed (exit %d): %s"
        % (completed.returncode, detail)
    ), "script-failed"


def validate_native_lane_document(
    document: Dict[str, Any], store: SchemaStore
) -> List[str]:
    errors = store.validate(document, NATIVE_LANE_SCHEMA_NAME)
    if errors:
        return errors
    lanes = document.get("lanes") or []
    names = [lane.get("lane") for lane in lanes]
    if len(names) != len(set(names)):
        errors.append("duplicate native lane entries")
    missing = [name for name in REQUIRED_NATIVE_LANES if name not in names]
    if missing:
        errors.append("missing native lane entries: %s" % ", ".join(missing))
    for lane in lanes:
        if lane.get("status") == "passing" and not lane.get("cases"):
            errors.append("passing lane %s records no cases" % lane.get("lane"))
    return errors


def native_lane_gate_failures(
    document: Dict[str, Any], require_native: bool = False
) -> List[str]:
    failures: List[str] = []
    if document.get("status") == "failed":
        failures.append("native lane differential status is failed")
    for error in document.get("errors") or []:
        failures.append("native lane error: %s" % error)
    kv_status = {}
    for lane in document.get("lanes") or []:
        name = lane.get("lane")
        if name in KV_LANES:
            kv_status[name] = lane.get("status")
        if lane.get("status") == "failed":
            failures.append(
                "lane %s failed: %s"
                % (name, lane.get("reason") or "see lane cases")
            )
        for case in lane.get("cases") or []:
            if case.get("status") == "failed":
                failures.append(
                    "lane %s case %s failed: %s"
                    % (name, case.get("id"), case.get("detail") or "no detail")
                )
        if lane.get("status") == "skipped" and require_native:
            failures.append(
                "lane %s skipped: %s"
                % (name, lane.get("reason") or "no reason recorded")
            )
        elif name in KV_LANES and lane.get("status") != "passing" and require_native:
            failures.append(
                "lane %s is %s under --require-native: %s"
                % (name, lane.get("status"), lane.get("reason") or "no reason recorded")
            )
    if require_native:
        for name in KV_LANES:
            if name not in kv_status:
                failures.append("lane %s is missing" % name)
    return failures


# -- promotion evidence ----------------------------------------------------


def build_promotion_evidence(
    root: str,
    inventory_path: Optional[str] = None,
    report_path: str = "",
    verified: Optional[str] = None,
    schema_dir: Optional[str] = None,
) -> Tuple[Dict[str, Any], List[str]]:
    root = os.path.abspath(root)
    store = _load_schema(root, schema_dir)
    inventory = load_inventory(root, inventory_path)
    parsed = inventory["parsed"]
    report = _read_json(report_path)
    schema_errors = store.validate(report, PARITY_REPORT_SCHEMA_NAME)
    if schema_errors:
        raise CorpusError(
            "%s does not satisfy %s: %s"
            % (report_path, PARITY_REPORT_SCHEMA_NAME, "; ".join(schema_errors[:10]))
        )
    errors: List[str] = []
    gate_failures: List[str] = []
    if report.get("report_schema") != PARITY_REPORT_SCHEMA:
        errors.append("report_schema mismatch in %s" % report_path)
    inventory_ids = {feature["id"] for feature in parsed["features"]}
    report_features = {feature["id"]: feature for feature in report["features"]}
    if set(report_features) != inventory_ids:
        errors.append(
            "report feature rows do not match the supplied inventory"
        )
    baseline = parsed["baseline"]
    baseline_ruby = baseline.get("ruby_commit")
    baseline_rust = baseline.get("rust_main_commit")
    ruby_revision = (
        report.get("observations", {}).get("ruby", {}).get("source_revision")
    )
    rust_revision = (
        report.get("observations", {}).get("rust", {}).get("source_revision")
    )
    if verified is not None and not _valid_date(verified):
        errors.append("--verified must be an ISO date (YYYY-MM-DD), got %r" % verified)
    features_out = []
    verdict_counts: Counter = Counter()
    for row in parsed["features"]:
        feature_id = row["id"]
        report_row = report_features.get(feature_id)
        entry: Dict[str, Any] = {
            "id": feature_id,
            "area": row["area"],
            "inventory_status": row["status"],
            "disposition": report_row.get("disposition") if report_row else None,
            "verdict": "blocked",
            "promotion_evidence": None,
            "blockers": [],
            "evidence_provenance": None,
        }
        if report_row is None:
            entry["blockers"] = ["feature absent from the parity harness report"]
        elif report_row.get("disposition") == "boundary":
            entry["verdict"] = "boundary"
            entry["boundary"] = report_row.get("boundary")
            entry["blockers"] = []
            entry["evidence_provenance"] = None
        elif report_row.get("status") != "passing":
            blockers = []
            blockers.append(
                "differential cases not passing: report status is %s"
                % report_row.get("status")
            )
            for case in report_row.get("failing_cases") or []:
                blockers.append(
                    "case %s failed: %s" % (case.get("id"), case.get("detail"))
                )
            for case in report_row.get("unavailable_cases") or []:
                blockers.append(
                    "case %s %s: %s"
                    % (case.get("id"), case.get("status"), case.get("detail"))
                )
            entry["blockers"] = blockers
        else:
            blockers: List[str] = []
            case_rows = {
                case["id"]: case
                for case in report.get("cases", [])
                if case.get("id") in set(report_row.get("cases") or [])
            }
            ruby_kinds = set()
            for case in case_rows.values():
                for source in case.get("ruby", {}).get("sources", []):
                    if source.get("provenance_kind"):
                        ruby_kinds.add(source["provenance_kind"])
            rust_kinds = set()
            for case in case_rows.values():
                for source in case.get("rust", {}).get("sources", []):
                    if source.get("provenance_kind"):
                        rust_kinds.add(source["provenance_kind"])
            live_ruby_kinds = ruby_kinds - {"oracle-fixture"}
            if ruby_kinds == {"oracle-fixture"}:
                ruby_mode = "oracle-fixture"
            elif ruby_kinds and not live_ruby_kinds:
                ruby_mode = "oracle-fixture"
            elif live_ruby_kinds and ruby_kinds - live_ruby_kinds:
                ruby_mode = "mixed"
            elif live_ruby_kinds:
                ruby_mode = "runner-replay"
            else:
                ruby_mode = "unknown"
            rust_mode = (
                "parity-report-adapter"
                if "parity-report-adapter" in rust_kinds
                else sorted(rust_kinds)[0]
                if rust_kinds
                else "unknown"
            )
            if not verified:
                blockers.append("verified date not supplied (--verified YYYY-MM-DD)")
            if not baseline_ruby or not baseline_rust:
                blockers.append("inventory baseline commits are not both recorded")
            if ruby_mode != "oracle-fixture":
                if ruby_revision is None:
                    blockers.append("ruby observation source_revision is not recorded")
                elif baseline_ruby and ruby_revision != baseline_ruby:
                    blockers.append(
                        "ruby observation revision %s does not match inventory baseline %s"
                        % (ruby_revision, baseline_ruby)
                    )
            if rust_revision is None:
                blockers.append("rust observation source_revision is not recorded")
            elif baseline_rust and rust_revision != baseline_rust:
                blockers.append(
                    "rust observation revision %s does not match inventory baseline %s"
                    % (rust_revision, baseline_rust)
                )
            fixtures = list(report_row.get("fixtures") or [])
            if not fixtures:
                blockers.append("no fixture paths recorded for the passing cases")
            for fixture in fixtures:
                if not os.path.isfile(os.path.join(root, fixture)):
                    blockers.append("recorded fixture does not exist: %s" % fixture)
            for test_path in ("tests/test_parity_harness.py",):
                if not os.path.isfile(os.path.join(root, test_path)):
                    blockers.append("recorded test path does not exist: %s" % test_path)
            cases = list(report_row.get("cases") or [])
            if not cases:
                blockers.append("no corpus case identifiers recorded")
            if blockers:
                entry["blockers"] = blockers
            else:
                if ruby_mode == "oracle-fixture":
                    ruby_commands = [
                        "python3 tools/parity_harness.py oracle-observations --out ruby-oracle.json",
                    ]
                    ruby_args = "--oracle-ruby"
                else:
                    ruby_commands = [
                        "ruby runners/ruby/replay.rb --observations ruby-observation.json",
                    ]
                    ruby_args = "--ruby-observations ruby-observation.json"
                commands = ruby_commands + [
                    "python3 tools/parity_harness.py differential "
                    "--parity-inventory .lutaml-rs-inventory/docs/parity/inventory.yaml "
                    "%s --rust-parity-report rust-parity-report.json "
                    "--gate --out reports/parity-harness-report.json" % ruby_args,
                ]
                if verified:
                    commands.append(
                        "python3 tools/parity_harness.py promote "
                        "--parity-inventory .lutaml-rs-inventory/docs/parity/inventory.yaml "
                        "--report reports/parity-harness-report.json "
                        "--verified %s --out reports/promotion-evidence.json" % verified
                    )
                entry["verdict"] = "evidence-ready"
                entry["evidence_provenance"] = {
                    "ruby": ruby_mode,
                    "rust": rust_mode,
                }
                entry["promotion_evidence"] = {
                    "verified": verified,
                    "baselines": {"ruby": baseline_ruby, "rust": baseline_rust},
                    "corpus_cases": cases,
                    "fixtures": fixtures,
                    "ruby_fixture": None,
                    "tests": ["tests/test_parity_harness.py"],
                    "test_cases": [
                        "tests/test_parity_harness.py::TestPromotionEvidence::test_evidence_fields_match_contract"
                    ],
                    "commands": commands,
                }
        verdict_counts[entry["verdict"]] += 1
        features_out.append(entry)
    for error in report.get("errors") or []:
        errors.append("report error: %s" % error)
    for failure in report.get("gate_failures") or []:
        gate_failures.append("report gate failure: %s" % failure)
    if report.get("status") != "passing":
        gate_failures.append(
            "parity harness report status is %s" % report.get("status")
        )
    for feature in features_out:
        if feature["verdict"] == "blocked":
            gate_failures.append(
                "feature %s is blocked: %s"
                % (feature["id"], "; ".join(feature["blockers"]))
            )
    document = {
        "promotion_schema": PROMOTION_SCHEMA,
        "schema_version": 1,
        "suite": report.get("suite"),
        "inventory": {
            "repository": report.get("inventory", {}).get("repository"),
            "path": report.get("inventory", {}).get("path"),
            "revision": report.get("inventory", {}).get("revision"),
            "sha256": inventory["sha256"],
            "feature_count": len(parsed["features"]),
            "baseline": baseline,
        },
        "source_report": {
            "path": _relative(root, report_path),
            "sha256": _sha256_file(report_path),
            "status": report.get("status"),
        },
        "verified": verified,
        "summary": {
            "features": len(features_out),
            "evidence_ready": verdict_counts.get("evidence-ready", 0),
            "blocked": verdict_counts.get("blocked", 0),
            "boundary": verdict_counts.get("boundary", 0),
            "errors": len(errors),
            "gate_failures": len(set(gate_failures)),
        },
        "features": features_out,
        "errors": sorted(set(errors)),
        "gate_failures": sorted(set(gate_failures)),
    }
    schema_errors = store.validate(document, PROMOTION_SCHEMA_NAME)
    if schema_errors:
        raise CorpusError(
            "generated promotion evidence violates %s: %s"
            % (PROMOTION_SCHEMA_NAME, "; ".join(schema_errors[:10]))
        )
    return document, sorted(set(errors))


def _valid_date(value: str) -> bool:
    if not isinstance(value, str) or len(value) != 10:
        return False
    parts = value.split("-")
    if len(parts) != 3 or not all(part.isdigit() for part in parts):
        return False
    year, month, day = (int(part) for part in parts)
    if month < 1 or month > 12 or day < 1 or day > 31:
        return False
    return True


# -- markdown summaries ----------------------------------------------------


def _md_cell(value: Any) -> str:
    if value is None:
        text = ""
    elif isinstance(value, bool):
        text = "yes" if value else "no"
    else:
        text = str(value)
    return text.replace("|", "\\|").replace("\n", " ").strip()


def _md_table(headers: Sequence[str], rows: Sequence[Sequence[Any]]) -> str:
    lines = [
        "| " + " | ".join(headers) + " |",
        "|" + "|".join("---" for _ in headers) + "|",
    ]
    for row in rows:
        lines.append("| " + " | ".join(_md_cell(cell) for cell in row) + " |")
    return "\n".join(lines)


def render_coverage_summary(report: Dict[str, Any]) -> str:
    summary = report["summary"]
    lines = [
        "# LutaML feature coverage",
        "",
        "- Inventory: `%s` at `%s` (`%s`), %d features"
        % (
            report["inventory"]["path"],
            report["inventory"]["revision"],
            report["inventory"]["sha256"],
            report["inventory"]["feature_count"],
        ),
        "- Coverage map: `%s` (`%s`)"
        % (report["coverage_map"]["path"], report["coverage_map"]["sha256"]),
        "- Differential feature rows: %d" % summary["differential"],
        "- Boundary feature rows: %d (%s)"
        % (
            summary["boundary"],
            ", ".join(
                "%s %d" % (kind, count)
                for kind, count in summary["by_boundary_kind"].items()
            ),
        ),
        "- Named differential cases: %d tagged of %d"
        % (summary["tagged_cases"], summary["cases"]),
        "- Exporter refusals: %d" % summary["refusals"],
        "- Errors: %d" % summary["errors"],
        "",
    ]
    if report["errors"]:
        lines.append("## Errors")
        lines.append("")
        for error in report["errors"]:
            lines.append("- %s" % error)
        lines.append("")
    lines.append("## Boundary rows")
    lines.append("")
    boundary_rows = [
        [
            feature["id"],
            feature["inventory_status"],
            feature["boundary"]["kind"],
            feature["boundary"]["owner_reference"],
        ]
        for feature in report["features"]
        if feature["disposition"] == "boundary"
    ]
    if boundary_rows:
        lines.append(
            _md_table(
                ["Feature", "Inventory status", "Boundary kind", "Owner reference"],
                boundary_rows,
            )
        )
    else:
        lines.append("_No boundary rows._")
    lines.append("")
    lines.append("## Differential coverage")
    lines.append("")
    lines.append(
        _md_table(
            ["Feature", "Inventory status", "Cases"],
            [
                [
                    feature["id"],
                    feature["inventory_status"],
                    len(feature["cases"]),
                ]
                for feature in report["features"]
                if feature["disposition"] == "differential"
            ],
        )
    )
    lines.append("")
    return "\n".join(lines)


def render_differential_summary(report: Dict[str, Any]) -> str:
    summary = report["summary"]
    lines = [
        "# LutaML Ruby <-> Rust differential report",
        "",
        "- Status: **%s**" % report["status"],
        "- Inventory: `%s` at `%s`" % (
            report["inventory"]["path"],
            report["inventory"]["revision"],
        ),
        "- Ruby observations: %s%s"
        % (
            "supplied" if report["observations"]["ruby"]["supplied"] else "unavailable",
            " — " + str(report["observations"]["ruby"]["reason"])
            if report["observations"]["ruby"]["reason"]
            else " (revision `%s`)" % report["observations"]["ruby"]["source_revision"],
        ),
        "- Rust observations: %s%s"
        % (
            "supplied" if report["observations"]["rust"]["supplied"] else "unavailable",
            " — " + str(report["observations"]["rust"]["reason"])
            if report["observations"]["rust"]["reason"]
            else " (revision `%s`)" % report["observations"]["rust"]["source_revision"],
        ),
        "- Features: %d differential, %d passing, %d failed, %d incomplete, %d boundary"
        % (
            summary["features"]["differential_passing"]
            + summary["features"]["differential_failed"]
            + summary["features"]["differential_incomplete"],
            summary["features"]["differential_passing"],
            summary["features"]["differential_failed"],
            summary["features"]["differential_incomplete"],
            summary["features"]["boundary"],
        ),
        "- Cases: %d total, %d passing, %d failed, %d unavailable, %d skipped"
        % (
            summary["cases"]["total"],
            summary["cases"]["passing"],
            summary["cases"]["failed"],
            summary["cases"]["unavailable"],
            summary["cases"]["skipped"],
        ),
        "- Exporter refusal entries: %d" % summary["refusals"],
        "",
    ]
    if report["gate_failures"]:
        lines.append("## Gate failures")
        lines.append("")
        for failure in report["gate_failures"][:50]:
            lines.append("- %s" % failure)
        if len(report["gate_failures"]) > 50:
            lines.append("- ... %d more" % (len(report["gate_failures"]) - 50))
        lines.append("")
    lines.append("## Failing cases")
    lines.append("")
    failing = [
        [case["id"], case.get("detail")]
        for case in report["cases"]
        if case["status"] == "failed"
    ]
    if failing:
        lines.append(_md_table(["Case", "Detail"], failing))
    else:
        lines.append("_No failing cases._")
    lines.append("")
    lines.append("## Features")
    lines.append("")
    lines.append(
        _md_table(
            ["Feature", "Disposition", "Status", "Cases"],
            [
                [
                    feature["id"],
                    feature["disposition"],
                    feature["status"],
                    "%d/%d passing"
                    % (
                        feature["case_statuses"].get("passing", 0),
                        len(feature["cases"]),
                    )
                    if feature["disposition"] == "differential"
                    else feature["boundary"]["kind"]
                    if feature.get("boundary")
                    else "",
                ]
                for feature in report["features"]
            ],
        )
    )
    lines.append("")
    return "\n".join(lines)


def render_native_lane_summary(document: Dict[str, Any]) -> str:
    extension = document.get("extension") or {}
    lines = [
        "# LutaML native vs pure-Ruby differential",
        "",
        "- Status: **%s**" % document["status"],
        "- Runtime: ruby %s; package lutaml %s"
        % (
            document.get("runtime_version") or "not available",
            document.get("package_version") or "not available",
        ),
        "- Native extension loaded: %s" % ("yes" if extension.get("loaded") else "no"),
        "- Extension version: %s" % (extension.get("version") or "not available"),
        "- Capabilities: %s"
        % (", ".join(extension.get("capabilities") or []) or "none advertised"),
        "",
        _md_table(
            ["Lane", "Format", "Status", "Reason"],
            [
                [
                    lane["lane"],
                    lane.get("format") or "",
                    lane["status"],
                    lane.get("reason") or "",
                ]
                for lane in document.get("lanes") or []
            ],
        ),
        "",
    ]
    return "\n".join(lines)


def render_promotion_summary(document: Dict[str, Any]) -> str:
    summary = document["summary"]
    lines = [
        "# LutaML promotion evidence",
        "",
        "- Verified: `%s`" % (document.get("verified") or "not supplied"),
        "- Inventory: `%s` at `%s`"
        % (document["inventory"]["path"], document["inventory"]["revision"]),
        "- Source report: `%s` (`%s`)"
        % (document["source_report"]["path"], document["source_report"]["status"]),
        "- Features: %d evidence-ready, %d blocked, %d boundary"
        % (
            summary["evidence_ready"],
            summary["blocked"],
            summary["boundary"],
        ),
        "- Gate failures: %d" % summary["gate_failures"],
        "",
    ]
    if document["gate_failures"]:
        lines.append("## Gate failures")
        lines.append("")
        for failure in document["gate_failures"][:50]:
            lines.append("- %s" % failure)
        lines.append("")
    ready = [
        [feature["id"], len(feature["promotion_evidence"]["corpus_cases"])]
        for feature in document["features"]
        if feature["verdict"] == "evidence-ready"
    ]
    lines.append("## Evidence-ready features")
    lines.append("")
    if ready:
        lines.append(_md_table(["Feature", "Corpus cases"], ready))
    else:
        lines.append("_No features are evidence-ready._")
    lines.append("")
    return "\n".join(lines)
