"""Pinned-corpus verification and report-independent corpus analysis."""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections import Counter
from typing import Any, Dict, List, Optional

SUBCORPORA = ("core", "parity", "preservation")
INVENTORY_STATUSES = ("passing", "partial", "missing", "ruby-host-only")
PARITY_INVENTORY_REPOSITORY = "https://github.com/lutaml/lutaml-rs"
PARITY_INVENTORY_PATH = "docs/parity/inventory.yaml"


class CorpusError(Exception):
    """Raised when the pinned corpus or an inventory input is malformed."""


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json(value: Any) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )


def _read_bytes(path: str) -> bytes:
    with open(path, "rb") as handle:
        return handle.read()


def _read_text(path: str) -> str:
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def _load_json(path: str) -> Any:
    try:
        return json.loads(_read_text(path))
    except OSError as error:
        raise CorpusError("cannot read %s: %s" % (path, error)) from error
    except ValueError as error:
        raise CorpusError("invalid JSON in %s: %s" % (path, error)) from error


def _sorted_counts(counter: Counter) -> Dict[str, int]:
    return {key: counter[key] for key in sorted(counter)}


def _normalize_profiles(value: Any) -> Optional[Dict[str, Dict[str, List[str]]]]:
    if value is None:
        return None
    if not isinstance(value, dict):
        raise CorpusError("profiles must be an object")
    profiles: Dict[str, Dict[str, List[str]]] = {}
    for name in sorted(value):
        definition = value[name]
        ids = definition.get("required_case_ids") if isinstance(definition, dict) else None
        if not isinstance(ids, list) or not ids:
            raise CorpusError("profile %r has no required_case_ids" % name)
        profiles[name] = {"required_case_ids": list(ids)}
    return profiles


def _normalize_target_profiles(
    value: Any,
) -> Optional[Dict[str, List[str]]]:
    if value is None:
        return None
    if not isinstance(value, dict):
        raise CorpusError("target_profiles must be an object")
    result: Dict[str, List[str]] = {}
    for name in sorted(value):
        ids = value[name]
        if not isinstance(ids, list):
            raise CorpusError("target profile %r must be a list" % name)
        result[name] = list(ids)
    return result


def verify_manifest(root: str) -> Dict[str, Any]:
    """Verify every manifest.json file entry and compute a canonical digest.

    Mirrors tools/validate_manifest.py and additionally rejects byte-length
    drift and unlisted corpus files. Raises CorpusError on any mismatch.
    """
    root = os.path.abspath(root)
    manifest_path = os.path.join(root, "manifest.json")
    manifest = _load_json(manifest_path)
    files = manifest.get("files")
    if not isinstance(files, list) or not files:
        raise CorpusError("manifest.json has no files array")
    errors: List[str] = []
    total_bytes = 0
    listed = set()
    for entry in files:
        relative = entry.get("path")
        if not isinstance(relative, str) or not relative:
            errors.append("manifest entry without a path")
            continue
        listed.add(relative)
        path = os.path.join(root, relative)
        if not os.path.isfile(path):
            errors.append("missing %s" % relative)
            continue
        data = _read_bytes(path)
        actual = sha256_bytes(data)
        if actual != entry.get("sha256"):
            errors.append(
                "checksum mismatch %s: %s != %s"
                % (relative, actual, entry.get("sha256"))
            )
        if len(data) != entry.get("bytes"):
            errors.append(
                "byte length mismatch %s: %d != %s"
                % (relative, len(data), entry.get("bytes"))
            )
        total_bytes += len(data)
    corpus_root = os.path.join(root, "corpus")
    on_disk = set()
    if os.path.isdir(corpus_root):
        for directory, _subdirs, filenames in os.walk(corpus_root):
            for filename in filenames:
                relative = os.path.relpath(
                    os.path.join(directory, filename), root
                ).replace(os.sep, "/")
                on_disk.add(relative)
    extra = sorted(on_disk - listed)
    if extra:
        errors.append("unlisted corpus files: %s" % ", ".join(extra))
    if errors:
        raise CorpusError("; ".join(errors))
    payload = "".join(
        "%s\0%s\0%d\n" % (entry["path"], entry["sha256"], entry["bytes"])
        for entry in sorted(files, key=lambda item: item["path"])
    )
    sources = []
    for source in manifest.get("sources", []):
        sources.append(
            {
                "repository": source["repository"],
                "path": source["path"],
                "revision": source["revision"],
            }
        )
    return {
        "suite": manifest.get("suite"),
        "files": len(files),
        "bytes": total_bytes,
        "digest": sha256_bytes(payload.encode("utf-8")),
        "verified": True,
        "sources": sources,
    }


def _analyze_subcorpus(
    root: str, name: str
) -> Dict[str, Any]:
    directory = os.path.join(root, "corpus", "lml_conformance", name)
    index_path = os.path.join(directory, "index.json")
    manifest = _load_json(os.path.join(directory, "manifest.json"))
    schema = _load_json(os.path.join(directory, "schema.json"))
    index = _load_json(index_path)
    cases = index.get("cases")
    if not isinstance(cases, list) or not cases:
        raise CorpusError("%s index.json has no cases" % name)
    formats = Counter()
    comparisons = Counter()
    features = set()
    for case in cases:
        if not isinstance(case, dict) or not isinstance(case.get("id"), str):
            raise CorpusError("%s index.json has a case without an id" % name)
        if isinstance(case.get("format"), str):
            formats[case["format"]] += 1
        if isinstance(case.get("comparison"), str):
            comparisons[case["comparison"]] += 1
        for feature in case.get("feature_ids") or []:
            if isinstance(feature, str):
                features.add(feature)
    generations = manifest.get("corpora") or []
    generation = index.get("generation")
    if not generation and generations:
        generation = generations[0].get("generation")
    dependencies = []
    for dependency in manifest.get("dependencies", []):
        item = {
            "name": dependency["name"],
            "revision": dependency["revision"],
        }
        if "sha256" in dependency:
            item["sha256"] = dependency["sha256"]
        dependencies.append(item)
    summary = {
        "name": name,
        "generation": generation or "",
        "source_revision": index.get("source_revision"),
        "generator_version": manifest.get("generator_version", ""),
        "manifest_schema_version": manifest.get("schema_version", 1),
        "target": manifest.get("target", ""),
        "lml_checksum": manifest.get("lml_checksum", ""),
        "capabilities": list(manifest.get("capabilities", [])),
        "dependencies": dependencies,
        "index_sha256": sha256_bytes(_read_bytes(index_path)),
        "case_count": len(cases),
        "formats": _sorted_counts(formats),
        "comparisons": _sorted_counts(comparisons),
        "model_count": len(schema.get("models", {})),
        "features": sorted(features),
        "profiles": _normalize_profiles(index.get("profiles")),
        "target_profiles": _normalize_target_profiles(
            index.get("target_profiles")
        ),
        "refused_count": len(index.get("refused") or []),
    }
    return {"summary": summary, "index": index, "cases": cases}


def _analyze_refusals(root: str) -> Dict[str, Any]:
    conformance_dir = os.path.join(root, "corpus", "lml_conformance")
    path = os.path.join(conformance_dir, "r2_refusals.json")
    entries = _load_json(path)
    if not isinstance(entries, list) or not entries:
        raise CorpusError("r2_refusals.json is not a non-empty list")
    catalogue: List[Dict[str, Any]] = []
    controls: List[str] = []
    by_kind: Counter = Counter()
    by_reason: Counter = Counter()
    seen = set()
    for entry in entries:
        name = entry.get("name")
        kind = entry.get("kind")
        if not isinstance(name, str) or not name:
            raise CorpusError("r2_refusals.json entry without a name")
        if name in seen:
            raise CorpusError("duplicate refusal case name %r" % name)
        seen.add(name)
        if not isinstance(kind, str) or not kind:
            raise CorpusError("refusal case %r has no kind" % name)
        by_kind[kind] += 1
        expect = entry.get("expect")
        if expect is None:
            controls.append(name)
            continue
        if not isinstance(expect, dict) or not isinstance(
            expect.get("reason"), str
        ):
            raise CorpusError("refusal case %r has no named reason" % name)
        by_reason[expect["reason"]] += 1
        catalogue.append(
            {
                "name": name,
                "kind": kind,
                "reason": expect["reason"],
                "location": expect.get("location"),
                "detail": expect.get("detail"),
            }
        )
    catalogue.sort(key=lambda item: item["name"])
    controls.sort()
    validation = {
        "source": "corpus/lml_conformance/r2_refusals.json",
        "sha256": sha256_bytes(_read_bytes(path)),
        "total": len(entries),
        "refused": len(catalogue),
        "accepted_controls": len(controls),
        "by_kind": _sorted_counts(by_kind),
        "by_reason": _sorted_counts(by_reason),
        "catalogue": catalogue,
        "controls": controls,
    }
    parity_index = _load_json(
        os.path.join(conformance_dir, "parity", "index.json")
    )
    export_entries = []
    by_export_reason: Counter = Counter()
    for entry in parity_index.get("refused") or []:
        reason = entry.get("reason")
        feature_id = entry.get("feature_id")
        if not isinstance(reason, str) or not isinstance(feature_id, str):
            raise CorpusError("parity export refusal lacks feature_id or reason")
        by_export_reason[reason] += 1
        export_entries.append(
            {
                "feature_id": feature_id,
                "reason": reason,
                "detail": entry.get("detail", ""),
                "model_id": entry.get("model_id"),
            }
        )
    export_entries.sort(
        key=lambda item: (
            item["feature_id"],
            item["reason"],
            item["model_id"] or "",
            item["detail"],
        )
    )
    export = {
        "source": "corpus/lml_conformance/parity/index.json#refused",
        "count": len(export_entries),
        "by_reason": _sorted_counts(by_export_reason),
        "entries": export_entries,
    }
    return {
        "section": {"validation": validation, "export": export},
        "cases": [
            {"name": item["name"], "reason": item["reason"]}
            for item in catalogue
        ]
        + [{"name": name, "reason": None} for name in controls],
    }


def _analyze_features(parity_cases: List[Dict[str, Any]]) -> Dict[str, Any]:
    by_feature: Dict[str, List[str]] = {}
    for case in parity_cases:
        for feature in case.get("feature_ids") or []:
            by_feature.setdefault(feature, []).append(case["id"])
    declared = sorted(by_feature)
    return {
        "parity": {
            "declared": declared,
            "cases": {
                feature: sorted(set(by_feature[feature]))
                for feature in declared
            },
        }
    }


def _analyze_portable(root: str) -> Dict[str, Any]:
    portable_dir = os.path.join(root, "corpus", "portable")
    samples_path = os.path.join(portable_dir, "runtime_samples.json")
    samples = _load_json(samples_path)
    if not isinstance(samples, dict) or not samples:
        raise CorpusError("runtime_samples.json is not a non-empty object")
    bundles = []
    for filename, name in (
        ("ruby-polymorphic-kennel.bundle.json", "ruby-polymorphic-kennel"),
        ("serialization_hooks_bundle.json", "serialization_hooks"),
    ):
        path = os.path.join(portable_dir, filename)
        bundle = _load_json(path)
        bundles.append(
            {
                "name": name,
                "lml_bundle": bundle.get("lml_bundle"),
                "models": len(bundle.get("models", {})),
                "roots": len(bundle.get("roots", [])),
                "capabilities": list(bundle.get("capabilities", [])),
                "sha256": sha256_bytes(_read_bytes(path)),
            }
        )
    bundles.sort(key=lambda item: item["name"])
    return {
        "runtime_samples": {
            "subjects": sorted(samples),
            "sha256": sha256_bytes(_read_bytes(samples_path)),
        },
        "bundles": bundles,
    }


def _analyze_graph(root: str) -> Dict[str, Any]:
    path = os.path.join(root, "corpus", "graph", "binding_sequence.json")
    data = _load_json(path)
    return {
        "models": len(data.get("schema", {}).get("models", {})),
        "requests": len(data.get("requests", [])),
        "responses": len(data.get("responses", [])),
        "sha256": sha256_bytes(_read_bytes(path)),
    }


def _analyze_xml_kv_parity(root: str) -> Dict[str, Any]:
    path = os.path.join(root, "corpus", "xml_kv_parity", "cases.json")
    data = _load_json(path)
    return {
        "xml_cases": len(data.get("xml", [])),
        "kv_cases": len(data.get("kv", [])),
        "ruby_commit": data.get("ruby_commit", ""),
        "generator": data.get("generator", ""),
        "sha256": sha256_bytes(_read_bytes(path)),
    }


def _analyze_interop(root: str) -> Dict[str, Any]:
    path = os.path.join(
        root, "corpus", "lml_conformance", "ruby_portable_interop.json"
    )
    data = _load_json(path)
    bundle = data.get("bundle")
    if not isinstance(bundle, dict):
        raise CorpusError("ruby_portable_interop.json has no bundle object")
    roots = bundle.get("roots") or []
    if not roots:
        raise CorpusError("interop bundle declares no roots")
    outputs = data.get("outputs")
    if not isinstance(outputs, list) or not outputs:
        raise CorpusError("ruby_portable_interop.json has no outputs")
    return {
        "model_id": roots[0],
        "bundle_checksum": sha256_bytes(canonical_json(bundle).encode("utf-8")),
        "outputs": len(outputs),
        "sha256": sha256_bytes(_read_bytes(path)),
    }


def analyze_corpus(root: str) -> Dict[str, Any]:
    """Analyze every pinned corpus artifact into report sections."""
    root = os.path.abspath(root)
    subcorpora = []
    case_total = 0
    by_subcorpus: Dict[str, int] = {}
    by_format: Counter = Counter()
    by_comparison: Counter = Counter()
    analyses: Dict[str, Dict[str, Any]] = {}
    canon_profiles = set()
    for name in SUBCORPORA:
        analysis = _analyze_subcorpus(root, name)
        analyses[name] = analysis
        subcorpora.append(analysis["summary"])
        case_total += analysis["summary"]["case_count"]
        by_subcorpus[name] = analysis["summary"]["case_count"]
        for case in analysis["cases"]:
            if isinstance(case.get("format"), str):
                by_format[case["format"]] += 1
            if isinstance(case.get("comparison"), str):
                by_comparison[case["comparison"]] += 1
        profile = analysis["index"].get("xml_canon_profile")
        if profile:
            canon_profiles.add(profile)
    if len(canon_profiles) != 1:
        raise CorpusError(
            "subcorpora disagree on xml_canon_profile: %r" % sorted(canon_profiles)
        )
    float_path = os.path.join(
        root, "corpus", "lml_conformance", "float_vectors.json"
    )
    float_vectors = _load_json(float_path)
    if not isinstance(float_vectors, list) or not float_vectors:
        raise CorpusError("float_vectors.json is not a non-empty list")
    refusals = _analyze_refusals(root)
    core_index = analyses["core"]["index"]
    core_case_ids = {
        case["id"] for case in analyses["core"]["cases"]
    }
    core_profiles: Dict[str, List[str]] = {}
    for profile, definition in sorted(
        (core_index.get("profiles") or {}).items()
    ):
        ids = definition.get("required_case_ids") if isinstance(definition, dict) else None
        if not isinstance(ids, list) or not ids:
            raise CorpusError("core profile %r has no cases" % profile)
        unknown = [case_id for case_id in ids if case_id not in core_case_ids]
        if unknown:
            raise CorpusError(
                "core profile %r names unknown cases: %s"
                % (profile, ", ".join(unknown))
            )
        core_profiles[profile] = list(ids)
    if not core_profiles:
        raise CorpusError("core index.json defines no profiles")
    parity_manifest = _load_json(
        os.path.join(root, "corpus", "lml_conformance", "parity", "manifest.json")
    )
    inventory_revision = None
    for dependency in parity_manifest.get("dependencies", []):
        if dependency.get("name") == "lutaml-rs inventory":
            inventory_revision = dependency.get("revision")
    if not inventory_revision:
        raise CorpusError(
            "parity manifest does not pin the lutaml-rs inventory revision"
        )
    interop = _analyze_interop(root)
    return {
        "corpus": {
            "cases": {
                "total": case_total,
                "by_subcorpus": {
                    name: by_subcorpus[name] for name in sorted(by_subcorpus)
                },
                "by_format": _sorted_counts(by_format),
                "by_comparison": _sorted_counts(by_comparison),
            },
            "subcorpora": subcorpora,
            "xml_canon_profile": sorted(canon_profiles)[0],
            "float_vectors": {
                "count": len(float_vectors),
                "sha256": sha256_bytes(_read_bytes(float_path)),
            },
            "portable": _analyze_portable(root),
            "graph": _analyze_graph(root),
            "xml_kv_parity": _analyze_xml_kv_parity(root),
            "interop": interop,
        },
        "refusals": refusals["section"],
        "features": _analyze_features(analyses["parity"]["cases"]),
        "generations": {
            name: analyses[name]["summary"]["generation"]
            for name in SUBCORPORA
        },
        "certification_context": {
            "core_profiles": core_profiles,
            "core_target_profiles": _normalize_target_profiles(
                core_index.get("target_profiles")
            )
            or {},
            "parity_case_ids": [
                case["id"] for case in analyses["parity"]["cases"]
            ],
            "preservation_case_ids": [
                case["id"] for case in analyses["preservation"]["cases"]
            ],
            "refusal_cases": refusals["cases"],
            "interop": {
                "case_id": "ruby-portable-interop",
                "model_id": interop["model_id"],
                "bundle_checksum": interop["bundle_checksum"],
                "outputs": interop["outputs"],
            },
        },
        "parity_inventory_expected": {
            "name": "lutaml-rs inventory",
            "repository": PARITY_INVENTORY_REPOSITORY,
            "path": PARITY_INVENTORY_PATH,
            "revision": inventory_revision,
        },
    }


def _unquote(raw: str) -> Optional[str]:
    value = raw.strip()
    if not value:
        return None
    if value.startswith('"'):
        try:
            decoded = json.loads(value)
        except ValueError:
            decoded = value.strip('"')
        return decoded if isinstance(decoded, str) else str(decoded)
    if len(value) >= 2 and value.startswith("'") and value.endswith("'"):
        return value[1:-1].replace("''", "'")
    return value


_TOP_LEVEL = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*):(?:\s*(.*))?$")
_FEATURE_ID = re.compile(r"^\s{2}- id:\s*(.+)$")
_BASELINE_FIELD = re.compile(r"^\s{2}([a-z_]+):\s*(.*)$")
_FEATURE_FIELD = re.compile(r"^\s{4}([a-z_]+):\s*(.*)$")


def parse_parity_inventory(text: str) -> Dict[str, Any]:
    """Parse the lutaml-rs docs/parity/inventory.yaml feature rows.

    Only the reviewed inventory fields the report needs are read: schema
    version, baseline pins, and each feature's id, area, status and open_task.
    Continuation lines of multi-line scalars are ignored.
    """
    schema_version: Optional[int] = None
    baseline: Dict[str, str] = {}
    features: List[Dict[str, Any]] = []
    section = None
    current: Optional[Dict[str, Any]] = None
    for line_number, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        top = _TOP_LEVEL.match(line)
        if top:
            key = top.group(1)
            value = top.group(2) if top.group(2) is not None else ""
            if key == "schema_version":
                if not value.strip().isdigit():
                    raise CorpusError(
                        "inventory line %d: schema_version must be an integer"
                        % line_number
                    )
                schema_version = int(value.strip())
            section = key if key in ("baseline", "features") else "other"
            current = None
            continue
        if section == "baseline":
            field = _BASELINE_FIELD.match(line)
            if field:
                decoded = _unquote(field.group(2))
                if decoded is not None:
                    baseline[field.group(1)] = decoded
        elif section == "features":
            start = _FEATURE_ID.match(line)
            if start:
                current = {
                    "id": _unquote(start.group(1)),
                    "area": None,
                    "status": None,
                    "open_task": None,
                }
                features.append(current)
                continue
            field = _FEATURE_FIELD.match(line)
            if field and current is not None and field.group(1) in (
                "area",
                "status",
                "open_task",
            ):
                current[field.group(1)] = _unquote(field.group(2))
    if schema_version is None:
        raise CorpusError("inventory has no schema_version")
    if not features:
        raise CorpusError("inventory has no features")
    seen = set()
    for index, feature in enumerate(features):
        for key in ("id", "area", "status"):
            if not feature.get(key):
                raise CorpusError(
                    "inventory feature %d is missing %s" % (index + 1, key)
                )
        if feature["status"] not in INVENTORY_STATUSES:
            raise CorpusError(
                "inventory feature %r has unknown status %r"
                % (feature["id"], feature["status"])
            )
        if feature["id"] in seen:
            raise CorpusError("duplicate inventory id %r" % feature["id"])
        seen.add(feature["id"])
    features.sort(key=lambda item: item["id"])
    by_status: Counter = Counter()
    by_area: Counter = Counter()
    for feature in features:
        by_status[feature["status"]] += 1
        by_area[feature["area"]] += 1
    return {
        "schema_version": schema_version,
        "baseline": baseline,
        "features": features,
        "counts": {
            "total": len(features),
            "by_status": _sorted_counts(by_status),
            "by_area": _sorted_counts(by_area),
        },
    }
