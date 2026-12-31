"""LutaML-conformant runtime certification checklist evaluation.

The checklist is evaluated per implementation identity
(runtime, package, package_version) across every runner-result record observed
for it. Required items decide the certificate; claimed optional profiles are
checked only when the implementation declares them, and an unclaimed optional
item is recorded as ``not-claimed`` rather than silently passing.

Verdicts:
* ``certified`` - every required item and every claimed optional item passed.
* ``incomplete`` - no item failed, but required or claimed evidence is missing.
* ``not-certified`` - at least one required or claimed item failed.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence, Tuple

from .inputs import LAW_ORDER

CERTIFICATION_PROFILE = "lutaml-conformant-v1"
SUITE_PROFILES = (
    "lml-parity-v1",
    "lml-preservation-v1",
    "lml-refusals-v1",
    "lml-interop-v1",
    "lml-lens-laws-v1",
    "lml-resource-bounds-v1",
)
REQUIRED_RESOURCE_BOUNDS = (
    "max_input_bytes",
    "max_tree_depth",
    "max_collection_length",
    "max_recursion_depth",
    "max_nodes",
)


def _item(
    item_id: str,
    requirement: str,
    required: bool,
    status: str,
    evidence: str,
) -> Dict[str, Any]:
    return {
        "id": item_id,
        "requirement": requirement,
        "required": required,
        "status": status,
        "evidence": evidence,
    }


def _platform_label(record: Dict[str, Any]) -> str:
    platform = record["platform"]
    label = "%s/%s" % (platform["os"], platform["arch"])
    if platform.get("label"):
        label += " (%s)" % platform["label"]
    return label


def _claimed(records: Sequence[Dict[str, Any]]) -> List[str]:
    return sorted(
        {profile for record in records for profile in record.get("profiles", [])}
    )


def _evaluate_case_sets(
    records: Sequence[Dict[str, Any]],
    profiles: Sequence[Tuple[str, Sequence[str]]],
    claimed: Sequence[str],
) -> Tuple[str, str]:
    active = [(name, ids) for name, ids in profiles if name in claimed]
    missing = set()
    failed = set()
    passed = 0
    claiming_profiles = set()
    claiming_runs = set()
    for name, ids in active:
        for index, record in enumerate(records):
            if name not in record.get("profiles", []):
                continue
            claiming_profiles.add(name)
            claiming_runs.add(index)
            cases = {case["id"]: case for case in record.get("cases", [])}
            for case_id in ids:
                case = cases.get(case_id)
                if case is None:
                    missing.add("%s:%s" % (name, case_id))
                elif case["status"] == "FAIL":
                    failed.add("%s:%s" % (name, case_id))
                else:
                    passed += 1
    if failed:
        return "fail", "failed required case result(s): " + ", ".join(
            sorted(failed)
        )
    if missing:
        return "missing", "required case result(s) not reported: " + ", ".join(
            sorted(missing)
        )
    if not claiming_profiles:
        return "missing", "no run reported results for the claimed profile(s)"
    return (
        "pass",
        "%d required case result(s) passed on %d run(s) for %d claimed profile(s)."
        % (passed, len(claiming_runs), len(claiming_profiles)),
    )


def _evaluate_named_refusals(
    records: Sequence[Dict[str, Any]],
    refusal_cases: Sequence[Dict[str, Any]],
) -> Tuple[str, str]:
    expected = {item["name"]: item["reason"] for item in refusal_cases}
    refused_total = sum(1 for reason in expected.values() if reason is not None)
    control_total = len(expected) - refused_total
    missing = set()
    failed = set()
    passed = 0
    claiming = 0
    for record in records:
        if "lml-refusals-v1" not in record.get("profiles", []):
            continue
        claiming += 1
        cases = {case["id"]: case for case in record.get("cases", [])}
        for name in sorted(expected):
            reason = expected[name]
            case = cases.get(name)
            if case is None:
                missing.add(name)
                continue
            if case["status"] == "FAIL":
                failed.add(name)
                continue
            if reason is not None and case.get("reason") != reason:
                failed.add(
                    "%s (observed reason %r, expected %r)"
                    % (name, case.get("reason"), reason)
                )
                continue
            passed += 1
    if failed:
        return "fail", "refusal case(s) failed: " + ", ".join(sorted(failed))
    if missing:
        return "missing", "refusal case(s) not reported: " + ", ".join(
            sorted(missing)
        )
    if not claiming:
        return "missing", "no run reported refusal-corpus results"
    return (
        "pass",
        "%d named refusal(s) and %d accepted control(s) passed across %d run(s)."
        % (refused_total, control_total, claiming),
    )


def _evaluate_lens_laws(
    records: Sequence[Dict[str, Any]], lens_laws: Dict[str, Any]
) -> Tuple[str, str]:
    runtimes = sorted(
        {
            record["runtime"]
            for record in records
            if "lml-lens-laws-v1" in record.get("profiles", [])
        }
    )
    if not runtimes:
        return "not-claimed", "profile lml-lens-laws-v1 not claimed"
    if lens_laws["status"] != "reported":
        return (
            "missing",
            lens_laws.get("reason") or "lens-law results not supplied",
        )
    missing = []
    failed = []
    passed = 0
    matched_all = []
    for runtime in runtimes:
        matched = [
            item for item in lens_laws["results"] if item["runtime"] == runtime
        ]
        matched_all.extend(matched)
        if not matched:
            missing.append("no results for runtime %s" % runtime)
            continue
        by_law: Dict[str, List[Dict[str, Any]]] = {}
        for item in matched:
            by_law.setdefault(item["law"], []).append(item)
        for law in LAW_ORDER:
            items = by_law.get(law)
            if not items:
                missing.append("%s:%s" % (runtime, law))
                continue
            if any(item["status"] == "fail" for item in items):
                failed.append("%s:%s" % (runtime, law))
                continue
            if all(item["status"] == "empty" for item in items):
                missing.append("%s:%s (no assertions)" % (runtime, law))
                continue
            passed += 1
    if failed:
        return "fail", "failing law result(s): " + ", ".join(failed)
    if missing:
        return "missing", "missing lens-law evidence: " + ", ".join(missing)
    asserted = sum(item["asserted"] for item in matched_all)
    opted_out = sum(item["opted_out"] for item in matched_all)
    return (
        "pass",
        "all %d law(s) passed for runtime(s) %s (asserted=%d, opted_out=%d)."
        % (len(LAW_ORDER), ", ".join(runtimes), asserted, opted_out),
    )


def _evaluate_resource_bounds(
    records: Sequence[Dict[str, Any]],
) -> Tuple[str, str]:
    claiming = [record for record in records if "resource_bounds" in record]
    if not claiming:
        return "not-claimed", "security bounds not declared"
    issues = []
    for record in claiming:
        bounds = record["resource_bounds"]
        for key in REQUIRED_RESOURCE_BOUNDS:
            value = bounds.get(key)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                issues.append(
                    "%s: %s must be a positive integer"
                    % (_platform_label(record), key)
                )
    if issues:
        return "fail", "; ".join(issues)
    first = claiming[0]["resource_bounds"]
    return (
        "pass",
        "declared on %d run(s): %s"
        % (
            len(claiming),
            ", ".join(
                "%s=%d" % (key, first[key]) for key in REQUIRED_RESOURCE_BOUNDS
            ),
        ),
    )


def _evaluate_interop(
    records: Sequence[Dict[str, Any]], interop: Dict[str, Any]
) -> Tuple[str, str]:
    missing = set()
    failed = set()
    claiming = 0
    for record in records:
        if "lml-interop-v1" not in record.get("profiles", []):
            continue
        claiming += 1
        cases = {case["id"]: case for case in record.get("cases", [])}
        case = cases.get(interop["case_id"])
        if case is None:
            missing.add(interop["case_id"])
        elif case["status"] == "FAIL":
            failed.add(interop["case_id"])
    if failed:
        return "fail", "interop case failed: " + ", ".join(sorted(failed))
    if missing:
        return (
            "missing",
            "interop case not reported: " + ", ".join(sorted(missing)),
        )
    if not claiming:
        return "missing", "no run reported interop results"
    return (
        "pass",
        "%s passed on %d run(s): bundle %s, %d output(s) round-tripped."
        % (
            interop["case_id"],
            claiming,
            interop["bundle_checksum"],
            interop["outputs"],
        ),
    )


def _implementation_status(items: Sequence[Dict[str, Any]]) -> str:
    required = [item for item in items if item["required"]]
    active_optional = [
        item
        for item in items
        if not item["required"] and item["status"] != "not-claimed"
    ]
    if any(item["status"] == "fail" for item in required + active_optional):
        return "not-certified"
    if any(item["status"] == "missing" for item in required + active_optional):
        return "incomplete"
    return "certified"


def evaluate_implementation(
    records: Sequence[Dict[str, Any]],
    context: Dict[str, Any],
    manifest_summary: Dict[str, Any],
    lens_laws: Dict[str, Any],
) -> Dict[str, Any]:
    runtime = records[0]["runtime"]
    package = records[0]["package"]
    package_version = records[0]["package_version"]
    claimed = _claimed(records)
    core_profiles = context["core_profiles"]
    known_profiles = set(core_profiles) | set(SUITE_PROFILES)
    items: List[Dict[str, Any]] = []

    contract_issues = []
    total_checks = 0
    for record in records:
        if record["checks"] != len(record["results"]):
            contract_issues.append(
                "%s: checks=%d but results has %d entries"
                % (
                    _platform_label(record),
                    record["checks"],
                    len(record["results"]),
                )
            )
        total_checks += record["checks"]
    platform_set = sorted(
        {"%s/%s" % (r["platform"]["os"], r["platform"]["arch"]) for r in records}
    )
    runtime_versions = sorted({r["runtime_version"] for r in records})
    items.append(
        _item(
            "runner-result-contract",
            "Every run emits a schema-valid lutaml-runner-result-v1 record "
            "whose checks count equals its results length.",
            True,
            "fail" if contract_issues else "pass",
            "; ".join(contract_issues)
            if contract_issues
            else "%d run(s) across %s; runtime version(s) %s; %d check(s); "
            "checks == results length."
            % (
                len(records),
                ", ".join(platform_set),
                ", ".join(runtime_versions),
                total_checks,
            ),
        )
    )

    items.append(
        _item(
            "corpus-integrity",
            "The report was built from the pinned corpus: every manifest.json "
            "entry matches its SHA-256 and byte length.",
            True,
            "pass",
            "%d files, %d bytes verified; digest %s."
            % (
                manifest_summary["files"],
                manifest_summary["bytes"],
                manifest_summary["digest"],
            ),
        )
    )

    unknown_profiles = [p for p in claimed if p not in known_profiles]
    items.append(
        _item(
            "profile-declarations",
            "Every claimed profile is defined by the core corpus or by the "
            "certification checklist.",
            True,
            "fail" if unknown_profiles else "pass",
            "unknown profile(s): " + ", ".join(unknown_profiles)
            if unknown_profiles
            else (
                "claimed: " + ", ".join(claimed)
                if claimed
                else "no profile claimed"
            ),
        )
    )

    core_claimed = [name for name in sorted(core_profiles) if name in claimed]
    if not core_claimed:
        core_status = "missing"
        core_evidence = (
            "no core profile declared (available: %s)"
            % ", ".join(sorted(core_profiles))
        )
    else:
        core_status, core_evidence = _evaluate_case_sets(
            records,
            [(name, core_profiles[name]) for name in core_claimed],
            claimed,
        )
        core_evidence = "core profiles %s: %s" % (
            ", ".join(core_claimed),
            core_evidence,
        )
    items.append(
        _item(
            "core-profile-cases",
            "Every declared core profile (corpus/lml_conformance/core/index.json) "
            "executes all of its required case IDs on every claiming run and "
            "passes them.",
            True,
            core_status,
            core_evidence,
        )
    )

    failures = []
    for record in records:
        label = _platform_label(record)
        if record["status"] != "PASS":
            failures.append("%s status=%s" % (label, record["status"]))
        for result in record["results"]:
            if result["status"] == "FAIL":
                failures.append("%s check %s" % (label, result["id"]))
        for case in record.get("cases", []):
            if case["status"] == "FAIL":
                failures.append("%s case %s" % (label, case["id"]))
    items.append(
        _item(
            "checks-passed",
            "Every run reports status PASS; no check or case result is FAIL.",
            True,
            "fail" if failures else "pass",
            "; ".join(failures[:5])
            if failures
            else "%d check(s) and case result(s) across %d run(s) all PASS."
            % (total_checks, len(records)),
        )
    )

    if "lml-parity-v1" in claimed:
        parity_status, parity_evidence = _evaluate_case_sets(
            records, [("lml-parity-v1", context["parity_case_ids"])], claimed
        )
    else:
        parity_status, parity_evidence = (
            "not-claimed",
            "profile lml-parity-v1 not claimed",
        )
    items.append(
        _item(
            "parity-profile",
            "Claimed profile lml-parity-v1 executes every parity corpus case "
            "and passes it.",
            False,
            parity_status,
            parity_evidence,
        )
    )

    if "lml-preservation-v1" in claimed:
        preservation_status, preservation_evidence = _evaluate_case_sets(
            records,
            [("lml-preservation-v1", context["preservation_case_ids"])],
            claimed,
        )
    else:
        preservation_status, preservation_evidence = (
            "not-claimed",
            "profile lml-preservation-v1 not claimed",
        )
    items.append(
        _item(
            "preservation-profile",
            "Claimed profile lml-preservation-v1 executes every preservation "
            "corpus case and passes it.",
            False,
            preservation_status,
            preservation_evidence,
        )
    )

    if any(
        "lml-refusals-v1" in record.get("profiles", []) for record in records
    ):
        refusal_status, refusal_evidence = _evaluate_named_refusals(
            records, context["refusal_cases"]
        )
    else:
        refusal_status, refusal_evidence = (
            "not-claimed",
            "profile lml-refusals-v1 not claimed",
        )
    items.append(
        _item(
            "named-refusals",
            "Claimed profile lml-refusals-v1 reports every r2_refusals case; "
            "named refusals carry the corpus reason and accepted controls pass.",
            False,
            refusal_status,
            refusal_evidence,
        )
    )

    if any(
        "lml-interop-v1" in record.get("profiles", []) for record in records
    ):
        interop_status, interop_evidence = _evaluate_interop(
            records, context["interop"]
        )
    else:
        interop_status, interop_evidence = (
            "not-claimed",
            "profile lml-interop-v1 not claimed",
        )
    items.append(
        _item(
            "portable-interop",
            "Claimed profile lml-interop-v1 verifies the ruby-portable-interop "
            "bundle checksum and round-trips every pinned output.",
            False,
            interop_status,
            interop_evidence,
        )
    )

    lens_status, lens_evidence = _evaluate_lens_laws(records, lens_laws)
    items.append(
        _item(
            "lens-laws",
            "Claimed profile lml-lens-laws-v1 reports all five executable lens "
            "laws with zero failures and at least one assertion or documented "
            "opt-out per law.",
            False,
            lens_status,
            lens_evidence,
        )
    )

    bounds_status, bounds_evidence = _evaluate_resource_bounds(records)
    items.append(
        _item(
            "resource-bounds",
            "Declared security bounds (max_input_bytes, max_tree_depth, "
            "max_collection_length, max_recursion_depth, max_nodes; codes "
            "security/LML-S01..S05) are positive limits on every run that "
            "declares them.",
            False,
            bounds_status,
            bounds_evidence,
        )
    )

    return {
        "runtime": runtime,
        "package": package,
        "package_version": package_version,
        "status": _implementation_status(items),
        "runs": len(records),
        "checklist": items,
    }


def overall_status(
    implementations: Sequence[Dict[str, Any]]
) -> str:
    if not implementations:
        return "unavailable"
    if any(item["status"] == "not-certified" for item in implementations):
        return "not-certified"
    if any(item["status"] == "incomplete" for item in implementations):
        return "incomplete"
    return "certified"


def certify_records(
    records: Sequence[Dict[str, Any]],
    context: Dict[str, Any],
    manifest_summary: Dict[str, Any],
    lens_laws: Dict[str, Any],
) -> Dict[str, Any]:
    groups: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = {}
    for record in records:
        key = (record["runtime"], record["package"], record["package_version"])
        groups.setdefault(key, []).append(record)
    implementations = [
        evaluate_implementation(
            groups[key], context, manifest_summary, lens_laws
        )
        for key in sorted(groups)
    ]
    return {
        "certification_schema": "lutaml-certification-v1",
        "schema_version": 1,
        "profile": CERTIFICATION_PROFILE,
        "status": overall_status(implementations),
        "implementations": implementations,
    }


def report_certification(document: Dict[str, Any]) -> Dict[str, Any]:
    implementations = document["implementations"]
    certified = sum(
        1 for item in implementations if item["status"] == "certified"
    )
    incomplete = sum(
        1 for item in implementations if item["status"] == "incomplete"
    )
    not_certified = sum(
        1 for item in implementations if item["status"] == "not-certified"
    )
    return {
        "profile": CERTIFICATION_PROFILE,
        "status": document["status"],
        "summary": {
            "implementations": len(implementations),
            "certified": certified,
            "incomplete": incomplete,
            "not_certified": not_certified,
        },
        "implementations": implementations,
    }
