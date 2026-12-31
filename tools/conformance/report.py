"""Build the conformance report, its Markdown summary, and the conformance badge."""

from __future__ import annotations

import html
import os
import re
from typing import Any, Dict, List, Optional, Sequence

from .certify import certify_records, report_certification
from .corpus import CorpusError, analyze_corpus, verify_manifest
from .inputs import (
    REPORT_SCHEMA_NAME,
    load_benchmarks,
    load_lens_laws,
    load_parity_inventory,
    load_runner_results,
    unavailable_benchmarks,
    unavailable_lens_laws,
    unavailable_parity_inventory,
)
from .schema import SchemaStore

REPORT_SCHEMA = "lutaml-conformance-report-v1"
SCHEMA_VERSION = 1
SUITE_NAME = "lutaml-testsuite"
GENERATED_AT_PATTERN = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)

LENS_LAWS_UNAVAILABLE_REASON = (
    "lens-law results not supplied (--lens-laws); the suite records lens-law "
    "output from an external harness and does not run the lens laws itself"
)
BENCHMARKS_UNAVAILABLE_REASON = (
    "benchmark results not supplied (--benchmarks); the suite records only "
    "harness output and does not invent metrics"
)
RUNS_UNAVAILABLE_REASON = "no runner results supplied (--results)"


def _validate_generated_at(value: Optional[str]) -> Optional[str]:
    if value is None or value == "":
        return None
    if not isinstance(value, str) or not GENERATED_AT_PATTERN.match(value):
        raise CorpusError(
            "--generated-at must be an ISO-8601 UTC timestamp such as "
            "2026-12-31T00:00:00Z, got %r" % value
        )
    return value


def _source_revision(value: Optional[str]) -> Optional[str]:
    if value:
        return value
    return os.environ.get("GITHUB_SHA") or None


def _runtimes(records: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    grouped: Dict[Any, int] = {}
    for record in records:
        key = (
            record["runtime"],
            record["runtime_version"],
            record["package"],
            record["package_version"],
        )
        grouped[key] = grouped.get(key, 0) + 1
    return [
        {
            "runtime": key[0],
            "runtime_version": key[1],
            "package": key[2],
            "package_version": key[3],
            "runs": grouped[key],
        }
        for key in sorted(grouped)
    ]


def _platforms(records: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    rows = []
    for record in records:
        platform = record["platform"]
        rows.append(
            {
                "runtime": record["runtime"],
                "runtime_version": record["runtime_version"],
                "package": record["package"],
                "package_version": record["package_version"],
                "os": platform["os"],
                "arch": platform["arch"],
                "os_version": platform.get("os_version"),
                "label": platform.get("label"),
                "status": record["status"],
                "checks": record["checks"],
                "profiles": sorted(record.get("profiles", [])),
            }
        )
    return rows


def _bucket_map(
    records: Sequence[Dict[str, Any]], key_function
) -> Dict[str, Dict[str, int]]:
    buckets: Dict[str, Dict[str, int]] = {}
    for record in records:
        key = key_function(record)
        bucket = buckets.setdefault(key, {"total": 0, "passed": 0, "failed": 0})
        bucket["total"] += 1
        if record["status"] == "PASS":
            bucket["passed"] += 1
        else:
            bucket["failed"] += 1
    return {key: buckets[key] for key in sorted(buckets)}


def _runs_section(records: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    if not records:
        return {
            "status": "unavailable",
            "reason": RUNS_UNAVAILABLE_REASON,
            "summary": {
                "total": 0,
                "passed": 0,
                "failed": 0,
                "by_runtime": {},
                "by_os": {},
            },
            "records": [],
        }
    passed = sum(1 for record in records if record["status"] == "PASS")
    return {
        "status": "reported",
        "reason": None,
        "summary": {
            "total": len(records),
            "passed": passed,
            "failed": len(records) - passed,
            "by_runtime": _bucket_map(records, lambda r: r["runtime"]),
            "by_os": _bucket_map(records, lambda r: r["platform"]["os"]),
        },
        "records": list(records),
    }


def _corpus_source_revisions(
    manifest_sources: Sequence[Dict[str, str]]
) -> List[Dict[str, str]]:
    return [
        {
            "source": "%s %s" % (source["repository"], source["path"]),
            "revision": source["revision"],
        }
        for source in manifest_sources
    ]


def build_report(
    root: str,
    results: Optional[Sequence[str]] = None,
    lens_laws_path: Optional[str] = None,
    benchmarks_path: Optional[str] = None,
    parity_inventory_path: Optional[str] = None,
    source_revision: Optional[str] = None,
    generated_at: Optional[str] = None,
    schema_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """Assemble and self-validate the conformance report."""
    root = os.path.abspath(root)
    store = SchemaStore(schema_dir or os.path.join(root, "schema"))
    manifest = verify_manifest(root)
    analysis = analyze_corpus(root)
    records = load_runner_results(results, store) if results else []
    if lens_laws_path:
        lens_laws = load_lens_laws(lens_laws_path, store)
    else:
        lens_laws = unavailable_lens_laws(LENS_LAWS_UNAVAILABLE_REASON)
    if benchmarks_path:
        benchmarks = load_benchmarks(benchmarks_path, store)
    else:
        benchmarks = unavailable_benchmarks(BENCHMARKS_UNAVAILABLE_REASON)
    expected_inventory = analysis["parity_inventory_expected"]
    if parity_inventory_path:
        inventory = load_parity_inventory(
            parity_inventory_path, expected_inventory
        )
    else:
        inventory = unavailable_parity_inventory(
            expected_inventory,
            "parity inventory not supplied (--parity-inventory); expected %s "
            "at revision %s (pinned by corpus/lml_conformance/parity/manifest.json)"
            % (
                expected_inventory["path"],
                expected_inventory["revision"],
            ),
        )
    certification = report_certification(
        certify_records(
            records,
            analysis["certification_context"],
            manifest,
            lens_laws,
        )
    )
    report = {
        "report_schema": REPORT_SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "suite": {
            "name": SUITE_NAME,
            "manifest_suite": manifest["suite"],
            "source_revision": _source_revision(source_revision),
            "generated_at": _validate_generated_at(generated_at),
            "sources": manifest["sources"],
            "manifest": {
                "files": manifest["files"],
                "bytes": manifest["bytes"],
                "digest": manifest["digest"],
                "verified": True,
            },
        },
        "versions": {
            "suite": SUITE_NAME,
            "manifest_suite": manifest["suite"],
            "corpus_generations": analysis["generations"],
            "corpus_source_revisions": _corpus_source_revisions(
                manifest["sources"]
            ),
            "runtimes": _runtimes(records),
        },
        "platforms": _platforms(records),
        "corpus": analysis["corpus"],
        "refusals": analysis["refusals"],
        "features": analysis["features"],
        "parity": {"inventory": inventory},
        "lens_laws": lens_laws,
        "benchmarks": benchmarks,
        "runs": _runs_section(records),
        "certification": certification,
    }
    errors = store.validate(report, REPORT_SCHEMA_NAME)
    if errors:
        raise CorpusError(
            "generated report violates %s: %s"
            % (REPORT_SCHEMA_NAME, "; ".join(errors[:10]))
        )
    return report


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


def _unavailable_line(label: str, reason: Optional[str]) -> str:
    return "- %s: unavailable — %s" % (label, reason or "no reason recorded")


def render_summary(report: Dict[str, Any]) -> str:
    """Render a deterministic Markdown summary of a report."""
    suite = report["suite"]
    manifest = suite["manifest"]
    corpus = report["corpus"]
    lines: List[str] = []
    lines.append("# LutaML conformance report")
    lines.append("")
    lines.append("- Report schema: `%s` (schema version %d)" % (
        report["report_schema"], report["schema_version"]
    ))
    lines.append("- Suite: `%s` (manifest suite %s)" % (
        suite["name"], suite["manifest_suite"]
    ))
    lines.append("- Source revision: `%s`" % (suite["source_revision"] or "not recorded"))
    lines.append("- Generated at: `%s`" % (suite["generated_at"] or "not recorded"))
    lines.append(
        "- Corpus manifest: %d files, %d bytes, verified; digest `%s`"
        % (manifest["files"], manifest["bytes"], manifest["digest"])
    )
    cases = corpus["cases"]
    lines.append(
        "- Corpus cases: %d total (%s)"
        % (
            cases["total"],
            ", ".join(
                "%s %d" % (name, count)
                for name, count in cases["by_subcorpus"].items()
            ),
        )
    )
    lines.append(
        "- Formats: %s"
        % ", ".join(
            "%s %d" % (name, count)
            for name, count in cases["by_format"].items()
        )
    )
    lines.append("- XML canonical profile: `%s`" % corpus["xml_canon_profile"])
    lines.append("")

    lines.append("## Corpus inventory")
    lines.append("")
    rows = []
    for subcorpus in corpus["subcorpora"]:
        rows.append(
            [
                subcorpus["name"],
                subcorpus["generation"],
                subcorpus["case_count"],
                subcorpus["model_count"],
                ", ".join(subcorpus["capabilities"]),
                len(subcorpus["features"]),
                len(subcorpus["profiles"] or {}),
                subcorpus["generator_version"],
            ]
        )
    lines.append(
        _md_table(
            [
                "Subcorpus",
                "Generation",
                "Cases",
                "Models",
                "Capabilities",
                "Features",
                "Profiles",
                "Generator",
            ],
            rows,
        )
    )
    lines.append("")
    lines.append(
        "- Float vectors: %d (`%s`)"
        % (corpus["float_vectors"]["count"], corpus["float_vectors"]["sha256"])
    )
    lines.append(
        "- Portable runtime samples: %s (`%s`)"
        % (
            ", ".join(corpus["portable"]["runtime_samples"]["subjects"]),
            corpus["portable"]["runtime_samples"]["sha256"],
        )
    )
    for bundle in corpus["portable"]["bundles"]:
        lines.append(
            "- Portable bundle `%s`: lml_bundle %s, %d models, %d roots, "
            "capabilities %s (`%s`)"
            % (
                bundle["name"],
                bundle["lml_bundle"],
                bundle["models"],
                bundle["roots"],
                ", ".join(bundle["capabilities"]),
                bundle["sha256"],
            )
        )
    lines.append(
        "- Graph binding sequence: %d models, %d requests, %d responses (`%s`)"
        % (
            corpus["graph"]["models"],
            corpus["graph"]["requests"],
            corpus["graph"]["responses"],
            corpus["graph"]["sha256"],
        )
    )
    lines.append(
        "- XML/KV parity: %d XML cases, %d KV cases, Ruby commit `%s` (`%s`)"
        % (
            corpus["xml_kv_parity"]["xml_cases"],
            corpus["xml_kv_parity"]["kv_cases"],
            corpus["xml_kv_parity"]["ruby_commit"],
            corpus["xml_kv_parity"]["sha256"],
        )
    )
    interop = corpus["interop"]
    lines.append(
        "- Portable interop: model `%s`, bundle `%s`, %d outputs (`%s`)"
        % (
            interop["model_id"],
            interop["bundle_checksum"],
            interop["outputs"],
            interop["sha256"],
        )
    )
    lines.append("")

    lines.append("## Versions")
    lines.append("")
    runtimes = report["versions"]["runtimes"]
    if runtimes:
        lines.append(
            _md_table(
                ["Runtime", "Runtime version", "Package", "Package version", "Runs"],
                [
                    [
                        item["runtime"],
                        item["runtime_version"],
                        item["package"],
                        item["package_version"],
                        item["runs"],
                    ]
                    for item in runtimes
                ],
            )
        )
    else:
        lines.append("_No runner results were supplied._")
    lines.append("")
    lines.append("Corpus source revisions:")
    lines.append("")
    for source in report["versions"]["corpus_source_revisions"]:
        lines.append("- `%s` at `%s`" % (source["source"], source["revision"]))
    lines.append("")

    lines.append("## Platform matrix")
    lines.append("")
    platforms = report["platforms"]
    if platforms:
        lines.append(
            _md_table(
                [
                    "Runtime",
                    "Version",
                    "Package",
                    "Package version",
                    "OS",
                    "Arch",
                    "Label",
                    "Status",
                    "Checks",
                    "Profiles",
                ],
                [
                    [
                        row["runtime"],
                        row["runtime_version"],
                        row["package"],
                        row["package_version"],
                        row["os"],
                        row["arch"],
                        row["label"] or "",
                        row["status"],
                        row["checks"],
                        ", ".join(row["profiles"]),
                    ]
                    for row in platforms
                ],
            )
        )
    else:
        lines.append("_No runner results were supplied._")
    lines.append("")

    lines.append("## Certification")
    lines.append("")
    certification = report["certification"]
    lines.append(
        "- Profile: `%s`" % certification["profile"]
    )
    lines.append("- Status: **%s**" % certification["status"])
    summary = certification["summary"]
    lines.append(
        "- Implementations: %d (%d certified, %d incomplete, %d not certified)"
        % (
            summary["implementations"],
            summary["certified"],
            summary["incomplete"],
            summary["not_certified"],
        )
    )
    lines.append("")
    implementations = certification["implementations"]
    if implementations:
        impl_rows = []
        for implementation in implementations:
            claims = [
                item["id"]
                for item in implementation["checklist"]
                if not item["required"] and item["status"] != "not-claimed"
            ]
            impl_rows.append(
                [
                    implementation["runtime"],
                    implementation["package"],
                    implementation["package_version"],
                    implementation["runs"],
                    implementation["status"],
                    ", ".join(claims) if claims else "—",
                ]
            )
        lines.append(
            _md_table(
                [
                    "Runtime",
                    "Package",
                    "Package version",
                    "Runs",
                    "Status",
                    "Claimed optional items",
                ],
                impl_rows,
            )
        )
        lines.append("")
        lines.append("### Checklist")
        lines.append("")
        checklist_rows = []
        for implementation in implementations:
            name = "%s %s" % (
                implementation["runtime"],
                implementation["package_version"],
            )
            for item in implementation["checklist"]:
                checklist_rows.append(
                    [
                        name,
                        item["id"],
                        item["required"],
                        item["status"],
                        item["evidence"],
                    ]
                )
        lines.append(
            _md_table(
                ["Implementation", "Item", "Required", "Status", "Evidence"],
                checklist_rows,
            )
        )
    else:
        lines.append("_No runner results were supplied; certification is unavailable._")
    lines.append("")

    lines.append("## Lens laws")
    lines.append("")
    lens_laws = report["lens_laws"]
    if lens_laws["status"] == "reported":
        lens_summary = lens_laws["summary"]
        lines.append(
            "- Reported: %d result(s); pass %d, fail %d, empty %d; "
            "asserted %d, opted out %d"
            % (
                lens_summary["total"],
                lens_summary["pass"],
                lens_summary["fail"],
                lens_summary["empty"],
                lens_summary["asserted"],
                lens_summary["opted_out"],
            )
        )
        lines.append(
            "- Source: `%s` (`%s`)"
            % (lens_laws["source"]["path"], lens_laws["source"]["sha256"])
        )
        lines.append("")
        lines.append(
            _md_table(
                [
                    "Runtime",
                    "Lane",
                    "Format",
                    "Law",
                    "Asserted",
                    "Opted out",
                    "Status",
                ],
                [
                    [
                        item["runtime"],
                        item["lane"],
                        item["format"] or "",
                        item["law"],
                        item["asserted"],
                        item["opted_out"],
                        item["status"],
                    ]
                    for item in lens_laws["results"]
                ],
            )
        )
    else:
        lines.append(_unavailable_line("Lens laws", lens_laws["reason"]))
    lines.append("")

    lines.append("## Benchmarks")
    lines.append("")
    benchmarks = report["benchmarks"]
    if benchmarks["status"] == "reported":
        lines.append(
            "- Source: `%s` (`%s`)"
            % (benchmarks["source"]["path"], benchmarks["source"]["sha256"])
        )
        if benchmarks["methodology"]:
            lines.append("- Methodology: %s" % benchmarks["methodology"])
        if benchmarks["harness"]:
            lines.append("- Harness: %s" % benchmarks["harness"])
        lines.append("")
        if benchmarks["inputs"]:
            lines.append("### Benchmark inputs")
            lines.append("")
            lines.append(
                _md_table(
                    ["Id", "Description", "Corpus", "Bytes", "SHA-256"],
                    [
                        [
                            item["id"],
                            item["description"],
                            item.get("corpus") or "",
                            item.get("bytes"),
                            item.get("sha256") or "",
                        ]
                        for item in benchmarks["inputs"]
                    ],
                )
            )
            lines.append("")
        if benchmarks["results"]:
            lines.append("### Benchmark results")
            lines.append("")
            lines.append(
                _md_table(
                    [
                        "Id",
                        "Workload",
                        "Runtime",
                        "Implementation",
                        "Metric",
                        "Value",
                        "Unit",
                        "Correctness",
                    ],
                    [
                        [
                            item["id"],
                            item["workload"],
                            item["runtime"],
                            " ".join(
                                part
                                for part in (
                                    item.get("implementation"),
                                    item.get("package_version"),
                                )
                                if part
                            ),
                            item["metric"],
                            item["value"],
                            item["unit"],
                            item.get("correctness") or "",
                        ]
                        for item in benchmarks["results"]
                    ],
                )
            )
    else:
        lines.append(_unavailable_line("Benchmarks", benchmarks["reason"]))
    lines.append("")

    lines.append("## Parity inventory")
    lines.append("")
    inventory = report["parity"]["inventory"]
    if inventory["status"] == "reported":
        counts = inventory["counts"]
        lines.append(
            "- Reported from `%s` (`%s`); schema version %s"
            % (
                inventory["source"]["path"],
                inventory["source"]["sha256"],
                inventory["schema_version"],
            )
        )
        lines.append(
            "- Features: %d; by status: %s"
            % (
                counts["total"],
                ", ".join(
                    "%s %d" % (name, count)
                    for name, count in counts["by_status"].items()
                ),
            )
        )
        lines.append("")
        lines.append(
            _md_table(
                ["Area", "Features"],
                [
                    [area, count]
                    for area, count in counts["by_area"].items()
                ],
            )
        )
    else:
        lines.append(_unavailable_line("Parity inventory", inventory["reason"]))
        lines.append(
            "- Expected source: `%s` %s at revision `%s`"
            % (
                inventory["expected"]["repository"],
                inventory["expected"]["path"],
                inventory["expected"]["revision"],
            )
        )
    lines.append("")

    lines.append("## Refusal catalogue")
    lines.append("")
    validation = report["refusals"]["validation"]
    lines.append(
        "- Validation refusals: %d refused, %d accepted controls of %d cases "
        "(`%s`)"
        % (
            validation["refused"],
            validation["accepted_controls"],
            validation["total"],
            validation["source"],
        )
    )
    lines.append(
        "- Validation refusals by reason: %s"
        % ", ".join(
            "%s %d" % (name, count)
            for name, count in validation["by_reason"].items()
        )
    )
    lines.append(
        "- Validation refusals by kind: %s"
        % ", ".join(
            "%s %d" % (name, count)
            for name, count in validation["by_kind"].items()
        )
    )
    export = report["refusals"]["export"]
    lines.append(
        "- Export refusals: %d (%s)"
        % (export["count"], export["source"])
    )
    lines.append(
        "- Export refusals by reason: %s"
        % ", ".join(
            "%s %d" % (name, count)
            for name, count in export["by_reason"].items()
        )
    )
    lines.append(
        "- The named catalogue is in the JSON report under "
        "`refusals.validation.catalogue` and `refusals.export.entries`."
    )
    lines.append("")

    lines.append("## Parity feature coverage")
    lines.append("")
    parity_features = report["features"]["parity"]
    lines.append(
        "- %d declared feature id(s) across %d case(s)"
        % (
            len(parity_features["declared"]),
            sum(
                len(case_ids)
                for case_ids in parity_features["cases"].values()
            ),
        )
    )
    lines.append("")
    lines.append(
        _md_table(
            ["Feature", "Cases"],
            [
                [feature, ", ".join(parity_features["cases"][feature])]
                for feature in parity_features["declared"]
            ],
        )
    )
    lines.append("")
    return "\n".join(lines)


def badge_status(report: Dict[str, Any]) -> Dict[str, str]:
    """Derive the badge message and color from the report's certification."""
    certification = report["certification"]
    status = certification["status"]
    summary = certification["summary"]
    if status == "unavailable":
        return {"message": "unavailable", "color": "#9f9f9f"}
    if status == "not-certified":
        return {"message": "not certified", "color": "#e05d44"}
    if status == "certified":
        total = summary["implementations"]
        return {
            "message": "certified · %d runtime%s"
            % (total, "" if total == 1 else "s"),
            "color": "#4c1",
        }
    return {
        "message": "incomplete · %d/%d certified"
        % (summary["certified"], summary["implementations"]),
        "color": "#dfb317",
    }


def badge_label() -> str:
    return "LutaML conformance"


def render_shields(report: Dict[str, Any]) -> Dict[str, Any]:
    status = badge_status(report)
    return {
        "schemaVersion": 1,
        "label": badge_label(),
        "message": status["message"],
        "color": status["color"],
    }


def _badge_width(text: str) -> int:
    return len(text) * 7 + 12


def render_badge_svg(report: Dict[str, Any]) -> str:
    """Render a deterministic flat SVG badge from the report certification."""
    status = badge_status(report)
    label = badge_label()
    message = status["message"]
    color = status["color"]
    left_width = _badge_width(label)
    right_width = _badge_width(message)
    width = left_width + right_width
    left_center = left_width / 2.0
    right_center = left_width + right_width / 2.0
    escape = lambda text: html.escape(text, quote=True)
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="20" '
        'role="img" aria-label="{aria}">\n'
        "  <title>{title}</title>\n"
        '  <linearGradient id="s" x2="0" y2="100%">'
        '<stop offset="0" stop-color="#bbb" stop-opacity=".1"/>'
        '<stop offset="1" stop-opacity=".1"/></linearGradient>\n'
        '  <clipPath id="r"><rect width="{width}" height="20" rx="3" '
        'fill="#fff"/></clipPath>\n'
        '  <g clip-path="url(#r)">\n'
        '    <rect width="{left_width}" height="20" fill="#555"/>\n'
        '    <rect x="{left_width}" width="{right_width}" height="20" '
        'fill="{color}"/>\n'
        '    <rect width="{width}" height="20" fill="url(#s)"/>\n'
        "  </g>\n"
        '  <g fill="#fff" text-anchor="middle" '
        'font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="110">\n'
        '    <text x="{left_x}" y="150" transform="scale(.1)" '
        'textLength="{left_text}" lengthAdjust="spacing">{label}</text>\n'
        '    <text x="{right_x}" y="150" transform="scale(.1)" '
        'textLength="{right_text}" lengthAdjust="spacing">{message}</text>\n'
        "  </g>\n"
        "</svg>\n"
    ).format(
        width=width,
        aria=escape("%s: %s" % (label, message)),
        title=escape("%s: %s" % (label, message)),
        left_width=left_width,
        right_width=right_width,
        color=color,
        left_x=("%.1f" % (left_center * 10)),
        right_x=("%.1f" % (right_center * 10)),
        left_text=("%.1f" % ((left_width - 12) * 10)),
        right_text=("%.1f" % ((right_width - 12) * 10)),
        label=escape(label),
        message=escape(message),
    )


def render_certification_summary(document: Dict[str, Any]) -> str:
    """Render a short deterministic text summary of a certification document."""
    lines = [
        "profile: %s" % document["profile"],
        "status: %s" % document["status"],
    ]
    for implementation in document["implementations"]:
        claims = [
            item["id"]
            for item in implementation["checklist"]
            if not item["required"] and item["status"] != "not-claimed"
        ]
        lines.append(
            "%s %s %s: %s (%d run(s); claims: %s)"
            % (
                implementation["runtime"],
                implementation["package"],
                implementation["package_version"],
                implementation["status"],
                implementation["runs"],
                ", ".join(claims) if claims else "none",
            )
        )
        for item in implementation["checklist"]:
            if item["status"] in ("fail", "missing") or (
                not item["required"] and item["status"] != "not-claimed"
            ):
                lines.append(
                    "  - %s [%s]: %s"
                    % (item["id"], item["status"], item["evidence"])
                )
    return "\n".join(lines)
