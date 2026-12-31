#!/usr/bin/env python3
"""Command-line entry point for the LutaML conformance report and certification.

Commands:
  build     Build the versioned report JSON (and optional summary and badges)
            from the pinned corpus, runner-result records, and optional inputs.
  summary   Render the human-readable Markdown summary from a report JSON.
  validate  Validate a report, runner-result, lens-law, benchmark, or
            certification JSON document against its schema.
  certify   Evaluate the lutaml-conformant-v1 checklist for runner-result
            records or a built report; exit 0 only when certified.
  badge     Render the SVG badge and shields.io endpoint JSON from a report.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, List, Optional, Sequence

TOOLS_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(TOOLS_DIR)
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

from conformance.certify import certify_records  # noqa: E402
from conformance.corpus import (  # noqa: E402
    CorpusError,
    analyze_corpus,
    verify_manifest,
)
from conformance.inputs import (  # noqa: E402
    BENCHMARK_SCHEMA_NAME,
    CERTIFICATION_SCHEMA_NAME,
    LENS_LAW_SCHEMA_NAME,
    REPORT_SCHEMA_NAME,
    RUNNER_SCHEMA_NAME,
    load_lens_laws,
    load_runner_results,
    read_json_file,
    unavailable_lens_laws,
)
from conformance.report import (  # noqa: E402
    LENS_LAWS_UNAVAILABLE_REASON,
    build_report,
    render_badge_svg,
    render_certification_summary,
    render_shields,
    render_summary,
)
from conformance.schema import SchemaStore, SchemaValidationError  # noqa: E402


def dump_json(data: Any) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def write_text(path: str, text: str) -> None:
    directory = os.path.dirname(os.path.abspath(path))
    if directory and not os.path.isdir(directory):
        os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def _store(root: str) -> SchemaStore:
    return SchemaStore(os.path.join(root, "schema"))


def cmd_build(args: argparse.Namespace) -> int:
    report = build_report(
        root=args.root,
        results=args.results,
        lens_laws_path=args.lens_laws,
        benchmarks_path=args.benchmarks,
        parity_inventory_path=args.parity_inventory,
        source_revision=args.source_revision,
        generated_at=args.generated_at,
    )
    text = dump_json(report)
    if args.out:
        write_text(args.out, text)
    else:
        sys.stdout.write(text)
    if args.summary_out:
        write_text(args.summary_out, render_summary(report))
    if args.badge_out:
        write_text(args.badge_out, render_badge_svg(report))
    if args.shields_out:
        write_text(args.shields_out, dump_json(render_shields(report)))
    if args.gate:
        regressions: List[str] = []
        for record in report["runs"]["records"]:
            if record["status"] != "PASS":
                regressions.append(
                    "%s %s on %s/%s reported %s"
                    % (
                        record["runtime"],
                        record["runtime_version"],
                        record["platform"]["os"],
                        record["platform"]["arch"],
                        record["status"],
                    )
                )
        for implementation in report["certification"]["implementations"]:
            if implementation["status"] == "not-certified":
                regressions.append(
                    "%s %s is not certified"
                    % (
                        implementation["runtime"],
                        implementation["package_version"],
                    )
                )
        if regressions:
            for line in regressions:
                print("regression: %s" % line, file=sys.stderr)
            return 1
    return 0


def cmd_summary(args: argparse.Namespace) -> int:
    store = _store(args.root)
    report = read_json_file(args.report)
    store.validate_or_raise(report, REPORT_SCHEMA_NAME)
    text = render_summary(report)
    if args.out:
        write_text(args.out, text)
    else:
        sys.stdout.write(text)
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    store = _store(args.root)
    targets = [
        ("report", args.report, REPORT_SCHEMA_NAME),
        ("runner_result", args.runner_result, RUNNER_SCHEMA_NAME),
        ("lens_laws", args.lens_laws, LENS_LAW_SCHEMA_NAME),
        ("benchmarks", args.benchmarks, BENCHMARK_SCHEMA_NAME),
        ("certification", args.certification, CERTIFICATION_SCHEMA_NAME),
    ]
    checked = 0
    failed = False
    for label, path, schema_name in targets:
        if not path:
            continue
        checked += 1
        try:
            data = read_json_file(path)
        except CorpusError as error:
            print("FAIL: %s" % error, file=sys.stderr)
            failed = True
            continue
        errors = store.validate(data, schema_name)
        if errors:
            failed = True
            print(
                "FAIL: %s does not satisfy %s" % (path, schema_name),
                file=sys.stderr,
            )
            for error in errors:
                print("  - %s" % error, file=sys.stderr)
        else:
            print("OK: %s satisfies %s" % (path, schema_name))
    if checked == 0:
        print(
            "error: supply at least one of --report, --runner-result, "
            "--lens-laws, --benchmarks, --certification",
            file=sys.stderr,
        )
        return 2
    return 1 if failed else 0


def cmd_certify(args: argparse.Namespace) -> int:
    store = _store(args.root)
    manifest = verify_manifest(args.root)
    analysis = analyze_corpus(args.root)
    if args.report:
        report = read_json_file(args.report)
        store.validate_or_raise(report, REPORT_SCHEMA_NAME)
        records = report["runs"]["records"]
        lens_laws = report["lens_laws"]
    else:
        records = load_runner_results(args.results, store)
        lens_laws = (
            load_lens_laws(args.lens_laws, store)
            if args.lens_laws
            else unavailable_lens_laws(LENS_LAWS_UNAVAILABLE_REASON)
        )
    document = certify_records(
        records, analysis["certification_context"], manifest, lens_laws
    )
    store.validate_or_raise(document, CERTIFICATION_SCHEMA_NAME)
    if args.out:
        write_text(args.out, dump_json(document))
        sys.stdout.write(render_certification_summary(document) + "\n")
    else:
        sys.stdout.write(dump_json(document))
    return 0 if document["status"] == "certified" else 1


def cmd_badge(args: argparse.Namespace) -> int:
    store = _store(args.root)
    report = read_json_file(args.report)
    store.validate_or_raise(report, REPORT_SCHEMA_NAME)
    wrote = False
    if args.svg_out:
        write_text(args.svg_out, render_badge_svg(report))
        wrote = True
    if args.shields_out:
        write_text(args.shields_out, dump_json(render_shields(report)))
        wrote = True
    if not wrote:
        sys.stdout.write(dump_json(render_shields(report)))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="conformance_report.py",
        description="Build, summarize, validate, and certify LutaML conformance reports.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    build = commands.add_parser(
        "build", help="Build the conformance report JSON from the pinned corpus."
    )
    build.add_argument("--root", default=ROOT_DIR)
    build.add_argument(
        "--results",
        nargs="+",
        action="extend",
        metavar="PATH",
        help="Runner-result JSON files or directories (repeatable).",
    )
    build.add_argument(
        "--lens-laws", metavar="PATH", help="lutaml-lens-law-result-v1 JSON file."
    )
    build.add_argument(
        "--benchmarks", metavar="PATH", help="lutaml-benchmark-result-v1 JSON file."
    )
    build.add_argument(
        "--parity-inventory",
        metavar="PATH",
        help="lutaml-rs docs/parity/inventory.yaml file.",
    )
    build.add_argument("--out", metavar="PATH", help="Write report JSON here.")
    build.add_argument(
        "--summary-out", metavar="PATH", help="Write the Markdown summary here."
    )
    build.add_argument(
        "--badge-out", metavar="PATH", help="Write the SVG badge here."
    )
    build.add_argument(
        "--shields-out",
        metavar="PATH",
        help="Write the shields.io endpoint JSON here.",
    )
    build.add_argument(
        "--source-revision",
        help="Suite source revision (defaults to GITHUB_SHA when set).",
    )
    build.add_argument(
        "--generated-at",
        help="ISO-8601 timestamp; omitted from the report when not supplied.",
    )
    build.add_argument(
        "--gate",
        action="store_true",
        help="Exit 1 when any run failed or any implementation is not certified.",
    )
    build.set_defaults(handler=cmd_build)

    summary = commands.add_parser(
        "summary", help="Render the Markdown summary of a report JSON."
    )
    summary.add_argument("--root", default=ROOT_DIR)
    summary.add_argument("--report", required=True, metavar="PATH")
    summary.add_argument("--out", metavar="PATH")
    summary.set_defaults(handler=cmd_summary)

    validate = commands.add_parser(
        "validate", help="Validate report tooling JSON documents against their schemas."
    )
    validate.add_argument("--root", default=ROOT_DIR)
    validate.add_argument("--report", metavar="PATH")
    validate.add_argument("--runner-result", metavar="PATH")
    validate.add_argument("--lens-laws", metavar="PATH")
    validate.add_argument("--benchmarks", metavar="PATH")
    validate.add_argument("--certification", metavar="PATH")
    validate.set_defaults(handler=cmd_validate)

    certify = commands.add_parser(
        "certify", help="Evaluate the lutaml-conformant-v1 certification checklist."
    )
    certify.add_argument("--root", default=ROOT_DIR)
    source = certify.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "--results",
        nargs="+",
        action="extend",
        metavar="PATH",
        help="Runner-result JSON files or directories (repeatable).",
    )
    source.add_argument(
        "--report", metavar="PATH", help="A built conformance report JSON."
    )
    certify.add_argument(
        "--lens-laws",
        metavar="PATH",
        help="lutaml-lens-law-result-v1 JSON file (used with --results).",
    )
    certify.add_argument("--out", metavar="PATH", help="Write certification JSON here.")
    certify.set_defaults(handler=cmd_certify)

    badge = commands.add_parser(
        "badge", help="Render the SVG badge and shields.io endpoint JSON."
    )
    badge.add_argument("--root", default=ROOT_DIR)
    badge.add_argument("--report", required=True, metavar="PATH")
    badge.add_argument("--svg-out", metavar="PATH")
    badge.add_argument("--shields-out", metavar="PATH")
    badge.set_defaults(handler=cmd_badge)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except CorpusError as error:
        print("error: %s" % error, file=sys.stderr)
        return 2
    except SchemaValidationError as error:
        print("error: %s" % error, file=sys.stderr)
        for item in error.errors:
            print("  - %s" % item, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
