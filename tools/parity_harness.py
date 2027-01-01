#!/usr/bin/env python3
"""Command-line entry point for the LutaML cross-runtime parity harness.

Commands:
  coverage     Validate the 115-row feature coverage map against the pinned
               lutaml-rs inventory and emit lutaml-feature-coverage-v1.
  differential Replay the parity corpus packages across Ruby and Rust
               observations and emit lutaml-parity-harness-report-v1.
  oracle-observations
               Emit the Ruby oracle observation from the pinned corpus
               goldens for differential comparison.
  adapt-rust   Convert a lutaml-rs target/parity/report.json into a
               lutaml-case-observation-v1 document.
  native-lanes Run the native-vs-pure-Ruby KV lane differential (or record a
               deterministic skip when a Ruby runtime is unavailable).
  promote      Emit lutaml-promotion-evidence-v1 compatible with the
               lutaml-rs inventory promotion_evidence fields.
  validate     Validate parity harness documents against their schemas.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from typing import Any, List, Optional, Sequence

TOOLS_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(TOOLS_DIR)
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

from conformance.corpus import CorpusError  # noqa: E402
from conformance.parity import (  # noqa: E402
    COVERAGE_REPORT_SCHEMA_NAME,
    NATIVE_LANE_SCHEMA_NAME,
    OBSERVATION_SCHEMA_NAME,
    PARITY_REPORT_SCHEMA_NAME,
    PROMOTION_SCHEMA_NAME,
    adapt_rust_parity_report,
    build_coverage_report,
    build_oracle_observation,
    build_differential_report,
    build_differential_runner_result,
    build_promotion_evidence,
    load_observations,
    run_native_lane_diff,
    validate_native_lane_document,
    native_lane_gate_failures,
    render_coverage_summary,
    render_differential_summary,
    render_native_lane_summary,
    render_promotion_summary,
    synthesize_native_skip,
)
from conformance.schema import SchemaStore, SchemaValidationError  # noqa: E402

GENERATED_AT_PATTERN = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)


def dump_json(data: Any) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def write_text(path: str, text: str) -> None:
    directory = os.path.dirname(os.path.abspath(path))
    if directory and not os.path.isdir(directory):
        os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def _validate_generated_at(value: Optional[str]) -> Optional[str]:
    if value is None or value == "":
        return None
    if not isinstance(value, str) or not GENERATED_AT_PATTERN.match(value):
        raise CorpusError(
            "--generated-at must be an ISO-8601 UTC timestamp such as "
            "2026-12-31T00:00:00Z, got %r" % value
        )
    return value


def _store(root: str) -> SchemaStore:
    return SchemaStore(os.path.join(root, "schema"))


def _emit(data: Any, out: Optional[str]) -> None:
    text = dump_json(data)
    if out:
        write_text(out, text)
    else:
        sys.stdout.write(text)


def cmd_coverage(args: argparse.Namespace) -> int:
    report = build_coverage_report(
        args.root,
        inventory_path=args.parity_inventory,
        coverage_path=args.coverage_map,
    )
    _emit(report, args.out)
    if args.summary_out:
        write_text(args.summary_out, render_coverage_summary(report))
    if args.gate and report["errors"]:
        for error in report["errors"]:
            print("coverage error: %s" % error, file=sys.stderr)
        return 1
    return 0


def cmd_differential(args: argparse.Namespace) -> int:
    root = os.path.abspath(args.root)
    ruby_paths: List[str] = list(args.ruby_observations or [])
    rust_paths: List[str] = list(args.rust_observations or [])
    rust_reports: List[str] = list(args.rust_parity_report or [])
    ruby_unavailable_reason: Optional[str] = None
    rust_unavailable_reason: Optional[str] = None
    ruby_documents: List[Dict[str, Any]] = []
    if args.run_ruby:
        from conformance.parity import _run_ruby_replay

        ruby_document, reason = _run_ruby_replay(
            root,
            ruby_executable=args.ruby,
            timeout=args.timeout,
            packages=args.packages,
            ruby_revision=args.ruby_revision,
        )
        if ruby_document is None:
            ruby_unavailable_reason = reason
        else:
            ruby_documents.append(ruby_document)
    if args.oracle_ruby:
        ruby_documents.append(build_oracle_observation(root))
    report = build_differential_report(
        root,
        inventory_path=args.parity_inventory,
        coverage_path=args.coverage_map,
        ruby_observations=ruby_paths or None,
        rust_observations=rust_paths or None,
        rust_parity_reports=rust_reports or None,
        ruby_observation_docs=ruby_documents or None,
        ruby_unavailable_reason=ruby_unavailable_reason,
        rust_unavailable_reason=rust_unavailable_reason,
        rust_package_version=args.rust_package_version,
        rust_runtime_version=args.rust_runtime_version,
        source_revision=args.source_revision,
        generated_at=_validate_generated_at(args.generated_at),
    )
    _emit(report, args.out)
    if args.summary_out:
        write_text(args.summary_out, render_differential_summary(report))
    if args.runner_result_out:
        record = build_differential_runner_result(report)
        write_text(args.runner_result_out, dump_json(record))
    if args.gate and report["gate_failures"]:
        for failure in report["gate_failures"]:
            print("gate: %s" % failure, file=sys.stderr)
        return 1
    return 0


def cmd_oracle_observations(args: argparse.Namespace) -> int:
    store = _store(args.root)
    document = build_oracle_observation(args.root)
    errors = store.validate(document, OBSERVATION_SCHEMA_NAME)
    if errors:
        raise CorpusError(
            "oracle observation violates %s: %s"
            % (OBSERVATION_SCHEMA_NAME, "; ".join(errors[:10]))
        )
    _emit(document, args.out)
    return 0


def cmd_adapt_rust(args: argparse.Namespace) -> int:
    document = adapt_rust_parity_report(
        args.input,
        package_version=args.package_version,
        runtime_version=args.runtime_version,
    )
    store = _store(args.root)
    errors = store.validate(document, OBSERVATION_SCHEMA_NAME)
    if errors:
        raise CorpusError(
            "adapted observation violates %s: %s"
            % (OBSERVATION_SCHEMA_NAME, "; ".join(errors[:10]))
        )
    _emit(document, args.out)
    return 0


def cmd_native_lanes(args: argparse.Namespace) -> int:
    store = _store(args.root)
    if args.observations:
        from conformance.inputs import read_json_file

        document = read_json_file(args.observations)
        errors = validate_native_lane_document(document, store)
        if errors:
            raise CorpusError(
                "%s does not satisfy %s: %s"
                % (args.observations, NATIVE_LANE_SCHEMA_NAME, "; ".join(errors[:10]))
            )
    else:
        document, _reason = run_native_lane_diff(
            args.root,
            ruby_executable=args.ruby,
            script=args.script,
            timeout=args.timeout,
        )
        errors = validate_native_lane_document(document, store)
        if errors:
            raise CorpusError(
                "native lane document violates %s: %s"
                % (NATIVE_LANE_SCHEMA_NAME, "; ".join(errors[:10]))
            )
    _emit(document, args.out)
    if args.summary_out:
        write_text(args.summary_out, render_native_lane_summary(document))
    if args.gate:
        failures = native_lane_gate_failures(
            document, require_native=args.require_native
        )
        if failures:
            for failure in failures:
                print("gate: %s" % failure, file=sys.stderr)
            return 1
    return 0


def cmd_promote(args: argparse.Namespace) -> int:
    document, errors = build_promotion_evidence(
        args.root,
        inventory_path=args.parity_inventory,
        report_path=args.report,
        verified=args.verified,
    )
    _emit(document, args.out)
    if args.summary_out:
        write_text(args.summary_out, render_promotion_summary(document))
    if args.gate and (document["gate_failures"] or errors):
        for failure in document["gate_failures"]:
            print("gate: %s" % failure, file=sys.stderr)
        for error in errors:
            print("error: %s" % error, file=sys.stderr)
        return 1
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    store = _store(args.root)
    targets = [
        ("coverage_map", args.coverage_map, "feature-coverage-map.schema.json"),
        ("coverage_report", args.coverage_report, COVERAGE_REPORT_SCHEMA_NAME),
        ("observation", args.observation, OBSERVATION_SCHEMA_NAME),
        ("parity_report", args.parity_report, PARITY_REPORT_SCHEMA_NAME),
        ("native_lanes", args.native_lanes, NATIVE_LANE_SCHEMA_NAME),
        ("promotion", args.promotion, PROMOTION_SCHEMA_NAME),
    ]
    from conformance.inputs import read_json_file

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
            for error in errors[:20]:
                print("  - %s" % error, file=sys.stderr)
        else:
            print("OK: %s satisfies %s" % (path, schema_name))
    if checked == 0:
        print(
            "error: supply at least one of --coverage-map, --coverage-report, "
            "--observation, --parity-report, --native-lanes, --promotion",
            file=sys.stderr,
        )
        return 2
    return 1 if failed else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="parity_harness.py",
        description="Coverage, differential replay, native lane and promotion evidence harness.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    coverage = commands.add_parser(
        "coverage", help="Validate the feature coverage map and emit a report."
    )
    coverage.add_argument("--root", default=ROOT_DIR)
    coverage.add_argument("--parity-inventory", metavar="PATH")
    coverage.add_argument("--coverage-map", metavar="PATH")
    coverage.add_argument("--out", metavar="PATH")
    coverage.add_argument("--summary-out", metavar="PATH")
    coverage.add_argument("--gate", action="store_true")
    coverage.set_defaults(handler=cmd_coverage)

    differential = commands.add_parser(
        "differential", help="Build the Ruby <-> Rust differential report."
    )
    differential.add_argument("--root", default=ROOT_DIR)
    differential.add_argument("--parity-inventory", metavar="PATH")
    differential.add_argument("--coverage-map", metavar="PATH")
    differential.add_argument(
        "--ruby-observations",
        nargs="+",
        action="extend",
        metavar="PATH",
        help="lutaml-case-observation-v1 JSON files or directories (repeatable).",
    )
    differential.add_argument(
        "--rust-observations",
        nargs="+",
        action="extend",
        metavar="PATH",
        help="Rust lutaml-case-observation-v1 JSON files or directories.",
    )
    differential.add_argument(
        "--rust-parity-report",
        nargs="+",
        action="extend",
        metavar="PATH",
        help="lutaml-rs target/parity/report.json file(s) to adapt.",
    )
    differential.add_argument(
        "--run-ruby",
        action="store_true",
        help="Run runners/ruby/replay.rb to produce the Ruby observation.",
    )
    differential.add_argument(
        "--oracle-ruby",
        action="store_true",
        help="Use the pinned Ruby oracle corpus goldens as the Ruby observation.",
    )
    differential.add_argument("--ruby", default="ruby", metavar="PATH")
    differential.add_argument("--ruby-revision", metavar="SHA")
    differential.add_argument("--packages", nargs="+", metavar="NAME")
    differential.add_argument("--timeout", type=int, default=300)
    differential.add_argument(
        "--rust-package-version", default="unknown", metavar="VERSION"
    )
    differential.add_argument(
        "--rust-runtime-version", default="unknown", metavar="VERSION"
    )
    differential.add_argument("--source-revision")
    differential.add_argument("--generated-at")
    differential.add_argument("--out", metavar="PATH")
    differential.add_argument("--summary-out", metavar="PATH")
    differential.add_argument("--runner-result-out", metavar="PATH")
    differential.add_argument("--gate", action="store_true")
    differential.set_defaults(handler=cmd_differential)

    oracle = commands.add_parser(
        "oracle-observations",
        help="Emit the Ruby oracle observation from the pinned corpus goldens.",
    )
    oracle.add_argument("--root", default=ROOT_DIR)
    oracle.add_argument("--out", metavar="PATH")
    oracle.set_defaults(handler=cmd_oracle_observations)

    adapt = commands.add_parser(
        "adapt-rust", help="Adapt a lutaml-rs parity report into an observation document."
    )
    adapt.add_argument("--root", default=ROOT_DIR)
    adapt.add_argument("--input", required=True, metavar="PATH")
    adapt.add_argument("--package-version", default="unknown")
    adapt.add_argument("--runtime-version", default="unknown")
    adapt.add_argument("--out", metavar="PATH")
    adapt.set_defaults(handler=cmd_adapt_rust)

    native = commands.add_parser(
        "native-lanes", help="Run the native vs pure-Ruby KV lane differential."
    )
    native.add_argument("--root", default=ROOT_DIR)
    native.add_argument("--ruby", default="ruby", metavar="PATH")
    native.add_argument("--script", metavar="PATH")
    native.add_argument("--timeout", type=int, default=120)
    native.add_argument(
        "--observations",
        metavar="PATH",
        help="A supplied lutaml-native-lane-diff-v1 JSON document.",
    )
    native.add_argument("--out", metavar="PATH")
    native.add_argument("--summary-out", metavar="PATH")
    native.add_argument("--gate", action="store_true")
    native.add_argument("--require-native", action="store_true")
    native.set_defaults(handler=cmd_native_lanes)

    promote = commands.add_parser(
        "promote", help="Emit promotion evidence from a parity harness report."
    )
    promote.add_argument("--root", default=ROOT_DIR)
    promote.add_argument("--parity-inventory", metavar="PATH")
    promote.add_argument("--report", required=True, metavar="PATH")
    promote.add_argument("--verified", metavar="YYYY-MM-DD")
    promote.add_argument("--out", metavar="PATH")
    promote.add_argument("--summary-out", metavar="PATH")
    promote.add_argument("--gate", action="store_true")
    promote.set_defaults(handler=cmd_promote)

    validate = commands.add_parser(
        "validate", help="Validate parity harness documents against their schemas."
    )
    validate.add_argument("--root", default=ROOT_DIR)
    validate.add_argument("--coverage-map", metavar="PATH")
    validate.add_argument("--coverage-report", metavar="PATH")
    validate.add_argument("--observation", metavar="PATH")
    validate.add_argument("--parity-report", metavar="PATH")
    validate.add_argument("--native-lanes", metavar="PATH")
    validate.add_argument("--promotion", metavar="PATH")
    validate.set_defaults(handler=cmd_validate)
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
