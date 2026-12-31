#!/usr/bin/env python3
"""Tests for the conformance report, schema validation, and certification."""

from __future__ import annotations

import copy
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from functools import lru_cache

ROOT = pathlib.Path(__file__).resolve().parent.parent
TOOLS = ROOT / "tools"
FIXTURES = ROOT / "tests" / "fixtures"
CLI = str(TOOLS / "conformance_report.py")
sys.path.insert(0, str(TOOLS))

from conformance.certify import (  # noqa: E402
    certify_records,
    report_certification,
)
from conformance.corpus import (  # noqa: E402
    CorpusError,
    analyze_corpus,
    parse_parity_inventory,
    sha256_bytes,
    verify_manifest,
)
from conformance.inputs import (  # noqa: E402
    load_benchmarks,
    load_lens_laws,
    load_runner_results,
)
from conformance.report import (  # noqa: E402
    badge_status,
    build_report,
    render_badge_svg,
    render_shields,
    render_summary,
)
from conformance.schema import SchemaStore  # noqa: E402


def run_cli(*args, env=None):
    environment = os.environ.copy()
    environment.pop("GITHUB_SHA", None)
    if env:
        environment.update(env)
    return subprocess.run(
        [sys.executable, CLI, *args],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        env=environment,
    )


def core_case_specs():
    return json.loads(
        (ROOT / "corpus/lml_conformance/core/index.json").read_text(
            encoding="utf-8"
        )
    )["cases"]


def parity_cases():
    return json.loads(
        (ROOT / "corpus/lml_conformance/parity/index.json").read_text(
            encoding="utf-8"
        )
    )["cases"]


def preservation_cases():
    return json.loads(
        (ROOT / "corpus/lml_conformance/preservation/index.json").read_text(
            encoding="utf-8"
        )
    )["cases"]


def refusal_entries():
    return json.loads(
        (ROOT / "corpus/lml_conformance/r2_refusals.json").read_text(
            encoding="utf-8"
        )
    )


def core_case_results(status="PASS"):
    results = []
    for case in core_case_specs():
        item = {"id": case["id"], "status": status}
        expected_error = case.get("expected_error")
        if expected_error and status == "PASS":
            item["reason"] = expected_error["reason"]
        results.append(item)
    return results


def full_cases():
    cases = core_case_results()
    for case in parity_cases():
        cases.append({"id": case["id"], "status": "PASS"})
    for case in preservation_cases():
        cases.append({"id": case["id"], "status": "PASS"})
    for entry in refusal_entries():
        item = {"id": entry["name"], "status": "PASS"}
        expected = entry.get("expect")
        if expected:
            item["reason"] = expected["reason"]
        cases.append(item)
    cases.append({"id": "ruby-portable-interop", "status": "PASS"})
    return cases


def make_record(
    profiles=None,
    cases=None,
    results=None,
    status="PASS",
    checks=None,
    platform=None,
    runtime="example",
    package="example-impl",
    package_version="1.0.0",
    runtime_version="3.12.0",
    resource_bounds=None,
):
    if cases is None:
        cases = core_case_results()
    if results is None:
        results = [{"id": case["id"], "status": case["status"]} for case in cases]
    record = {
        "runner_schema": "lutaml-runner-result-v1",
        "schema_version": 1,
        "runtime": runtime,
        "runtime_version": runtime_version,
        "package": package,
        "package_version": package_version,
        "platform": platform
        or {
            "os": "linux",
            "arch": "x86_64",
            "os_version": "ubuntu24.04",
            "label": "ubuntu-latest",
        },
        "suite": {"manifest_suite": 1, "source_revision": None},
        "profiles": profiles
        if profiles is not None
        else ["ruby-native-v1", "portable-exact-json-v1"],
        "status": status,
        "checks": len(results) if checks is None else checks,
        "results": results,
        "cases": cases,
        "errors": [],
    }
    if resource_bounds is not None:
        record["resource_bounds"] = resource_bounds
    return record


def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return path


@lru_cache(maxsize=1)
def certification_context():
    return analyze_corpus(str(ROOT))["certification_context"]


@lru_cache(maxsize=1)
def manifest_summary():
    return verify_manifest(str(ROOT))


def lens_laws_fixture():
    store = SchemaStore(str(ROOT / "schema"))
    return load_lens_laws(str(FIXTURES / "lens_laws.sample.json"), store)


def item_status(implementation, item_id):
    for item in implementation["checklist"]:
        if item["id"] == item_id:
            return item["status"]
    raise AssertionError("missing checklist item %s" % item_id)


def certify_one(record, lens=None):
    if lens is None:
        lens = {
            "status": "unavailable",
            "reason": "not supplied",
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
    document = certify_records(
        [record], certification_context(), manifest_summary(), lens
    )
    return document, document["implementations"][0]


class TestCorpusAnalysis(unittest.TestCase):
    def test_manifest_verifies(self):
        manifest = verify_manifest(str(ROOT))
        self.assertEqual(manifest["suite"], 1)
        self.assertEqual(manifest["files"], 31)
        self.assertTrue(manifest["verified"])
        self.assertRegex(manifest["digest"], r"^sha256:[0-9a-f]{64}$")

    def test_manifest_detects_tampering(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            (root / "corpus").mkdir()
            payload = b"hello\n"
            (root / "corpus/data.txt").write_bytes(payload)
            manifest = {
                "suite": 1,
                "sources": [],
                "files": [
                    {
                        "path": "corpus/data.txt",
                        "sha256": sha256_bytes(payload),
                        "bytes": len(payload),
                    }
                ],
            }
            (root / "manifest.json").write_text(json.dumps(manifest))
            self.assertTrue(verify_manifest(str(root))["verified"])
            (root / "corpus/data.txt").write_bytes(b"changed\n")
            with self.assertRaises(CorpusError) as caught:
                verify_manifest(str(root))
            self.assertIn("checksum mismatch", str(caught.exception))

    def test_corpus_inventory_counts(self):
        analysis = analyze_corpus(str(ROOT))
        corpus = analysis["corpus"]
        self.assertEqual(corpus["cases"]["total"], 32)
        self.assertEqual(
            corpus["cases"]["by_subcorpus"],
            {"core": 5, "parity": 10, "preservation": 17},
        )
        self.assertEqual(corpus["cases"]["by_format"]["json"], 15)
        self.assertEqual(corpus["cases"]["by_format"]["xml"], 10)
        self.assertEqual(corpus["xml_canon_profile"], "expanded-names-text-v1")
        self.assertEqual(corpus["float_vectors"]["count"], 5387)
        self.assertEqual(corpus["portable"]["runtime_samples"]["subjects"], ["kennel", "subject"])
        self.assertEqual(len(corpus["portable"]["bundles"]), 2)
        self.assertEqual(corpus["graph"]["requests"], 44)
        self.assertEqual(corpus["graph"]["responses"], 44)
        self.assertEqual(corpus["xml_kv_parity"]["xml_cases"], 9)
        self.assertEqual(corpus["xml_kv_parity"]["kv_cases"], 11)
        self.assertEqual(corpus["interop"]["outputs"], 3)
        self.assertEqual(
            corpus["interop"]["bundle_checksum"],
            "sha256:cca9fd7d46fb033b11b761bd930acf1186572d58bab3d3bdc91311c9cb13ea32",
        )
        names = [item["name"] for item in corpus["subcorpora"]]
        self.assertEqual(names, ["core", "parity", "preservation"])

    def test_refusal_and_feature_catalogues(self):
        analysis = analyze_corpus(str(ROOT))
        validation = analysis["refusals"]["validation"]
        self.assertEqual(validation["total"], 195)
        self.assertEqual(validation["refused"], 125)
        self.assertEqual(validation["accepted_controls"], 70)
        self.assertEqual(
            validation["by_reason"],
            {
                "invalid_document": 50,
                "non_serializable_default": 43,
                "reserved_member": 29,
                "unsupported_mapping": 3,
            },
        )
        self.assertEqual(validation["by_kind"], {"bundle": 10, "document": 185})
        self.assertEqual(len(validation["catalogue"]), 125)
        self.assertEqual(len(validation["controls"]), 70)
        export = analysis["refusals"]["export"]
        self.assertEqual(export["count"], 10)
        self.assertEqual(export["by_reason"]["unsupported_format"], 5)
        parity_features = analysis["features"]["parity"]
        self.assertEqual(len(parity_features["declared"]), 21)
        self.assertEqual(parity_features["cases"]["format.json"], ["vase-json"])
        context = analysis["certification_context"]
        self.assertEqual(
            context["core_profiles"],
            {
                "portable-exact-json-v1": ["core-json-portable-exact"],
                "ruby-native-v1": [
                    "core-json",
                    "core-xml-tree",
                    "core-xml-bytes",
                    "core-json-invalid",
                ],
            },
        )
        self.assertEqual(
            context["interop"]["bundle_checksum"],
            "sha256:cca9fd7d46fb033b11b761bd930acf1186572d58bab3d3bdc91311c9cb13ea32",
        )


class TestParityInventory(unittest.TestCase):
    def test_parses_fixture(self):
        parsed = parse_parity_inventory(
            (FIXTURES / "parity_inventory.mini.yaml").read_text(encoding="utf-8")
        )
        self.assertEqual(parsed["schema_version"], 1)
        self.assertEqual(parsed["baseline"]["ruby_commit"], "abc123")
        self.assertEqual(parsed["counts"]["total"], 3)
        self.assertEqual(
            parsed["counts"]["by_status"],
            {"missing": 1, "partial": 1, "passing": 1},
        )
        self.assertEqual(
            parsed["counts"]["by_area"],
            {"formats": 1, "types": 1, "xml": 1},
        )
        features = {item["id"]: item for item in parsed["features"]}
        self.assertEqual(features["type.boolean"]["area"], "types")
        self.assertEqual(features["type.boolean"]["open_task"], "builtin-follow-ups.adoc#scalar")

    def test_rejects_duplicate_ids(self):
        text = (FIXTURES / "parity_inventory.mini.yaml").read_text(
            encoding="utf-8"
        )
        duplicated = text.replace('"format.json"', '"type.boolean"')
        with self.assertRaises(CorpusError):
            parse_parity_inventory(duplicated)

    def test_rejects_unknown_status(self):
        text = (FIXTURES / "parity_inventory.mini.yaml").read_text(
            encoding="utf-8"
        ).replace('"passing"', '"done"')
        with self.assertRaises(CorpusError):
            parse_parity_inventory(text)


class TestReportBuild(unittest.TestCase):
    def test_unavailable_sections_are_explicit(self):
        report = build_report(str(ROOT), source_revision="test-rev")
        self.assertEqual(report["report_schema"], "lutaml-conformance-report-v1")
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["runs"]["status"], "unavailable")
        self.assertIn("--results", report["runs"]["reason"])
        self.assertEqual(report["lens_laws"]["status"], "unavailable")
        self.assertIn("--lens-laws", report["lens_laws"]["reason"])
        self.assertEqual(report["benchmarks"]["status"], "unavailable")
        self.assertIn("--benchmarks", report["benchmarks"]["reason"])
        self.assertEqual(report["parity"]["inventory"]["status"], "unavailable")
        self.assertIn(
            "--parity-inventory", report["parity"]["inventory"]["reason"]
        )
        self.assertEqual(
            report["parity"]["inventory"]["expected"]["revision"],
            "ef775ef2bede33354163a5c10f99c9dbf1517d46",
        )
        self.assertEqual(report["platforms"], [])
        self.assertEqual(report["versions"]["runtimes"], [])
        self.assertEqual(report["certification"]["status"], "unavailable")
        self.assertEqual(report["certification"]["implementations"], [])
        self.assertIsNone(report["suite"]["generated_at"])
        self.assertEqual(report["suite"]["source_revision"], "test-rev")

    def test_report_is_deterministic(self):
        first = build_report(str(ROOT), source_revision="test-rev")
        second = build_report(str(ROOT), source_revision="test-rev")
        self.assertEqual(
            json.dumps(first, indent=2, ensure_ascii=False),
            json.dumps(second, indent=2, ensure_ascii=False),
        )
        self.assertEqual(render_summary(first), render_summary(second))
        self.assertEqual(render_badge_svg(first), render_badge_svg(second))

    def test_input_order_does_not_change_report(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = pathlib.Path(directory)
            first = write_json(
                temp / "a.json",
                make_record(runtime="alpha", package="a", platform={"os": "linux", "arch": "x86_64"}),
            )
            second = write_json(
                temp / "b.json",
                make_record(runtime="beta", package="b", platform={"os": "macos", "arch": "arm64"}),
            )
            report_a = build_report(
                str(ROOT),
                results=[str(first), str(second)],
                source_revision="test-rev",
            )
            report_b = build_report(
                str(ROOT),
                results=[str(second), str(first)],
                source_revision="test-rev",
            )
            self.assertEqual(report_a, report_b)
            self.assertEqual(
                [row["runtime"] for row in report_a["platforms"]],
                ["alpha", "beta"],
            )

    def test_generated_at_is_validated_and_optional(self):
        report = build_report(
            str(ROOT),
            source_revision="test-rev",
            generated_at="2026-12-31T00:00:00Z",
        )
        self.assertEqual(report["suite"]["generated_at"], "2026-12-31T00:00:00Z")
        with self.assertRaises(CorpusError):
            build_report(
                str(ROOT), source_revision="test-rev", generated_at="yesterday"
            )

    def test_all_inputs_reported(self):
        with tempfile.TemporaryDirectory() as directory:
            result = write_json(
                pathlib.Path(directory) / "result.json",
                make_record(runtime="example"),
            )
            report_path = pathlib.Path(directory) / "report.json"
            summary_path = pathlib.Path(directory) / "summary.md"
            shields_path = pathlib.Path(directory) / "badge.json"
            svg_path = pathlib.Path(directory) / "badge.svg"
            completed = run_cli(
                "build",
                "--results",
                str(result),
                "--lens-laws",
                str(FIXTURES / "lens_laws.sample.json"),
                "--benchmarks",
                str(FIXTURES / "benchmarks.sample.json"),
                "--parity-inventory",
                str(FIXTURES / "parity_inventory.mini.yaml"),
                "--source-revision",
                "test-rev",
                "--out",
                str(report_path),
                "--summary-out",
                str(summary_path),
                "--shields-out",
                str(shields_path),
                "--badge-out",
                str(svg_path),
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["runs"]["status"], "reported")
            self.assertEqual(report["runs"]["summary"]["total"], 1)
            self.assertEqual(report["runs"]["summary"]["passed"], 1)
            self.assertEqual(report["lens_laws"]["status"], "reported")
            self.assertEqual(report["lens_laws"]["summary"]["total"], 5)
            self.assertEqual(report["lens_laws"]["summary"]["pass"], 5)
            self.assertEqual(report["lens_laws"]["summary"]["asserted"], 46)
            self.assertEqual(report["lens_laws"]["summary"]["opted_out"], 3)
            self.assertEqual(report["benchmarks"]["status"], "reported")
            self.assertEqual(len(report["benchmarks"]["inputs"]), 2)
            self.assertEqual(len(report["benchmarks"]["results"]), 2)
            self.assertEqual(report["parity"]["inventory"]["status"], "reported")
            self.assertEqual(
                report["parity"]["inventory"]["counts"]["total"], 3
            )
            self.assertEqual(report["certification"]["status"], "certified")
            self.assertEqual(report["platforms"][0]["runtime"], "example")
            self.assertEqual(report["versions"]["runtimes"][0]["runs"], 1)
            summary = summary_path.read_text(encoding="utf-8")
            self.assertIn("# LutaML conformance report", summary)
            self.assertIn("Lens laws", summary)
            self.assertIn("Benchmark inputs", summary)
            self.assertIn("Parity inventory", summary)
            self.assertIn("Refusal catalogue", summary)
            self.assertIn("| example 1.0.0 | core-profile-cases | yes | pass |", summary)
            shields = json.loads(shields_path.read_text(encoding="utf-8"))
            self.assertEqual(shields["message"], "certified · 1 runtime")
            self.assertEqual(shields["color"], "#4c1")
            svg = svg_path.read_text(encoding="utf-8")
            self.assertIn("LutaML conformance", svg)
            self.assertIn("certified · 1 runtime", svg)

    def test_build_gate_fails_on_failed_run(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = pathlib.Path(directory)
            failed_record = make_record(
                cases=[
                    {"id": "core-json", "status": "FAIL"},
                    *[
                        item
                        for item in core_case_results()
                        if item["id"] != "core-json"
                    ],
                ],
                results=[{"id": "core-json", "status": "FAIL"}],
                status="FAIL",
            )
            result = write_json(temp / "failed.json", failed_record)
            out = temp / "report.json"
            completed = run_cli(
                "build",
                "--results",
                str(result),
                "--source-revision",
                "test-rev",
                "--out",
                str(out),
                "--gate",
            )
            self.assertEqual(completed.returncode, 1)
            self.assertIn("regression:", completed.stderr)
            report = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(report["certification"]["status"], "not-certified")
            self.assertTrue(out.exists())

    def test_results_directory_matches_artifact_layout(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = pathlib.Path(directory)
            results = temp / "results"
            write_json(
                results / "runner-result-ruby-ubuntu-latest-3.4" / "runner-result.json",
                make_record(runtime="ruby", package="lutaml", package_version="0.12.21"),
            )
            write_json(
                results / "runner-result-rust-macos-latest-stable" / "runner-result.json",
                make_record(
                    runtime="rust",
                    package="lutaml-rs",
                    package_version="0.1.5",
                    platform={"os": "macos", "arch": "arm64"},
                    profiles=[],
                    cases=[],
                    results=[{"id": "lml.shop.json", "status": "PASS"}],
                ),
            )
            out = temp / "report.json"
            completed = run_cli(
                "build",
                "--results",
                str(results),
                "--source-revision",
                "test-rev",
                "--out",
                str(out),
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            report = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(report["runs"]["summary"]["total"], 2)
            self.assertEqual(report["certification"]["status"], "incomplete")
            self.assertEqual(
                report["certification"]["summary"],
                {
                    "implementations": 2,
                    "certified": 1,
                    "incomplete": 1,
                    "not_certified": 0,
                },
            )
            completed = run_cli("certify", "--results", str(results))
            self.assertEqual(completed.returncode, 1)

    def test_build_gate_fails_on_not_certified_implementation(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = pathlib.Path(directory)
            result = write_json(
                temp / "unknown-profile.json",
                make_record(profiles=["ruby-native-v1", "portable-exact-json-v1", "made-up"]),
            )
            out = temp / "report.json"
            completed = run_cli(
                "build",
                "--results",
                str(result),
                "--source-revision",
                "test-rev",
                "--out",
                str(out),
                "--gate",
            )
            self.assertEqual(completed.returncode, 1)
            self.assertIn("is not certified", completed.stderr)


class TestSchemaValidation(unittest.TestCase):
    def test_generated_report_validates(self):
        with tempfile.TemporaryDirectory() as directory:
            out = pathlib.Path(directory) / "report.json"
            completed = run_cli(
                "build", "--source-revision", "test-rev", "--out", str(out)
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            checked = run_cli("validate", "--report", str(out))
            self.assertEqual(checked.returncode, 0, checked.stderr)
            self.assertIn("OK:", checked.stdout)

    def test_report_mutations_are_rejected(self):
        store = SchemaStore(str(ROOT / "schema"))
        report = build_report(str(ROOT), source_revision="test-rev")
        self.assertEqual(store.validate(report, "conformance-report.schema.json"), [])
        missing = copy.deepcopy(report)
        del missing["runs"]
        self.assertTrue(store.validate(missing, "conformance-report.schema.json"))
        version = copy.deepcopy(report)
        version["schema_version"] = 2
        self.assertTrue(store.validate(version, "conformance-report.schema.json"))
        extra = copy.deepcopy(report)
        extra["unexpected"] = True
        self.assertTrue(store.validate(extra, "conformance-report.schema.json"))
        wrong_type = copy.deepcopy(report)
        wrong_type["corpus"]["cases"]["total"] = "32"
        self.assertTrue(store.validate(wrong_type, "conformance-report.schema.json"))
        invalid_digest = copy.deepcopy(report)
        invalid_digest["suite"]["manifest"]["digest"] = "sha256:nothex"
        self.assertTrue(store.validate(invalid_digest, "conformance-report.schema.json"))

    def test_runner_result_schema_validation(self):
        store = SchemaStore(str(ROOT / "schema"))
        record = make_record()
        self.assertEqual(store.validate(record, "runner-result.schema.json"), [])
        bad_status = copy.deepcopy(record)
        bad_status["status"] = "OK"
        errors = store.validate(bad_status, "runner-result.schema.json")
        self.assertTrue(any("$.status" in error for error in errors))
        extra_field = copy.deepcopy(record)
        extra_field["notes"] = "not in contract"
        self.assertTrue(store.validate(extra_field, "runner-result.schema.json"))
        partial_bounds = copy.deepcopy(record)
        partial_bounds["resource_bounds"] = {"max_input_bytes": 1024}
        self.assertTrue(store.validate(partial_bounds, "runner-result.schema.json"))
        booleans = copy.deepcopy(record)
        booleans["platform"]["os"] = False
        errors = store.validate(booleans, "runner-result.schema.json")
        self.assertTrue(any("$.platform.os" in error for error in errors))

    def test_nested_runner_record_is_validated_through_report_ref(self):
        store = SchemaStore(str(ROOT / "schema"))
        report = build_report(str(ROOT), source_revision="test-rev")
        with tempfile.TemporaryDirectory() as directory:
            path = write_json(pathlib.Path(directory) / "record.json", make_record())
            records = load_runner_results([str(path)], store)
        report["runs"]["status"] = "reported"
        report["runs"]["records"] = records
        self.assertEqual(
            store.validate(report, "conformance-report.schema.json"), []
        )
        broken = copy.deepcopy(report)
        broken["runs"]["records"][0]["checks"] = -1
        errors = store.validate(broken, "conformance-report.schema.json")
        self.assertTrue(any("$.runs.records[0].checks" in error for error in errors))

    def test_load_runner_results_rejects_checks_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_json(
                pathlib.Path(directory) / "bad.json", make_record(checks=99)
            )
            with self.assertRaises(CorpusError) as caught:
                load_runner_results([str(path)], SchemaStore(str(ROOT / "schema")))
            self.assertIn("checks=99", str(caught.exception))

    def test_load_runner_results_rejects_invalid_json(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "broken.json"
            path.write_text("{not json", encoding="utf-8")
            with self.assertRaises(CorpusError):
                load_runner_results([str(path)], SchemaStore(str(ROOT / "schema")))

    def test_validate_cli_failures(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_json(
                pathlib.Path(directory) / "bad.json",
                make_record(status="OK"),
            )
            completed = run_cli("validate", "--runner-result", str(path))
            self.assertEqual(completed.returncode, 1)
            self.assertIn("FAIL:", completed.stderr)


class TestCertification(unittest.TestCase):
    def test_core_pass_is_certified(self):
        document, implementation = certify_one(make_record())
        self.assertEqual(document["status"], "certified")
        self.assertEqual(implementation["status"], "certified")
        self.assertEqual(implementation["runs"], 1)
        self.assertEqual(item_status(implementation, "core-profile-cases"), "pass")
        self.assertEqual(item_status(implementation, "checks-passed"), "pass")
        self.assertEqual(item_status(implementation, "parity-profile"), "not-claimed")
        self.assertEqual(item_status(implementation, "named-refusals"), "not-claimed")
        self.assertEqual(item_status(implementation, "lens-laws"), "not-claimed")
        self.assertEqual(item_status(implementation, "resource-bounds"), "not-claimed")

    def test_missing_required_case_is_incomplete(self):
        cases = [
            item for item in core_case_results() if item["id"] != "core-xml-tree"
        ]
        _, implementation = certify_one(make_record(cases=cases))
        self.assertEqual(implementation["status"], "incomplete")
        self.assertEqual(item_status(implementation, "core-profile-cases"), "missing")
        self.assertIn("core-xml-tree", implementation["checklist"][3]["evidence"])

    def test_failed_required_case_is_not_certified(self):
        cases = core_case_results()
        cases[0] = {"id": "core-json", "status": "FAIL"}
        results = [{"id": "core-json", "status": "FAIL"}]
        _, implementation = certify_one(
            make_record(cases=cases, results=results, status="FAIL")
        )
        self.assertEqual(implementation["status"], "not-certified")
        self.assertEqual(item_status(implementation, "core-profile-cases"), "fail")
        self.assertEqual(item_status(implementation, "checks-passed"), "fail")

    def test_optional_claims_all_pass(self):
        claimed = [
            "ruby-native-v1",
            "portable-exact-json-v1",
            "lml-parity-v1",
            "lml-preservation-v1",
            "lml-refusals-v1",
            "lml-interop-v1",
            "lml-lens-laws-v1",
        ]
        bounds = {
            "max_input_bytes": 16777216,
            "max_tree_depth": 65536,
            "max_collection_length": 65536,
            "max_recursion_depth": 1024,
            "max_nodes": 1000000,
        }
        cases = full_cases()
        results = [{"id": case["id"], "status": "PASS"} for case in cases]
        document, implementation = certify_one(
            make_record(
                profiles=claimed,
                cases=cases,
                results=results,
                resource_bounds=bounds,
            ),
            lens=lens_laws_fixture(),
        )
        self.assertEqual(implementation["status"], "certified")
        self.assertEqual(item_status(implementation, "parity-profile"), "pass")
        self.assertEqual(item_status(implementation, "preservation-profile"), "pass")
        self.assertEqual(item_status(implementation, "named-refusals"), "pass")
        self.assertEqual(item_status(implementation, "portable-interop"), "pass")
        self.assertEqual(item_status(implementation, "lens-laws"), "pass")
        self.assertEqual(item_status(implementation, "resource-bounds"), "pass")
        self.assertIn("125 named refusal(s)", implementation["checklist"][7]["evidence"])
        document_ref = report_certification(document)
        self.assertEqual(document_ref["summary"]["certified"], 1)

    def test_named_refusal_requires_matching_reason(self):
        claimed = ["ruby-native-v1", "portable-exact-json-v1", "lml-refusals-v1"]
        cases = full_cases()
        for case in cases:
            if case["id"] == "name_foo?":
                case["reason"] = "wrong_reason"
        results = [{"id": case["id"], "status": "PASS"} for case in cases]
        _, implementation = certify_one(
            make_record(profiles=claimed, cases=cases, results=results)
        )
        self.assertEqual(implementation["status"], "not-certified")
        self.assertEqual(item_status(implementation, "named-refusals"), "fail")
        evidence = [
            item["evidence"]
            for item in implementation["checklist"]
            if item["id"] == "named-refusals"
        ][0]
        self.assertIn("name_foo?", evidence)
        self.assertIn("wrong_reason", evidence)

    def test_claimed_parity_missing_case_is_incomplete(self):
        claimed = [
            "ruby-native-v1",
            "portable-exact-json-v1",
            "lml-parity-v1",
        ]
        cases = core_case_results() + [
            {"id": case["id"], "status": "PASS"}
            for case in parity_cases()
            if case["id"] != "vase-lml"
        ]
        results = [{"id": case["id"], "status": "PASS"} for case in cases]
        _, implementation = certify_one(
            make_record(profiles=claimed, cases=cases, results=results)
        )
        self.assertEqual(implementation["status"], "incomplete")
        self.assertEqual(item_status(implementation, "parity-profile"), "missing")
        self.assertIn("vase-lml", implementation["checklist"][5]["evidence"])

    def test_claimed_lens_laws_without_results_is_incomplete(self):
        claimed = [
            "ruby-native-v1",
            "portable-exact-json-v1",
            "lml-lens-laws-v1",
        ]
        _, implementation = certify_one(make_record(profiles=claimed))
        self.assertEqual(implementation["status"], "incomplete")
        self.assertEqual(item_status(implementation, "lens-laws"), "missing")

    def test_lens_law_failure_is_not_certified(self):
        lens = lens_laws_fixture()
        lens["results"][0]["failures"] = ["[get_put] mismatch"]
        lens["results"][0]["status"] = "fail"
        lens["summary"]["pass"] = 4
        lens["summary"]["fail"] = 1
        claimed = [
            "ruby-native-v1",
            "portable-exact-json-v1",
            "lml-lens-laws-v1",
        ]
        _, implementation = certify_one(make_record(profiles=claimed), lens=lens)
        self.assertEqual(implementation["status"], "not-certified")
        self.assertEqual(item_status(implementation, "lens-laws"), "fail")

    def test_lens_law_empty_result_is_incomplete(self):
        lens = lens_laws_fixture()
        lens["results"][0]["asserted"] = 0
        lens["results"][0]["opted_out"] = 0
        lens["results"][0]["status"] = "empty"
        claimed = [
            "ruby-native-v1",
            "portable-exact-json-v1",
            "lml-lens-laws-v1",
        ]
        _, implementation = certify_one(make_record(profiles=claimed), lens=lens)
        self.assertEqual(implementation["status"], "incomplete")
        self.assertEqual(item_status(implementation, "lens-laws"), "missing")

    def test_unknown_profile_is_not_certified(self):
        _, implementation = certify_one(
            make_record(
                profiles=[
                    "ruby-native-v1",
                    "portable-exact-json-v1",
                    "made-up-profile",
                ]
            )
        )
        self.assertEqual(implementation["status"], "not-certified")
        self.assertEqual(item_status(implementation, "profile-declarations"), "fail")

    def test_no_core_profile_is_incomplete(self):
        _, implementation = certify_one(make_record(profiles=["lml-interop-v1"]))
        self.assertEqual(implementation["status"], "incomplete")
        self.assertEqual(item_status(implementation, "core-profile-cases"), "missing")

    def test_one_run_missing_case_makes_implementation_incomplete(self):
        records = [
            make_record(
                platform={"os": "linux", "arch": "x86_64"},
                runtime_version="3.12.0",
            ),
            make_record(
                platform={"os": "macos", "arch": "arm64"},
                runtime_version="3.12.0",
                cases=[
                    item
                    for item in core_case_results()
                    if item["id"] != "core-json-invalid"
                ],
            ),
        ]
        document = certify_records(
            records, certification_context(), manifest_summary(), lens_laws_fixture()
        )
        implementation = document["implementations"][0]
        self.assertEqual(implementation["runs"], 2)
        self.assertEqual(implementation["status"], "incomplete")
        self.assertEqual(item_status(implementation, "core-profile-cases"), "missing")

    def test_separate_implementations_are_grouped(self):
        records = [
            make_record(runtime="alpha", package="a"),
            make_record(runtime="beta", package="b"),
        ]
        document = certify_records(
            records, certification_context(), manifest_summary(), lens_laws_fixture()
        )
        self.assertEqual(document["status"], "certified")
        self.assertEqual(
            [item["runtime"] for item in document["implementations"]],
            ["alpha", "beta"],
        )
        self.assertEqual(
            [item["package"] for item in document["implementations"]],
            ["a", "b"],
        )

    def test_certify_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = pathlib.Path(directory)
            passed = write_json(temp / "pass.json", make_record())
            cert_out = temp / "cert.json"
            completed = run_cli(
                "certify", "--results", str(passed), "--out", str(cert_out)
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertIn("status: certified", completed.stdout)
            document = json.loads(cert_out.read_text(encoding="utf-8"))
            self.assertEqual(document["certification_schema"], "lutaml-certification-v1")
            checked = run_cli("validate", "--certification", str(cert_out))
            self.assertEqual(checked.returncode, 0, checked.stderr)

            cases = [
                item
                for item in core_case_results()
                if item["id"] != "core-json-portable-exact"
            ]
            incomplete = write_json(
                temp / "incomplete.json", make_record(cases=cases)
            )
            failed = run_cli("certify", "--results", str(incomplete))
            self.assertEqual(failed.returncode, 1)
            self.assertIn("incomplete", failed.stdout)

    def test_certify_from_report_uses_report_lens_laws(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = pathlib.Path(directory)
            claimed = [
                "ruby-native-v1",
                "portable-exact-json-v1",
                "lml-lens-laws-v1",
            ]
            result = write_json(
                temp / "result.json", make_record(profiles=claimed)
            )
            report_path = temp / "report.json"
            built = run_cli(
                "build",
                "--results",
                str(result),
                "--lens-laws",
                str(FIXTURES / "lens_laws.sample.json"),
                "--source-revision",
                "test-rev",
                "--out",
                str(report_path),
            )
            self.assertEqual(built.returncode, 0, built.stderr)
            completed = run_cli("certify", "--report", str(report_path))
            self.assertEqual(completed.returncode, 0, completed.stderr)
            document = json.loads(completed.stdout)
            self.assertEqual(document["status"], "certified")
            lens_item = [
                item
                for item in document["implementations"][0]["checklist"]
                if item["id"] == "lens-laws"
            ][0]
            self.assertEqual(lens_item["status"], "pass")


class TestBadgeAndSummary(unittest.TestCase):
    def test_badge_states(self):
        unavailable = build_report(str(ROOT), source_revision="test-rev")
        self.assertEqual(
            badge_status(unavailable),
            {"message": "unavailable", "color": "#9f9f9f"},
        )
        with tempfile.TemporaryDirectory() as directory:
            temp = pathlib.Path(directory)
            passed = write_json(temp / "pass.json", make_record())
            certified = build_report(
                str(ROOT),
                results=[str(passed)],
                source_revision="test-rev",
            )
            self.assertEqual(
                badge_status(certified),
                {"message": "certified · 1 runtime", "color": "#4c1"},
            )
            shields = render_shields(certified)
            self.assertEqual(shields["schemaVersion"], 1)
            self.assertEqual(shields["label"], "LutaML conformance")
            svg = render_badge_svg(certified)
            self.assertIn("<svg", svg)
            self.assertIn("certified · 1 runtime", svg)

            incomplete = write_json(
                temp / "incomplete.json",
                make_record(profiles=[]),
            )
            report = build_report(
                str(ROOT),
                results=[str(incomplete)],
                source_revision="test-rev",
            )
            self.assertEqual(
                badge_status(report),
                {"message": "incomplete · 0/1 certified", "color": "#dfb317"},
            )

            failed_record = make_record(
                cases=[{"id": "core-json", "status": "FAIL"}],
                results=[{"id": "core-json", "status": "FAIL"}],
                status="FAIL",
            )
            failed = write_json(temp / "failed.json", failed_record)
            report = build_report(
                str(ROOT),
                results=[str(failed)],
                source_revision="test-rev",
            )
            self.assertEqual(
                badge_status(report),
                {"message": "not certified", "color": "#e05d44"},
            )

    def test_badge_cli_outputs(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = pathlib.Path(directory)
            report_path = temp / "report.json"
            completed = run_cli(
                "build", "--source-revision", "test-rev", "--out", str(report_path)
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            svg = temp / "badge.svg"
            shields = temp / "badge.json"
            generated = run_cli(
                "badge",
                "--report",
                str(report_path),
                "--svg-out",
                str(svg),
                "--shields-out",
                str(shields),
            )
            self.assertEqual(generated.returncode, 0, generated.stderr)
            self.assertIn("<svg", svg.read_text(encoding="utf-8"))
            data = json.loads(shields.read_text(encoding="utf-8"))
            self.assertEqual(data["message"], "unavailable")

    def test_summary_renders_unavailable_report(self):
        report = build_report(str(ROOT), source_revision="test-rev")
        summary = render_summary(report)
        self.assertIn("# LutaML conformance report", summary)
        self.assertIn("_No runner results were supplied._", summary)
        self.assertIn("unavailable", summary)
        self.assertIn("Validation refusals: 125 refused, 70 accepted controls of 195 cases", summary)


class TestIndependentExample(unittest.TestCase):
    def test_example_runner_certifies(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = pathlib.Path(directory)
            result = temp / "runner-result.json"
            runner = ROOT / "examples/independent-implementation/runner.py"
            completed = subprocess.run(
                [sys.executable, str(runner), "--result", str(result)],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            data = json.loads(result.read_text(encoding="utf-8"))
            self.assertEqual(data["runner_schema"], "lutaml-runner-result-v1")
            self.assertEqual(data["status"], "PASS")
            checked = run_cli("validate", "--runner-result", str(result))
            self.assertEqual(checked.returncode, 0, checked.stderr)
            certified = run_cli("certify", "--results", str(result))
            self.assertEqual(certified.returncode, 0, certified.stderr)
            document = json.loads(certified.stdout)
            self.assertEqual(document["status"], "certified")
            self.assertEqual(
                document["implementations"][0]["runtime"],
                "python-stdlib-example",
            )
            report_path = temp / "report.json"
            built = run_cli(
                "build",
                "--results",
                str(result),
                "--source-revision",
                "test-rev",
                "--out",
                str(report_path),
            )
            self.assertEqual(built.returncode, 0, built.stderr)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["certification"]["status"], "certified")
            core_evidence = [
                item["evidence"]
                for item in report["certification"]["implementations"][0]["checklist"]
                if item["id"] == "core-profile-cases"
            ][0]
            self.assertIn("5 required case result(s) passed", core_evidence)


class TestInputs(unittest.TestCase):
    def test_benchmarks_fixture(self):
        store = SchemaStore(str(ROOT / "schema"))
        benchmarks = load_benchmarks(
            str(FIXTURES / "benchmarks.sample.json"), store
        )
        self.assertEqual(benchmarks["status"], "reported")
        self.assertEqual([item["id"] for item in benchmarks["inputs"]], ["kv-model-lml", "shop-lml"])
        self.assertEqual(benchmarks["results"][0]["value"], 1.25)

    def test_lens_laws_summary(self):
        lens = lens_laws_fixture()
        self.assertEqual(lens["laws"], [
            "get_put",
            "put_get",
            "put_put",
            "edit_aware_put",
            "complement_stability",
        ])
        self.assertEqual(lens["summary"]["pass"], 5)
        self.assertEqual(lens["summary"]["fail"], 0)

    def test_lens_laws_fixture_schema_rejects_bad_law(self):
        store = SchemaStore(str(ROOT / "schema"))
        data = json.loads(
            (FIXTURES / "lens_laws.sample.json").read_text(encoding="utf-8")
        )
        data["results"][0]["law"] = "unknown_law"
        self.assertTrue(
            store.validate(data, "lens-law-result.schema.json")
        )


if __name__ == "__main__":
    unittest.main()
