#!/usr/bin/env python3
"""Tests for the feature coverage map, differential harness, native lanes, and promotion evidence."""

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
CLI = str(TOOLS / "parity_harness.py")
INVENTORY = str(FIXTURES / "parity_inventory.pinned.yaml")
sys.path.insert(0, str(TOOLS))

from conformance.corpus import (  # noqa: E402
    CorpusError,
    parse_parity_inventory,
    sha256_bytes,
)
from conformance.parity import (  # noqa: E402
    adapt_rust_parity_report,
    build_coverage_report,
    build_differential_report,
    build_differential_runner_result,
    build_oracle_observation,
    build_promotion_evidence,
    compare_case,
    load_parity_program,
    normalize_error,
    output_sha256,
    synthesize_native_skip,
    validate_coverage,
    xml_tree,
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


def write_json(path, data):
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return path


@lru_cache(maxsize=1)
def catalogue():
    return load_parity_program(str(ROOT))


def observation_document(runtime, cases=None):
    """Build a test observation document from real corpus oracle values."""
    cases = cases if cases is not None else catalogue()["cases"]
    include_data = runtime == "rust"
    rows = []
    for case_id in sorted(cases):
        case = cases[case_id]
        expected_error = case.get("expected_error")
        if expected_error is not None:
            error = normalize_error(expected_error, "rust" if runtime == "rust" else None)
            error["class"] = (
                "ContractError" if runtime == "rust" else "Lutaml::Model::Error"
            )
            rows.append(
                {
                    "id": case_id,
                    "status": "error",
                    "output": None,
                    "output_sha256": None,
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
        if include_data and case.get("expected_data") is not None:
            row["data"] = case["expected_data"]
        rows.append(row)
    return {
        "observation_schema": "lutaml-case-observation-v1",
        "schema_version": 1,
        "runtime": runtime,
        "runtime_version": "test",
        "package": "lutaml" if runtime == "ruby" else "lutaml-rs",
        "package_version": "test",
        "platform": None,
        "source_revision": (
            "e8da9859c01dfe0634dd925493380293795aa9e3"
            if runtime == "ruby"
            else "80d2be65160c79274f6f166a4c799389e4e3ba1c"
        ),
        "provenance": {"kind": "test-fixture", "path": None, "sha256": None},
        "cases": rows,
    }


@lru_cache(maxsize=1)
def passing_report_dict():
    return build_differential_report(
        str(ROOT),
        inventory_path=INVENTORY,
        ruby_observation_docs=[observation_document("ruby")],
        rust_observation_docs=[observation_document("rust")],
        rust_package_version="0.1.11",
        rust_runtime_version="1.85.0",
        source_revision="test-rev",
    )


def passing_report():
    return passing_report_dict()


@lru_cache(maxsize=1)
def oracle_report_dict():
    return build_differential_report(
        str(ROOT),
        inventory_path=INVENTORY,
        ruby_observation_docs=[build_oracle_observation(str(ROOT))],
        rust_observation_docs=[observation_document("rust")],
        rust_package_version="0.1.11",
        rust_runtime_version="1.85.0",
        source_revision="test-rev",
    )


def write_observations(directory):
    ruby_path = write_json(pathlib.Path(directory) / "ruby-observation.json", observation_document("ruby"))
    rust_path = write_json(pathlib.Path(directory) / "rust-observation.json", observation_document("rust"))
    return ruby_path, rust_path


class TestInventoryParsing(unittest.TestCase):
    def test_pinned_inventory_parses_115_rows(self):
        parsed = parse_parity_inventory(
            pathlib.Path(INVENTORY).read_text(encoding="utf-8")
        )
        self.assertEqual(parsed["counts"]["total"], 115)
        self.assertEqual(
            parsed["counts"]["by_status"],
            {"missing": 1, "partial": 92, "passing": 6, "ruby-host-only": 16},
        )
        self.assertEqual(parsed["baseline"]["ruby_release"], "v0.12.73")
        self.assertEqual(
            parsed["baseline"]["rust_main_commit"],
            "80d2be65160c79274f6f166a4c799389e4e3ba1c",
        )
        features = {row["id"]: row for row in parsed["features"]}
        self.assertEqual(len(features), 115)
        self.assertEqual(
            features["type.reference"]["tracking_issue"],
            "https://github.com/lutaml/lutaml-rs/issues/125",
        )
        self.assertIn("Generated TOML mappings", features["format.toml"]["scope"])
        evidence = features["collections.sorting"]["promotion_evidence"]
        self.assertIsNotNone(evidence)
        self.assertEqual(evidence["verified"], "2026-12-31")
        self.assertEqual(
            evidence["baselines"]["rust"],
            "80d2be65160c79274f6f166a4c799389e4e3ba1c",
        )
        self.assertIn("collection-sorting/descending-id", evidence["corpus_cases"])
        self.assertTrue(evidence["commands"])
        self.assertEqual(parsed["promotion_policy"]["version"], 1)


class TestCoverageReport(unittest.TestCase):
    def test_coverage_map_validates_against_pinned_inventory(self):
        report = build_coverage_report(str(ROOT), inventory_path=INVENTORY)
        self.assertEqual(report["errors"], [])
        summary = report["summary"]
        self.assertEqual(summary["total"], 115)
        self.assertEqual(summary["differential"], 75)
        self.assertEqual(summary["boundary"], 40)
        self.assertEqual(
            summary["by_boundary_kind"],
            {
                "exporter-refusal": 6,
                "missing": 1,
                "ruby-host-only": 16,
                "tracked-gap": 17,
            },
        )
        self.assertEqual(summary["cases"], 537)
        self.assertEqual(summary["tagged_cases"], 537)
        self.assertEqual(summary["refusals"], 10)
        features = {row["id"]: row for row in report["features"]}
        self.assertEqual(features["format.json"]["disposition"], "differential")
        self.assertEqual(features["format.rdf"]["boundary"]["kind"], "exporter-refusal")
        self.assertEqual(features["transforms.ruby-proc"]["boundary"]["kind"], "ruby-host-only")
        self.assertEqual(features["when-attribute"]["boundary"]["kind"], "missing")
        self.assertEqual(features["library.vcard"]["boundary"]["kind"], "tracked-gap")

    def test_coverage_report_is_deterministic(self):
        first = build_coverage_report(str(ROOT), inventory_path=INVENTORY)
        second = build_coverage_report(str(ROOT), inventory_path=INVENTORY)
        self.assertEqual(
            json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True)
        )

    def test_cli_coverage_validates_schemas_and_gate(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = pathlib.Path(directory)
            out = temp / "coverage.json"
            summary = temp / "coverage.md"
            completed = run_cli(
                "coverage",
                "--parity-inventory",
                INVENTORY,
                "--out",
                str(out),
                "--summary-out",
                str(summary),
                "--gate",
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            report = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(report["coverage_schema"], "lutaml-feature-coverage-v1")
            checked = run_cli("validate", "--coverage-report", str(out))
            self.assertEqual(checked.returncode, 0, checked.stderr)
            self.assertIn("# LutaML feature coverage", summary.read_text(encoding="utf-8"))
            self.assertIn("| format.rdf | partial | exporter-refusal |", summary.read_text(encoding="utf-8"))


class TestCoverageValidationErrors(unittest.TestCase):
    def mutate(self, mutator):
        coverage = json.loads(
            (ROOT / "corpus" / "parity_coverage.json").read_text(encoding="utf-8")
        )
        mutator(coverage)
        handle = tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False, encoding="utf-8"
        )
        try:
            json.dump(coverage, handle)
            handle.close()
            _validated, errors = validate_coverage(
                str(ROOT), inventory_path=INVENTORY, coverage_path=handle.name
            )
            return errors
        finally:
            os.unlink(handle.name)

    def test_untracked_inventory_row_fails(self):
        errors = self.mutate(lambda coverage: coverage["features"].pop("format.json"))
        self.assertTrue(any("untracked inventory feature: format.json" in e for e in errors))

    def test_unknown_coverage_feature_fails(self):
        errors = self.mutate(
            lambda coverage: coverage["features"].__setitem__(
                "invented.feature",
                {"disposition": "differential", "cases": ["core/core-json"]},
            )
        )
        self.assertTrue(any("not in the inventory: invented.feature" in e for e in errors))

    def test_unknown_case_reference_fails(self):
        errors = self.mutate(
            lambda coverage: coverage["features"]["format.json"].__setitem__(
                "cases", ["parity/does-not-exist"]
            )
        )
        self.assertTrue(any("unknown differential case: parity/does-not-exist" in e for e in errors))

    def test_missing_case_tag_fails(self):
        def drop_case(coverage):
            cases = coverage["features"]["type.boolean"]["cases"]
            cases.remove("preservation/typed-enum-valid")
        errors = self.mutate(drop_case)
        self.assertTrue(any("typed-enum-valid" in e and "tag mismatch" in e for e in errors))

    def test_boundary_requires_reason_and_matching_kind(self):
        errors = self.mutate(
            lambda coverage: coverage["features"]["library.vcard"].pop("reason")
        )
        self.assertTrue(any("library.vcard has no reason" in e for e in errors))
        errors = self.mutate(
            lambda coverage: coverage["features"]["library.vcard"].__setitem__(
                "owner_reference", "https://example.invalid/owner"
            )
        )
        self.assertTrue(any("tracked-gap feature library.vcard owner_reference" in e for e in errors))
        errors = self.mutate(
            lambda coverage: coverage["features"]["type.reference"].__setitem__(
                "kind", "tracked-gap"
            )
        )
        self.assertTrue(any("type.reference" in e for e in errors))

    def test_exporter_refusal_reason_must_match(self):
        errors = self.mutate(
            lambda coverage: coverage["features"]["format.rdf"].__setitem__(
                "refusal_reason", "unsupported_type"
            )
        )
        self.assertTrue(any("format.rdf refusal_reason" in e for e in errors))

    def test_inventory_checksum_mismatch_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            altered = pathlib.Path(directory) / "inventory.yaml"
            text = pathlib.Path(INVENTORY).read_text(encoding="utf-8")
            altered.write_text(text.replace('"partial"', '"passing"', 1), encoding="utf-8")
            _validated, errors = validate_coverage(
                str(ROOT), inventory_path=str(altered)
            )
        self.assertTrue(
            any("supplied inventory checksum" in e for e in errors), errors[:5]
        )


class TestCatalogueAndObservations(unittest.TestCase):
    def test_catalogue_has_expected_packages_and_cases(self):
        loaded = catalogue()
        self.assertEqual(len(loaded["cases"]), 537)
        packages = [item["name"] for item in loaded["descriptors"]]
        self.assertEqual(
            packages,
            [
                "core",
                "preservation",
                "parity",
                "builtin-scalars",
                "builtin-parity",
                "model-choices",
                "polymorphic-kennel",
                "collection-sorting",
                "register-resolution",
                "type-substitution",
            ],
        )
        self.assertIn("core/core-json", loaded["cases"])
        self.assertIn("parity/vase-lml", loaded["cases"])
        self.assertIn("builtin-scalars/date-2024-01-01-json", loaded["cases"])
        self.assertIn("builtin-parity/scalars-native-coercion", loaded["cases"])
        self.assertIn("model-choices/Plain-0", loaded["cases"])
        self.assertIn("collection-sorting/descending-id", loaded["cases"])
        self.assertIn("register-resolution/namespace-one-xml", loaded["cases"])
        self.assertIn("type-substitution/substitution-json", loaded["cases"])

    def test_oracle_observation_from_corpus_goldens(self):
        document = build_oracle_observation(str(ROOT))
        store = SchemaStore(str(ROOT / "schema"))
        self.assertEqual(store.validate(document, "case-observation.schema.json"), [])
        self.assertEqual(document["runtime"], "ruby")
        self.assertEqual(document["provenance"]["kind"], "oracle-fixture")
        self.assertEqual(len(document["cases"]), 537)
        cases = {case["id"]: case for case in document["cases"]}
        invalid = cases["core/core-json-invalid"]
        self.assertEqual(invalid["status"], "error")
        self.assertEqual(invalid["error"]["reason"], "invalid_document")
        self.assertEqual(invalid["error"]["model_id"], "LmlConformance::Record@default")
        valid = cases["parity/vase-json"]
        self.assertEqual(valid["status"], "observed")
        self.assertEqual(
            valid["output_sha256"],
            output_sha256(catalogue()["cases"]["parity/vase-json"]["expected_output"]),
        )
        self.assertEqual(
            valid["data"],
            catalogue()["cases"]["parity/vase-json"]["expected_data"],
        )
        facet_error = cases["builtin-parity/scalars-token-combining-invalid"]
        self.assertEqual(facet_error["status"], "error")
        self.assertIn("PatternNotMatchedError", facet_error["error"]["class"])

    def test_rust_parity_report_adapter(self):
        report = {
            "schema_version": 1,
            "provenance": {"rust_revision": "deadbeef" * 5},
            "cases": [
                {
                    "id": "core/core-json",
                    "executed": True,
                    "status": "passing",
                    "actual": {
                        "data": {"count": "42"},
                        "output": '{"label":"café & tea","count":42,"enabled":false}',
                    },
                },
                {
                    "id": "core/core-json-invalid",
                    "executed": True,
                    "status": "passing",
                    "actual": {
                        "error": {
                            "reason": "invalid_document",
                            "model_id": "LmlConformance::Record@default",
                            "format": "json",
                            "location": "/input",
                            "detail": "bad",
                        }
                    },
                },
                {
                    "id": "parity/vase-toml",
                    "executed": False,
                    "status": "failed",
                    "detail": "generated TOML codec requires the `toml` feature",
                },
            ],
        }
        with tempfile.TemporaryDirectory() as directory:
            path = write_json(pathlib.Path(directory) / "report.json", report)
            document = adapt_rust_parity_report(
                str(path), package_version="0.1.11", runtime_version="rustc 1.85.0"
            )
        self.assertEqual(document["runtime"], "rust")
        self.assertEqual(document["source_revision"], "deadbeef" * 5)
        self.assertEqual(document["package_version"], "0.1.11")
        store = SchemaStore(str(ROOT / "schema"))
        self.assertEqual(store.validate(document, "case-observation.schema.json"), [])
        cases = {case["id"]: case for case in document["cases"]}
        self.assertEqual(cases["core/core-json"]["status"], "observed")
        self.assertEqual(cases["core/core-json"]["data"], {"count": "42"})
        self.assertEqual(
            cases["core/core-json"]["output_sha256"],
            output_sha256(cases["core/core-json"]["output"]),
        )
        self.assertEqual(cases["core/core-json-invalid"]["status"], "error")
        self.assertEqual(
            cases["core/core-json-invalid"]["error"]["reason"], "invalid_document"
        )
        self.assertEqual(cases["parity/vase-toml"]["status"], "skipped")
        self.assertIn("toml", cases["parity/vase-toml"]["skip_reason"])


class TestComparisonEngine(unittest.TestCase):
    def test_xml_tree_normalization(self):
        self.assertEqual(
            xml_tree("<p:r xmlns:p='urn:x' b='2' a='1'>a<![CDATA[b]]><p:c/></p:r>"),
            xml_tree("<r xmlns='urn:x' a='1' b='2'>ab<c/></r>"),
        )
        self.assertNotEqual(
            xml_tree("<r xmlns='urn:x'>ab<c/></r>"),
            xml_tree("<r xmlns='urn:x'><c/>ab</r>"),
        )
        self.assertNotEqual(
            xml_tree("<r xmlns='urn:x'>ab<c/></r>"),
            xml_tree("<r xmlns='urn:x'>ab <c/></r>"),
        )

    def test_compare_case_modes_and_errors(self):
        bytes_case = {
            "id": "x",
            "comparison": "bytes",
            "format": "json",
            "expected_error": None,
            "expected_output": '{"a":1}',
        }
        ruby = {"status": "observed", "output": '{"a":1}', "error": None}
        rust = {"status": "observed", "output": '{"a":1}', "error": None}
        result = compare_case(bytes_case, ruby, rust, None, None)
        self.assertEqual(result["status"], "passing")
        self.assertTrue(result["comparison_detail"]["ruby_matches_rust"])
        self.assertTrue(result["comparison_detail"]["ruby_matches_oracle"])
        rust_space = {"status": "observed", "output": '{"a": 1}', "error": None}
        result = compare_case(bytes_case, ruby, rust_space, None, None)
        self.assertEqual(result["status"], "failed")
        self.assertIn("differs from rust output", result["detail"])
        data_case = {
            "id": "y",
            "comparison": "data",
            "format": "json",
            "expected_error": None,
            "expected_output": '{"a":1}',
        }
        rust_space_ok = compare_case(data_case, ruby, rust_space, None, None)
        self.assertEqual(rust_space_ok["status"], "passing")
        xml_case = {
            "id": "z",
            "comparison": "xml_tree",
            "format": "xml",
            "expected_error": None,
            "expected_output": "<p:r xmlns:p='urn:x'><p:a>1</p:a></p:r>",
        }
        xml_ruby = {"status": "observed", "output": "<x:r xmlns:x='urn:x'><x:a>1</x:a></x:r>", "error": None}
        xml_rust = {"status": "observed", "output": "<r xmlns='urn:x'><a>1</a></r>", "error": None}
        xml_result = compare_case(xml_case, xml_ruby, xml_rust, None, None)
        self.assertEqual(xml_result["status"], "passing")
        error_case = {
            "id": "e",
            "comparison": "data",
            "format": "json",
            "expected_error": {
                "reason": "invalid_document",
                "model_id": "M@default",
                "format": "json",
                "location": "/input",
            },
            "expected_output": None,
        }
        ruby_err = {
            "status": "error",
            "output": None,
            "error": {
                "reason": "invalid_document",
                "model_id": "M@default",
                "format": "json",
                "location": "/input",
                "class": "JSON::ParserError",
                "detail": None,
            },
        }
        rust_err = {
            "status": "error",
            "output": None,
            "error": {
                "reason": "invalid_document",
                "model_id": "M@default",
                "format": "json",
                "location": "/input",
                "class": "ContractError",
                "detail": None,
            },
        }
        error_result = compare_case(error_case, ruby_err, rust_err, None, None)
        self.assertEqual(error_result["status"], "passing")
        self.assertFalse(error_result["comparison_detail"]["error_class_match"])
        wrong_reason = {
            "status": "error",
            "output": None,
            "error": dict(rust_err["error"], reason="unsupported_mapping"),
        }
        wrong_result = compare_case(error_case, ruby_err, wrong_reason, None, None)
        self.assertEqual(wrong_result["status"], "failed")
        self.assertIn("differs from rust error", wrong_result["detail"])
        unexpected = compare_case(
            error_case,
            {"status": "observed", "output": "{}", "error": None},
            rust_err,
            None,
            None,
        )
        self.assertEqual(unexpected["status"], "failed")

    def test_absent_runtime_is_unavailable_not_passing(self):
        case = {
            "id": "x",
            "comparison": "bytes",
            "format": "json",
            "expected_error": None,
            "expected_output": "{}",
        }
        result = compare_case(
            case,
            {"status": "observed", "output": "{}", "error": None},
            None,
            None,
            "no rust observations supplied",
        )
        self.assertEqual(result["status"], "unavailable")
        self.assertIn("rust: no rust observations supplied", result["skip_reason"])


class TestDifferentialReport(unittest.TestCase):
    def test_complete_observations_pass_and_gate(self):
        report = passing_report()
        self.assertEqual(report["status"], "passing")
        self.assertEqual(report["gate_failures"], [])
        self.assertEqual(report["summary"]["features"]["differential_passing"], 75)
        self.assertEqual(report["summary"]["features"]["boundary"], 40)
        self.assertEqual(report["cases"][0]["id"], "builtin-parity/digits-fraction-invalid")
        self.assertEqual(report["summary"]["cases"]["total"], 537)
        self.assertEqual(report["summary"]["cases"]["passing"], 537)
        self.assertEqual(report["refusals"][0]["status"], "declared")
        self.assertEqual(len(report["refusals"]), 10)
        store = SchemaStore(str(ROOT / "schema"))
        self.assertEqual(
            store.validate(report, "parity-harness-report.schema.json"), []
        )

    def test_report_is_deterministic(self):
        first = passing_report()
        second = passing_report_dict()
        self.assertEqual(json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True))

    def test_cli_differential_gate_pass_and_runner_result(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = pathlib.Path(directory)
            ruby_path, rust_path = write_observations(temp)
            out = temp / "parity-report.json"
            summary = temp / "parity-report.md"
            runner = temp / "runner-result.json"
            completed = run_cli(
                "differential",
                "--parity-inventory",
                INVENTORY,
                "--ruby-observations",
                str(ruby_path),
                "--rust-observations",
                str(rust_path),
                "--runner-result-out",
                str(runner),
                "--summary-out",
                str(summary),
                "--source-revision",
                "test-rev",
                "--out",
                str(out),
                "--gate",
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            report = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "passing")
            checked = run_cli("validate", "--parity-report", str(out))
            self.assertEqual(checked.returncode, 0, checked.stderr)
            store = SchemaStore(str(ROOT / "schema"))
            record = json.loads(runner.read_text(encoding="utf-8"))
            self.assertEqual(store.validate(record, "runner-result.schema.json"), [])
            self.assertEqual(record["runtime"], "differential")
            self.assertEqual(record["checks"], len(record["results"]))
            self.assertEqual(record["checks"], 537)
            self.assertEqual(record["status"], "PASS")
            self.assertIn("# LutaML Ruby <-> Rust differential report", summary.read_text(encoding="utf-8"))

    def test_cli_differential_fails_on_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = pathlib.Path(directory)
            ruby_path, rust_path = write_observations(temp)
            rust_doc = json.loads(rust_path.read_text(encoding="utf-8"))
            for case in rust_doc["cases"]:
                if case["id"] == "parity/vase-json":
                    case["output"] = '{"height":12.5,"diameter":9.99,"material":"clay","manufacturer":"Studio"}'
                    case["output_sha256"] = output_sha256(case["output"])
            write_json(rust_path, rust_doc)
            out = temp / "parity-report.json"
            completed = run_cli(
                "differential",
                "--parity-inventory",
                INVENTORY,
                "--ruby-observations",
                str(ruby_path),
                "--rust-observations",
                str(rust_path),
                "--source-revision",
                "test-rev",
                "--out",
                str(out),
                "--gate",
            )
            self.assertEqual(completed.returncode, 1)
            self.assertIn("case parity/vase-json failed", completed.stderr)
            report = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "failed")
            row = [case for case in report["cases"] if case["id"] == "parity/vase-json"][0]
            self.assertEqual(row["status"], "failed")
            self.assertIn("differs from rust output", row["detail"])
            failing = [f for f in report["features"] if f["id"] == "format.json"][0]
            self.assertEqual(failing["status"], "failed")

    def test_cli_differential_without_observations_is_incomplete(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = pathlib.Path(directory)
            out = temp / "parity-report.json"
            completed = run_cli(
                "differential",
                "--parity-inventory",
                INVENTORY,
                "--out",
                str(out),
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            report = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "incomplete")
            self.assertFalse(report["observations"]["ruby"]["supplied"])
            self.assertIn("--ruby-observations", report["observations"]["ruby"]["reason"])
            self.assertFalse(report["observations"]["rust"]["supplied"])
            self.assertIn("--rust-observations", report["observations"]["rust"]["reason"])
            self.assertEqual(report["summary"]["cases"]["unavailable"], 537)
            self.assertEqual(report["summary"]["features"]["differential_incomplete"], 75)
            self.assertTrue(report["gate_failures"])
            gated = run_cli(
                "differential",
                "--parity-inventory",
                INVENTORY,
                "--out",
                str(out),
                "--gate",
            )
            self.assertEqual(gated.returncode, 1)

    def test_cli_differential_run_ruby_unavailable_is_deterministic(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = pathlib.Path(directory)
            out = temp / "parity-report.json"
            completed = run_cli(
                "differential",
                "--parity-inventory",
                INVENTORY,
                "--ruby",
                "/nonexistent/ruby",
                "--run-ruby",
                "--out",
                str(out),
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            report = json.loads(out.read_text(encoding="utf-8"))
            self.assertFalse(report["observations"]["ruby"]["supplied"])
            self.assertIn(
                "ruby executable not found: /nonexistent/ruby",
                report["observations"]["ruby"]["reason"],
            )
            self.assertEqual(report["status"], "incomplete")

    def test_rust_parity_report_is_adapted_in_cli(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = pathlib.Path(directory)
            rust_doc = observation_document("rust")
            # Adapt fixture: emulate the lutaml-rs report shape from the
            # catalogue oracle values.
            report_cases = []
            for case_id, case in sorted(catalogue()["cases"].items()):
                expected_error = case.get("expected_error")
                if expected_error is not None:
                    actual = {
                        "error": {
                            "reason": expected_error.get("reason"),
                            "model_id": expected_error.get("model_id"),
                            "format": expected_error.get("format"),
                            "location": expected_error.get("location"),
                            "detail": "error",
                        }
                    }
                else:
                    actual = {
                        "data": case.get("expected_data"),
                        "output": case.get("expected_output"),
                    }
                report_cases.append(
                    {
                        "id": case_id,
                        "executed": True,
                        "status": "passing",
                        "actual": actual,
                    }
                )
            report_path = write_json(
                temp / "report.json",
                {
                    "schema_version": 1,
                    "provenance": {
                        "rust_revision": "80d2be65160c79274f6f166a4c799389e4e3ba1c"
                    },
                    "cases": report_cases,
                },
            )
            ruby_path = write_json(temp / "ruby.json", observation_document("ruby"))
            out = temp / "parity-report.json"
            completed = run_cli(
                "differential",
                "--parity-inventory",
                INVENTORY,
                "--ruby-observations",
                str(ruby_path),
                "--rust-parity-report",
                str(report_path),
                "--out",
                str(out),
                "--gate",
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            report = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "passing")
            self.assertEqual(
                report["observations"]["rust"]["source_revision"],
                "80d2be65160c79274f6f166a4c799389e4e3ba1c",
            )
            self.assertEqual(
                report["observations"]["rust"]["documents"][0]["provenance"]["kind"],
                "parity-report-adapter",
            )


    def test_ruby_oracle_and_rust_observations_pass(self):
        report = oracle_report_dict()
        self.assertEqual(report["status"], "passing")
        self.assertEqual(report["summary"]["features"]["differential_passing"], 75)
        self.assertEqual(report["summary"]["cases"]["passing"], 537)
        self.assertEqual(report["gate_failures"], [])
        row = [case for case in report["cases"] if case["id"] == "parity/vase-json"][0]
        self.assertEqual(
            row["ruby"]["sources"][0]["provenance_kind"], "oracle-fixture"
        )
        self.assertEqual(row["status"], "passing")

    def test_live_ruby_observation_takes_precedence_over_oracle(self):
        live = observation_document("ruby")
        for case in live["cases"]:
            if case["id"] == "parity/vase-json":
                case["output"] = '{"height":12.5,"material":"clay","manufacturer":"Studio"}'
                case["output_sha256"] = output_sha256(case["output"])
        report = build_differential_report(
            str(ROOT),
            inventory_path=INVENTORY,
            ruby_observation_docs=[live, build_oracle_observation(str(ROOT))],
            rust_observation_docs=[observation_document("rust")],
            source_revision="test-rev",
        )
        row = [case for case in report["cases"] if case["id"] == "parity/vase-json"][0]
        self.assertEqual(row["status"], "failed")
        self.assertEqual(row["ruby"]["sources"][0]["provenance_kind"], "test-fixture")
        self.assertEqual(report["status"], "failed")

    def test_cli_oracle_ruby_command(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = pathlib.Path(directory)
            oracle_path = temp / "oracle.json"
            completed = run_cli(
                "oracle-observations", "--out", str(oracle_path)
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            checked = run_cli("validate", "--observation", str(oracle_path))
            self.assertEqual(checked.returncode, 0, checked.stderr)
            rust_path = write_json(
                temp / "rust.json", observation_document("rust")
            )
            report_path = temp / "report.json"
            diff = run_cli(
                "differential",
                "--parity-inventory",
                INVENTORY,
                "--oracle-ruby",
                "--rust-observations",
                str(rust_path),
                "--out",
                str(report_path),
                "--gate",
            )
            self.assertEqual(diff.returncode, 0, diff.stderr)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "passing")


class TestPromotionEvidence(unittest.TestCase):
    def test_evidence_fields_match_contract(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = pathlib.Path(directory)
            report_path = write_json(temp / "parity-report.json", passing_report())
            out = temp / "promotion.json"
            summary = temp / "promotion.md"
            completed = run_cli(
                "promote",
                "--parity-inventory",
                INVENTORY,
                "--report",
                str(report_path),
                "--verified",
                "2027-01-01",
                "--out",
                str(out),
                "--summary-out",
                str(summary),
                "--gate",
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            document = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(
                document["promotion_schema"], "lutaml-promotion-evidence-v1"
            )
            self.assertEqual(document["summary"]["evidence_ready"], 75)
            self.assertEqual(document["summary"]["boundary"], 40)
            self.assertEqual(document["summary"]["blocked"], 0)
            checked = run_cli("validate", "--promotion", str(out))
            self.assertEqual(checked.returncode, 0, checked.stderr)
            features = {row["id"]: row for row in document["features"]}
            evidence = features["type.boolean"]["promotion_evidence"]
            self.assertEqual(evidence["verified"], "2027-01-01")
            self.assertEqual(
                evidence["baselines"],
                {
                    "ruby": "e8da9859c01dfe0634dd925493380293795aa9e3",
                    "rust": "80d2be65160c79274f6f166a4c799389e4e3ba1c",
                },
            )
            self.assertTrue(evidence["corpus_cases"])
            self.assertTrue(evidence["fixtures"])
            self.assertTrue(evidence["tests"])
            self.assertTrue(evidence["test_cases"])
            self.assertTrue(evidence["commands"])
            for fixture in evidence["fixtures"]:
                self.assertTrue((ROOT / fixture).is_file(), fixture)
            for test_path in evidence["tests"]:
                self.assertTrue((ROOT / test_path).is_file(), test_path)
            self.assertEqual(
                features["format.rdf"]["verdict"], "boundary"
            )
            self.assertIsNone(features["format.rdf"]["promotion_evidence"])
            self.assertEqual(
                features["format.rdf"]["boundary"]["kind"], "exporter-refusal"
            )
            self.assertIn("# LutaML promotion evidence", summary.read_text(encoding="utf-8"))

    def test_oracle_backed_evidence_records_provenance(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_json(
                pathlib.Path(directory) / "report.json", oracle_report_dict()
            )
            document, _errors = build_promotion_evidence(
                str(ROOT),
                inventory_path=INVENTORY,
                report_path=str(path),
                verified="2027-01-01",
            )
        self.assertEqual(document["summary"]["evidence_ready"], 75)
        self.assertEqual(document["summary"]["blocked"], 0)
        feature = [row for row in document["features"] if row["id"] == "type.boolean"][0]
        self.assertEqual(feature["verdict"], "evidence-ready")
        self.assertEqual(
            feature["evidence_provenance"],
            {"ruby": "oracle-fixture", "rust": "test-fixture"},
        )
        self.assertEqual(
            feature["promotion_evidence"]["baselines"]["ruby"],
            "e8da9859c01dfe0634dd925493380293795aa9e3",
        )

    def test_promotion_is_deterministic(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = pathlib.Path(directory)
            report_path = write_json(temp / "parity-report.json", passing_report())
            first, _ = build_promotion_evidence(
                str(ROOT),
                inventory_path=INVENTORY,
                report_path=str(report_path),
                verified="2027-01-01",
            )
            second, _ = build_promotion_evidence(
                str(ROOT),
                inventory_path=INVENTORY,
                report_path=str(report_path),
                verified="2027-01-01",
            )
        self.assertEqual(
            json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True)
        )

    def test_promotion_blocks_on_revision_mismatch(self):
        report = copy.deepcopy(passing_report())
        report["observations"]["ruby"]["source_revision"] = "not-the-baseline"
        with tempfile.TemporaryDirectory() as directory:
            path = write_json(pathlib.Path(directory) / "report.json", report)
            document, _errors = build_promotion_evidence(
                str(ROOT),
                inventory_path=INVENTORY,
                report_path=str(path),
                verified="2027-01-01",
            )
        self.assertEqual(document["summary"]["evidence_ready"], 0)
        self.assertEqual(document["summary"]["blocked"], 75)
        self.assertTrue(
            any("does not match inventory baseline" in b for b in document["features"][0]["blockers"])
            or any(
                "does not match inventory baseline" in b
                for feature in document["features"]
                for b in feature["blockers"]
            )
        )
        self.assertTrue(document["gate_failures"])

    def test_promotion_blocks_without_verified_date(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_json(
                pathlib.Path(directory) / "report.json", passing_report()
            )
            document, _errors = build_promotion_evidence(
                str(ROOT),
                inventory_path=INVENTORY,
                report_path=str(path),
                verified=None,
            )
        self.assertEqual(document["summary"]["evidence_ready"], 0)
        self.assertEqual(document["summary"]["blocked"], 75)
        self.assertTrue(
            any("verified date not supplied" in b for b in document["gate_failures"])
        )

    def test_promotion_blocks_on_incomplete_report(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = pathlib.Path(directory)
            incomplete_path = temp / "incomplete.json"
            build = run_cli(
                "differential",
                "--parity-inventory",
                INVENTORY,
                "--out",
                str(incomplete_path),
            )
            self.assertEqual(build.returncode, 0, build.stderr)
            document, _errors = build_promotion_evidence(
                str(ROOT),
                inventory_path=INVENTORY,
                report_path=str(incomplete_path),
                verified="2027-01-01",
            )
        self.assertEqual(document["summary"]["evidence_ready"], 0)
        self.assertEqual(document["summary"]["blocked"], 75)
        self.assertTrue(document["gate_failures"])


class TestNativeLanes(unittest.TestCase):
    def test_skip_when_ruby_unavailable_is_deterministic(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = pathlib.Path(directory)
            first = temp / "first.json"
            second = temp / "second.json"
            for out in (first, second):
                completed = run_cli(
                    "native-lanes",
                    "--ruby",
                    "/nonexistent/ruby",
                    "--out",
                    str(out),
                    "--gate",
                )
                self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertEqual(first.read_text(encoding="utf-8"), second.read_text(encoding="utf-8"))
            document = json.loads(first.read_text(encoding="utf-8"))
            self.assertEqual(document["native_lane_diff_schema"], "lutaml-native-lane-diff-v1")
            self.assertEqual(document["status"], "skipped")
            self.assertFalse(document["extension"]["loaded"])
            self.assertIn(
                "ruby executable not found: /nonexistent/ruby",
                document["extension"]["load_error"],
            )
            lanes = {lane["lane"]: lane for lane in document["lanes"]}
            for lane in ("kv-json", "kv-yaml", "kv-toml", "kv-hash"):
                self.assertEqual(lanes[lane]["status"], "skipped")
            for lane in ("xml", "streaming", "lml", "grammar", "canon"):
                self.assertEqual(lanes[lane]["status"], "unavailable")
            checked = run_cli("validate", "--native-lanes", str(first))
            self.assertEqual(checked.returncode, 0, checked.stderr)
            required = run_cli(
                "native-lanes",
                "--ruby",
                "/nonexistent/ruby",
                "--gate",
                "--require-native",
            )
            self.assertEqual(required.returncode, 1)
            self.assertIn("gate: lane kv-json skipped", required.stderr)

    def test_script_failure_records_the_ruby_error_line(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = pathlib.Path(directory)
            fake = temp / "fake-ruby.py"
            fake.write_text(
                "#!%s\n"
                "import sys\n"
                "sys.stderr.write('differential.rb:42:in `run\\': engine panic (fatal)\\n'\n"
                "                 '\\tfrom differential.rb:377:in `<main>`\\n')\n"
                "sys.exit(1)\n" % sys.executable,
                encoding="utf-8",
            )
            fake.chmod(0o755)
            out = temp / "native.json"
            completed = run_cli(
                "native-lanes",
                "--ruby",
                str(fake),
                "--out",
                str(out),
                "--gate",
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            document = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(document["status"], "skipped")
        reason = document["extension"]["load_error"]
        self.assertIn("ruby native lane differential failed (exit 1)", reason)
        self.assertIn("differential.rb:42:in `run': engine panic (fatal)", reason)
        self.assertNotIn("<main>", reason)
        for lane in document["lanes"]:
            if lane["lane"].startswith("kv-"):
                self.assertEqual(lane["status"], "skipped")
                self.assertEqual(lane["reason"], reason)

    def native_document(self, status="passing", lane_status="passing"):
        lanes = []
        for lane in ("kv-json", "kv-yaml", "kv-toml", "kv-hash"):
            cases = [
                {"id": "hydrate", "status": "passing", "detail": None},
                {"id": "emit", "status": "passing", "detail": None},
                {"id": "cross-hydrate", "status": "passing", "detail": None},
            ]
            if lane_status == "failed":
                cases = [
                    {"id": "hydrate", "status": "passing", "detail": None},
                    {"id": "emit", "status": "failed", "detail": "emit mismatch"},
                    {"id": "cross-hydrate", "status": "passing", "detail": None},
                ]
            elif lane_status == "skipped":
                cases = []
            lanes.append(
                {
                    "lane": lane,
                    "format": lane.split("-", 1)[1],
                    "status": lane_status,
                    "reason": None if lane_status == "passing" else "native unavailable",
                    "cases": cases,
                }
            )
        for lane in ("xml", "streaming", "lml", "grammar", "canon"):
            lanes.append(
                {
                    "lane": lane,
                    "format": "lml" if lane == "lml" else None,
                    "status": "unavailable",
                    "reason": "capability not advertised",
                    "cases": [],
                }
            )
        return {
            "native_lane_diff_schema": "lutaml-native-lane-diff-v1",
            "schema_version": 1,
            "runtime": "ruby",
            "runtime_version": "4.0.7",
            "package": "lutaml",
            "package_version": "0.12.73",
            "platform": {"os": "linux", "arch": "x86_64"},
            "extension": {
                "loaded": lane_status == "passing",
                "version": "0.1.6" if lane_status == "passing" else None,
                "load_error": None if lane_status == "passing" else "extension not loaded",
                "plan_path_compatible": lane_status == "passing",
                "capabilities": ["kv_emit", "kv_fused", "kv_hydrate"] if lane_status == "passing" else [],
            },
            "lanes": lanes,
            "status": status,
            "errors": [],
        }

    def test_supplied_native_document_gate(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = pathlib.Path(directory)
            passing = write_json(temp / "passing.json", self.native_document())
            completed = run_cli(
                "native-lanes",
                "--observations",
                str(passing),
                "--gate",
                "--require-native",
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            failing_doc = self.native_document(status="failed", lane_status="failed")
            failing = write_json(temp / "failing.json", failing_doc)
            failed = run_cli(
                "native-lanes", "--observations", str(failing), "--gate"
            )
            self.assertEqual(failed.returncode, 1)
            self.assertIn("failed", failed.stderr)
            skipped_doc = self.native_document(status="skipped", lane_status="skipped")
            skipped = write_json(temp / "skipped.json", skipped_doc)
            gated = run_cli(
                "native-lanes",
                "--observations",
                str(skipped),
                "--gate",
                "--require-native",
            )
            self.assertEqual(gated.returncode, 1)

    def test_bad_native_document_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = pathlib.Path(directory)
            document = self.native_document()
            document["lanes"] = document["lanes"][:1]
            path = write_json(temp / "bad.json", document)
            completed = run_cli("native-lanes", "--observations", str(path))
            self.assertEqual(completed.returncode, 2)
            self.assertIn("missing native lane entries", completed.stderr)


class TestSchemaRejection(unittest.TestCase):
    def test_generated_documents_validate_and_mutations_reject(self):
        store = SchemaStore(str(ROOT / "schema"))
        coverage_report = build_coverage_report(str(ROOT), inventory_path=INVENTORY)
        self.assertEqual(
            store.validate(coverage_report, "feature-coverage.schema.json"), []
        )
        report = passing_report()
        self.assertEqual(
            store.validate(report, "parity-harness-report.schema.json"), []
        )
        extra = copy.deepcopy(report)
        extra["unexpected"] = True
        self.assertTrue(
            store.validate(extra, "parity-harness-report.schema.json")
        )
        bad_status = copy.deepcopy(report)
        bad_status["status"] = "ok"
        self.assertTrue(
            store.validate(bad_status, "parity-harness-report.schema.json")
        )
        observation = observation_document("ruby")
        self.assertEqual(
            store.validate(observation, "case-observation.schema.json"), []
        )
        bad_obs = copy.deepcopy(observation)
        bad_obs["runtime"] = "python"
        self.assertTrue(store.validate(bad_obs, "case-observation.schema.json"))
        coverage_map = json.loads(
            (ROOT / "corpus" / "parity_coverage.json").read_text(encoding="utf-8")
        )
        self.assertEqual(
            store.validate(coverage_map, "feature-coverage-map.schema.json"), []
        )
        bad_map = copy.deepcopy(coverage_map)
        bad_map["features"]["type.boolean"] = {
            "disposition": "other",
            "cases": ["core/core-json"],
        }
        self.assertTrue(
            store.validate(bad_map, "feature-coverage-map.schema.json")
        )


if __name__ == "__main__":
    unittest.main()
