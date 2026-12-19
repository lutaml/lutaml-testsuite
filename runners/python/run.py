#!/usr/bin/env python3
"""Run the shared testsuite against the Python lutaml-rs extension."""
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]

try:
    import lutaml
except ImportError as error:
    print(f"FAIL: python lutaml extension not importable: {error}", file=sys.stderr)
    raise SystemExit(2)


def main() -> int:
    checks = 0

    def check(condition: bool, message: str) -> None:
        nonlocal checks
        if not condition:
            raise AssertionError(message)
        checks += 1

    interop = json.loads(
        (ROOT / "corpus/lml_conformance/ruby_portable_interop.json").read_text()
    )
    bundle_text = json.dumps(interop["bundle"])
    bundle = lutaml.PortableBundle.load(bundle_text)
    check(bundle.id == "Interop::Rec@default", "interop root model id")
    check(bundle.roots == ["Interop::Rec@default"], "interop roots")
    check(bundle.version == 1, "interop bundle version")
    check(
        bundle.checksum
        == "sha256:cca9fd7d46fb033b11b761bd930acf1186572d58bab3d3bdc91311c9cb13ea32",
        "interop bundle checksum",
    )
    bundle.verify_checksum(bundle.checksum)
    checks += 1

    shop = (ROOT / "corpus/lml/shop/shop.lml").read_text()
    compiled = lutaml.compile(shop)
    names = (
        compiled.class_names()
        if callable(compiled.class_names)
        else compiled.class_names
    )
    check("Item" in names and "Bin" in names, "shop classes compiled")
    check(hasattr(compiled, "Item"), "shop Item class accessible")

    kv_source = (ROOT / "corpus/lml/kv_model.lml").read_text()
    expected = (ROOT / "corpus/lml/kv_model.expected.json").read_text().strip()
    kv = lutaml.compile(kv_source)
    person = kv.Person.from_json(expected)
    check(person.name == "Ada" and person.count == 2, "kv model hydration")
    check(person.to_json() == expected, "kv model JSON emission")

    print(
        json.dumps(
            {
                "runtime": "python",
                "version": getattr(lutaml, "__version__", "unknown"),
                "checks": checks,
                "status": "PASS",
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
