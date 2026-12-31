"""Machine-readable conformance report tooling for lutaml-testsuite.

The package is stdlib-only and deterministic: the same corpus and the same
inputs produce byte-identical report JSON, the same Markdown summary, and the
same badge. Sections whose inputs were not supplied are recorded as
``unavailable`` with an explicit reason rather than estimated.
"""

from .schema import SchemaStore, SchemaValidationError
from .corpus import (
    CorpusError,
    analyze_corpus,
    canonical_json,
    parse_parity_inventory,
    sha256_bytes,
    verify_manifest,
)

__all__ = [
    "CorpusError",
    "SchemaStore",
    "SchemaValidationError",
    "analyze_corpus",
    "canonical_json",
    "parse_parity_inventory",
    "sha256_bytes",
    "verify_manifest",
]
