"""Minimal JSON Schema (draft 2020-12 subset) validator, stdlib only.

The schemas in ``schema/`` stay within a deliberately small keyword set so the
same validator runs on every Python version the suite supports, including CI
images without third-party packages. Supported keywords: ``$ref`` (local
pointers and relative schema files), ``type``, ``enum``, ``const``,
``required``, ``properties``, ``additionalProperties``, ``items``, ``minimum``,
``minLength``, ``maxLength``, ``pattern``, ``minItems``, ``maxItems``,
``uniqueItems``, ``anyOf``, ``oneOf``, ``allOf``. Annotation keywords
(``$schema``, ``$id``, ``$defs``, ``title``, ``description``) are ignored.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple

_TYPE_CHECKS = {
    "object": lambda value: isinstance(value, dict),
    "array": lambda value: isinstance(value, list),
    "string": lambda value: isinstance(value, str),
    "integer": lambda value: isinstance(value, int)
    and not isinstance(value, bool),
    "number": lambda value: isinstance(value, (int, float))
    and not isinstance(value, bool),
    "boolean": lambda value: isinstance(value, bool),
    "null": lambda value: value is None,
}

_REF_PATTERN = re.compile(r"^([^#]*)(?:#(.*))?$")


class SchemaValidationError(Exception):
    """Raised when a document does not satisfy its JSON Schema."""

    def __init__(self, schema_name: str, errors: List[str]):
        self.schema_name = schema_name
        self.errors = errors
        super().__init__(
            "%s: %d schema error(s): %s"
            % (schema_name, len(errors), "; ".join(errors[:5]))
        )


def json_equal(left: Any, right: Any) -> bool:
    """JSON value equality that keeps booleans distinct from numbers."""
    if isinstance(left, bool) or isinstance(right, bool):
        return type(left) is type(right) and left == right
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return left == right
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(
            json_equal(left[key], right[key]) for key in left
        )
    if isinstance(left, list):
        return len(left) == len(right) and all(
            json_equal(a, b) for a, b in zip(left, right)
        )
    return left == right


class SchemaStore:
    """Loads schema files from one directory and resolves ``$ref`` values."""

    def __init__(self, directory: str):
        self.directory = os.path.abspath(directory)
        self._cache: Dict[str, Any] = {}

    def load(self, name: str) -> Any:
        name = os.path.basename(name)
        if name not in self._cache:
            path = os.path.join(self.directory, name)
            with open(path, encoding="utf-8") as handle:
                self._cache[name] = json.load(handle)
        return self._cache[name]

    def resolve(self, reference: str, base: str) -> Tuple[Any, str]:
        match = _REF_PATTERN.match(reference)
        if not match:
            raise ValueError("unresolvable schema reference: %r" % reference)
        file_part, fragment = match.group(1), match.group(2) or ""
        if file_part:
            target = os.path.normpath(
                os.path.join(os.path.dirname(os.path.join(self.directory, base)), file_part)
            )
            if os.path.dirname(target) != self.directory:
                raise ValueError(
                    "schema reference escapes the schema directory: %r" % reference
                )
            base = os.path.basename(target)
            node = self.load(base)
        else:
            node = self.load(base)
        if fragment:
            if not fragment.startswith("/"):
                raise ValueError("unsupported schema fragment: %r" % reference)
            for token in fragment.lstrip("/").split("/"):
                token = token.replace("~1", "/").replace("~0", "~")
                if not isinstance(node, dict) or token not in node:
                    raise ValueError(
                        "unresolvable schema fragment: %r" % reference
                    )
                node = node[token]
        return node, base

    def validate(self, instance: Any, schema_name: str) -> List[str]:
        errors: List[str] = []
        self._validate(instance, self.load(schema_name), schema_name, "$", errors)
        return errors

    def validate_or_raise(self, instance: Any, schema_name: str) -> None:
        errors = self.validate(instance, schema_name)
        if errors:
            raise SchemaValidationError(schema_name, errors)

    def _validate(
        self,
        value: Any,
        schema: Any,
        base: str,
        path: str,
        errors: List[str],
    ) -> None:
        if schema is True:
            return
        if schema is False:
            errors.append("%s: no value is allowed here" % path)
            return
        if "$ref" in schema:
            target, target_base = self.resolve(schema["$ref"], base)
            self._validate(value, target, target_base, path, errors)
            siblings = {key: item for key, item in schema.items() if key != "$ref"}
            if siblings:
                self._validate(value, siblings, base, path, errors)
            return
        if "allOf" in schema:
            for sub in schema["allOf"]:
                self._validate(value, sub, base, path, errors)
        if "anyOf" in schema:
            if not any(
                not self._sub_errors(value, sub, base, path)
                for sub in schema["anyOf"]
            ):
                errors.append("%s: does not match any allowed shape" % path)
        if "oneOf" in schema:
            matches = sum(
                1
                for sub in schema["oneOf"]
                if not self._sub_errors(value, sub, base, path)
            )
            if matches != 1:
                errors.append(
                    "%s: must match exactly one allowed shape (matched %d)"
                    % (path, matches)
                )
        if "const" in schema and not json_equal(value, schema["const"]):
            errors.append(
                "%s: expected %r, got %r" % (path, schema["const"], value)
            )
        if "enum" in schema and not any(
            json_equal(value, allowed) for allowed in schema["enum"]
        ):
            errors.append(
                "%s: %r is not one of %r" % (path, value, schema["enum"])
            )
        if "type" in schema:
            allowed = schema["type"]
            types = allowed if isinstance(allowed, list) else [allowed]
            if not any(_TYPE_CHECKS[name](value) for name in types):
                errors.append(
                    "%s: expected type %s, got %s"
                    % (path, "/".join(types), _describe_type(value))
                )
                return
        if isinstance(value, dict):
            self._validate_object(value, schema, base, path, errors)
        elif isinstance(value, list):
            self._validate_array(value, schema, base, path, errors)
        elif isinstance(value, str):
            self._validate_string(value, schema, path, errors)
        elif isinstance(value, (int, float)) and not isinstance(value, bool):
            self._validate_number(value, schema, path, errors)

    def _sub_errors(
        self, value: Any, schema: Any, base: str, path: str
    ) -> List[str]:
        errors: List[str] = []
        self._validate(value, schema, base, path, errors)
        return errors

    def _validate_object(
        self, value: Dict[str, Any], schema: Dict[str, Any], base: str, path: str, errors: List[str]
    ) -> None:
        for key in schema.get("required", []):
            if key not in value:
                errors.append("%s: missing required property %r" % (path, key))
        properties = schema.get("properties", {})
        additional = schema.get("additionalProperties", True)
        for key in sorted(value):
            child_path = "%s.%s" % (path, key)
            if key in properties:
                self._validate(value[key], properties[key], base, child_path, errors)
            elif additional is False:
                errors.append("%s: unexpected property %r" % (path, key))
            elif isinstance(additional, dict):
                self._validate(value[key], additional, base, child_path, errors)

    def _validate_array(
        self, value: List[Any], schema: Dict[str, Any], base: str, path: str, errors: List[str]
    ) -> None:
        if "minItems" in schema and len(value) < schema["minItems"]:
            errors.append(
                "%s: expected at least %d item(s), got %d"
                % (path, schema["minItems"], len(value))
            )
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            errors.append(
                "%s: expected at most %d item(s), got %d"
                % (path, schema["maxItems"], len(value))
            )
        if schema.get("uniqueItems"):
            seen: List[Any] = []
            for item in value:
                if any(json_equal(item, other) for other in seen):
                    errors.append("%s: contains duplicate items" % path)
                    break
                seen.append(item)
        items = schema.get("items")
        if isinstance(items, dict) or isinstance(items, bool):
            for index, item in enumerate(value):
                self._validate(item, items, base, "%s[%d]" % (path, index), errors)
        elif isinstance(items, list):
            for index, sub in enumerate(items):
                if index < len(value):
                    self._validate(value[index], sub, base, "%s[%d]" % (path, index), errors)

    def _validate_string(
        self, value: str, schema: Dict[str, Any], path: str, errors: List[str]
    ) -> None:
        if "minLength" in schema and len(value) < schema["minLength"]:
            errors.append(
                "%s: string is shorter than %d" % (path, schema["minLength"])
            )
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            errors.append(
                "%s: string is longer than %d" % (path, schema["maxLength"])
            )
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errors.append(
                "%s: %r does not match pattern %r"
                % (path, value, schema["pattern"])
            )

    def _validate_number(
        self, value: Any, schema: Dict[str, Any], path: str, errors: List[str]
    ) -> None:
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(
                "%s: %r is below the minimum %r"
                % (path, value, schema["minimum"])
            )


def _describe_type(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return type(value).__name__
