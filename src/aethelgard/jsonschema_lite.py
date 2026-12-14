"""Small, dependency-free JSON Schema draft-07 validator for vendored standard schemas.

Scope: the keywords used by the SARIF 2.1.0 and CycloneDX 1.6 schemas (plus SPDX/JSF
sub-schemas) and ModelGate's own report schema. Any other assertion keyword raises
``UnsupportedSchemaKeyword`` instead of being skipped, so the checker never silently
validates less than the schema says. ``format`` is an annotation in draft-07 and is not
asserted (same default as reference validators).

Known, documented deviations (differential test ``scripts/schema_differential.py`` against Ajv 8 and
python-jsonschema 4): ``pattern`` uses Python ``re`` (``$`` also matches before a final newline,
``\\d``/``\\w`` are Unicode-aware), as python-jsonschema does, whereas the spec names ECMA-262.

This is not a certified validator. It exists because no JSON Schema package is installed
in this environment (adding one is an owner decision); treat its result as strong evidence,
not as a conformance certificate.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

ANNOTATION_KEYWORDS: Final[frozenset[str]] = frozenset(
    {
        "$schema",
        "$id",
        "$comment",
        "title",
        "description",
        "default",
        "examples",
        "definitions",
        "format",
        "deprecated",
        "meta:enum",
        "readOnly",
        "writeOnly",
    }
)
ASSERTION_KEYWORDS: Final[frozenset[str]] = frozenset(
    {
        "$ref",
        "type",
        "enum",
        "const",
        "properties",
        "required",
        "additionalProperties",
        "patternProperties",
        "items",
        "additionalItems",
        "minItems",
        "maxItems",
        "uniqueItems",
        "minLength",
        "maxLength",
        "pattern",
        "minimum",
        "maximum",
        "exclusiveMinimum",
        "exclusiveMaximum",
        "anyOf",
        "oneOf",
        "allOf",
        "not",
        "if",
        "then",
        "else",
        "minProperties",
        "maxProperties",
        "propertyNames",
    }
)


class UnsupportedSchemaKeyword(ValueError):
    """The schema uses a keyword this validator does not implement."""


def _json_equal(a: Any, b: Any) -> bool:
    """JSON Schema instance equality: deep, 1 == 1.0, but true != 1 at every nesting level."""
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if isinstance(a, int | float) and isinstance(b, int | float):
        return bool(a == b)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_json_equal(x, y) for x, y in zip(a, b, strict=True))
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(_json_equal(a[k], b[k]) for k in a)
    return type(a) is type(b) and bool(a == b)


def _is_integer(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    return isinstance(value, int) or (isinstance(value, float) and value.is_integer())


_TYPE_CHECKS: Final[dict[str, Any]] = {
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str),
    "boolean": lambda v: isinstance(v, bool),
    "null": lambda v: v is None,
    "integer": _is_integer,
    "number": lambda v: isinstance(v, int | float) and not isinstance(v, bool),
}


def _is_type(value: Any, name: str) -> bool:
    check = _TYPE_CHECKS.get(name)
    if check is None:
        raise UnsupportedSchemaKeyword(f"unknown type {name!r}")
    return bool(check(value))


class SchemaSet:
    """A main schema plus sibling schema files it references by relative name."""

    def __init__(self, main: Path, siblings: Mapping[str, Path] | None = None) -> None:
        self.docs: dict[str, dict[str, Any]] = {"": self._load(main)}
        for name, path in (siblings or {}).items():
            self.docs[name] = self._load(path)

    @staticmethod
    def _load(path: Path) -> dict[str, Any]:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(doc, dict):
            raise ValueError(f"{path}: schema root must be an object")
        return doc

    def _resolve(self, ref: str, base: str) -> tuple[dict[str, Any], str]:
        file_part, _, pointer = ref.partition("#")
        doc_key = file_part or base
        if doc_key not in self.docs:
            raise UnsupportedSchemaKeyword(f"$ref to unknown document {file_part!r}")
        node: Any = self.docs[doc_key]
        for raw_token in [t for t in pointer.split("/") if t]:
            node = node[raw_token.replace("~1", "/").replace("~0", "~")]
        if not isinstance(node, dict):
            raise UnsupportedSchemaKeyword(f"$ref {ref!r} does not resolve to a schema object")
        return node, doc_key

    def validate(self, instance: Any) -> list[str]:
        """Return a list of violations (empty = valid against the supported keywords)."""
        return self._check(self.docs[""], instance, "$", "")

    def _check(self, schema: Any, value: Any, at: str, base: str) -> list[str]:
        if schema is True:
            return []
        if schema is False:
            return [f"{at}: no value allowed here"]
        if not isinstance(schema, dict):
            raise UnsupportedSchemaKeyword(f"{at}: schema must be an object or boolean")
        if "$ref" in schema:  # draft-07: $ref ignores sibling keywords
            target, doc = self._resolve(str(schema["$ref"]), base)
            return self._check(target, value, at, doc)
        for key in schema:
            if key not in ANNOTATION_KEYWORDS and key not in ASSERTION_KEYWORDS:
                raise UnsupportedSchemaKeyword(f"{at}: keyword {key!r} not supported")
        s = schema
        if "type" in s:
            types = s["type"] if isinstance(s["type"], list) else [s["type"]]
            if not any(_is_type(value, t) for t in types):
                return [f"{at}: expected type {s['type']}, got {type(value).__name__}"]
        errs = self._check_scalar(s, value, at)
        if isinstance(value, list):
            errs.extend(self._check_array(s, value, at, base))
        if isinstance(value, dict):
            errs.extend(self._check_object(s, value, at, base))
        errs.extend(self._check_combinators(s, value, at, base))
        return errs

    @staticmethod
    def _check_scalar(s: Mapping[str, Any], value: Any, at: str) -> list[str]:
        errs: list[str] = []
        if "enum" in s and not any(_json_equal(value, e) for e in s["enum"]):
            errs.append(f"{at}: {value!r} not in enum")
        if "const" in s and not _json_equal(value, s["const"]):
            errs.append(f"{at}: expected const {s['const']!r}, got {value!r}")
        if isinstance(value, str):
            if "minLength" in s and len(value) < s["minLength"]:
                errs.append(f"{at}: shorter than minLength {s['minLength']}")
            if "maxLength" in s and len(value) > s["maxLength"]:
                errs.append(f"{at}: longer than maxLength {s['maxLength']}")
            if "pattern" in s and not re.search(s["pattern"], value):
                errs.append(f"{at}: {value!r} does not match pattern {s['pattern']!r}")
        if _is_type(value, "number"):
            if "minimum" in s and value < s["minimum"]:
                errs.append(f"{at}: below minimum {s['minimum']}")
            if "maximum" in s and value > s["maximum"]:
                errs.append(f"{at}: above maximum {s['maximum']}")
            if "exclusiveMinimum" in s and value <= s["exclusiveMinimum"]:
                errs.append(f"{at}: not above exclusiveMinimum {s['exclusiveMinimum']}")
            if "exclusiveMaximum" in s and value >= s["exclusiveMaximum"]:
                errs.append(f"{at}: not below exclusiveMaximum {s['exclusiveMaximum']}")
        return errs

    def _check_combinators(self, s: Mapping[str, Any], value: Any, at: str, base: str) -> list[str]:
        errs: list[str] = []
        for sub in s.get("allOf", []):
            errs.extend(self._check(sub, value, at, base))
        if "anyOf" in s and not any(not self._check(sub, value, at, base) for sub in s["anyOf"]):
            errs.append(f"{at}: matches none of anyOf")
        if "oneOf" in s:
            matches = sum(1 for sub in s["oneOf"] if not self._check(sub, value, at, base))
            if matches != 1:
                errs.append(f"{at}: matches {matches} of oneOf (exactly 1 required)")
        if "not" in s and not self._check(s["not"], value, at, base):
            errs.append(f"{at}: must not match 'not' schema")
        if "if" in s:
            branch = "then" if not self._check(s["if"], value, at, base) else "else"
            if branch in s:
                errs.extend(self._check(s[branch], value, at, base))
        return errs

    def _check_array(self, s: Mapping[str, Any], value: list[Any], at: str, base: str) -> list[str]:
        errs: list[str] = []
        if "minItems" in s and len(value) < s["minItems"]:
            errs.append(f"{at}: fewer than minItems {s['minItems']}")
        if "maxItems" in s and len(value) > s["maxItems"]:
            errs.append(f"{at}: more than maxItems {s['maxItems']}")
        n = len(value)
        if s.get("uniqueItems") and any(
            _json_equal(value[i], value[j]) for i in range(n) for j in range(i + 1, n)
        ):
            errs.append(f"{at}: items not unique")
        items = s.get("items")
        if isinstance(items, list):
            for i, (sub, v) in enumerate(zip(items, value, strict=False)):
                errs.extend(self._check(sub, v, f"{at}[{i}]", base))
            extra = s.get("additionalItems", True)
            for i in range(len(items), len(value)):
                errs.extend(self._check(extra, value[i], f"{at}[{i}]", base))
        elif items is not None:
            for i, v in enumerate(value):
                errs.extend(self._check(items, v, f"{at}[{i}]", base))
        return errs

    def _check_object(
        self, s: Mapping[str, Any], value: dict[str, Any], at: str, base: str
    ) -> list[str]:
        errs: list[str] = []
        for req in s.get("required", []):
            if req not in value:
                errs.append(f"{at}: missing required property {req!r}")
        if "minProperties" in s and len(value) < s["minProperties"]:
            errs.append(f"{at}: fewer than minProperties")
        if "maxProperties" in s and len(value) > s["maxProperties"]:
            errs.append(f"{at}: more than maxProperties")
        props = s.get("properties", {})
        patterns = s.get("patternProperties", {})
        for name, v in value.items():
            if "propertyNames" in s:
                errs.extend(self._check(s["propertyNames"], name, f"{at}.<name {name!r}>", base))
            matched = False
            if name in props:
                matched = True
                errs.extend(self._check(props[name], v, f"{at}.{name}", base))
            for pat, sub in patterns.items():
                if re.search(pat, name):
                    matched = True
                    errs.extend(self._check(sub, v, f"{at}.{name}", base))
            if not matched and "additionalProperties" in s:
                extra = s["additionalProperties"]
                if extra is False:
                    errs.append(f"{at}: undeclared property {name!r}")
                else:
                    errs.extend(self._check(extra, v, f"{at}.{name}", base))
        return errs


SCHEMA_DIR: Final[Path] = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "schemas"


def sarif_schema(schema_dir: Path = SCHEMA_DIR) -> SchemaSet:
    return SchemaSet(schema_dir / "sarif-schema-2.1.0.json")


def cyclonedx_16_schema(schema_dir: Path = SCHEMA_DIR) -> SchemaSet:
    return SchemaSet(
        schema_dir / "bom-1.6.schema.json",
        {
            "spdx.schema.json": schema_dir / "spdx.schema.json",
            "jsf-0.82.schema.json": schema_dir / "jsf-0.82.schema.json",
        },
    )


def modelgate_report_schema(schema_dir: Path = SCHEMA_DIR) -> SchemaSet:
    return SchemaSet(schema_dir / "modelgate-report-1.0.schema.json")
