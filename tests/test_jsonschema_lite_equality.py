"""Regression tests for instance equality in jsonschema_lite (found by the phase-18 differential test).

Each case was accepted by jsonschema_lite before the fix and rejected by both Ajv 8.20 and python-jsonschema 4.26.
"""

import json

import pytest

from aethelgard.jsonschema_lite import SchemaSet


def _validate(tmp_path, schema, instance):
    p = tmp_path / "s.json"
    p.write_text(json.dumps(schema), encoding="utf-8")
    return SchemaSet(p).validate(instance)


@pytest.mark.parametrize(
    ("schema", "instance", "valid"),
    [
        ({"type": "array", "uniqueItems": True}, [1, 1.0], False),
        ({"type": "array", "uniqueItems": True}, [{"a": 1, "b": 2}, {"b": 2, "a": 1.0}], False),
        ({"type": "array", "uniqueItems": True}, [True, 1], True),
        ({"type": "array", "uniqueItems": True}, [[0], [False]], True),
        ({"enum": [[True]]}, [1], False),
        ({"enum": [[1]]}, [1.0], True),
        ({"const": {"a": False}}, {"a": 0}, False),
        ({"const": {"a": [None]}}, {"a": [None]}, True),
        ({"const": "1"}, 1, False),
    ],
)
def test_json_equality(tmp_path, schema, instance, valid):
    assert (not _validate(tmp_path, schema, instance)) is valid
