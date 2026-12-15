"""Differential test: aethelgard.jsonschema_lite vs. two established draft-07 validators.

Reference validators are *not* dependencies of AethelGard. They are passed in explicitly:
  --ajv-modules  node_modules dir with ajv (8.x) — run via scripts/schema_differential_ajv.cjs
  --ref-python   a Python interpreter that already has jsonschema (4.x) installed
Either may be omitted; the report says which references ran. Nothing is installed by this script.

Case families
  F  producer fixtures (ModelGate JSON, SARIF 2.1.0, CycloneDX 1.6) vs official schemas
  M  mutations of valid ModelGate reports (drop/add key, retype leaf, numeric/boolean edges)
  K  keyword micro-cases (regex, uniqueItems/enum equality, $ref siblings, if/then/else, oneOf)

usage: python scripts/schema_differential.py [--ajv-modules DIR] [--ref-python EXE] [--out FILE]
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from aethelgard.jsonschema_lite import SchemaSet, UnsupportedSchemaKeyword  # noqa: E402

SCHEMAS = ROOT / "tests" / "fixtures" / "schemas"
FIX = ROOT / "tests" / "fixtures"


def load(p: Path):
    return json.loads(p.read_text(encoding="utf-8"))


def schema_families():
    sib_cdx = {
        "spdx.schema.json": SCHEMAS / "spdx.schema.json",
        "jsf-0.82.schema.json": SCHEMAS / "jsf-0.82.schema.json",
    }
    return {
        "modelgate": (SCHEMAS / "modelgate-report-1.0.schema.json", {}),
        "sarif": (SCHEMAS / "sarif-schema-2.1.0.json", {}),
        "cdx": (SCHEMAS / "bom-1.6.schema.json", sib_cdx),
    }


def fixture_cases():
    out = []
    pick = {
        "modelgate": [
            "modelgate_p17/rev-a.json",
            "modelgate_p17/rev-a.rescan.json",
            "modelgate_p17/rev-b.json",
            "modelgate_golden/baseline_rev_a.json",
            "modelgate_golden/current_rev_b.json",
        ],
        "sarif": [
            "modelgate_p17/rev-a.sarif",
            "modelgate_p17/rev-b.sarif",
            "modelgate_golden/baseline_rev_a.sarif.json",
            "modelgate_golden/current_rev_b.sarif.json",
        ],
        "cdx": [
            "modelgate_p17/rev-a.cdx.json",
            "modelgate_p17/rev-b.cdx.json",
            "modelgate_golden/baseline_rev_a.cdx.json",
            "modelgate_golden/current_rev_b.cdx.json",
        ],
    }
    for fam, files in pick.items():
        for f in files:
            if (FIX / f).exists():
                out.append({"family": "F", "schema": fam, "label": f, "instance": load(FIX / f)})
    return out


def _paths(node, prefix=()):
    yield prefix, node
    if isinstance(node, dict):
        for k, v in node.items():
            yield from _paths(v, (*prefix, k))
    elif isinstance(node, list):
        for i, v in enumerate(node[:3]):  # first three items per array keep the case count bounded
            yield from _paths(v, (*prefix, i))


def _set(doc, path, value, delete=False):
    d = copy.deepcopy(doc)
    cur = d
    for k in path[:-1]:
        cur = cur[k]
    if delete:
        del cur[path[-1]]
    else:
        cur[path[-1]] = value
    return d


EDGE_VALUES = [None, True, False, 0, 1, -1, 1.0, 1.5, 1e308, "", "x", [], {}]


def mutation_cases(limit=2500):
    out = []
    for f in ("modelgate_p17/rev-a.json", "modelgate_p17/rev-b.json"):
        doc = load(FIX / f)
        for path, node in _paths(doc):
            if not path:
                continue
            if isinstance(path[-1], str):
                out.append(
                    {
                        "family": "M",
                        "schema": "modelgate",
                        "label": f"{f}:del:{'/'.join(map(str, path))}",
                        "instance": _set(doc, path, None, delete=True),
                    }
                )
            if isinstance(node, dict):
                out.append(
                    {
                        "family": "M",
                        "schema": "modelgate",
                        "label": f"{f}:add:{'/'.join(map(str, path))}",
                        "instance": _set(doc, path, {**node, "zz_unknown": 1}),
                    }
                )
            if not isinstance(node, (dict, list)):
                for v in EDGE_VALUES:
                    if type(v) is type(node) and v == node:
                        continue
                    out.append(
                        {
                            "family": "M",
                            "schema": "modelgate",
                            "label": f"{f}:set:{'/'.join(map(str, path))}={json.dumps(v)}",
                            "instance": _set(doc, path, v),
                        }
                    )
    return out[:limit]


def keyword_cases():
    K = []

    def k(label, schema, instance):
        K.append(
            {"family": "K", "schema": None, "inline": schema, "label": label, "instance": instance}
        )

    k("pattern-dollar-trailing-newline", {"type": "string", "pattern": "^abc$"}, "abc\n")
    k("pattern-digit-unicode", {"type": "string", "pattern": "^\\d+$"}, "١٢")
    k("pattern-word-unicode", {"type": "string", "pattern": "^\\w+$"}, "été")
    k("pattern-unanchored", {"type": "string", "pattern": "b"}, "abc")
    k("uniqueItems-1-vs-1.0", {"type": "array", "uniqueItems": True}, [1, 1.0])
    k(
        "uniqueItems-objects-key-order",
        {"type": "array", "uniqueItems": True},
        [{"a": 1, "b": 2}, {"b": 2, "a": 1}],
    )
    k("uniqueItems-true-vs-1", {"type": "array", "uniqueItems": True}, [True, 1])
    k("enum-nested-bool-vs-int", {"enum": [[True]]}, [1])
    k("enum-nested-int-vs-float", {"enum": [[1]]}, [1.0])
    k("const-nested-bool", {"const": {"a": False}}, {"a": 0})
    k("integer-1.0", {"type": "integer"}, 1.0)
    k("integer-bool", {"type": "integer"}, True)
    k("number-bool", {"type": "number"}, False)
    k("maximum-float-edge", {"maximum": 1}, 1.0000000000000002)
    k("exclusiveMinimum-equal", {"exclusiveMinimum": 0}, 0)
    k("minLength-astral", {"type": "string", "minLength": 2}, "\U0001f600")
    k(
        "ref-ignores-siblings",
        {"definitions": {"s": {"type": "string"}}, "$ref": "#/definitions/s", "maxLength": 1},
        "abc",
    )
    k(
        "if-then-else",
        {"if": {"type": "integer"}, "then": {"minimum": 10}, "else": {"type": "string"}},
        5,
    )
    k("oneOf-two-match", {"oneOf": [{"type": "number"}, {"type": "integer"}]}, 3)
    k("additionalItems-false", {"items": [{"type": "string"}], "additionalItems": False}, ["a", 1])
    k("propertyNames-pattern", {"propertyNames": {"pattern": "^[a-z]+$"}}, {"ABC": 1})
    k(
        "patternProperties-and-additional",
        {"patternProperties": {"^x": {"type": "integer"}}, "additionalProperties": False},
        {"x1": 1, "y": 2},
    )
    k("dependencies-keyword", {"dependencies": {"a": ["b"]}}, {"a": 1})
    k("contains-keyword", {"contains": {"type": "integer"}}, ["a"])
    k("required-on-non-object", {"required": ["a"]}, "not an object")
    return K


def lite_verdict(schema_path, siblings, inline, instance):
    try:
        if inline is not None:
            with tempfile.NamedTemporaryFile(
                "w", suffix=".json", delete=False, encoding="utf-8"
            ) as t:
                json.dump(inline, t)
            ss = SchemaSet(Path(t.name))
        else:
            ss = SchemaSet(schema_path, siblings)
        return {"valid": not ss.validate(instance), "error": None}
    except UnsupportedSchemaKeyword as e:
        return {"valid": None, "error": f"unsupported: {e}"[:200]}


REF_PY = r"""
import json, sys
from jsonschema import Draft7Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7
cases = json.load(open(sys.argv[1], encoding="utf-8"))
for c in cases:
    try:
        reg = Registry()
        for name, doc in (c.get("siblings") or {}).items():
            r = Resource.from_contents(doc, default_specification=DRAFT7)
            reg = reg.with_resource(doc.get("$id", name), r).with_resource(name, r)
        v = Draft7Validator(c["schema"], registry=reg)
        print(json.dumps({"id": c["id"], "valid": v.is_valid(c["instance"]), "error": None}))
    except Exception as e:
        print(json.dumps({"id": c["id"], "valid": None, "error": str(e)[:200]}))
"""


def _run_external_refs(ajv_modules: str | None, ref_python: str | None, wire_path: str) -> dict:
    refs = {}
    if ajv_modules:
        p = subprocess.run(
            [
                "node",
                str(ROOT / "scripts" / "schema_differential_ajv.cjs"),
                ajv_modules,
                wire_path,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
        )
        refs["ajv"] = {r["id"]: r for r in map(json.loads, p.stdout.splitlines())}
    if ref_python:
        p = subprocess.run(
            [ref_python, "-I", "-c", REF_PY, wire_path],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
        )
        refs["jsonschema"] = {r["id"]: r for r in map(json.loads, p.stdout.splitlines())}
    return refs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ajv-modules")
    ap.add_argument("--ref-python")
    ap.add_argument("--out")
    a = ap.parse_args()
    fams = schema_families()
    cases = fixture_cases() + mutation_cases() + keyword_cases()
    wire = []
    for i, c in enumerate(cases):
        c["id"] = i
        if c.get("inline") is not None:
            schema, sibs, key = c["inline"], {}, "inline:" + json.dumps(c["inline"], sort_keys=True)
        else:
            sp, sib = fams[c["schema"]]
            schema, sibs, key = load(sp), {n: load(p) for n, p in sib.items()}, c["schema"]
        c["lite"] = lite_verdict(
            None if c.get("inline") else fams[c["schema"]][0],
            None if c.get("inline") else fams[c["schema"]][1],
            c.get("inline"),
            c["instance"],
        )
        wire.append(
            {
                "id": i,
                "schema_key": key,
                "schema": schema,
                "siblings": sibs,
                "instance": c["instance"],
            }
        )
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as t:
        json.dump(wire, t)
        wire_path = t.name
    refs = _run_external_refs(a.ajv_modules, a.ref_python, wire_path)
    rows, summary = [], {}
    for c in cases:
        row = {
            "id": c["id"],
            "family": c["family"],
            "label": c["label"],
            "lite": c["lite"]["valid"],
            "lite_error": c["lite"]["error"],
        }
        for name, r in refs.items():
            row[name] = r[c["id"]]["valid"]
            if r[c["id"]]["error"]:
                row[name + "_error"] = r[c["id"]]["error"]
        verdicts = {n: row[n] for n in ["lite", *refs]}
        row["agree"] = len(set(verdicts.values())) == 1
        rows.append(row)
        s = summary.setdefault(
            c["family"],
            {
                "n": 0,
                "agree": 0,
                "lite_valid_refs_invalid": 0,
                "lite_invalid_refs_valid": 0,
                "lite_unsupported": 0,
                "refs_disagree": 0,
            },
        )
        s["n"] += 1
        s["agree"] += row["agree"]
        rv = {row[n] for n in refs}
        if len(rv) > 1:
            s["refs_disagree"] += 1
        elif refs and row["lite"] is None:
            s["lite_unsupported"] += 1
        elif refs and row["lite"] is True and rv == {False}:
            s["lite_valid_refs_invalid"] += 1
        elif refs and row["lite"] is False and rv == {True}:
            s["lite_invalid_refs_valid"] += 1
    report = {
        "references_run": sorted(refs),
        "summary": summary,
        "disagreements": [r for r in rows if not r["agree"]],
        "fixture_rows": [r for r in rows if r["family"] == "F"],
    }
    report["sha256"] = hashlib.sha256(json.dumps(report, sort_keys=True).encode()).hexdigest()
    text = json.dumps(report, indent=1, sort_keys=True)
    if a.out:
        Path(a.out).write_text(text + "\n", encoding="utf-8")
    print(json.dumps({"references_run": report["references_run"], "summary": summary}, indent=1))
    for r in report["disagreements"][:40]:
        print(
            "DISAGREE",
            r["family"],
            r["label"][:90],
            {k: r.get(k) for k in ("lite", "ajv", "jsonschema")},
            r.get("lite_error") or r.get("ajv_error") or r.get("jsonschema_error") or "",
        )


if __name__ == "__main__":
    main()
