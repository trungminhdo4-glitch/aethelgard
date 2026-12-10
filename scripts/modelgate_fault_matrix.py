"""Phase-18 acceptance: realistic faults in ModelGate reports -> modelgate-diff outcomes.

Each fault mutates a copy of the committed phase-17 fixtures (tests/fixtures/modelgate_p17)
in a temp directory and records the observable outcome (error text, or the delta fields a
reviewer relies on). No network, no scanner run.

usage: python scripts/modelgate_fault_matrix.py [--out matrix.json]
"""

from __future__ import annotations

import argparse
import copy
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from aethelgard.modelgate_ingest import (  # noqa: E402
    ModelGateIngestError,
    diff_modelgate_snapshots,
    ingest_modelgate_snapshot,
    load_rule_catalog,
)

FIX = ROOT / "tests" / "fixtures" / "modelgate_p17"


def _load(name):
    return json.loads((FIX / name).read_text(encoding="utf-8"))


def _write(tmp, name, obj=None, text=None):
    p = Path(tmp) / name
    p.write_text(text if text is not None else json.dumps(obj), encoding="utf-8")
    return p


def outcome(base_path, curr_path, **kw):
    try:
        b = ingest_modelgate_snapshot(base_path, None)
        c = ingest_modelgate_snapshot(curr_path, None)
        d = diff_modelgate_snapshots(b, c, **kw)
    except ModelGateIngestError as e:
        return {"result": "ERROR", "message": str(e)[:160]}
    return {
        "result": "DELTA",
        "review_required": d["review_required"],
        "warnings": d["warnings"][:4],
        "coverage_complete": d["current_scan_coverage"].get("complete"),
        "coverage_present": d["current_scan_coverage"].get("present"),
        "new": len(d["new_findings"]),
        "absent": len(d["absent_findings"]),
        "unverifiable": len(d["unverifiable_findings"]),
        "unchanged": d["unchanged_finding_count"],
        "semantic_change": d["semantic_change"],
        "canonical_sha256": d["canonical_sha256"][:16],
        "rule_changes": len(d["rule_definition_changes"])
        if d.get("rule_definition_changes")
        else 0,
    }


def faults():
    a, b = _load("rev-a.json"), _load("rev-b.json")
    F = []

    def f(name, expect, base=None, curr=None, base_text=None, curr_text=None, **kw):
        F.append(
            {
                "name": name,
                "expect": expect,
                "base": base if base is not None else a,
                "curr": curr if curr is not None else b,
                "base_text": base_text,
                "curr_text": curr_text,
                "kw": kw,
            }
        )

    f("control: real rev-a -> rev-b", "DELTA")
    f("truncated report", "ERROR", curr_text=json.dumps(b)[: len(json.dumps(b)) // 2])
    x = copy.deepcopy(b)
    x["repo"]["id"] = "other/model"
    f("wrong repo identity", "ERROR", curr=x)
    x = copy.deepcopy(b)
    x["repo"]["url"] = "https://huggingface.co/other/model"
    f("contradictory metadata: repo.id vs repo.url", "ERROR or warning", curr=x)
    x = copy.deepcopy(b)
    x["analysis"].pop("scan_coverage", None)
    f("missing coverage block", "DELTA, coverage not present, absent findings unverifiable", curr=x)
    x = copy.deepcopy(b)
    x["analysis"]["scan_coverage"]["complete"] = False
    x["analysis"]["scan_coverage"]["python_files_skipped"] = 1
    f(
        "incomplete scan declared",
        "DELTA, review_required, no absent finding reported as resolved",
        curr=x,
    )
    x = copy.deepcopy(b)
    x["analysis"]["scan_coverage"]["complete"] = True
    x["analysis"]["scan_coverage"]["python_files_skipped"] = 3
    f(
        "coverage self-contradiction: complete=true but files skipped",
        "warning or not-complete",
        curr=x,
    )
    x = copy.deepcopy(b)
    x["tool"]["version"] = "99.0.0-unknown"
    f("unknown scanner version", "DELTA with tool-version warning", curr=x)
    x = copy.deepcopy(b)
    x["analysis"]["generated_at"] = "not-a-timestamp"
    f("invalid timestamp", "ERROR or warning", curr=x)
    x = copy.deepcopy(b)
    x["analysis"]["generated_at"] = "2020-01-01T00:00:00Z"
    f("current scan older than baseline", "warning", curr=x)
    x = copy.deepcopy(b)
    x["summary"] = {k: (0 if isinstance(v, int) else v) for k, v in x["summary"].items()}
    f("summary contradicts findings list", "ERROR or warning", curr=x)
    reser = json.dumps(b, indent=4, sort_keys=True, ensure_ascii=True)
    f(
        "semantically equal, different serialization",
        "same canonical delta as control",
        curr_text=reser,
    )
    x = copy.deepcopy(b)
    if x["findings"]:
        x["findings"].append(copy.deepcopy(x["findings"][0]))
    f("duplicate finding", "warning / duplicate identity recorded", curr=x)
    x = copy.deepcopy(b)
    x["tool"]["mode"] = "dynamic"
    f("non-static scanner mode", "ERROR", curr=x)
    return F


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out")
    a = ap.parse_args()
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        for i, fl in enumerate(faults()):
            bp = _write(tmp, f"b{i}.json", fl["base"], fl["base_text"])
            cp = _write(tmp, f"c{i}.json", fl["curr"], fl["curr_text"])
            rows.append(
                {"fault": fl["name"], "expected": fl["expect"], **outcome(bp, cp, **fl["kw"])}
            )
        # rule catalogue difference: compare catalogue against a variant with one rule text changed
        rules = _load("rules.json")
        rules2 = copy.deepcopy(rules)
        items = rules2 if isinstance(rules2, list) else rules2.get("rules", [])
        if items:
            k = next(key for key in items[0] if key not in ("id",))
            items[0][k] = str(items[0][k]) + " (changed)"
        r1, r2 = _write(tmp, "r1.json", rules), _write(tmp, "r2.json", rules2)
        rows.append(
            {
                "fault": "different rule definitions between scanner versions",
                "expected": "rule change reported",
                **outcome(
                    FIX / "rev-a.json",
                    FIX / "rev-b.json",
                    baseline_rules=load_rule_catalog(r1),
                    current_rules=load_rule_catalog(r2),
                ),
            }
        )
    text = json.dumps(rows, indent=1)
    if a.out:
        Path(a.out).write_text(text + "\n", encoding="utf-8")
    for r in rows:
        print(f"- {r['fault']}: {r['result']} | expected {r['expected']}")
        print("    ", {k: v for k, v in r.items() if k not in ("fault", "expected", "result")})


if __name__ == "__main__":
    main()
