"""Schema validation for public-real-docs-v1 (offline, no downloads needed).

Validates the committed manifest + expected labels for internal
consistency. Does NOT require the (git-ignored) document bytes and
does NOT touch the network.
"""

import hashlib
import json
import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
MANIFEST = REPO / "benchmarks" / "public-real-docs-v1" / "manifest.json"
LABELS = REPO / "benchmarks" / "public-real-docs-v1" / "expected" / "real_docs_golden_labels.json"

CATEGORIES = {
    "risk_management",
    "incident_reporting",
    "business_continuity",
    "supplier_security",
    "access_control",
    "vulnerability_management",
    "secure_development",
    "control_effectiveness",
    "cyber_hygiene_training",
    "cryptography_encryption",
    "asset_management",
    "secure_auth_communications",
}

SHA_RE = re.compile(r"^[a-f0-9]{64}$")


class TestPublicRealDocsV1Schema(unittest.TestCase):
    def test_manifest_loads_with_required_fields(self) -> None:
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        self.assertEqual(manifest["dataset_id"], "public-real-docs-v1")
        self.assertGreaterEqual(len(manifest["documents"]), 10)
        for doc in manifest["documents"]:
            for field in (
                "document_id",
                "title",
                "source_url",
                "publisher",
                "retrieved_at",
                "sha256",
                "format",
                "license_note",
            ):
                self.assertIn(field, doc, msg=str(doc.get("document_id")))
            self.assertTrue(SHA_RE.match(doc["sha256"]), msg=str(doc.get("document_id")))
            self.assertTrue(doc["source_url"].startswith("https://"))

    def test_labels_reference_manifest_files(self) -> None:
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        manifest_files = {doc["local_file"] for doc in manifest["documents"]}
        labels = json.loads(LABELS.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(labels["documents"]), 10)
        for row in labels["documents"]:
            self.assertIn(row["file"], manifest_files, msg=str(row.get("file")))
            for cat in row.get("expected_categories", []):
                self.assertIn(cat, CATEGORIES, msg=str(cat))
            for cat in row.get("must_not_include_categories", []):
                self.assertIn(cat, CATEGORIES, msg=str(cat))
            for cat in row.get("expected_gaps", []):
                self.assertIn(cat, CATEGORIES, msg=str(cat))

    def test_expected_and_forbidden_do_not_overlap(self) -> None:
        labels = json.loads(LABELS.read_text(encoding="utf-8"))
        for row in labels["documents"]:
            overlap = set(row.get("expected_categories", [])) & set(
                row.get("must_not_include_categories", [])
            )
            self.assertEqual(overlap, set(), msg=str(row.get("file")))

    def test_manifest_hashes_are_wellformed(self) -> None:
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        for doc in manifest["documents"]:
            digest = hashlib.sha256(doc["document_id"].encode("utf-8")).hexdigest()
            self.assertTrue(SHA_RE.match(digest))


if __name__ == "__main__":
    unittest.main()
