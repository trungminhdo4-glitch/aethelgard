"""Deterministic policy evaluation gate for AethelGard SBOM release diffs.

Evaluates an ``aethelgard/sbom-diff@1`` document against declarative supply-chain
release rules (same-version checksum tampering, SPDX boolean license expressions,
canonical PURL boundary rules, license removal, metadata-gap ceilings, and
component-sprawl limits). Offline, deterministic, fail-closed, strictly metadata-driven.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, cast
from urllib.parse import unquote

from aethelgard import __version__
from aethelgard.sbom import SbomError
from aethelgard.sbom_diff import compare_sbom_inventories, load_sbom_inventory

SBOM_POLICY_SCHEMA: Final[str] = "aethelgard/sbom-policy-eval@1"
SBOM_POLICY_CONFIG_SCHEMA_VERSION: Final[str] = "1.0"
SUPPORTED_POLICY_SCHEMA_VERSIONS: Final[frozenset[str]] = frozenset(
    {SBOM_POLICY_CONFIG_SCHEMA_VERSION}
)
SBOM_POLICY_JSON_NAME: Final[str] = "sbom_policy_eval.json"
SBOM_POLICY_MD_NAME: Final[str] = "sbom_policy_eval.md"
SBOM_POLICY_DISCLAIMER: Final[str] = (
    "Automated offline SBOM diff policy evaluation only. Not legal advice, "
    "not a vulnerability scan, and not a compliance certification."
)

_SEVERITY_RANK: Final[dict[str, int]] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
}
KNOWN_POLICY_RULE_IDS: Final[frozenset[str]] = frozenset(
    {
        "SBOM-POL-001",
        "SBOM-POL-002",
        "SBOM-POL-003",
        "SBOM-POL-004",
        "SBOM-POL-005",
        "SBOM-POL-006",
        "SBOM-POL-007",
        "SBOM-POL-008",
    }
)

_ALLOWED_POLICY_KEYS: Final[frozenset[str]] = frozenset(
    {
        "schema_version",
        "metadata",
        "forbid_same_version_checksum_change",
        "forbid_removed_licenses",
        "denied_licenses",
        "allowed_licenses",
        "denied_purls",
        "allowed_purls",
        "max_new_gaps",
        "max_added_components",
        "severity_overrides",
    }
)
_ALLOWED_METADATA_KEYS: Final[frozenset[str]] = frozenset({"name", "description", "owner"})

_SPDX_MAX_TOKENS: Final[int] = 256
_SPDX_MAX_DEPTH: Final[int] = 32
_SPDX_TOKEN_RE: Final[re.Pattern[str]] = re.compile(
    r"\s*(?:(\()|(\))|([A-Za-z0-9.:-]+(?:\+)?)|(\S))"
)
_SPDX_ID_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:-]*(?:\+)?$")
_SPDX_KEYWORDS: Final[frozenset[str]] = frozenset({"AND", "OR", "WITH"})

_CASE_INSENSITIVE_PURL_TYPES: Final[frozenset[str]] = frozenset(
    {
        "apk",
        "bitbucket",
        "cargo",
        "composer",
        "conan",
        "cran",
        "deb",
        "docker",
        "gem",
        "generic",
        "github",
        "hackage",
        "hex",
        "maven",
        "npm",
        "nuget",
        "oci",
        "pub",
        "pypi",
        "rpm",
    }
)


class SpdxExpressionError(SbomError):
    """Raised when an SPDX license expression is malformed or unsupported."""


@dataclass(frozen=True)
class SpdxLicense:
    """Atomic SPDX license identifier with optional WITH exception."""

    license_id: str
    exception_id: str | None = None

    @property
    def canonical(self) -> str:
        if self.exception_id:
            return f"{self.license_id} WITH {self.exception_id}"
        return self.license_id


@dataclass(frozen=True)
class SpdxAnd:
    """Logical conjunction of two SPDX expressions."""

    left: SpdxNode
    right: SpdxNode


@dataclass(frozen=True)
class SpdxOr:
    """Logical disjunction of two SPDX expressions."""

    left: SpdxNode
    right: SpdxNode


SpdxNode = SpdxLicense | SpdxAnd | SpdxOr


def _tokenize_spdx(expression: str) -> list[str]:
    text = expression.strip()
    if not text:
        raise SpdxExpressionError("empty SPDX license expression")
    tokens: list[str] = []
    pos = 0
    length = len(text)
    while pos < length:
        match = _SPDX_TOKEN_RE.match(text, pos)
        if match is None:
            break
        pos = match.end()
        lparen, rparen, ident, invalid = match.groups()
        if invalid is not None:
            raise SpdxExpressionError(
                f"invalid token '{invalid}' in SPDX expression '{expression}'"
            )
        token = lparen or rparen or ident
        if token is None:
            break
        tokens.append(token)
        if len(tokens) > _SPDX_MAX_TOKENS:
            raise SpdxExpressionError("SPDX license expression exceeds maximum token count")
    if not tokens:
        raise SpdxExpressionError("empty SPDX license expression")
    return tokens


class _SpdxParser:
    def __init__(self, tokens: list[str], raw: str) -> None:
        self._tokens = tokens
        self._raw = raw
        self._idx = 0

    def _peek(self) -> str | None:
        if self._idx < len(self._tokens):
            return self._tokens[self._idx]
        return None

    def _advance(self) -> str:
        tok = self._tokens[self._idx]
        self._idx += 1
        return tok

    def parse(self) -> SpdxNode:
        node = self._parse_or(depth=0)
        if self._peek() is not None:
            raise SpdxExpressionError(
                f"unexpected token '{self._peek()}' in SPDX expression '{self._raw}'"
            )
        return node

    def _parse_or(self, depth: int) -> SpdxNode:
        left = self._parse_and(depth)
        while self._peek() == "OR":
            self._advance()
            right = self._parse_and(depth)
            left = SpdxOr(left=left, right=right)
        return left

    def _parse_and(self, depth: int) -> SpdxNode:
        left = self._parse_atom(depth)
        while self._peek() == "AND":
            self._advance()
            right = self._parse_atom(depth)
            left = SpdxAnd(left=left, right=right)
        return left

    def _parse_atom(self, depth: int) -> SpdxNode:
        tok = self._peek()
        if tok is None:
            raise SpdxExpressionError(
                f"unexpected end of SPDX expression '{self._raw}'"
            )
        if tok == "(":
            if depth >= _SPDX_MAX_DEPTH:
                raise SpdxExpressionError("SPDX expression exceeds maximum nesting depth")
            self._advance()
            inner = self._parse_or(depth + 1)
            if self._peek() != ")":
                raise SpdxExpressionError(
                    f"unclosed '(' in SPDX expression '{self._raw}'"
                )
            self._advance()
            return inner
        if tok == ")" or tok in _SPDX_KEYWORDS:
            raise SpdxExpressionError(
                f"unexpected token '{tok}' in SPDX expression '{self._raw}'"
            )
        lic_id = self._advance()
        if not _SPDX_ID_RE.match(lic_id):
            raise SpdxExpressionError(
                f"invalid SPDX license identifier '{lic_id}' in '{self._raw}'"
            )
        exception_id: str | None = None
        if self._peek() == "WITH":
            self._advance()
            exc_tok = self._peek()
            if (
                exc_tok is None
                or exc_tok in ("(", ")")
                or exc_tok in _SPDX_KEYWORDS
                or exc_tok.endswith("+")
                or not _SPDX_ID_RE.match(exc_tok)
            ):
                raise SpdxExpressionError(
                    f"invalid WITH exception '{exc_tok or ''}' in SPDX expression '{self._raw}'"
                )
            exception_id = self._advance()
        return SpdxLicense(license_id=lic_id, exception_id=exception_id)


def parse_spdx_expression(expression: str) -> SpdxNode:
    """Parse an SPDX license expression (AND, OR, WITH, parentheses) fail-closed."""
    tokens = _tokenize_spdx(expression)
    return _SpdxParser(tokens, expression).parse()


def _eval_spdx_license(
    node: SpdxLicense,
    denied_licenses: frozenset[str],
    allowed_licenses: frozenset[str],
) -> tuple[bool, tuple[str, ...]]:
    full_fold = node.canonical.casefold()
    base_fold = node.license_id.casefold()
    if full_fold in denied_licenses or base_fold in denied_licenses:
        return False, (f"denied:{node.canonical}",)
    if (
        allowed_licenses
        and full_fold not in allowed_licenses
        and base_fold not in allowed_licenses
    ):
        return False, (f"not_allowed:{node.canonical}",)
    return True, ()


def evaluate_spdx_expression(
    node: SpdxNode,
    *,
    denied_licenses: frozenset[str],
    allowed_licenses: frozenset[str] = frozenset(),
) -> tuple[bool, tuple[str, ...]]:
    """Evaluate a parsed SPDX AST against casefolded denied/allowed license sets.

    Semantics:
    - ``OR`` passes if at least one branch is permitted.
    - ``AND`` fails if any branch is not permitted.
    - ``WITH`` matches against either the full ``ID WITH Exception`` or the base ``ID``.
    """
    if isinstance(node, SpdxLicense):
        return _eval_spdx_license(node, denied_licenses, allowed_licenses)

    l_ok, l_reasons = evaluate_spdx_expression(
        node.left,
        denied_licenses=denied_licenses,
        allowed_licenses=allowed_licenses,
    )
    if isinstance(node, SpdxOr) and l_ok:
        return True, ()

    r_ok, r_reasons = evaluate_spdx_expression(
        node.right,
        denied_licenses=denied_licenses,
        allowed_licenses=allowed_licenses,
    )
    if isinstance(node, SpdxAnd):
        if l_ok and r_ok:
            return True, ()
        return False, tuple(dict.fromkeys((*l_reasons, *r_reasons)))

    if r_ok:
        return True, ()
    return False, tuple(dict.fromkeys((*l_reasons, *r_reasons)))


def _normalize_purl_segments(
    purl_type: str,
    raw_segments: list[str],
    trailing_slash: bool,
) -> tuple[list[str], str]:
    version = ""
    segments = list(raw_segments)
    if not trailing_slash and "@" in segments[-1]:
        name_part, version = segments[-1].split("@", 1)
        segments[-1] = name_part

    case_insensitive = purl_type in _CASE_INSENSITIVE_PURL_TYPES
    normalized: list[str] = []
    last_idx = len(segments) - 1
    for idx, seg in enumerate(segments):
        decoded = unquote(seg)
        if case_insensitive:
            decoded = decoded.lower()
        if purl_type == "pypi" and idx == last_idx and not trailing_slash:
            decoded = re.sub(r"[-_.]+", "-", decoded)
        normalized.append(decoded)
    return normalized, version


def canonicalize_purl(
    purl: str,
    *,
    strip_qualifiers: bool = True,
    strip_subpath: bool = True,
) -> str:
    """Normalize a Package URL for deterministic boundary matching.

    Lowercases scheme and type, decodes ``%40`` in scoped namespaces, strips
    qualifiers/subpath when requested, collapses redundant slashes, and
    lowercases namespace/name for case-insensitive package ecosystems (plus
    PEP 503 ``_``/``.`` -> ``-`` normalization for ``pypi`` names).
    """
    text = purl.strip()
    if strip_subpath:
        text = text.split("#", 1)[0].strip()
    if strip_qualifiers:
        text = text.split("?", 1)[0].strip()
    if not text or not text.casefold().startswith("pkg:"):
        return text.casefold()

    trailing_slash = text.endswith("/")
    remainder = text[4:].lstrip("/")
    if not remainder or "/" not in remainder:
        suffix = "/" if (remainder and trailing_slash) else ""
        return f"pkg:{remainder.lower()}{suffix}"

    raw_type, rest = remainder.split("/", 1)
    purl_type = raw_type.strip().lower()
    raw_segments = [seg for seg in rest.split("/") if seg]
    if not raw_segments:
        return f"pkg:{purl_type}/"

    normalized_segments, version = _normalize_purl_segments(
        purl_type,
        raw_segments,
        trailing_slash,
    )
    result = f"pkg:{purl_type}/{'/'.join(normalized_segments)}"
    if trailing_slash:
        return result + "/"
    return f"{result}@{version}" if version else result


def _matches_purl_prefix(purl: str, prefixes: tuple[str, ...]) -> str | None:
    norm = canonicalize_purl(purl)
    if not norm:
        return None
    for prefix in prefixes:
        p = canonicalize_purl(prefix)
        if not p:
            continue
        if norm == p:
            return prefix
        if norm.startswith(p) and (p.endswith("/") or norm[len(p)] in ("/", "@")):
            return prefix
    return None


def _validate_policy_license_entry(entry: str, json_path: str) -> None:
    node = parse_spdx_expression(entry)
    if not isinstance(node, SpdxLicense):
        raise SbomError(
            f"{json_path}: policy license entry '{entry}' must be a single SPDX license "
            "identifier (optionally with 'WITH <exception>'), not a boolean expression"
        )


@dataclass(frozen=True)
class SbomDiffPolicy:
    """Declarative release-gate policy for ``compare_sbom_inventories`` diffs."""

    forbid_same_version_checksum_change: bool = True
    forbid_removed_licenses: bool = False
    denied_licenses: tuple[str, ...] = ()
    allowed_licenses: tuple[str, ...] = ()
    denied_purls: tuple[str, ...] = ()
    allowed_purls: tuple[str, ...] = ()
    max_new_gaps: int | None = None
    max_added_components: int | None = None
    schema_version: str = SBOM_POLICY_CONFIG_SCHEMA_VERSION
    severity_overrides: tuple[tuple[str, str], ...] = ()
    metadata: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        if self.schema_version not in SUPPORTED_POLICY_SCHEMA_VERSIONS:
            supported = ", ".join(sorted(SUPPORTED_POLICY_SCHEMA_VERSIONS))
            raise SbomError(
                f"$.schema_version: unsupported schema_version '{self.schema_version}' "
                f"(supported: {supported})"
            )
        if self.max_new_gaps is not None and self.max_new_gaps < 0:
            raise SbomError("$.max_new_gaps: policy max_new_gaps must be >= 0")
        if self.max_added_components is not None and self.max_added_components < 0:
            raise SbomError("$.max_added_components: policy max_added_components must be >= 0")
        validate_policy_conflicts(self)

    def to_canonical_dict(self) -> dict[str, object]:
        """Serialize policy to a deterministic JSON-compatible dictionary."""
        result: dict[str, object] = {
            "schema_version": self.schema_version,
            "forbid_same_version_checksum_change": self.forbid_same_version_checksum_change,
            "forbid_removed_licenses": self.forbid_removed_licenses,
            "denied_licenses": list(self.denied_licenses),
            "allowed_licenses": list(self.allowed_licenses),
            "denied_purls": list(self.denied_purls),
            "allowed_purls": list(self.allowed_purls),
            "max_new_gaps": self.max_new_gaps,
            "max_added_components": self.max_added_components,
        }
        if self.severity_overrides:
            result["severity_overrides"] = dict(sorted(self.severity_overrides))
        if self.metadata:
            result["metadata"] = dict(sorted(self.metadata))
        return result

    def digest_sha256(self) -> str:
        """Return deterministic SHA-256 hex digest of the canonical policy representation."""
        encoded = json.dumps(
            self.to_canonical_dict(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()


def validate_policy_conflicts(policy: SbomDiffPolicy) -> None:
    """Detect contradictory rules and invalid overrides in ``policy`` (fail-closed)."""
    for idx, lic in enumerate(policy.denied_licenses):
        _validate_policy_license_entry(lic, f"$.denied_licenses[{idx}]")
    for idx, lic in enumerate(policy.allowed_licenses):
        _validate_policy_license_entry(lic, f"$.allowed_licenses[{idx}]")

    denied_lic_map = {lic.casefold(): lic for lic in policy.denied_licenses}
    for lic in policy.allowed_licenses:
        folded = lic.casefold()
        if folded in denied_lic_map:
            raise SbomError(
                f"policy conflict: license '{lic}' appears in both "
                "$.allowed_licenses and $.denied_licenses"
            )
        parsed = parse_spdx_expression(lic)
        if isinstance(parsed, SpdxLicense) and parsed.exception_id is not None:
            base_fold = parsed.license_id.casefold()
            if base_fold in denied_lic_map:
                raise SbomError(
                    f"policy conflict: allowed license '{lic}' is contradicted by "
                    f"denied base license '{denied_lic_map[base_fold]}' in $.denied_licenses"
                )

    denied_purl_canon = {canonicalize_purl(p): p for p in policy.denied_purls}
    for allowed in policy.allowed_purls:
        allowed_canon = canonicalize_purl(allowed)
        if allowed_canon in denied_purl_canon:
            raise SbomError(
                f"policy conflict: PURL '{allowed}' appears in both "
                "$.allowed_purls and $.denied_purls"
            )
        shadowed_by = _matches_purl_prefix(allowed, policy.denied_purls)
        if shadowed_by is not None:
            raise SbomError(
                f"policy conflict: allowed PURL '{allowed}' is contradicted by "
                f"denied PURL rule '{shadowed_by}'"
            )

    for rule_id, severity in policy.severity_overrides:
        if rule_id not in KNOWN_POLICY_RULE_IDS:
            raise SbomError(
                f"$.severity_overrides.{rule_id}: unknown policy rule_id '{rule_id}'"
            )
        if severity not in _SEVERITY_RANK:
            valid = ", ".join(_SEVERITY_RANK)
            raise SbomError(
                f"$.severity_overrides.{rule_id}: invalid severity '{severity}' "
                f"(expected one of: {valid})"
            )


def _parse_str_tuple(raw: object, field_name: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes, bytearray)):
        raise SbomError(f"$.{field_name}: policy '{field_name}' must be a list of strings")
    items: list[str] = []
    for idx, entry in enumerate(raw):
        if not isinstance(entry, str) or not entry.strip():
            raise SbomError(
                f"$.{field_name}[{idx}]: policy '{field_name}' entries must be non-empty strings"
            )
        items.append(entry.strip())
    return tuple(sorted(set(items)))


def _parse_optional_nonneg_int(raw: object, field_name: str) -> int | None:
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
        raise SbomError(
            f"$.{field_name}: policy '{field_name}' must be a non-negative integer or null"
        )
    return raw


def _parse_bool(raw: object, default: bool, field_name: str) -> bool:
    if raw is None:
        return default
    if not isinstance(raw, bool):
        raise SbomError(f"$.{field_name}: policy '{field_name}' must be a boolean")
    return raw


def _parse_schema_version(raw: object) -> str:
    if raw is None:
        return SBOM_POLICY_CONFIG_SCHEMA_VERSION
    if not isinstance(raw, str) or not raw.strip():
        raise SbomError("$.schema_version: expected non-empty string")
    version = raw.strip()
    if version not in SUPPORTED_POLICY_SCHEMA_VERSIONS:
        supported = ", ".join(sorted(SUPPORTED_POLICY_SCHEMA_VERSIONS))
        raise SbomError(
            f"$.schema_version: unsupported schema_version '{version}' (supported: {supported})"
        )
    return version


def _parse_severity_overrides(raw: object) -> tuple[tuple[str, str], ...]:
    if raw is None:
        return ()
    if not isinstance(raw, Mapping):
        raise SbomError("$.severity_overrides: expected a JSON object")
    entries: list[tuple[str, str]] = []
    for key, val in cast(Mapping[object, object], raw).items():
        if not isinstance(key, str) or not key.strip():
            raise SbomError("$.severity_overrides: keys must be non-empty rule ID strings")
        rule_id = key.strip()
        if rule_id not in KNOWN_POLICY_RULE_IDS:
            raise SbomError(
                f"$.severity_overrides.{rule_id}: unknown policy rule_id '{rule_id}'"
            )
        if not isinstance(val, str) or val.strip().lower() not in _SEVERITY_RANK:
            valid = ", ".join(_SEVERITY_RANK)
            raise SbomError(
                f"$.severity_overrides.{rule_id}: invalid severity '{val}' "
                f"(expected one of: {valid})"
            )
        entries.append((rule_id, val.strip().lower()))
    return tuple(sorted(entries))


def _parse_metadata(raw: object) -> tuple[tuple[str, str], ...]:
    if raw is None:
        return ()
    if not isinstance(raw, Mapping):
        raise SbomError("$.metadata: expected a JSON object")
    mapping = cast(Mapping[object, object], raw)
    unknown = sorted(str(k) for k in mapping if k not in _ALLOWED_METADATA_KEYS)
    if unknown:
        paths = ", ".join(f"$.metadata.{k}" for k in unknown)
        raise SbomError(f"unknown nested SBOM policy key(s): {paths}")
    entries: list[tuple[str, str]] = []
    for key, val in mapping.items():
        k_str = str(key)
        if not isinstance(val, str) or not val.strip():
            raise SbomError(f"$.metadata.{k_str}: expected a non-empty string")
        entries.append((k_str, val.strip()))
    return tuple(sorted(entries))


def load_sbom_policy(path: Path | str) -> SbomDiffPolicy:
    """Load and validate an SBOM diff policy JSON file (fail-closed)."""
    source = Path(path)
    try:
        raw = json.loads(source.read_text(encoding="utf-8"))
    except OSError as exc:
        raise SbomError(f"could not read SBOM policy: {source.name}") from exc
    except json.JSONDecodeError as exc:
        raise SbomError(f"invalid SBOM policy JSON: {source.name}") from exc
    if not isinstance(raw, Mapping):
        raise SbomError("$: SBOM policy must be a JSON object")
    data = cast(Mapping[str, object], raw)
    unknown = sorted(str(k) for k in data if k not in _ALLOWED_POLICY_KEYS)
    if unknown:
        paths = ", ".join(f"$.{k}" for k in unknown)
        raise SbomError(f"unknown SBOM policy key(s): {paths}")
    return SbomDiffPolicy(
        schema_version=_parse_schema_version(data.get("schema_version")),
        metadata=_parse_metadata(data.get("metadata")),
        forbid_same_version_checksum_change=_parse_bool(
            data.get("forbid_same_version_checksum_change"),
            True,
            "forbid_same_version_checksum_change",
        ),
        forbid_removed_licenses=_parse_bool(
            data.get("forbid_removed_licenses"),
            False,
            "forbid_removed_licenses",
        ),
        denied_licenses=_parse_str_tuple(data.get("denied_licenses"), "denied_licenses"),
        allowed_licenses=_parse_str_tuple(data.get("allowed_licenses"), "allowed_licenses"),
        denied_purls=_parse_str_tuple(data.get("denied_purls"), "denied_purls"),
        allowed_purls=_parse_str_tuple(data.get("allowed_purls"), "allowed_purls"),
        max_new_gaps=_parse_optional_nonneg_int(data.get("max_new_gaps"), "max_new_gaps"),
        max_added_components=_parse_optional_nonneg_int(
            data.get("max_added_components"),
            "max_added_components",
        ),
        severity_overrides=_parse_severity_overrides(data.get("severity_overrides")),
    )


def _violation(
    rule_id: str,
    default_severity: str,
    component: str,
    detail: str,
    severity_overrides: Mapping[str, str],
) -> dict[str, str]:
    severity = severity_overrides.get(rule_id, default_severity)
    return {
        "rule_id": rule_id,
        "severity": severity,
        "component": component,
        "detail": detail,
    }


def _evaluate_license_list(
    raw_licenses: Sequence[object],
    comp_label: str,
    context: str,
    denied_fold: frozenset[str],
    allowed_fold: frozenset[str],
    severity_overrides: Mapping[str, str],
    violations: list[dict[str, str]],
) -> None:
    if not denied_fold and not allowed_fold:
        return
    for lic in raw_licenses:
        expr_text = str(lic).strip()
        if not expr_text:
            continue
        try:
            ast = parse_spdx_expression(expr_text)
        except SpdxExpressionError as exc:
            violations.append(
                _violation(
                    "SBOM-POL-007",
                    "high",
                    comp_label,
                    f"{context} has malformed SPDX expression '{expr_text}': {exc}",
                    severity_overrides,
                )
            )
            continue
        permitted, reasons = evaluate_spdx_expression(
            ast,
            denied_licenses=denied_fold,
            allowed_licenses=allowed_fold,
        )
        if not permitted:
            denied_hits = [r[len("denied:") :] for r in reasons if r.startswith("denied:")]
            not_allowed_hits = [
                r[len("not_allowed:") :] for r in reasons if r.startswith("not_allowed:")
            ]
            if denied_hits:
                joined = ", ".join(denied_hits)
                violations.append(
                    _violation(
                        "SBOM-POL-002",
                        "high",
                        comp_label,
                        f"{context} carries denied license expression '{expr_text}' "
                        f"(matched: {joined})",
                        severity_overrides,
                    )
                )
            elif not_allowed_hits:
                joined = ", ".join(not_allowed_hits)
                violations.append(
                    _violation(
                        "SBOM-POL-008",
                        "high",
                        comp_label,
                        f"{context} license expression '{expr_text}' is not in "
                        f"allowed_licenses (unapproved: {joined})",
                        severity_overrides,
                    )
                )


def _check_added_components(
    added: Sequence[Mapping[str, object]],
    denied_fold: frozenset[str],
    allowed_fold: frozenset[str],
    denied_purls: tuple[str, ...],
    allowed_purls: tuple[str, ...],
    severity_overrides: Mapping[str, str],
    violations: list[dict[str, str]],
) -> None:
    for item in added:
        name = str(item.get("name", ""))
        version = str(item.get("version", ""))
        comp_label = f"{name}@{version}" if version else name
        purl = str(item.get("purl", ""))
        raw_lics = cast(Sequence[object], item.get("licenses", ()))
        _evaluate_license_list(
            raw_lics,
            comp_label,
            "added component",
            denied_fold,
            allowed_fold,
            severity_overrides,
            violations,
        )
        matched_purl = _matches_purl_prefix(purl, denied_purls)
        if matched_purl is not None:
            violations.append(
                _violation(
                    "SBOM-POL-003",
                    "high",
                    comp_label,
                    f"added component PURL '{purl}' matches denied rule '{matched_purl}'",
                    severity_overrides,
                )
            )
        elif allowed_purls and _matches_purl_prefix(purl, allowed_purls) is None:
            violations.append(
                _violation(
                    "SBOM-POL-003",
                    "high",
                    comp_label,
                    f"added component PURL '{purl}' is not matched by allowed_purls",
                    severity_overrides,
                )
            )


def _check_license_changes(
    license_changed: Sequence[Mapping[str, object]],
    denied_fold: frozenset[str],
    allowed_fold: frozenset[str],
    forbid_removed: bool,
    severity_overrides: Mapping[str, str],
    violations: list[dict[str, str]],
) -> None:
    for item in license_changed:
        name = str(item.get("name", ""))
        curr_ver = str(item.get("current_version", ""))
        comp_label = f"{name}@{curr_ver}" if curr_ver else name
        added_lics = cast(Sequence[object], item.get("added_licenses", ()))
        _evaluate_license_list(
            added_lics,
            comp_label,
            "license change",
            denied_fold,
            allowed_fold,
            severity_overrides,
            violations,
        )
        if forbid_removed:
            removed_lics = cast(Sequence[object], item.get("removed_licenses", ()))
            if removed_lics:
                joined = ", ".join(str(x) for x in removed_lics)
                violations.append(
                    _violation(
                        "SBOM-POL-004",
                        "medium",
                        comp_label,
                        f"existing license(s) removed: {joined}",
                        severity_overrides,
                    )
                )


def evaluate_sbom_diff_policy(
    diff: Mapping[str, object],
    policy: SbomDiffPolicy,
) -> dict[str, object]:
    """Evaluate a deterministic ``compare_sbom_inventories`` diff against ``policy``."""
    summary = diff.get("summary")
    if not isinstance(summary, Mapping):
        raise SbomError("SBOM diff is missing a valid 'summary' object")

    violations: list[dict[str, str]] = []
    denied_fold = frozenset(lic.casefold() for lic in policy.denied_licenses)
    allowed_fold = frozenset(lic.casefold() for lic in policy.allowed_licenses)
    severity_overrides = dict(policy.severity_overrides)

    if policy.forbid_same_version_checksum_change:
        checksum_changed = cast(
            Sequence[Mapping[str, object]],
            diff.get("checksum_changed", ()),
        )
        for item in checksum_changed:
            name = str(item.get("name", ""))
            version = str(item.get("version", ""))
            violations.append(
                _violation(
                    "SBOM-POL-001",
                    "critical",
                    f"{name}@{version}" if version else name,
                    "checksum changed without a version change (possible artifact tampering)",
                    severity_overrides,
                )
            )

    _check_added_components(
        cast(Sequence[Mapping[str, object]], diff.get("added", ())),
        denied_fold,
        allowed_fold,
        policy.denied_purls,
        policy.allowed_purls,
        severity_overrides,
        violations,
    )

    version_changed = cast(Sequence[Mapping[str, object]], diff.get("version_changed", ()))
    for item in version_changed:
        name = str(item.get("name", ""))
        curr_ver = str(item.get("current_version", ""))
        curr_purl = str(item.get("current_purl", ""))
        comp_label = f"{name}@{curr_ver}" if curr_ver else name
        matched_purl = _matches_purl_prefix(curr_purl, policy.denied_purls)
        if matched_purl is not None:
            violations.append(
                _violation(
                    "SBOM-POL-003",
                    "high",
                    comp_label,
                    f"updated component PURL '{curr_purl}' matches denied rule '{matched_purl}'",
                    severity_overrides,
                )
            )
        elif policy.allowed_purls and _matches_purl_prefix(curr_purl, policy.allowed_purls) is None:
            violations.append(
                _violation(
                    "SBOM-POL-003",
                    "high",
                    comp_label,
                    f"updated component PURL '{curr_purl}' is not matched by allowed_purls",
                    severity_overrides,
                )
            )

    _check_license_changes(
        cast(Sequence[Mapping[str, object]], diff.get("license_changed", ())),
        denied_fold,
        allowed_fold,
        policy.forbid_removed_licenses,
        severity_overrides,
        violations,
    )

    raw_new_gaps = summary.get("new_gap_count", 0)
    if isinstance(raw_new_gaps, bool) or not isinstance(raw_new_gaps, int):
        raise SbomError("SBOM diff summary 'new_gap_count' must be an integer")
    if policy.max_new_gaps is not None and raw_new_gaps > policy.max_new_gaps:
        detail = (
            f"newly introduced metadata gaps ({raw_new_gaps}) "
            f"exceed limit ({policy.max_new_gaps})"
        )
        violations.append(
            _violation("SBOM-POL-005", "medium", "<sbom>", detail, severity_overrides)
        )

    raw_added = summary.get("added_count", 0)
    if isinstance(raw_added, bool) or not isinstance(raw_added, int):
        raise SbomError("SBOM diff summary 'added_count' must be an integer")
    if policy.max_added_components is not None and raw_added > policy.max_added_components:
        detail = (
            f"added components ({raw_added}) "
            f"exceed limit ({policy.max_added_components})"
        )
        violations.append(_violation("SBOM-POL-006", "low", "<sbom>", detail, severity_overrides))

    violations.sort(
        key=lambda v: (
            _SEVERITY_RANK.get(v["severity"], 99),
            v["rule_id"],
            v["component"].casefold(),
            v["detail"],
        )
    )
    decision = "allow" if not violations else "deny"
    base_meta = diff.get("base")
    curr_meta = diff.get("current")
    base_map = cast(Mapping[str, object], base_meta) if isinstance(base_meta, Mapping) else {}
    curr_map = cast(Mapping[str, object], curr_meta) if isinstance(curr_meta, Mapping) else {}
    policy_dict = policy.to_canonical_dict()
    policy_sha256 = policy.digest_sha256()

    return {
        "schema": SBOM_POLICY_SCHEMA,
        "schema_version": policy.schema_version,
        "tool_version": __version__,
        "disclaimer": SBOM_POLICY_DISCLAIMER,
        "decision": decision,
        "violation_count": len(violations),
        "violations": violations,
        "provenance": {
            "policy_schema_version": policy.schema_version,
            "policy_sha256": policy_sha256,
            "base_sbom_sha256": str(base_map.get("sbom_sha256", "")),
            "current_sbom_sha256": str(curr_map.get("sbom_sha256", "")),
            "base_source_label": str(base_map.get("source_label", "")),
            "current_source_label": str(curr_map.get("source_label", "")),
            "deterministic": True,
            "offline": True,
        },
        "policy": policy_dict,
    }


def _md_cell(value: str) -> str:
    return (
        value.replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("`", "'")
        .replace("\r", " ")
        .replace("\n", " ")
    )


def render_sbom_policy_markdown(evaluation: Mapping[str, object]) -> str:
    """Render a deterministic Markdown policy verdict for CI/PR review."""
    decision = str(evaluation.get("decision", "deny")).upper()
    violations = cast(Sequence[Mapping[str, str]], evaluation.get("violations", ()))
    provenance_raw = evaluation.get("provenance")
    provenance = (
        cast(Mapping[str, object], provenance_raw) if isinstance(provenance_raw, Mapping) else {}
    )
    policy_sha = str(provenance.get("policy_sha256", ""))
    schema_ver = str(
        provenance.get("policy_schema_version", evaluation.get("schema_version", "1.0"))
    )
    lines: list[str] = [
        "# AethelGard SBOM Policy Gate Verdict",
        "",
        f"> **Disclaimer:** {evaluation.get('disclaimer', SBOM_POLICY_DISCLAIMER)}",
        "",
        f"- Decision: **{decision}**",
        f"- Violations: `{len(violations)}`",
        f"- Policy Schema: `{_md_cell(schema_ver)}`",
    ]
    if policy_sha:
        lines.append(f"- Policy SHA-256: `{_md_cell(policy_sha)}`")
    lines.append("")
    if not violations:
        lines.append("No policy violations detected.")
        lines.append("")
        return "\n".join(lines)
    lines.extend(
        (
            "| Severity | Rule | Component | Detail |",
            "| --- | --- | --- | --- |",
        )
    )
    for v in violations:
        sev = _md_cell(v["severity"])
        rid = _md_cell(v["rule_id"])
        comp = _md_cell(v["component"])
        det = _md_cell(v["detail"])
        lines.append(f"| `{sev}` | `{rid}` | `{comp}` | {det} |")
    lines.append("")
    return "\n".join(lines)


def run_sbom_policy_check(
    base_path: Path | str,
    current_path: Path | str,
    policy_path: Path | str,
    out_dir: Path | str | None = None,
) -> dict[str, object]:
    """Load base/current SBOMs and policy JSON, evaluate, and optionally write outputs."""
    policy = load_sbom_policy(policy_path)
    base_inventory = load_sbom_inventory(base_path)
    current_inventory = load_sbom_inventory(current_path)
    diff = compare_sbom_inventories(base_inventory, current_inventory)
    evaluation = evaluate_sbom_diff_policy(diff, policy)
    if out_dir is not None:
        out_path = Path(out_dir)
        out_path.mkdir(parents=True, exist_ok=True)
        (out_path / SBOM_POLICY_JSON_NAME).write_text(
            json.dumps(evaluation, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        (out_path / SBOM_POLICY_MD_NAME).write_text(
            render_sbom_policy_markdown(evaluation),
            encoding="utf-8",
        )
    return evaluation
