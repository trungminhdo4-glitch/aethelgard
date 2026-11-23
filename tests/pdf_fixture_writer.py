"""Deterministic, dependency-free writer for small synthetic text PDFs.

Test helper only: it lets the PDF pilot benchmark generate its PDF source at test
time from a readable JSON recipe, so no binary PDF has to be versioned. The output
is plain ASCII PDF 1.4 with no timestamps, IDs or random data, so identical input
always yields identical bytes.
"""

from __future__ import annotations

from collections.abc import Sequence

MAX_PAGES = 50
MAX_PAGE_CHARS = 2000
PAGE_WIDTH = 612
PAGE_HEIGHT = 792


class PdfFixtureError(ValueError):
    """Raised when a page recipe cannot be rendered into a fixture PDF."""


def _validate_pages(page_texts: object) -> tuple[str, ...]:
    if isinstance(page_texts, (str, bytes)) or not isinstance(page_texts, Sequence):
        raise PdfFixtureError("page_texts must be a sequence of strings")
    pages = tuple(page_texts)
    if not pages:
        raise PdfFixtureError("at least one page is required")
    if len(pages) > MAX_PAGES:
        raise PdfFixtureError("too many pages: %d > %d" % (len(pages), MAX_PAGES))
    for index, text in enumerate(pages, start=1):
        if not isinstance(text, str):
            raise PdfFixtureError("page %d is not a string" % index)
        if len(text) > MAX_PAGE_CHARS:
            raise PdfFixtureError("page %d exceeds %d characters" % (index, MAX_PAGE_CHARS))
        bad = next((ch for ch in text if not " " <= ch <= "~"), None)
        if bad is not None:
            raise PdfFixtureError(
                "page %d contains unsupported character U+%04X (printable ASCII only)"
                % (index, ord(bad))
            )
    return pages


def _escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def build_text_pdf(page_texts: Sequence[str]) -> bytes:
    """Return PDF bytes with one page per entry; an empty string gives a blank page."""
    pages = _validate_pages(page_texts)

    # Object layout: 1 Catalog, 2 Pages, 3 Font, then per page a Page object and,
    # for non-blank pages, a content stream directly after it.
    bodies: list[bytes] = []
    page_refs: list[int] = []
    next_id = 4
    page_objects: list[tuple[int, int | None, str]] = []
    for text in pages:
        page_id = next_id
        content_id = page_id + 1 if text else None
        next_id += 2 if text else 1
        page_refs.append(page_id)
        page_objects.append((page_id, content_id, text))

    kids = " ".join("%d 0 R" % ref for ref in page_refs)
    bodies.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    bodies.append(("<< /Type /Pages /Kids [%s] /Count %d >>" % (kids, len(pages))).encode("ascii"))
    bodies.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    for _page_id, content_id, text in page_objects:
        page_dict = "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %d %d]" % (
            PAGE_WIDTH,
            PAGE_HEIGHT,
        )
        if content_id is not None:
            page_dict += " /Resources << /Font << /F1 3 0 R >> >> /Contents %d 0 R" % content_id
        bodies.append((page_dict + " >>").encode("ascii"))
        if content_id is not None:
            stream = ("BT /F1 12 Tf 72 720 Td (%s) Tj ET" % _escape(text)).encode("ascii")
            bodies.append(b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream")

    out = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = []
    for obj_id, body in enumerate(bodies, start=1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % obj_id + body + b"\nendobj\n"
    xref_offset = len(out)
    size = len(bodies) + 1
    out += b"xref\n0 %d\n" % size
    out += b"0000000000 65535 f \n"
    for offset in offsets:
        out += b"%010d 00000 n \n" % offset
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (size, xref_offset)
    return bytes(out)
