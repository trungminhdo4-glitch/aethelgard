"""Deterministic writer for synthetic PDFs with positioned Unicode text runs.

Test helper only. Unlike ``pdf_fixture_writer`` (one ASCII line per page), this
writer places several text runs per page at explicit coordinates, so tests can
model tables, multiple columns, paragraphs split across pages, blank pages and
arbitrary Unicode (including non-BMP characters and ligature code points).

Text is drawn with a Type0 font (``/Identity-H``) whose glyph IDs map to Unicode
through a ``/ToUnicode`` CMap; no font program is embedded, which is enough for
text extraction. The output contains no timestamps, IDs or random data, so
identical input always yields identical bytes.
"""

from __future__ import annotations

from collections.abc import Sequence

MAX_PAGES = 50
MAX_RUNS_PER_PAGE = 100
MAX_RUN_CHARS = 500
MAX_GLYPHS = 0xFFFE
FONT_SIZE = 11
PAGE_WIDTH = 612
PAGE_HEIGHT = 792

TextRun = tuple[float, float, str]


class PdfLayoutError(ValueError):
    """Raised when a page layout cannot be rendered into a fixture PDF."""


def column(x: float, top: float, texts: Sequence[str], leading: float = 14) -> list[TextRun]:
    """Return runs for consecutive lines of one column, top to bottom."""
    return [(x, top - index * leading, text) for index, text in enumerate(texts)]


def _validate(pages: Sequence[Sequence[TextRun]]) -> None:
    if not pages:
        raise PdfLayoutError("at least one page is required")
    if len(pages) > MAX_PAGES:
        raise PdfLayoutError("too many pages: %d > %d" % (len(pages), MAX_PAGES))
    for page_no, runs in enumerate(pages, start=1):
        if len(runs) > MAX_RUNS_PER_PAGE:
            raise PdfLayoutError("page %d has too many text runs" % page_no)
        for x, y, text in runs:
            if not (0 <= x <= PAGE_WIDTH and 0 <= y <= PAGE_HEIGHT):
                raise PdfLayoutError("page %d has a run outside the media box" % page_no)
            if not text or len(text) > MAX_RUN_CHARS:
                raise PdfLayoutError("page %d has an empty or oversized run" % page_no)


def _stream_object(payload: bytes) -> bytes:
    return b"<< /Length %d >>\nstream\n" % len(payload) + payload + b"\nendstream"


def build_layout_pdf(pages: Sequence[Sequence[TextRun]]) -> bytes:
    """Return PDF bytes; each page is a sequence of ``(x, y, text)`` runs (may be empty)."""
    _validate(pages)
    glyphs: dict[str, int] = {}
    for runs in pages:
        for _x, _y, text in runs:
            for char in text:
                glyphs.setdefault(char, len(glyphs) + 1)
    if not glyphs or len(glyphs) > MAX_GLYPHS:
        raise PdfLayoutError("layout needs between 1 and %d distinct characters" % MAX_GLYPHS)

    bfchar = "\n".join(
        "<%04X> <%s>" % (gid, char.encode("utf-16-be").hex().upper())
        for char, gid in glyphs.items()
    )
    cmap = (
        "/CIDInit /ProcSet findresource begin 12 dict begin begincmap\n"
        "/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n"
        "/CMapName /Adobe-Identity-UCS def /CMapType 2 def\n"
        "1 begincodespacerange <0000> <FFFF> endcodespacerange\n"
        "%d beginbfchar\n%s\nendbfchar\n"
        "endcmap CMapName currentdict /CMap defineresource pop end end" % (len(glyphs), bfchar)
    ).encode("ascii")

    # Object layout: 1 Catalog, 2 Pages, 3 Type0 font, 4 CIDFont, 5 ToUnicode,
    # 6 FontDescriptor, then a Page object and its content stream per page.
    bodies: list[bytes] = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"",
        b"<< /Type /Font /Subtype /Type0 /BaseFont /SynthSans /Encoding /Identity-H"
        b" /DescendantFonts [4 0 R] /ToUnicode 5 0 R >>",
        b"<< /Type /Font /Subtype /CIDFontType2 /BaseFont /SynthSans /CIDSystemInfo"
        b" << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /DW 500"
        b" /FontDescriptor 6 0 R >>",
        _stream_object(cmap),
        b"<< /Type /FontDescriptor /FontName /SynthSans /Flags 32"
        b" /FontBBox [0 -200 1000 900] /ItalicAngle 0 /Ascent 900 /Descent -200"
        b" /CapHeight 700 /StemV 80 >>",
    ]
    page_ids: list[int] = []
    for runs in pages:
        page_id = len(bodies) + 1
        page_ids.append(page_id)
        operations = [
            "BT /F1 %d Tf %g %g Td <%s> Tj ET"
            % (FONT_SIZE, x, y, "".join("%04X" % glyphs[char] for char in text))
            for x, y, text in runs
        ]
        bodies.append(
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %d %d]"
            b" /Resources << /Font << /F1 3 0 R >> >> /Contents %d 0 R >>"
            % (PAGE_WIDTH, PAGE_HEIGHT, page_id + 1)
        )
        bodies.append(_stream_object("\n".join(operations).encode("ascii")))
    kids = " ".join("%d 0 R" % page_id for page_id in page_ids)
    bodies[1] = ("<< /Type /Pages /Kids [%s] /Count %d >>" % (kids, len(page_ids))).encode("ascii")

    out = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = []
    for obj_id, body in enumerate(bodies, start=1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % obj_id + body + b"\nendobj\n"
    xref_offset = len(out)
    size = len(bodies) + 1
    out += b"xref\n0 %d\n0000000000 65535 f \n" % size
    for offset in offsets:
        out += b"%010d 00000 n \n" % offset
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (size, xref_offset)
    return bytes(out)
