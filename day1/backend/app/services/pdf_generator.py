"""Zero-dependency pure-Python PDF 1.4 generator for client-facing SOC daily reports."""

from dataclasses import dataclass
import textwrap


def _sanitize_pdf_text(text: str) -> str:
    """Normalize text to printable Latin-1 and escape PDF string delimiters."""
    cleaned = (
        text.replace("\u2014", "--")
        .replace("\u2013", "-")
        .replace("\u2018", "'")
        .replace("\u2019", "'")
        .replace("\u201c", '"')
        .replace("\u201d", '"')
        .replace("\u2022", "*")
        .replace("\r\n", " ")
        .replace("\n", " ")
    )
    latin = cleaned.encode("latin-1", errors="replace").decode("latin-1")
    return latin.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


@dataclass
class _PdfCursor:
    page_width: float = 612.0
    page_height: float = 792.0
    margin: float = 44.0
    y: float = 748.0


class SimplePdfBuilder:
    """Constructs multi-page standards-compliant PDF 1.4 documents without external libraries."""

    def __init__(self) -> None:
        self._pages: list[list[str]] = []
        self._cur = _PdfCursor()
        self._new_page()

    def _new_page(self) -> None:
        self._pages.append([])
        self._cur.y = self._cur.page_height - self._cur.margin

    def _ensure_space(self, needed_height: float) -> None:
        if self._cur.y - needed_height < self._cur.margin + 24.0:
            self._new_page()

    def _emit(self, cmd: str) -> None:
        self._pages[-1].append(cmd)

    def draw_header_banner(self, title: str, subtitle: str, meta: str) -> None:
        """Draw a top client-facing report banner."""
        top = self._cur.page_height - self._cur.margin
        banner_h = 68.0
        bottom = top - banner_h
        w = self._cur.page_width - (2 * self._cur.margin)

        self._emit("0.07 0.13 0.11 rg")
        self._emit(f"{self._cur.margin:.2f} {bottom:.2f} {w:.2f} {banner_h:.2f} re f")

        self._emit("0.00 0.78 0.45 RG 2.0 w")
        self._emit(
            f"{self._cur.margin:.2f} {bottom:.2f} m {self._cur.margin + w:.2f} {bottom:.2f} l S"
        )

        self._emit("1 1 1 rg")
        self._emit(f"BT /F2 15 Tf {self._cur.margin + 14:.2f} {top - 22:.2f} Td ({_sanitize_pdf_text(title)}) Tj ET")
        self._emit("0.82 0.89 0.86 rg")
        self._emit(f"BT /F1 9.5 Tf {self._cur.margin + 14:.2f} {top - 39:.2f} Td ({_sanitize_pdf_text(subtitle)}) Tj ET")
        self._emit(f"BT /F1 8.5 Tf {self._cur.margin + 14:.2f} {top - 54:.2f} Td ({_sanitize_pdf_text(meta)}) Tj ET")
        self._cur.y = bottom - 16.0

    def draw_section_heading(self, text: str) -> None:
        """Draw a section header with horizontal divider."""
        self._ensure_space(28.0)
        y = self._cur.y
        w = self._cur.page_width - (2 * self._cur.margin)
        self._emit("0.07 0.13 0.11 rg")
        self._emit(f"BT /F2 11.5 Tf {self._cur.margin:.2f} {y:.2f} Td ({_sanitize_pdf_text(text)}) Tj ET")
        self._emit("0.75 0.82 0.79 RG 0.8 w")
        self._emit(f"{self._cur.margin:.2f} {y - 5:.2f} m {self._cur.margin + w:.2f} {y - 5:.2f} l S")
        self._cur.y = y - 18.0

    def draw_kpi_row(self, items: list[tuple[str, str]]) -> None:
        """Draw a row of bordered KPI summary boxes."""
        self._ensure_space(54.0)
        total_w = self._cur.page_width - (2 * self._cur.margin)
        gap = 8.0
        count = max(1, len(items))
        box_w = (total_w - gap * (count - 1)) / count
        box_h = 44.0
        bottom = self._cur.y - box_h

        for idx, (label, value) in enumerate(items):
            x = self._cur.margin + idx * (box_w + gap)
            self._emit("0.96 0.98 0.97 rg")
            self._emit(f"{x:.2f} {bottom:.2f} {box_w:.2f} {box_h:.2f} re f")
            self._emit("0.80 0.86 0.83 RG 0.7 w")
            self._emit(f"{x:.2f} {bottom:.2f} {box_w:.2f} {box_h:.2f} re S")
            self._emit("0.32 0.40 0.37 rg")
            self._emit(f"BT /F1 7.5 Tf {x + 8:.2f} {bottom + 29:.2f} Td ({_sanitize_pdf_text(label)}) Tj ET")
            self._emit("0.07 0.13 0.11 rg")
            self._emit(f"BT /F2 13 Tf {x + 8:.2f} {bottom + 11:.2f} Td ({_sanitize_pdf_text(value)}) Tj ET")

        self._cur.y = bottom - 14.0

    def draw_paragraph(self, text: str, *, font_size: float = 9.5, indent: float = 0.0, bold: bool = False) -> None:
        """Wrap and render paragraph text cleanly across pages."""
        max_chars = max(35, int((self._cur.page_width - 2 * self._cur.margin - indent) / (font_size * 0.52)))
        lines = textwrap.wrap(text, width=max_chars) or [""]
        font_key = "/F2" if bold else "/F1"
        line_h = font_size + 3.5

        for line in lines:
            self._ensure_space(line_h + 2.0)
            self._emit("0.14 0.18 0.17 rg")
            self._emit(
                f"BT {font_key} {font_size:.1f} Tf {self._cur.margin + indent:.2f} {self._cur.y:.2f} Td ({_sanitize_pdf_text(line)}) Tj ET"
            )
            self._cur.y -= line_h
        self._cur.y -= 3.0

    def draw_bullet(self, text: str) -> None:
        """Render a wrapped bullet item."""
        self.draw_paragraph(f"- {text}", font_size=9.3, indent=10.0, bold=False)

    def draw_key_value_table(self, rows: list[tuple[str, str]]) -> None:
        """Render a two-column key/value summary table."""
        total_w = self._cur.page_width - (2 * self._cur.margin)
        col1_w = total_w * 0.58
        row_h = 18.0

        for idx, (label, value) in enumerate(rows):
            self._ensure_space(row_h + 2.0)
            bottom = self._cur.y - row_h
            if idx % 2 == 0:
                self._emit("0.97 0.98 0.98 rg")
                self._emit(f"{self._cur.margin:.2f} {bottom:.2f} {total_w:.2f} {row_h:.2f} re f")
            self._emit("0.88 0.91 0.89 RG 0.5 w")
            self._emit(f"{self._cur.margin:.2f} {bottom:.2f} m {self._cur.margin + total_w:.2f} {bottom:.2f} l S")
            self._emit("0.15 0.20 0.18 rg")
            self._emit(f"BT /F1 9.0 Tf {self._cur.margin + 6:.2f} {bottom + 5:.2f} Td ({_sanitize_pdf_text(label)}) Tj ET")
            self._emit(f"BT /F2 9.0 Tf {self._cur.margin + col1_w:.2f} {bottom + 5:.2f} Td ({_sanitize_pdf_text(value)}) Tj ET")
            self._cur.y = bottom
        self._cur.y -= 10.0

    def build_bytes(self) -> bytes:
        """Serialize pages and fonts into valid PDF 1.4 bytes."""
        total_pages = len(self._pages)
        # Add page footers before finalizing streams.
        for idx, cmds in enumerate(self._pages, start=1):
            footer_text = f"SentinelDesk Local SOC Console  |  Confidential Client Report  |  Page {idx} of {total_pages}"
            cmds.append("0.45 0.52 0.49 rg")
            cmds.append(
                f"BT /F1 8.0 Tf {self._cur.margin:.2f} 24.00 Td ({_sanitize_pdf_text(footer_text)}) Tj ET"
            )

        objects: list[bytes] = []

        # Object 1: Catalog
        objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
        # Object 2: Pages (placeholder, filled after page ids are known)
        objects.append(b"")
        # Object 3: Font Helvetica (/F1)
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
        # Object 4: Font Helvetica-Bold (/F2)
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")

        page_obj_ids: list[int] = []
        for cmds in self._pages:
            stream_bytes = ("\n".join(cmds) + "\n").encode("latin-1", errors="replace")
            content_obj_id = len(objects) + 1
            objects.append(
                f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
                + stream_bytes
                + b"endstream"
            )
            page_obj_id = len(objects) + 1
            page_obj_ids.append(page_obj_id)
            objects.append(
                (
                    f"<< /Type /Page /Parent 2 0 R "
                    f"/MediaBox [0 0 {self._cur.page_width:.0f} {self._cur.page_height:.0f}] "
                    f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> "
                    f"/Contents {content_obj_id} 0 R >>"
                ).encode("ascii")
            )

        kids = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
        objects[1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_obj_ids)} >>".encode("ascii")

        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets: list[int] = [0]
        for obj_id, obj_body in enumerate(objects, start=1):
            offsets.append(len(out))
            out.extend(f"{obj_id} 0 obj\n".encode("ascii"))
            out.extend(obj_body)
            out.extend(b"\nendobj\n")

        xref_offset = len(out)
        out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
        out.extend(b"0000000000 65535 f \n")
        for off in offsets[1:]:
            out.extend(f"{off:010d} 00000 n \n".encode("ascii"))

        out.extend(
            (
                f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
                f"startxref\n{xref_offset}\n%%EOF\n"
            ).encode("ascii")
        )
        return bytes(out)
