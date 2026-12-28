"""
SECRET SCAN - Pure-Python Sanitized PDF Report Generator
--------------------------------------------------------
Generates standards-compliant PDF 1.4 security assessment reports using
zero external dependencies (built-in Type1 Helvetica / Courier fonts).

Security guarantee:
- Accepts ONLY sanitized scan records containing masked previews.
- Never embeds raw source code or complete credential values.
"""

from __future__ import annotations

import textwrap
from typing import Dict, List, Tuple


# US Letter dimensions in points (72 pt = 1 inch)
PAGE_W = 612.0
PAGE_H = 792.0
MARGIN_X = 42.0
CONTENT_W = PAGE_W - 2 * MARGIN_X

# Color palette (normalized RGB 0..1)
NAVY_DARK = (0.03, 0.07, 0.16)
NAVY_CARD = (0.94, 0.96, 0.99)
BORDER_LIGHT = (0.82, 0.87, 0.93)
TEXT_DARK = (0.09, 0.14, 0.24)
TEXT_MUTED = (0.37, 0.45, 0.56)
ACCENT_GREEN = (0.00, 0.72, 0.50)
ACCENT_BLUE = (0.00, 0.56, 0.85)

SEV_COLORS: Dict[str, Tuple[float, float, float]] = {
    "CRITICAL": (0.88, 0.18, 0.30),
    "HIGH": (0.90, 0.44, 0.08),
    "MEDIUM": (0.78, 0.56, 0.04),
    "LOW": (0.10, 0.55, 0.82),
    "SECURE": (0.00, 0.65, 0.43),
}


def _pdf_escape(text: str) -> str:
    """Escape text for PDF literal strings, keeping Latin-1/ASCII safe."""
    cleaned = str(text if text is not None else "")
    # Replace bullet/em-dash/arrows with readable ASCII equivalents for Type1 Helvetica.
    replacements = {
        "\u2022": "*",
        "\u2013": "-",
        "\u2014": "-",
        "\u2192": "->",
        "\u2026": "...",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\r": " ",
        "\n": " ",
        "\t": " ",
    }
    for src, dst in replacements.items():
        cleaned = cleaned.replace(src, dst)
    cleaned = cleaned.encode("ascii", errors="replace").decode("ascii")
    return cleaned.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


class _PDFBuilder:
    """Minimal multi-page PDF 1.4 layout helper."""

    def __init__(self) -> None:
        self.pages: List[List[str]] = []
        self.y = PAGE_H - 46.0
        self.new_page(first=True)

    def new_page(self, first: bool = False) -> None:
        self.pages.append([])
        if first:
            self.y = PAGE_H - 36.0
        else:
            # Running thin header on continuation pages
            self._rect_fill(0, PAGE_H - 30, PAGE_W, 30, NAVY_DARK)
            self._rect_fill(0, PAGE_H - 32, PAGE_W, 2, ACCENT_GREEN)
            self._text(MARGIN_X, PAGE_H - 19, "SECRET SCAN - Security Assessment Report (Sanitized)", 8.5, bold=True, color=(1, 1, 1))
            self.y = PAGE_H - 54.0

    def ensure_space(self, needed: float) -> None:
        if self.y - needed < 54.0:
            self.new_page(first=False)

    def _emit(self, cmd: str) -> None:
        self.pages[-1].append(cmd)

    def _rect_fill(self, x: float, y: float, w: float, h: float, rgb: Tuple[float, float, float]) -> None:
        self._emit(f"q {rgb[0]:.3f} {rgb[1]:.3f} {rgb[2]:.3f} rg {x:.2f} {y:.2f} {w:.2f} {h:.2f} re f Q")

    def _rect_stroke(
        self,
        x: float,
        y: float,
        w: float,
        h: float,
        rgb: Tuple[float, float, float],
        width: float = 0.7,
    ) -> None:
        self._emit(
            f"q {rgb[0]:.3f} {rgb[1]:.3f} {rgb[2]:.3f} RG {width:.2f} w {x:.2f} {y:.2f} {w:.2f} {h:.2f} re S Q"
        )

    def _text(
        self,
        x: float,
        y: float,
        text: str,
        size: float = 9.5,
        bold: bool = False,
        mono: bool = False,
        color: Tuple[float, float, float] = TEXT_DARK,
    ) -> None:
        font = "/F3" if mono else ("/F2" if bold else "/F1")
        esc = _pdf_escape(text)
        self._emit(
            f"BT {font} {size:.1f} Tf {color[0]:.3f} {color[1]:.3f} {color[2]:.3f} rg "
            f"{x:.2f} {y:.2f} Td ({esc}) Tj ET"
        )

    def _section_title(self, title: str) -> None:
        self.ensure_space(34)
        self._rect_fill(MARGIN_X, self.y - 12, 4, 15, ACCENT_BLUE)
        self._text(MARGIN_X + 10, self.y - 9, title, 11.5, bold=True, color=NAVY_DARK)
        self._rect_fill(MARGIN_X, self.y - 16, CONTENT_W, 0.7, BORDER_LIGHT)
        self.y -= 28

    def _wrapped_text(
        self,
        x: float,
        text: str,
        width_chars: int = 92,
        size: float = 8.4,
        leading: float = 11.5,
        color: Tuple[float, float, float] = TEXT_DARK,
        mono: bool = False,
    ) -> None:
        for line in textwrap.wrap(str(text or ""), width=width_chars, break_long_words=True) or [""]:
            self.ensure_space(leading + 4)
            self._text(x, self.y, line, size=size, mono=mono, color=color)
            self.y -= leading

    def build_bytes(self) -> bytes:
        """Assemble pages, font dictionary, xref table, and trailer into PDF bytes."""
        total_pages = len(self.pages)
        # Stamp page footers on every page
        for idx, cmds in enumerate(self.pages, start=1):
            cmds.append(f"q {BORDER_LIGHT[0]:.3f} {BORDER_LIGHT[1]:.3f} {BORDER_LIGHT[2]:.3f} RG 0.6 w {MARGIN_X:.2f} 38 m {PAGE_W - MARGIN_X:.2f} 38 l S Q")
            cmds.append(
                f"BT /F1 7.5 Tf {TEXT_MUTED[0]:.3f} {TEXT_MUTED[1]:.3f} {TEXT_MUTED[2]:.3f} rg "
                f"{MARGIN_X:.2f} 24 Td ({_pdf_escape('Generated locally by SECRET SCAN | Raw credentials are never included in reports.')}) Tj ET"
            )
            cmds.append(
                f"BT /F2 7.5 Tf {TEXT_MUTED[0]:.3f} {TEXT_MUTED[1]:.3f} {TEXT_MUTED[2]:.3f} rg "
                f"{PAGE_W - MARGIN_X - 58:.2f} 24 Td (Page {idx} of {total_pages}) Tj ET"
            )

        objects: List[bytes] = []

        def add_obj(data: bytes) -> int:
            objects.append(data)
            return len(objects)

        # 1: Catalog (placeholder kids written after pages)
        catalog_id = add_obj(b"")
        # 2: Pages (placeholder)
        pages_id = add_obj(b"")
        # 3, 4, 5: Standard Type1 fonts
        f1_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
        f2_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")
        f3_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")

        page_ids: List[int] = []
        for cmds in self.pages:
            stream_data = "\n".join(cmds).encode("latin-1", errors="replace")
            content_id = add_obj(
                f"<< /Length {len(stream_data)} >>\nstream\n".encode("ascii")
                + stream_data
                + b"\nendstream"
            )
            page_id = add_obj(
                (
                    f"<< /Type /Page /Parent {pages_id} 0 R "
                    f"/MediaBox [0 0 {int(PAGE_W)} {int(PAGE_H)}] "
                    f"/Resources << /Font << /F1 {f1_id} 0 R /F2 {f2_id} 0 R /F3 {f3_id} 0 R >> >> "
                    f"/Contents {content_id} 0 R >>"
                ).encode("ascii")
            )
            page_ids.append(page_id)

        kids_str = " ".join(f"{pid} 0 R" for pid in page_ids)
        objects[pages_id - 1] = (
            f"<< /Type /Pages /Kids [ {kids_str} ] /Count {len(page_ids)} >>"
        ).encode("ascii")
        objects[catalog_id - 1] = (
            f"<< /Type /Catalog /Pages {pages_id} 0 R >>"
        ).encode("ascii")

        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets: List[int] = [0]
        for idx, obj_bytes in enumerate(objects, start=1):
            offsets.append(len(out))
            out.extend(f"{idx} 0 obj\n".encode("ascii"))
            out.extend(obj_bytes)
            out.extend(b"\nendobj\n")

        xref_pos = len(out)
        out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
        out.extend(b"0000000000 65535 f \n")
        for off in offsets[1:]:
            out.extend(f"{off:010d} 00000 n \n".encode("ascii"))

        out.extend(
            (
                f"trailer\n<< /Size {len(objects) + 1} /Root {catalog_id} 0 R >>\n"
                f"startxref\n{xref_pos}\n%%EOF\n"
            ).encode("ascii")
        )
        return bytes(out)


def generate_pdf_report(record: Dict[str, object]) -> bytes:
    """
    Build a polished, multi-page sanitized PDF report for a scan record.
    Returns raw PDF bytes ready for download or disk persistence.
    """
    pdf = _PDFBuilder()

    # Hero Header Banner
    pdf._rect_fill(0, PAGE_H - 96, PAGE_W, 96, NAVY_DARK)
    pdf._rect_fill(0, PAGE_H - 100, PAGE_W, 4, ACCENT_GREEN)
    pdf._text(MARGIN_X, PAGE_H - 42, "SECRET SCAN", 22, bold=True, color=(0.0, 0.96, 0.63))
    pdf._text(MARGIN_X, PAGE_H - 61, "Secrets Leak Scanner - Security Assessment Report", 11, bold=True, color=(1, 1, 1))
    pdf._text(
        MARGIN_X,
        PAGE_H - 78,
        "SANITIZED REPORT: Complete credentials and raw source code are intentionally excluded.",
        8.2,
        color=(0.72, 0.80, 0.92),
    )

    # Scan ID badge on right side
    pdf._text(PAGE_W - MARGIN_X - 140, PAGE_H - 44, f"Scan ID: {record.get('scan_id', '')}", 9, bold=True, color=(0.56, 0.84, 1.0))
    pdf._text(PAGE_W - MARGIN_X - 140, PAGE_H - 60, f"UTC: {record.get('timestamp', '')}", 7.8, color=(0.75, 0.82, 0.92))

    pdf.y = PAGE_H - 122.0

    # Executive Summary Box
    sev = record.get("severity_counts") or {}
    cats = record.get("category_counts") or {}
    findings = record.get("findings") or []

    sec_score = int(record.get("security_score", 100 - int(record.get("risk_score", 0))))
    sec_rating = str(record.get("security_rating") or ("Excellent" if sec_score >= 90 else "Good" if sec_score >= 75 else "Moderate" if sec_score >= 50 else "Poor"))
    sec_status = str(record.get("security_status") or "SECURE")
    score_color = (
        SEV_COLORS["SECURE"]
        if sec_score >= 90
        else SEV_COLORS["LOW"]
        if sec_score >= 75
        else SEV_COLORS["MEDIUM"]
        if sec_score >= 50
        else SEV_COLORS["CRITICAL"]
    )

    pdf._section_title("Executive Summary")

    box_h = 74.0
    pdf.ensure_space(box_h + 14)
    box_top = pdf.y
    pdf._rect_fill(MARGIN_X, box_top - box_h, CONTENT_W, box_h, NAVY_CARD)
    pdf._rect_stroke(MARGIN_X, box_top - box_h, CONTENT_W, box_h, BORDER_LIGHT)

    # Left metadata columns
    left_x = MARGIN_X + 14
    pdf._text(left_x, box_top - 18, "Target:", 8.2, bold=True, color=TEXT_MUTED)
    pdf._text(left_x + 70, box_top - 18, str(record.get("target_name", ""))[:46], 8.6, bold=True)

    pdf._text(left_x, box_top - 34, "Source Type:", 8.2, bold=True, color=TEXT_MUTED)
    pdf._text(left_x + 70, box_top - 34, str(record.get("source_type", "")).upper(), 8.4)

    pdf._text(left_x, box_top - 50, "Language:", 8.2, bold=True, color=TEXT_MUTED)
    pdf._text(left_x + 70, box_top - 50, str(record.get("language", "")).upper(), 8.4)

    pdf._text(left_x, box_top - 64, "Scope:", 8.2, bold=True, color=TEXT_MUTED)
    pdf._text(
        left_x + 70,
        box_top - 64,
        f"{record.get('files_count', 1)} file(s)  |  {record.get('lines_scanned', 0)} line(s)  |  {record.get('total_findings', 0)} finding(s)",
        8.4,
    )

    # Right Security Score callout
    score_box_x = PAGE_W - MARGIN_X - 134
    pdf._rect_fill(score_box_x, box_top - box_h + 6, 126, box_h - 12, (1, 1, 1))
    pdf._rect_stroke(score_box_x, box_top - box_h + 6, 126, box_h - 12, score_color, width=1.4)
    pdf._text(score_box_x + 14, box_top - 22, "SECURITY SCORE", 7.2, bold=True, color=TEXT_MUTED)
    pdf._text(score_box_x + 14, box_top - 45, f"{sec_score} / 100", 17.5, bold=True, color=score_color)
    pdf._text(score_box_x + 14, box_top - 60, f"{sec_rating.upper()} ({sec_status})", 7.4, bold=True, color=TEXT_DARK)

    pdf.y = box_top - box_h - 10

    pdf._wrapped_text(
        MARGIN_X,
        f"Disclaimer: {record.get('security_score_disclaimer', 'This 0-100 Security Score is an automated estimate based on scanner findings only and is not a security certification.')}",
        width_chars=104,
        size=7.4,
        leading=10,
        color=TEXT_MUTED,
    )
    pdf.y -= 10

    # Severity Distribution Horizontal Bars
    pdf._section_title("Severity Distribution")
    total = max(1, int(record.get("total_findings", 0)))
    for sev_name in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        count = int(sev.get(sev_name, 0))
        pdf.ensure_space(18)
        col = SEV_COLORS[sev_name]
        pdf._text(MARGIN_X, pdf.y, sev_name, 8.5, bold=True, color=col)
        bar_x = MARGIN_X + 76
        bar_w = CONTENT_W - 140
        pdf._rect_fill(bar_x, pdf.y - 1, bar_w, 9, (0.91, 0.93, 0.96))
        if count > 0:
            fill_w = max(6.0, (count / total) * bar_w)
            pdf._rect_fill(bar_x, pdf.y - 1, fill_w, 9, col)
        pdf._text(bar_x + bar_w + 10, pdf.y, f"{count}", 8.5, bold=True, color=TEXT_DARK)
        pdf.y -= 16

    if cats:
        pdf.y -= 6
        cat_line = "Categories: " + ", ".join(f"{k} ({v})" for k, v in list(cats.items())[:8])
        pdf._wrapped_text(MARGIN_X, cat_line, width_chars=100, size=8.2, leading=11, color=TEXT_MUTED)
    pdf.y -= 10

    # Detailed Findings & Remediation
    pdf._section_title(f"Detailed Findings & Remediation ({len(findings)})")

    if not findings:
        pdf.ensure_space(40)
        pdf._rect_fill(MARGIN_X, pdf.y - 32, CONTENT_W, 34, (0.91, 0.98, 0.95))
        pdf._rect_stroke(MARGIN_X, pdf.y - 32, CONTENT_W, 34, SEV_COLORS["SECURE"])
        pdf._text(MARGIN_X + 14, pdf.y - 20, "Clean Scan: No hardcoded secrets or sensitive patterns were detected.", 9.5, bold=True, color=SEV_COLORS["SECURE"])
        pdf.y -= 46
    else:
        for f in findings:
            rec = f.get("recommendations") or {}
            sev_name = str(f.get("severity", "LOW")).upper()
            sev_col = SEV_COLORS.get(sev_name, ACCENT_BLUE)
            # Reserve room for card header + summary
            pdf.ensure_space(98)

            # Finding header strip
            pdf._rect_fill(MARGIN_X, pdf.y - 16, CONTENT_W, 19, NAVY_CARD)
            pdf._rect_fill(MARGIN_X, pdf.y - 16, 4, 19, sev_col)
            fname = str(f.get("filename") or record.get("target_name") or "snippet")
            header_txt = f"[{f.get('id', '')}] {f.get('secret_type', '')}  |  {fname} : Line {f.get('line_number', 0)}"
            pdf._text(MARGIN_X + 10, pdf.y - 10, header_txt[:74], 8.6, bold=True, color=TEXT_DARK)
            pdf._text(
                PAGE_W - MARGIN_X - 118,
                pdf.y - 10,
                f"{sev_name} | {f.get('confidence_score', 0)}%",
                8.0,
                bold=True,
                color=sev_col,
            )
            pdf.y -= 26

            pdf._text(
                MARGIN_X + 10,
                pdf.y,
                f"Category: {f.get('category', '')}   |   Status: {f.get('status', '')}   |   Remediation: {f.get('remediation_status', 'Open')}   |   Masked: {f.get('masked_preview', '')}",
                7.6,
                mono=False,
                color=TEXT_MUTED,
            )
            pdf.y -= 13

            pdf._wrapped_text(
                MARGIN_X + 10,
                f"Why Dangerous: {rec.get('why_dangerous', '')}",
                width_chars=98,
                size=7.9,
                leading=10.5,
            )
            pdf._wrapped_text(
                MARGIN_X + 10,
                f"Recommended Fix: {rec.get('solution', '')}",
                width_chars=98,
                size=7.9,
                leading=10.5,
                color=(0.05, 0.34, 0.25),
            )
            pdf._wrapped_text(
                MARGIN_X + 10,
                f"Rotation: {rec.get('rotation_advice', '')}",
                width_chars=98,
                size=7.9,
                leading=10.5,
            )
            env_ex = str(rec.get("env_var_example", "")).replace("\n", "  |  ")
            if env_ex:
                pdf._wrapped_text(
                    MARGIN_X + 10,
                    f"Env Example: {env_ex}",
                    width_chars=86,
                    size=7.4,
                    leading=10,
                    mono=True,
                    color=ACCENT_BLUE,
                )
            pdf.y -= 10

    return pdf.build_bytes()
