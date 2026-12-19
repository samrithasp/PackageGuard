"""ReportLab PDF security report generator for PackageGuard."""

from __future__ import annotations

import io
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    HRFlowable,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from .models import ScanResult


# Brand palette matching the dark navy + blue/cyan dashboard theme
_NAVY = colors.HexColor("#071120")
_NAVY_CARD = colors.HexColor("#10223d")
_BLUE = colors.HexColor("#2563eb")
_CYAN = colors.HexColor("#06b6d4")
_SLATE = colors.HexColor("#334155")
_LIGHT_BG = colors.HexColor("#f1f5f9")
_ALT_ROW = colors.HexColor("#f8fafc")
_BORDER = colors.HexColor("#cbd5e1")
_HIGH_COLOR = colors.HexColor("#dc2626")
_MED_COLOR = colors.HexColor("#d97706")
_LOW_COLOR = colors.HexColor("#0284c7")
_OK_COLOR = colors.HexColor("#059669")


def _safe_p(text: str) -> str:
    """Escape XML special characters for safe ReportLab Paragraph rendering."""
    return escape(str(text))


def _risk_color(level: str) -> colors.Color:
    if "High" in level:
        return _HIGH_COLOR
    if "Medium" in level or "Incomplete" in level or "Unscanned" in level:
        return _MED_COLOR
    return _OK_COLOR


def _severity_color(sev: str) -> colors.Color:
    if sev == "High":
        return _HIGH_COLOR
    if sev == "Medium":
        return _MED_COLOR
    return _LOW_COLOR


def _draw_page_chrome(canvas, doc) -> None:
    """Draw a subtle header line and footer with page number on every page."""
    canvas.saveState()
    width, height = letter
    # Thin cyan top accent bar
    canvas.setFillColor(_NAVY)
    canvas.rect(0, height - 10, width, 10, stroke=0, fill=1)
    canvas.setFillColor(_CYAN)
    canvas.rect(0, height - 12, width, 2, stroke=0, fill=1)

    # Footer
    canvas.setStrokeColor(_BORDER)
    canvas.setLineWidth(0.5)
    canvas.line(0.6 * inch, 0.55 * inch, width - 0.6 * inch, 0.55 * inch)
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(_SLATE)
    canvas.drawString(
        0.6 * inch,
        0.38 * inch,
        "PackageGuard Static Security Report — Offline analysis only; uploaded code was never executed.",
    )
    canvas.drawRightString(width - 0.6 * inch, 0.38 * inch, f"Page {doc.page}")
    canvas.restoreState()


def generate_pdf_report(result: ScanResult) -> bytes:
    """Render a professional downloadable PDF security report and return raw bytes."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        leftMargin=0.6 * inch,
        rightMargin=0.6 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.72 * inch,
        title=f"PackageGuard Security Report - {result.project_name}",
        author="PackageGuard",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "PGTitle",
        parent=styles["Heading1"],
        fontName="Helvetica-Bold",
        fontSize=20,
        textColor=colors.white,
        leading=24,
        spaceAfter=4,
    )
    subtitle_style = ParagraphStyle(
        "PGSubtitle",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=10,
        textColor=colors.HexColor("#bae6fd"),
        leading=13,
    )
    h2_style = ParagraphStyle(
        "PGH2",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=13,
        textColor=_NAVY,
        spaceBefore=14,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "PGBody",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=9,
        textColor=colors.HexColor("#1e293b"),
        leading=13,
    )
    cell_style = ParagraphStyle(
        "PGCell",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=7.8,
        textColor=colors.HexColor("#1e293b"),
        leading=10.5,
    )
    cell_bold = ParagraphStyle(
        "PGCellBold",
        parent=cell_style,
        fontName="Helvetica-Bold",
    )
    note_style = ParagraphStyle(
        "PGNote",
        parent=styles["Normal"],
        fontName="Helvetica-Oblique",
        fontSize=8.2,
        textColor=_SLATE,
        leading=11.5,
    )

    story = []
    usable_width = letter[0] - 1.2 * inch

    # --- Banner Header ---
    banner_table = Table(
        [
            [
                Paragraph("PackageGuard Security Report", title_style),
                Paragraph(
                    f"<b>Scan ID:</b> {_safe_p(result.scan_id)}<br/>"
                    f"<b>Date:</b> {_safe_p(result.scanned_at)}",
                    ParagraphStyle(
                        "BannerMeta",
                        parent=subtitle_style,
                        alignment=2,
                        fontSize=8.5,
                    ),
                ),
            ],
            [
                Paragraph(
                    f"Project: <b>{_safe_p(result.project_name)}</b>",
                    subtitle_style,
                ),
                Paragraph("Static Python AST Analysis (Offline)", subtitle_style),
            ],
        ],
        colWidths=[usable_width * 0.65, usable_width * 0.35],
    )
    banner_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), _NAVY),
                ("TOPPADDING", (0, 0), (-1, 0), 14),
                ("BOTTOMPADDING", (0, 1), (-1, 1), 14),
                ("LEFTPADDING", (0, 0), (-1, -1), 14),
                ("RIGHTPADDING", (0, 0), (-1, -1), 14),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LINEBELOW", (0, -1), (-1, -1), 2.5, _CYAN),
            ]
        )
    )
    story.append(banner_table)
    story.append(Spacer(1, 12))

    # --- Executive Risk KPI Cards ---
    risk_col = _risk_color(result.risk.level)
    kpi_label = ParagraphStyle(
        "KpiLabel", fontName="Helvetica", fontSize=7.8, textColor=_SLATE, alignment=1
    )
    kpi_val = ParagraphStyle(
        "KpiVal", fontName="Helvetica-Bold", fontSize=16, textColor=_NAVY, alignment=1
    )
    kpi_risk = ParagraphStyle(
        "KpiRisk", fontName="Helvetica-Bold", fontSize=16, textColor=risk_col, alignment=1
    )
    kpi_data = [
        [
            Paragraph("OVERALL RISK SCORE", kpi_label),
            Paragraph("FILES SCANNED", kpi_label),
            Paragraph("TOTAL FINDINGS", kpi_label),
            Paragraph("HIGH / MED / LOW", kpi_label),
        ],
        [
            Paragraph(
                "N/A" if "Incomplete" in result.risk.level else f"{result.risk.score}/100",
                kpi_risk,
            ),
            Paragraph(str(result.total_files), kpi_val),
            Paragraph(str(result.total_findings), kpi_val),
            Paragraph(
                f"<font color='#dc2626'>{result.risk.high_count}</font> / "
                f"<font color='#d97706'>{result.risk.medium_count}</font> / "
                f"<font color='#0284c7'>{result.risk.low_count}</font>",
                kpi_val,
            ),
        ],
        [
            Paragraph(f"<b>{_safe_p(result.risk.level)}</b>", ParagraphStyle("RL", parent=kpi_label, textColor=risk_col)),
            Paragraph("Python source files", kpi_label),
            Paragraph("Static AST matches", kpi_label),
            Paragraph("By severity level", kpi_label),
        ],
    ]
    kpi_table = Table(kpi_data, colWidths=[usable_width / 4.0] * 4)
    kpi_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), _LIGHT_BG),
                ("BOX", (0, 0), (-1, -1), 0.75, _BORDER),
                ("INNERGRID", (0, 0), (-1, -1), 0.5, _BORDER),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )
    story.append(kpi_table)
    story.append(Spacer(1, 8))
    story.append(Paragraph(f"<b>Score Summary:</b> {_safe_p(result.risk.summary)}", body_style))

    # --- Warnings (if any malformed files / blocked ZIP paths) ---
    if result.warnings:
        story.append(Spacer(1, 6))
        warn_text = "<br/>".join(f"• {_safe_p(w)}" for w in result.warnings[:10])
        warn_box = Table(
            [[Paragraph(f"<b>Scan Notes & Safety Warnings</b><br/>{warn_text}", cell_style)]],
            colWidths=[usable_width],
        )
        warn_box.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#fffbeb")),
                    ("BOX", (0, 0), (-1, -1), 0.75, _MED_COLOR),
                    ("LEFTPADDING", (0, 0), (-1, -1), 10),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                    ("TOPPADDING", (0, 0), (-1, -1), 7),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
                ]
            )
        )
        story.append(warn_box)

    # --- Files Scanned Table ---
    story.append(Paragraph("Files Scanned", h2_style))
    story.append(HRFlowable(width="100%", thickness=1, color=_CYAN, spaceAfter=6))

    file_rows = [[
        Paragraph("<b>Filename</b>", cell_bold),
        Paragraph("<b>Lines</b>", cell_bold),
        Paragraph("<b>Size (bytes)</b>", cell_bold),
        Paragraph("<b>Status</b>", cell_bold),
        Paragraph("<b>Findings</b>", cell_bold),
        Paragraph("<b>Highest</b>", cell_bold),
    ]]
    for f in result.files:
        file_rows.append([
            Paragraph(_safe_p(f.filename), cell_style),
            Paragraph(str(f.line_count), cell_style),
            Paragraph(f"{f.size_bytes:,}", cell_style),
            Paragraph(_safe_p(f.status), cell_style),
            Paragraph(str(f.finding_count), cell_style),
            Paragraph(_safe_p(f.highest_severity), cell_style),
        ])
    file_table = Table(
        file_rows,
        colWidths=[
            usable_width * 0.42,
            usable_width * 0.09,
            usable_width * 0.13,
            usable_width * 0.13,
            usable_width * 0.11,
            usable_width * 0.12,
        ],
        repeatRows=1,
    )
    file_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), _NAVY_CARD),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, _ALT_ROW]),
                ("GRID", (0, 0), (-1, -1), 0.4, _BORDER),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(file_table)

    # --- Security Findings Table ---
    story.append(Paragraph("Security Findings", h2_style))
    story.append(HRFlowable(width="100%", thickness=1, color=_CYAN, spaceAfter=6))
    story.append(
        Paragraph(
            "Note: Static findings indicate operations that deserve human review. "
            "They do not automatically prove code is malicious.",
            note_style,
        )
    )
    story.append(Spacer(1, 5))

    if not result.findings:
        story.append(
            Paragraph(
                "No potentially suspicious operations were detected in the scanned Python files.",
                body_style,
            )
        )
    else:
        finding_rows = [[
            Paragraph("<b>File : Line</b>", cell_bold),
            Paragraph("<b>Severity</b>", cell_bold),
            Paragraph("<b>Operation / Category</b>", cell_bold),
            Paragraph("<b>Why It Deserves Attention</b>", cell_bold),
        ]]
        for item in result.findings:
            sc = _severity_color(item.severity).hexval()
            finding_rows.append([
                Paragraph(f"{_safe_p(item.filename)}:<br/><b>Line {item.line}</b>", cell_style),
                Paragraph(f"<b><font color='{sc}'>{_safe_p(item.severity)}</font></b>", cell_style),
                Paragraph(
                    f"<b>{_safe_p(item.operation)}</b><br/>"
                    f"<font color='#475569'>{_safe_p(item.category)}</font>",
                    cell_style,
                ),
                Paragraph(_safe_p(item.explanation), cell_style),
            ])
        findings_table = Table(
            finding_rows,
            colWidths=[
                usable_width * 0.21,
                usable_width * 0.10,
                usable_width * 0.27,
                usable_width * 0.42,
            ],
            repeatRows=1,
        )
        findings_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), _NAVY_CARD),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, _ALT_ROW]),
                    ("GRID", (0, 0), (-1, -1), 0.4, _BORDER),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                    ("LEFTPADDING", (0, 0), (-1, -1), 5),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(findings_table)

    # --- Risk Score Breakdown ---
    if result.risk.components:
        story.append(Paragraph("Risk Score Calculation Breakdown", h2_style))
        story.append(HRFlowable(width="100%", thickness=1, color=_CYAN, spaceAfter=6))
        score_rows = [[
            Paragraph("<b>Component</b>", cell_bold),
            Paragraph("<b>Points</b>", cell_bold),
            Paragraph("<b>Explanation</b>", cell_bold),
        ]]
        for comp in result.risk.components:
            pts_str = f"+{comp.points}" if comp.points > 0 else "0"
            score_rows.append([
                Paragraph(_safe_p(comp.label), cell_style),
                Paragraph(f"<b>{pts_str}</b>", cell_style),
                Paragraph(_safe_p(comp.reason), cell_style),
            ])
        score_table = Table(
            score_rows,
            colWidths=[usable_width * 0.38, usable_width * 0.09, usable_width * 0.53],
            repeatRows=1,
        )
        score_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), _NAVY_CARD),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, _ALT_ROW]),
                    ("GRID", (0, 0), (-1, -1), 0.4, _BORDER),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ("LEFTPADDING", (0, 0), (-1, -1), 5),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(score_table)

    # --- Dependency Analysis ---
    if result.dependencies:
        story.append(Paragraph("Dependency Analysis (requirements.txt)", h2_style))
        story.append(HRFlowable(width="100%", thickness=1, color=_CYAN, spaceAfter=6))
        story.append(
            Paragraph(
                "Important: These are listed packages and offline heuristic name checks — "
                "NOT verified vulnerability advisories (CVE/OSV). Uploaded dependencies were never installed.",
                note_style,
            )
        )
        story.append(Spacer(1, 5))
        dep_rows = [[
            Paragraph("<b>Package</b>", cell_bold),
            Paragraph("<b>Constraint</b>", cell_bold),
            Paragraph("<b>Status</b>", cell_bold),
            Paragraph("<b>Notes</b>", cell_bold),
        ]]
        for d in result.dependencies:
            dep_rows.append([
                Paragraph(_safe_p(d.package_name), cell_style),
                Paragraph(_safe_p(d.constraint), cell_style),
                Paragraph(_safe_p(d.status.title()), cell_style),
                Paragraph(_safe_p(d.notes), cell_style),
            ])
        dep_table = Table(
            dep_rows,
            colWidths=[
                usable_width * 0.22,
                usable_width * 0.18,
                usable_width * 0.12,
                usable_width * 0.48,
            ],
            repeatRows=1,
        )
        dep_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), _NAVY_CARD),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, _ALT_ROW]),
                    ("GRID", (0, 0), (-1, -1), 0.4, _BORDER),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ("LEFTPADDING", (0, 0), (-1, -1), 5),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(dep_table)

    # --- Security Recommendations ---
    story.append(Paragraph("Security Recommendations", h2_style))
    story.append(HRFlowable(width="100%", thickness=1, color=_CYAN, spaceAfter=6))
    for rec in result.recommendations:
        story.append(Paragraph(f"• {_safe_p(rec)}", body_style))
        story.append(Spacer(1, 3))

    # Build PDF with header/footer on every page
    doc.build(story, onFirstPage=_draw_page_chrome, onLaterPages=_draw_page_chrome)
    return buffer.getvalue()
