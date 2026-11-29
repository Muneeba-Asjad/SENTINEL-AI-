
"""
SENTINEL AI - Professional PDF Security Report Generator

Generates PDF reports from the central AI analysis pipeline.
"""

from pathlib import Path
from datetime import datetime, timezone
import re

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak,
    KeepTogether
)

from ai_engine.integration_manager import analyze_document


REPORT_DIRECTORY = Path("reports")


def safe_text(value):
    """Escape text before placing it inside a PDF paragraph."""

    value = str(value)

    value = value.replace("&", "&amp;")
    value = value.replace("<", "&lt;")
    value = value.replace(">", "&gt;")

    return value


def safe_filename(filename):
    """Create a safe PDF filename."""

    filename = Path(str(filename)).name

    filename = re.sub(
        r"[^a-zA-Z0-9_.-]",
        "_",
        filename
    )

    return filename[:80] or "document"


def get_risk_color(level):
    """Return a display color for risk level."""

    return {
        "Critical": colors.HexColor("#DC2626"),
        "High": colors.HexColor("#EA580C"),
        "Medium": colors.HexColor("#D97706"),
        "Low": colors.HexColor("#16A34A")
    }.get(level, colors.grey)


def add_page_footer(canvas, document):
    """Add page numbers and system branding."""

    canvas.saveState()

    width, height = A4

    canvas.setStrokeColor(colors.HexColor("#D1D5DB"))
    canvas.line(
        18 * mm,
        15 * mm,
        width - 18 * mm,
        15 * mm
    )

    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.grey)

    canvas.drawString(
        18 * mm,
        10 * mm,
        "SENTINEL AI | Confidential Security Assessment"
    )

    canvas.drawRightString(
        width - 18 * mm,
        10 * mm,
        f"Page {document.page}"
    )

    canvas.restoreState()


def generate_pdf_report(
    text,
    document_name="document",
    output_directory=REPORT_DIRECTORY,
    masking_strategy="type_specific"
):
    """Analyze document and generate a professional PDF report."""

    analysis = analyze_document(
        text,
        masking_strategy=masking_strategy
    )

    output_directory = Path(output_directory)
    output_directory.mkdir(parents=True, exist_ok=True)

    report_id = __import__("uuid").uuid4().hex

    filename = (
        f"SENTINEL_PDF_{report_id}.pdf"
    )

    output_path = output_directory / filename

    styles = getSampleStyleSheet()

    styles.add(ParagraphStyle(
        name="SentinelTitle",
        parent=styles["Title"],
        fontName="Helvetica-Bold",
        fontSize=23,
        leading=29,
        textColor=colors.HexColor("#111827"),
        alignment=TA_CENTER,
        spaceAfter=8
    ))

    styles.add(ParagraphStyle(
        name="SectionHeading",
        parent=styles["Heading2"],
        fontSize=13,
        leading=17,
        textColor=colors.HexColor("#1D4ED8"),
        spaceBefore=13,
        spaceAfter=7
    ))

    styles.add(ParagraphStyle(
        name="SmallBody",
        parent=styles["BodyText"],
        fontSize=9,
        leading=13
    ))

    styles.add(ParagraphStyle(
        name="CodePreview",
        parent=styles["Code"],
        fontSize=8,
        leading=11,
        backColor=colors.HexColor("#F3F4F6"),
        borderPadding=7
    ))

    document = SimpleDocTemplate(
        str(output_path),
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=22 * mm,
        title="SENTINEL AI Security Report",
        author="SENTINEL AI"
    )

    story = []

    metadata = analysis["document"]
    risk = analysis["risk_assessment"]["advanced"]
    duplicate = analysis["duplicate_analysis"]
    masking = analysis["masking"]

    # Cover heading
    story.append(Paragraph(
        "SENTINEL AI",
        styles["SentinelTitle"]
    ))

    story.append(Paragraph(
        "Sensitive Data Security Assessment",
        styles["Heading2"]
    ))

    story.append(Spacer(1, 8))

    story.append(Paragraph(
        "Automated document analysis and sensitive information protection report.",
        styles["SmallBody"]
    ))

    story.append(Spacer(1, 14))

    # Metadata
    story.append(Paragraph(
        "1. REPORT INFORMATION",
        styles["SectionHeading"]
    ))

    report_info = [
        ["Field", "Value"],
        ["Report ID", report_id],
        ["Generated", datetime.now(timezone.utc).isoformat()],
        ["Document", safe_filename(document_name)],
        ["Characters", str(metadata["character_count"])],
        ["Words", str(metadata["word_count"])],
        ["Lines", str(metadata["line_count"])]
    ]

    table = Table(
        report_info,
        colWidths=[45 * mm, 115 * mm],
        repeatRows=1
    )

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1F2937")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#D1D5DB")),
        ("PADDING", (0, 0), (-1, -1), 7),
        ("VALIGN", (0, 0), (-1, -1), "TOP")
    ]))

    story.append(table)

    # Risk overview
    story.append(Paragraph(
        "2. SECURITY RISK OVERVIEW",
        styles["SectionHeading"]
    ))

    risk_level = safe_text(risk["risk_level"])
    risk_color = get_risk_color(risk["risk_level"]).hexval()

    risk_data = [
        ["Risk Score", "Risk Level", "Total Findings"],
        [
            f"{risk['risk_score']}/100",
            risk_level,
            str(analysis["detection"]["total_findings"])
        ]
    ]

    risk_table = Table(
        risk_data,
        colWidths=[53 * mm, 53 * mm, 54 * mm]
    )

    risk_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1F2937")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("TEXTCOLOR", (1, 1), (1, 1), colors.HexColor(risk_color)),
        ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 1), (-1, 1), 13),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.lightgrey),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("PADDING", (0, 0), (-1, -1), 9)
    ]))

    story.append(risk_table)

    # Category statistics
    story.append(Paragraph(
        "3. SENSITIVE DATA BREAKDOWN",
        styles["SectionHeading"]
    ))

    category_data = [["Category", "Detected Count"]]

    for category, count in risk["category_breakdown"].items():
        category_data.append([
            safe_text(category),
            str(count)
        ])

    if len(category_data) == 1:
        category_data.append(["No findings", "0"])

    category_table = Table(
        category_data,
        colWidths=[110 * mm, 50 * mm],
        repeatRows=1
    )

    category_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1F2937")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.lightgrey),
        ("PADDING", (0, 0), (-1, -1), 7)
    ]))

    story.append(category_table)

    # Duplicate analysis
    story.append(Paragraph(
        "4. DUPLICATE EXPOSURE ANALYSIS",
        styles["SectionHeading"]
    ))

    story.append(Paragraph(
        f"Duplicate Groups: {duplicate['total_duplicate_groups']}",
        styles["SmallBody"]
    ))

    story.append(Paragraph(
        f"Repeated Occurrences: {duplicate['total_duplicate_occurrences']}",
        styles["SmallBody"]
    ))

    # Risk factors
    story.append(Paragraph(
        "5. IDENTIFIED RISK FACTORS",
        styles["SectionHeading"]
    ))

    for factor in risk["risk_factors"]:
        story.append(Paragraph(
            "• " + safe_text(factor),
            styles["SmallBody"]
        ))

    if not risk["risk_factors"]:
        story.append(Paragraph(
            "No additional risk factors identified.",
            styles["SmallBody"]
        ))

    # Recommendations
    story.append(Paragraph(
        "6. SECURITY RECOMMENDATIONS",
        styles["SectionHeading"]
    ))

    recommendations = analysis["recommendations"]

    for recommendation in recommendations:
        story.append(Paragraph(
            "• " + safe_text(recommendation),
            styles["SmallBody"]
        ))

    # Masked document
    story.append(Paragraph(
        "7. MASKED DOCUMENT PREVIEW",
        styles["SectionHeading"]
    ))

    story.append(Paragraph(
        f"Masking Strategy: {safe_text(masking['strategy'])}",
        styles["SmallBody"]
    ))

    story.append(Paragraph(
        f"Total Masked Findings: {masking['total_masked']}",
        styles["SmallBody"]
    ))

    preview = safe_text(masking["masked_text"])
    preview = preview.replace("\n", "<br/>")

    story.append(Spacer(1, 6))

    story.append(Paragraph(
        preview,
        styles["CodePreview"]
    ))

    story.append(Spacer(1, 15))

    story.append(Paragraph(
        "CONFIDENTIAL: This report may contain sensitive operational "
        "information. Store it securely and restrict unauthorized access.",
        styles["SmallBody"]
    ))

    document.build(
        story,
        onFirstPage=add_page_footer,
        onLaterPages=add_page_footer
    )

    return {
        "report_id": report_id,
        "report_path": str(output_path),
        "risk_score": risk["risk_score"],
        "risk_level": risk["risk_level"],
        "total_findings": analysis["detection"]["total_findings"]
    }


if __name__ == "__main__":

    sample_text = """
    SENTINEL AI PDF REPORT TEST

    CNIC: 35202-1234567-1
    Email: test@gmail.com
    Phone: 03001234567
    Password: MySecret123
    """

    result = generate_pdf_report(
        sample_text,
        document_name="security_test_document.txt"
    )

    print("\nSENTINEL AI - PDF REPORT GENERATED")
    print("=" * 45)

    for key, value in result.items():
        print(f"{key}: {value}")

