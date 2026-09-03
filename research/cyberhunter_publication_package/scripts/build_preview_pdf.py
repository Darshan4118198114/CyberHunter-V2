"""Build a deterministic visual-QA PDF from the same publication source.

This is a fallback preview because LibreOffice is unavailable and Microsoft Word's
headless export stalls in the current host. The DOCX remains the deliverable.
"""

from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    BaseDocTemplate, Frame, Image, KeepTogether, PageTemplate, Paragraph,
    PageBreak, Spacer, Table, TableStyle,
)

from build_publication import BIB_ENTRIES, bib_display, word_citations
from publication_source import ABSTRACT, AUTHORS, EQUATION_DISPLAY, FIGURE_CAPTIONS, KEYWORDS, RESEARCH_QUESTIONS, SECTIONS, TABLES, TITLE


ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "manuscript" / "rendered_fallback" / "CyberHunter_Master_Research_Manuscript_preview.pdf"
OUT.parent.mkdir(parents=True, exist_ok=True)

NAVY = colors.HexColor("#16324F")
BLUE = colors.HexColor("#2F6F9F")
INK = colors.HexColor("#203040")
MUTED = colors.HexColor("#5B6B7B")
GRID = colors.HexColor("#CBD7E1")
STRIPE = colors.HexColor("#F3F7FA")

pdfmetrics.registerFont(TTFont("Arial", "C:/Windows/Fonts/arial.ttf"))
pdfmetrics.registerFont(TTFont("Arial-Bold", "C:/Windows/Fonts/arialbd.ttf"))
pdfmetrics.registerFont(TTFont("Arial-Italic", "C:/Windows/Fonts/ariali.ttf"))


def esc(text):
    replacements = {
        "₁": "_1", "₂": "_2", "₃": "_3", "₄": "_4", "₅": "_5", "₆": "_6",
        "ₐ": "_A", "ₙ": "_n", "ᵥ": "_V", "ⱼ": "_j", "ᵢ": "_i", "ₖ": "_k",
        "τ": "tau", "π": "pi", "ρ": "rho", "ℓ": "lineage", "≺": "precedes",
        "×": "x", "→": "->", "∈": " in ", "∪": " union ", "−": "-", "…": "...",
    }
    value = "".join(replacements.get(ch, ch) for ch in str(text))
    return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


styles = getSampleStyleSheet()
body = ParagraphStyle("Body", parent=styles["BodyText"], fontName="Arial", fontSize=9.2, leading=11.6, textColor=INK, alignment=TA_JUSTIFY, spaceAfter=5)
h1 = ParagraphStyle("H1", parent=styles["Heading1"], fontName="Arial-Bold", fontSize=15, leading=18, textColor=NAVY, spaceBefore=11, spaceAfter=6, keepWithNext=True)
h2 = ParagraphStyle("H2", parent=styles["Heading2"], fontName="Arial-Bold", fontSize=11.5, leading=14, textColor=BLUE, spaceBefore=8, spaceAfter=4, keepWithNext=True)
caption = ParagraphStyle("Caption", parent=body, fontSize=7.6, leading=9.2, textColor=MUTED, alignment=TA_JUSTIFY, spaceAfter=6)
small = ParagraphStyle("Small", parent=body, fontSize=7.4, leading=9.0, spaceAfter=2)
equation = ParagraphStyle("Equation", parent=body, fontName="Arial-Italic", fontSize=8.3, leading=10, alignment=TA_CENTER, spaceBefore=4, spaceAfter=4)


def header_footer(canvas, doc):
    canvas.saveState()
    canvas.setStrokeColor(GRID)
    canvas.setLineWidth(0.5)
    canvas.line(doc.leftMargin, A4[1] - 0.43 * inch, A4[0] - doc.rightMargin, A4[1] - 0.43 * inch)
    canvas.setFont("Arial", 7)
    canvas.setFillColor(MUTED)
    canvas.drawString(doc.leftMargin, A4[1] - 0.34 * inch, "CyberHunter Evidence Fusion Framework")
    canvas.drawRightString(A4[0] - doc.rightMargin, 0.34 * inch, str(doc.page))
    canvas.restoreState()


doc = BaseDocTemplate(
    str(OUT), pagesize=A4, leftMargin=0.62 * inch, rightMargin=0.62 * inch,
    topMargin=0.58 * inch, bottomMargin=0.55 * inch, title=TITLE, author=AUTHORS,
)
frame = Frame(doc.leftMargin, doc.bottomMargin, doc.width, doc.height, leftPadding=0, rightPadding=0, topPadding=7, bottomPadding=4)
doc.addPageTemplates([PageTemplate("main", [frame], onPage=header_footer)])

story = []
story.append(Spacer(1, 1.05 * inch))
story.append(Paragraph(esc(TITLE), ParagraphStyle("Cover", parent=h1, fontSize=23, leading=28, alignment=TA_CENTER, spaceAfter=18)))
story.append(Paragraph(esc(AUTHORS), ParagraphStyle("Author", parent=body, fontSize=11, leading=14, alignment=TA_CENTER, textColor=MUTED)))
story.append(Spacer(1, 0.48 * inch))
story.append(Paragraph("MASTER RESEARCH MANUSCRIPT", ParagraphStyle("Label", parent=h2, fontSize=12, alignment=TA_CENTER)))
story.append(Paragraph("Architecture and prototype package complete; analytical and human-subject results not yet reported.", ParagraphStyle("Status", parent=body, fontSize=9.5, alignment=TA_CENTER, textColor=BLUE)))
story.append(PageBreak())

story.append(Paragraph("Abstract", h1))
story.append(Paragraph(esc(word_citations(ABSTRACT)), body))
story.append(Paragraph("<b>Keywords—</b> " + esc(", ".join(KEYWORDS)) + ".", body))
story.append(Paragraph("Research Questions", h1))
for rq, question in RESEARCH_QUESTIONS:
    story.append(Paragraph(f"<b>{rq}.</b> {esc(question)}", body))

figure_no = 0
table_no = 0
for section in SECTIONS:
    story.append(Paragraph(esc(section["title"]), h1))
    for para in section.get("paragraphs", []):
        story.append(Paragraph(esc(word_citations(para)), body))
    for subtitle, paras in section.get("subsections", []):
        story.append(Paragraph(esc(subtitle), h2))
        for para in paras:
            story.append(Paragraph(esc(word_citations(para)), body))
    for label, formula in section.get("equations", []):
        story.append(Paragraph(esc(EQUATION_DISPLAY[label]) + f" &nbsp;&nbsp; ({esc(label)})", equation))
    for slug in section.get("figures", []):
        figure_no += 1
        image = Image(str(ROOT / "figures" / f"{slug}.png"), width=5.25 * inch, height=3.0625 * inch)
        image.hAlign = "CENTER"
        cap = Paragraph(f"<b>Figure {figure_no}.</b> {esc(FIGURE_CAPTIONS[slug])}", caption)
        story.append(KeepTogether([Spacer(1, 4), image, cap]))
    for key in section.get("tables", []):
        table_no += 1
        spec = TABLES[key]
        story.append(Paragraph(f"<b>Table {table_no}.</b> {esc(spec['title'])}", ParagraphStyle("TableCap", parent=caption, alignment=TA_CENTER, textColor=NAVY, keepWithNext=True)))
        cols = len(spec["headers"])
        cell_style = ParagraphStyle("Cell", parent=small, fontSize=6.4 if cols >= 5 else 6.8, leading=7.8 if cols >= 5 else 8.2, alignment=TA_LEFT)
        header_style = ParagraphStyle("CellHead", parent=cell_style, fontName="Arial-Bold", textColor=colors.white, alignment=TA_CENTER)
        data = [[Paragraph(esc(h), header_style) for h in spec["headers"]]]
        for row in spec["rows"]:
            data.append([Paragraph(esc(value), cell_style) for value in row])
        table = Table(data, colWidths=[doc.width / cols] * cols, repeatRows=1, hAlign="CENTER")
        commands = [
            ("BACKGROUND", (0, 0), (-1, 0), NAVY), ("GRID", (0, 0), (-1, -1), 0.35, GRID),
            ("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 3),
            ("RIGHTPADDING", (0, 0), (-1, -1), 3), ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ]
        for row_index in range(2, len(data), 2):
            commands.append(("BACKGROUND", (0, row_index), (-1, row_index), STRIPE))
        table.setStyle(TableStyle(commands))
        story.extend([table, Spacer(1, 5)])

story.append(Paragraph("References", h1))
for idx, entry in enumerate(BIB_ENTRIES, 1):
    story.append(Paragraph(f"[{idx}] {esc(bib_display(entry))}", small))

doc.build(story)
print(OUT)
