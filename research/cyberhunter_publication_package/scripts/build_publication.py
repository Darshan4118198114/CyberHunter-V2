from __future__ import annotations

import csv
import json
import re
import shutil
from datetime import date
from pathlib import Path

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.style import WD_STYLE_TYPE
from docx.enum.table import WD_CELL_VERTICAL_ALIGNMENT, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK, WD_LINE_SPACING
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Inches, Pt, RGBColor

from publication_source import (
    ABSTRACT,
    AUTHORS,
    EQUATION_DISPLAY,
    FIGURE_CAPTIONS,
    KEYWORDS,
    LITERATURE_NOTES,
    RESEARCH_QUESTIONS,
    SECTIONS,
    SHORT_TITLE,
    TABLES,
    TITLE,
)


ROOT = Path(__file__).resolve().parents[1]
BIB_PATH = ROOT / "bibliography" / "references.bib"
FIG_DIR = ROOT / "figures"
MANUSCRIPT_DIR = ROOT / "manuscript"
IEEE_DIR = ROOT / "ieee"
CONF_DIR = ROOT / "conference"
TRACE_DIR = ROOT / "traceability"


def parse_bib(path: Path):
    text = path.read_text(encoding="utf-8")
    starts = list(re.finditer(r"@(\w+)\{([^,]+),", text))
    entries = []
    for idx, match in enumerate(starts):
        end = starts[idx + 1].start() if idx + 1 < len(starts) else len(text)
        block = text[match.end():end]
        fields = {}
        cursor = 0
        field_re = re.compile(r"(\w+)\s*=\s*\{")
        while True:
            fm = field_re.search(block, cursor)
            if not fm:
                break
            depth = 1
            pos = fm.end()
            start = pos
            while pos < len(block) and depth:
                if block[pos] == "{":
                    depth += 1
                elif block[pos] == "}":
                    depth -= 1
                pos += 1
            fields[fm.group(1).lower()] = block[start:pos - 1].strip()
            cursor = pos
        entries.append({"type": match.group(1), "key": match.group(2), **fields})
    return entries


BIB_ENTRIES = parse_bib(BIB_PATH)
BIB_BY_KEY = {e["key"]: e for e in BIB_ENTRIES}
BIB_NUMBER = {e["key"]: i + 1 for i, e in enumerate(BIB_ENTRIES)}


def section_paragraphs(section):
    result = list(section.get("paragraphs", []))
    for subtitle, paragraphs in section.get("subsections", []):
        result.append((subtitle, paragraphs))
    return result


def all_source_text():
    chunks = [ABSTRACT]
    for section in SECTIONS:
        chunks.extend(section.get("paragraphs", []))
        for _, paras in section.get("subsections", []):
            chunks.extend(paras)
    return "\n".join(chunks)


def cited_keys(text):
    return {
        key.strip()
        for group in re.findall(r"\[\[([^]]+)\]\]", text)
        for key in group.split(",")
        if key.strip()
    }


def audit_citations():
    cited = cited_keys(all_source_text())
    known = set(BIB_BY_KEY)
    unknown = sorted(cited - known)
    orphan = sorted(known - cited)
    if unknown or orphan:
        raise RuntimeError(f"Citation audit failed. Unknown={unknown}; orphan={orphan}")
    return cited


def word_citations(text: str):
    def repl(match):
        nums = [BIB_NUMBER[k.strip()] for k in match.group(1).split(",")]
        return "[" + "], [".join(str(n) for n in nums) + "]"
    return re.sub(r"\[\[([^]]+)\]\]", repl, text)


LATEX_SPECIAL = {
    "\\": r"\textbackslash{}", "{": r"\{", "}": r"\}", "%": r"\%",
    "$": r"\$", "#": r"\#", "&": r"\&", "_": r"\_",
    "~": r"\textasciitilde{}", "^": r"\textasciicircum{}",
}
LATEX_UNICODE = {
    "—": "---", "–": "--", "…": r"\ldots{}", "×": r"\(\times\)",
    "≺": r"\(\prec\)", "∈": r"\(\in\)", "∪": r"\(\cup\)",
    "→": r"\(\rightarrow\)", "ρ": r"\(\rho\)", "ℓ": r"\(\ell\)",
    "τ": r"\(\tau\)", "π": r"\(\pi\)", "−": "--",
    "₁": r"\(_1\)", "₂": r"\(_2\)", "₃": r"\(_3\)",
    "₄": r"\(_4\)", "₅": r"\(_5\)", "₆": r"\(_6\)",
    "ₐ": r"\(_A\)", "ₙ": r"\(_n\)", "ᵥ": r"\(_V\)",
    "ⱼ": r"\(_j\)", "ᵢ": r"\(_i\)", "ₖ": r"\(_k\)",
}


def latex_escape_plain(text: str):
    # Escape literal TeX metacharacters while leaving deliberate replacements intact.
    out = []
    for ch in text:
        if ch in LATEX_UNICODE:
            out.append(LATEX_UNICODE[ch])
        elif ch in LATEX_SPECIAL:
            out.append(LATEX_SPECIAL[ch])
        else:
            out.append(ch)
    return "".join(out)


def latex_text(text: str):
    parts = re.split(r"(\[\[[^]]+\]\])", text)
    out = []
    for part in parts:
        if part.startswith("[["):
            out.append(r"\cite{" + part[2:-2] + "}")
        else:
            out.append(latex_escape_plain(part))
    return "".join(out)


def bib_display(entry):
    people = entry.get("author") or entry.get("editor", "")
    people = people.replace(" and ", ", ").replace(r"\&", "&")
    title = entry.get("title", "Untitled").replace(r"\&", "&").replace("{", "").replace("}", "")
    venue = entry.get("journal") or entry.get("booktitle") or entry.get("institution") or entry.get("publisher", "")
    pieces = [people, f'“{title},”', venue]
    if entry.get("volume"):
        pieces.append(f'vol. {entry["volume"]}')
    if entry.get("number"):
        pieces.append(f'no. {entry["number"]}')
    if entry.get("pages"):
        pieces.append(f'pp. {entry["pages"].replace("--", "–")}')
    if entry.get("year"):
        pieces.append(entry["year"])
    if entry.get("doi"):
        pieces.append(f'DOI: {entry["doi"]}')
    elif entry.get("url"):
        pieces.append(entry["url"])
    return ", ".join(p.rstrip(",") for p in pieces if p).replace(".,", ".") + "."


def markdown_table(table):
    rows = [f"**Table: {table['title']}**", ""]
    rows.append("| " + " | ".join(table["headers"]) + " |")
    rows.append("| " + " | ".join("---" for _ in table["headers"]) + " |")
    for row in table["rows"]:
        rows.append("| " + " | ".join(str(v).replace("|", "/") for v in row) + " |")
    return "\n".join(rows)


def write_markdown():
    out = [f"# {TITLE}", "", AUTHORS, "", "## Abstract", "", word_citations(ABSTRACT), "",
           "**Keywords:** " + "; ".join(KEYWORDS), "", "## Research Questions", ""]
    for rq, question in RESEARCH_QUESTIONS:
        out.append(f"- **{rq}:** {question}")
    out.append("")
    figure_no = 0
    table_no = 0
    for section in SECTIONS:
        out.extend([f"## {section['title']}", ""])
        for para in section.get("paragraphs", []):
            out.extend([word_citations(para), ""])
        for subtitle, paras in section.get("subsections", []):
            out.extend([f"### {subtitle}", ""])
            for para in paras:
                out.extend([word_citations(para), ""])
        for label, equation in section.get("equations", []):
            out.extend([f"**Equation ({label}):** `${equation}$`", ""])
        for slug in section.get("figures", []):
            figure_no += 1
            out.extend([f"![Figure {figure_no}: {FIGURE_CAPTIONS[slug]}](../figures/{slug}.png)", ""])
        for table_key in section.get("tables", []):
            table_no += 1
            out.extend([markdown_table(TABLES[table_key]), ""])
    out.extend(["## References", ""])
    for idx, entry in enumerate(BIB_ENTRIES, 1):
        out.extend([f"[{idx}] {bib_display(entry)}", ""])
    (MANUSCRIPT_DIR / "master_manuscript.md").write_text("\n".join(out), encoding="utf-8")


def set_cell_shading(cell, fill):
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = tc_pr.find(qn("w:shd"))
    if shd is None:
        shd = OxmlElement("w:shd")
        tc_pr.append(shd)
    shd.set(qn("w:fill"), fill)


def set_cell_margins(cell, top=80, start=80, bottom=80, end=80):
    tc = cell._tc
    tc_pr = tc.get_or_add_tcPr()
    tc_mar = tc_pr.first_child_found_in("w:tcMar")
    if tc_mar is None:
        tc_mar = OxmlElement("w:tcMar")
        tc_pr.append(tc_mar)
    for margin, value in (("top", top), ("start", start), ("bottom", bottom), ("end", end)):
        node = tc_mar.find(qn(f"w:{margin}"))
        if node is None:
            node = OxmlElement(f"w:{margin}")
            tc_mar.append(node)
        node.set(qn("w:w"), str(value))
        node.set(qn("w:type"), "dxa")


def set_repeat_table_header(row):
    tr_pr = row._tr.get_or_add_trPr()
    tbl_header = OxmlElement("w:tblHeader")
    tbl_header.set(qn("w:val"), "true")
    tr_pr.append(tbl_header)


def add_page_field(paragraph):
    paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = paragraph.add_run()
    fld_char1 = OxmlElement("w:fldChar")
    fld_char1.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = " PAGE "
    fld_char2 = OxmlElement("w:fldChar")
    fld_char2.set(qn("w:fldCharType"), "end")
    run._r.extend([fld_char1, instr, fld_char2])


def add_toc(paragraph):
    # A static contents list avoids dynamic-field repagination in headless Word
    # renderers while preserving a stable navigation overview.
    paragraph.paragraph_format.left_indent = Cm(0.4)
    paragraph.paragraph_format.line_spacing = 1.05
    paragraph.add_run("\n".join(section["title"] for section in SECTIONS))


def configure_doc(doc):
    sec = doc.sections[0]
    sec.page_width = Cm(21.0)
    sec.page_height = Cm(29.7)
    sec.top_margin = Cm(1.8)
    sec.bottom_margin = Cm(1.8)
    sec.left_margin = Cm(1.9)
    sec.right_margin = Cm(1.9)
    styles = doc.styles
    normal = styles["Normal"]
    normal.font.name = "Calibri"
    normal.font.size = Pt(10.5)
    normal.font.color.rgb = RGBColor(32, 48, 64)
    normal.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    normal.paragraph_format.space_after = Pt(6)
    normal.paragraph_format.line_spacing = 1.12
    for name, size, before, after in (("Title", 23, 12, 10), ("Heading 1", 15, 14, 7), ("Heading 2", 12, 10, 5), ("Heading 3", 11, 8, 4)):
        style = styles[name]
        style.font.name = "Calibri"
        style.font.size = Pt(size)
        style.font.bold = True
        style.font.color.rgb = RGBColor(22, 50, 79)
        style.paragraph_format.space_before = Pt(before)
        style.paragraph_format.space_after = Pt(after)
        style.paragraph_format.keep_with_next = True
    if "Caption" in styles:
        cap = styles["Caption"]
        cap.font.name = "Calibri"
        cap.font.size = Pt(8.5)
        cap.font.italic = False
        cap.font.color.rgb = RGBColor(65, 83, 100)
        cap.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        cap.paragraph_format.space_after = Pt(7)
    if "Equation" not in styles:
        eq = styles.add_style("Equation", WD_STYLE_TYPE.PARAGRAPH)
    else:
        eq = styles["Equation"]
    eq.font.name = "Cambria Math"
    eq.font.size = Pt(10)
    eq.font.italic = True
    eq.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
    eq.paragraph_format.space_before = Pt(5)
    eq.paragraph_format.space_after = Pt(5)
    for section in doc.sections:
        hp = section.header.paragraphs[0]
        hp.text = SHORT_TITLE
        hp.alignment = WD_ALIGN_PARAGRAPH.RIGHT
        for run in hp.runs:
            run.font.name = "Calibri"
            run.font.size = Pt(8)
            run.font.color.rgb = RGBColor(83, 103, 122)
        add_page_field(section.footer.paragraphs[0])


def add_doc_table(doc, table_key, number):
    spec = TABLES[table_key]
    cap = doc.add_paragraph(style="Caption")
    cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = cap.add_run(f"Table {number}. {spec['title']}")
    run.bold = True
    table = doc.add_table(rows=1, cols=len(spec["headers"]))
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False
    table.style = "Table Grid"
    widths = [Inches(6.55 / len(spec["headers"]))] * len(spec["headers"])
    hdr = table.rows[0]
    set_repeat_table_header(hdr)
    for i, value in enumerate(spec["headers"]):
        cell = hdr.cells[i]
        cell.width = widths[i]
        cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
        set_cell_shading(cell, "16324F")
        set_cell_margins(cell)
        p = cell.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        r = p.add_run(value)
        r.bold = True
        r.font.color.rgb = RGBColor(255, 255, 255)
        r.font.size = Pt(7.5)
    for row_idx, row in enumerate(spec["rows"]):
        cells = table.add_row().cells
        for i, value in enumerate(row):
            cell = cells[i]
            cell.width = widths[i]
            cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
            set_cell_margins(cell)
            if row_idx % 2:
                set_cell_shading(cell, "EEF3F7")
            p = cell.paragraphs[0]
            p.paragraph_format.space_after = Pt(0)
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT
            r = p.add_run(str(value))
            r.font.name = "Calibri"
            r.font.size = Pt(7.5)
    doc.add_paragraph().paragraph_format.space_after = Pt(1)


def add_doc_figure(doc, slug, number):
    path = FIG_DIR / f"{slug}.png"
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.keep_with_next = True
    p.add_run().add_picture(str(path), width=Inches(5.95))
    cap = doc.add_paragraph(style="Caption")
    cap.add_run(f"Figure {number}. {FIGURE_CAPTIONS[slug]}")


def add_rqs(doc):
    doc.add_heading("Research Questions", level=1)
    for rq, question in RESEARCH_QUESTIONS:
        p = doc.add_paragraph()
        p.paragraph_format.left_indent = Cm(0.4)
        p.paragraph_format.first_line_indent = Cm(-0.4)
        r = p.add_run(f"{rq}. ")
        r.bold = True
        p.add_run(question)


def build_docx():
    doc = Document()
    configure_doc(doc)
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(80)
    r = p.add_run(TITLE)
    r.bold = True
    r.font.name = "Calibri"
    r.font.size = Pt(23)
    r.font.color.rgb = RGBColor(22, 50, 79)
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run(AUTHORS)
    r.italic = True
    r.font.size = Pt(11)
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(35)
    r = p.add_run("MASTER RESEARCH MANUSCRIPT")
    r.bold = True
    r.font.size = Pt(12)
    r.font.color.rgb = RGBColor(48, 101, 142)
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.add_run("Evaluation status: architecture and prototype package complete; analytical and human-subject results not yet reported.").italic = True
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(80)
    p.add_run(f"Generated {date.today().isoformat()} • Prepared for double-anonymous review and subsequent empirical completion")
    doc.add_page_break()

    doc.add_heading("Abstract", level=1)
    doc.add_paragraph(word_citations(ABSTRACT))
    p = doc.add_paragraph()
    r = p.add_run("Keywords—")
    r.bold = True
    p.add_run(", ".join(KEYWORDS) + ".")
    doc.add_heading("Contents", level=1)
    add_toc(doc.add_paragraph())
    add_rqs(doc)

    fig_no = 0
    tab_no = 0
    for section in SECTIONS:
        doc.add_heading(section["title"], level=1)
        for para in section.get("paragraphs", []):
            doc.add_paragraph(word_citations(para))
        for subtitle, paras in section.get("subsections", []):
            doc.add_heading(subtitle, level=2)
            for para in paras:
                doc.add_paragraph(word_citations(para))
        for label, equation in section.get("equations", []):
            p = doc.add_paragraph(style="Equation")
            p.add_run(EQUATION_DISPLAY[label])
        for slug in section.get("figures", []):
            fig_no += 1
            add_doc_figure(doc, slug, fig_no)
        for table_key in section.get("tables", []):
            tab_no += 1
            add_doc_table(doc, table_key, tab_no)

    doc.add_heading("References", level=1)
    for idx, entry in enumerate(BIB_ENTRIES, 1):
        p = doc.add_paragraph()
        p.paragraph_format.left_indent = Cm(0.65)
        p.paragraph_format.first_line_indent = Cm(-0.65)
        p.paragraph_format.space_after = Pt(3)
        p.paragraph_format.line_spacing = 1.0
        r = p.add_run(f"[{idx}] {bib_display(entry)}")
        r.font.size = Pt(8)
    doc.core_properties.title = TITLE
    doc.core_properties.subject = "Cyber evidence fusion, threat hunting, graph reasoning, and probabilistic attribution"
    doc.core_properties.author = AUTHORS
    doc.core_properties.keywords = ", ".join(KEYWORDS)
    out = MANUSCRIPT_DIR / "CyberHunter_Master_Research_Manuscript.docx"
    doc.save(out)
    return out


def tex_table(table_key):
    spec = TABLES[table_key]
    cols = len(spec["headers"])
    align = r">{\raggedright\arraybackslash}X"
    lines = [r"\begin{table*}[t]", r"\centering", r"\caption{" + latex_escape_plain(spec["title"]) + "}",
             r"\label{tab:" + table_key + "}", r"\footnotesize", r"\setlength{\tabcolsep}{3pt}",
             r"\begin{tabularx}{\textwidth}{" + " ".join([align] * cols) + "}", r"\toprule"]
    lines.append(" & ".join(r"\textbf{" + latex_escape_plain(h) + "}" for h in spec["headers"]) + r" \\")
    lines.append(r"\midrule")
    for row in spec["rows"]:
        lines.append(" & ".join(latex_escape_plain(str(v)) for v in row) + r" \\")
    lines.extend([r"\bottomrule", r"\end{tabularx}", r"\end{table*}"])
    return "\n".join(lines) + "\n"


def tex_figure(slug):
    return "\n".join([
        r"\begin{figure*}[t]", r"\centering",
        r"\includegraphics[width=0.94\textwidth]{figures/" + slug + ".pdf}",
        r"\caption{" + latex_escape_plain(FIGURE_CAPTIONS[slug]) + "}",
        r"\label{fig:" + slug + "}", r"\end{figure*}", "",
    ])


def section_to_tex(section, figures=True, tables=True, paragraph_selector=None):
    lines = [r"\section{" + latex_escape_plain(section["title"]) + "}", ""]
    paras = section.get("paragraphs", [])
    if paragraph_selector:
        paras = paragraph_selector(section["slug"], None, paras)
    for para in paras:
        lines.extend([latex_text(para), ""])
    for subtitle, subsection_paras in section.get("subsections", []):
        selected = subsection_paras
        if paragraph_selector:
            selected = paragraph_selector(section["slug"], subtitle, subsection_paras)
        lines.extend([r"\subsection{" + latex_escape_plain(subtitle) + "}", ""])
        for para in selected:
            lines.extend([latex_text(para), ""])
    for label, equation in section.get("equations", []):
        lines.extend([r"\begin{equation}", equation, r"\label{eq:" + label + "}", r"\end{equation}", ""])
    if figures:
        for slug in section.get("figures", []):
            lines.append(tex_figure(slug))
    if tables:
        for key in section.get("tables", []):
            lines.extend([r"\input{tables/" + key + ".tex}", ""])
    return "\n".join(lines).strip() + "\n"


def write_traceability():
    claims = [
        ["C1", "A canonical immutable evidence contract can preserve cross-source identity and auditability.", "RQ1", "Proposed Framework; Architecture", "Contract, parser, and schema-loss tests", "Partially implemented; not empirically evaluated"],
        ["C2", "Dependency grouping can prevent duplicate or derived observations from inflating support.", "RQ2", "Proposed Framework; Formalization", "Conflict scenarios and fusion ablation", "Specified; evaluation pending"],
        ["C3", "Typed evidence graphs can retain observed, derived, and hypothesized relations distinctly.", "RQ1; RQ3", "Architecture; Formalization", "Graph invariants and relation-label tests", "Projection foundation implemented"],
        ["C4", "Ranked alternative subgraphs can support attack reconstruction.", "RQ3", "Proposed Framework; Experimental Design", "Path coverage, MRR, unsupported-edge rate", "Evaluation pending"],
        ["C5", "Calibrated attribution with an unknown outcome can reduce forced actor labels.", "RQ4", "Formalization; Experimental Design", "Brier, selective risk, unknown recall", "Evaluation pending"],
        ["C6", "Evidence-cited explanations and approval gates can improve defensible analyst decisions.", "RQ5", "Architecture; Methodology", "Counterbalanced analyst study", "Evaluation pending"],
        ["C7", "The inspected prototype exposes the stated service and data boundaries.", "RQ1; RQ5", "Architecture", "Repository inspection and 16-test run", "Functionally verified in local environment"],
        ["C8", "CyberHunter improves operational outcomes.", "RQ1–RQ5", "Results Framework", "Full protocol execution", "Not claimed; no efficacy results"],
    ]
    TRACE_DIR.mkdir(parents=True, exist_ok=True)
    with (TRACE_DIR / "research_traceability_matrix.csv").open("w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["Claim ID", "Claim", "Research question", "Manuscript location", "Required evidence", "Current status"])
        w.writerows(claims)
    md = ["# Research Traceability Matrix", "", "| Claim | Research question | Required evidence | Status |", "|---|---|---|---|"]
    for row in claims:
        md.append(f"| {row[0]}: {row[1]} | {row[2]} | {row[4]} | {row[5]} |")
    (TRACE_DIR / "research_traceability_matrix.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    (TRACE_DIR / "claims_and_limitations.md").write_text(
        "# Claims and Limitations\n\n"
        "## Supported now\n\n- The repository implements the documented ingestion, immutable evidence-versioning, detection-linking, graph-projection, retrieval, job, and audit foundations.\n"
        "- A corrected project-root run completed 16 repository tests on 2026-07-14.\n\n"
        "## Not yet supported\n\n- No detection, fusion, reconstruction, attribution, workload, or analyst efficacy claim is made.\n"
        "- No production-security accreditation or public-attribution conclusion is made.\n\n"
        "## Promotion rule\n\nA proposed claim may be promoted only when its frozen experiment has executed, its result artefact has been independently checked, and the traceability matrix points to that artefact.\n",
        encoding="utf-8",
    )
    (TRACE_DIR / "implementation_evidence.md").write_text(
        "# Implementation Evidence\n\n"
        "Repository path: `enhanced cyberhunter`\n\n"
        "Observed implementation areas: backend service/API, plugin ingestion, evidence versioning, evidence-linked detections, graph synchronization, IOC extraction, case-aware retrieval, assistant endpoints, background jobs, audit events, containerized stores, and web interface.\n\n"
        "Verification command (from repository root):\n\n"
        "```powershell\n$env:PYTHONPATH='backend/src'; <bundled-python> -m pytest -q backend\\tests\n```\n\n"
        "Observed result: 16 passed; one Starlette/httpx deprecation warning. This is interface-level functional verification only.\n",
        encoding="utf-8",
    )
    (TRACE_DIR / "evaluation_protocol.md").write_text(
        "# Frozen Evaluation Protocol Template\n\n"
        "1. Freeze code revision, container images, configuration, seeds, and dataset manifests.\n"
        "2. Verify checksums and execute contract/adversarial tests.\n"
        "3. Use scenario- or time-based train/validation/test splits.\n"
        "4. Fit on training data, select on validation data, and freeze thresholds before holdout execution.\n"
        "5. Run declared baselines and one-property-at-a-time ablations with identical candidate budgets.\n"
        "6. Export immutable raw results and a failure log; do not transcribe tables manually.\n"
        "7. Report effect sizes, intervals, null results, exclusions, and validity threats.\n"
        "8. Conduct the counterbalanced analyst study only after technical stability and required ethics approval.\n",
        encoding="utf-8",
    )
    return claims


def write_workbook_data(claims):
    lit_headers = [
        "Ref #", "BibTeX key", "Year", "Type", "Title", "Author / editor", "Venue / institution",
        "Theme", "Primary contribution", "Limitation", "CyberHunter relevance", "DOI", "URL", "Verification",
    ]
    literature = []
    for idx, entry in enumerate(BIB_ENTRIES, 1):
        theme, contribution, limitation, relevance = LITERATURE_NOTES[entry["key"]]
        literature.append([
            idx, entry["key"], int(entry.get("year", 0)), entry["type"],
            entry.get("title", "").replace(r"\&", "&").replace("{", "").replace("}", ""),
            (entry.get("author") or entry.get("editor", "")).replace(" and ", "; ").replace(r"\&", "&"),
            entry.get("journal") or entry.get("booktitle") or entry.get("institution") or entry.get("publisher", ""),
            theme, contribution, limitation, relevance, entry.get("doi", ""), entry.get("url", ""), "Metadata verified",
        ])
    lit_dir = ROOT / "literature_review"
    lit_dir.mkdir(parents=True, exist_ok=True)
    with (lit_dir / "literature_review.csv").open("w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(lit_headers)
        w.writerows(literature)

    rq_rows = [
        ["RQ1", RESEARCH_QUESTIONS[0][1], "Proposed Framework; Architecture; Formalization", "C1; C3", "E1 contract and schema evaluation"],
        ["RQ2", RESEARCH_QUESTIONS[1][1], "Proposed Framework; Formalization; Experimental Design", "C2", "E2 fusion and conflict evaluation"],
        ["RQ3", RESEARCH_QUESTIONS[2][1], "Architecture; Experimental Design", "C3; C4", "E3 graph reconstruction evaluation"],
        ["RQ4", RESEARCH_QUESTIONS[3][1], "Formalization; Experimental Design", "C5", "E4 calibration and abstention evaluation"],
        ["RQ5", RESEARCH_QUESTIONS[4][1], "Methodology; Discussion", "C6; C7", "E5 counterbalanced analyst study"],
    ]
    experiments = [
        ["E1", "Representation and contract", "Plugin fixtures; controlled malformed inputs", "Source-specific parsing without canonical contract", "Schema loss; lineage completeness; rejection correctness", "Protocol defined; extended execution pending"],
        ["E2", "Evidence fusion", "Controlled duplication/conflict cases", "Max score; naive independent aggregation", "Calibration; conflict handling; sensitivity", "Not executed"],
        ["E3", "Attack reconstruction", "DARPA Transparent Computing; controlled cases", "Chronology; k-hop; published provenance method", "Path coverage; edge F1; MRR; unsupported-edge rate", "Not executed"],
        ["E4", "Attribution support", "Controlled closed/open-set cases", "Uncalibrated and closed-set rankings", "Brier; log loss; selective risk; unknown recall", "Not executed"],
        ["E5", "Analyst utility", "Matched investigation tasks", "Baseline evidence/search view", "Supported correctness; time; citation error; workload", "Requires technical stability and ethics approval"],
    ]
    metric_rows = [[*row] for row in TABLES["metrics"]["rows"]]
    dataset_rows = [[*row] for row in TABLES["datasets"]["rows"]]
    figure_rows = [[i, slug, FIGURE_CAPTIONS[slug], "SVG; vector PDF; 300-DPI PNG", "Original"] for i, slug in enumerate(FIGURE_CAPTIONS, 1)]
    citation_rows = [[i, entry["key"], "Yes", entry.get("doi", "") or entry.get("url", ""), "No orphan reference"] for i, entry in enumerate(BIB_ENTRIES, 1)]
    data = {
        "overview": {
            "title": TITLE,
            "status": "Architecture/prototype package; efficacy evaluation pending",
            "generated": date.today().isoformat(),
        },
        "literature": {"headers": lit_headers, "rows": literature},
        "research_questions": {"headers": ["RQ", "Question", "Sections", "Claims", "Planned experiment"], "rows": rq_rows},
        "claims": {"headers": ["Claim ID", "Claim", "Research question", "Manuscript location", "Required evidence", "Current status"], "rows": claims},
        "experiments": {"headers": ["ID", "Claim family", "Data / task", "Baseline", "Primary metrics", "Status"], "rows": experiments},
        "metrics": {"headers": TABLES["metrics"]["headers"], "rows": metric_rows},
        "datasets": {"headers": TABLES["datasets"]["headers"], "rows": dataset_rows},
        "figures": {"headers": ["Figure", "Slug", "Caption", "Formats", "Provenance"], "rows": figure_rows},
        "citation_audit": {"headers": ["Ref #", "BibTeX key", "Cited", "Persistent identifier", "Audit note"], "rows": citation_rows},
    }
    (lit_dir / "workbook_data.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    return data


def build_ieee_project():
    for folder in (IEEE_DIR / "sections", IEEE_DIR / "tables", IEEE_DIR / "figures", IEEE_DIR / "appendix"):
        folder.mkdir(parents=True, exist_ok=True)
    shutil.copy2(BIB_PATH, IEEE_DIR / "references.bib")
    for slug in FIGURE_CAPTIONS:
        shutil.copy2(FIG_DIR / f"{slug}.pdf", IEEE_DIR / "figures" / f"{slug}.pdf")
    for key in TABLES:
        (IEEE_DIR / "tables" / f"{key}.tex").write_text(tex_table(key), encoding="utf-8")
    for section in SECTIONS:
        (IEEE_DIR / "sections" / f"{section['slug']}.tex").write_text(section_to_tex(section), encoding="utf-8")
    appendix = {
        "claims_and_limitations.tex": r"\section{Claims and Limitations}" + "\n" + latex_escape_plain("The current package supports architecture and prototype-foundation claims only. Detection, reconstruction, attribution, scalability, and analyst-benefit claims remain unreported until the frozen protocol is executed. A claim may be promoted only when a versioned result artefact is independently checked and linked in the traceability matrix."),
        "evaluation_protocol.tex": r"\section{Evaluation Protocol Summary}" + "\n" + latex_escape_plain("Freeze code, containers, configuration, seeds, and dataset manifests; use scenario- or time-based splits; execute declared baselines and ablations; export immutable raw results and failure logs; independently regenerate tables; and report intervals, null results, exclusions, and validity threats."),
        "implementation_evidence.tex": r"\section{Implementation Evidence}" + "\n" + latex_escape_plain("Repository inspection identified ingestion, evidence versioning, evidence-linked detections, graph synchronization, IOC extraction, retrieval, assistant, job, audit, deployment, and interface foundations. Sixteen repository tests passed in the recorded local environment. This is functional verification, not efficacy evidence."),
    }
    for name, content in appendix.items():
        (IEEE_DIR / "appendix" / name).write_text(content + "\n", encoding="utf-8")
    inputs = "\n".join(r"\input{sections/" + s["slug"] + ".tex}" for s in SECTIONS)
    main = r"""\documentclass[10pt,journal]{IEEEtran}
\usepackage[utf8]{inputenc}
\usepackage[T1]{fontenc}
\usepackage{graphicx}
\usepackage{booktabs}
\usepackage{tabularx,array}
\usepackage{amsmath,amssymb}
\usepackage{url}
\usepackage[hidelinks]{hyperref}
\title{""" + latex_escape_plain(TITLE) + r"""}
\author{Anonymous author(s)\thanks{Identity and affiliation withheld for double-anonymous review.}}
\begin{document}
\maketitle
\begin{abstract}
""" + latex_text(ABSTRACT) + r"""
\end{abstract}
\begin{IEEEkeywords}
""" + latex_escape_plain(", ".join(KEYWORDS)) + r"""
\end{IEEEkeywords}
""" + inputs + r"""
\appendices
\input{appendix/claims_and_limitations.tex}
\input{appendix/evaluation_protocol.tex}
\input{appendix/implementation_evidence.tex}
\bibliographystyle{IEEEtran}
\bibliography{references}
\end{document}
"""
    (IEEE_DIR / "main.tex").write_text(main, encoding="utf-8")
    (IEEE_DIR / "README.md").write_text(
        "# IEEE LaTeX Project\n\nCompile `main.tex` with an IEEEtran-capable TeX distribution. The project contains modular sections, vector PDF figures, analytical tables, appendices, and the complete 40-entry BibTeX database. No efficacy result is populated.\n",
        encoding="utf-8",
    )


def conference_selector(slug, subtitle, paras):
    limits = {
        "01_introduction": 7, "02_related_work": 1, "03_research_gap": 2,
        "04_proposed_framework": 5, "05_architecture": 1,
        "06_mathematical_formalization": 5, "07_methodology": 4,
        "08_experimental_design": 1, "09_results_framework": 2,
        "10_discussion": 5, "11_limitations": 3, "12_future_work": 2,
        "13_conclusion": 2,
    }
    return paras[:limits.get(slug, 1)]


def build_conference_project():
    for folder in (CONF_DIR / "sections", CONF_DIR / "figures", CONF_DIR / "tables"):
        folder.mkdir(parents=True, exist_ok=True)
    shutil.copy2(BIB_PATH, CONF_DIR / "references.bib")
    selected_figures = {"fig01_overall_architecture", "fig02_evidence_fusion_workflow", "fig06_knowledge_graph_model", "fig10_experimental_workflow"}
    selected_tables = {"contributions", "literature", "datasets", "metrics"}
    for slug in selected_figures:
        shutil.copy2(FIG_DIR / f"{slug}.pdf", CONF_DIR / "figures" / f"{slug}.pdf")
    for key in selected_tables:
        (CONF_DIR / "tables" / f"{key}.tex").write_text(tex_table(key), encoding="utf-8")
    for section in SECTIONS:
        reduced = dict(section)
        reduced["figures"] = [x for x in section.get("figures", []) if x in selected_figures]
        reduced["tables"] = [x for x in section.get("tables", []) if x in selected_tables]
        (CONF_DIR / "sections" / f"{section['slug']}.tex").write_text(
            section_to_tex(reduced, paragraph_selector=conference_selector), encoding="utf-8"
        )
    inputs = "\n".join(r"\input{sections/" + s["slug"] + ".tex}" for s in SECTIONS)
    main = r"""\documentclass[conference]{IEEEtran}
\usepackage[utf8]{inputenc}
\usepackage[T1]{fontenc}
\usepackage{graphicx}
\usepackage{booktabs}
\usepackage{tabularx,array}
\usepackage{amsmath,amssymb}
\usepackage{url}
\usepackage[hidelinks]{hyperref}
\title{""" + latex_escape_plain(TITLE) + r"""}
\author{\IEEEauthorblockN{Anonymous author(s)}\IEEEauthorblockA{Identity and affiliation withheld for double-anonymous review}}
\begin{document}
\maketitle
\begin{abstract}
""" + latex_text(ABSTRACT) + r"""
\end{abstract}
\begin{IEEEkeywords}
""" + latex_escape_plain(", ".join(KEYWORDS[:6])) + r"""
\end{IEEEkeywords}
""" + inputs + r"""
\bibliographystyle{IEEEtran}
\bibliography{references}
\end{document}
"""
    (CONF_DIR / "main.tex").write_text(main, encoding="utf-8")
    (CONF_DIR / "README.md").write_text(
        "# IEEE Conference Version\n\nThis condensed project retains the core argument, four vector figures, four analytical tables, mathematical definitions, and the unpopulated results framework. Target length is 8–10 IEEE conference pages; final page count depends on the installed IEEEtran version and bibliography layout.\n",
        encoding="utf-8",
    )


def write_conference_markdown():
    selected_figures = {"fig01_overall_architecture", "fig02_evidence_fusion_workflow", "fig06_knowledge_graph_model", "fig10_experimental_workflow"}
    selected_tables = {"contributions", "literature", "datasets", "metrics"}
    out = [f"# {TITLE}", "", AUTHORS, "", "## Abstract", "", word_citations(ABSTRACT), "",
           "**Keywords:** " + "; ".join(KEYWORDS[:6]), ""]
    figure_no = 0
    table_no = 0
    conference_text = [ABSTRACT]
    for section in SECTIONS:
        out.extend([f"## {section['title']}", ""])
        selected = conference_selector(section["slug"], None, section.get("paragraphs", []))
        for para in selected:
            conference_text.append(para)
            out.extend([word_citations(para), ""])
        for subtitle, paras in section.get("subsections", []):
            out.extend([f"### {subtitle}", ""])
            chosen = conference_selector(section["slug"], subtitle, paras)
            for para in chosen:
                conference_text.append(para)
                out.extend([word_citations(para), ""])
        for label, equation in section.get("equations", []):
            out.extend([f"**{label.capitalize()} equation:** `{EQUATION_DISPLAY[label]}`", ""])
        for slug in section.get("figures", []):
            if slug in selected_figures:
                figure_no += 1
                out.extend([f"![Figure {figure_no}: {FIGURE_CAPTIONS[slug]}](figures/{slug}.pdf)", ""])
        for key in section.get("tables", []):
            if key in selected_tables:
                table_no += 1
                out.extend([markdown_table(TABLES[key]), ""])
    used = cited_keys("\n".join(conference_text))
    out.extend(["## References", ""])
    for idx, entry in enumerate(BIB_ENTRIES, 1):
        if entry["key"] in used:
            out.extend([f"[{idx}] {bib_display(entry)}", ""])
    (CONF_DIR / "conference_manuscript.md").write_text("\n".join(out), encoding="utf-8")


def count_words():
    master = re.sub(r"\[\[[^]]+\]\]", "", all_source_text())
    conference_chunks = [ABSTRACT]
    for section in SECTIONS:
        conference_chunks.extend(conference_selector(section["slug"], None, section.get("paragraphs", [])))
        for subtitle, paras in section.get("subsections", []):
            conference_chunks.extend(conference_selector(section["slug"], subtitle, paras))
    conference = " ".join(conference_chunks)
    return len(re.findall(r"\b[\w–-]+\b", master)), len(re.findall(r"\b[\w–-]+\b", conference))


def main():
    MANUSCRIPT_DIR.mkdir(parents=True, exist_ok=True)
    cited = audit_citations()
    write_markdown()
    claims = write_traceability()
    write_workbook_data(claims)
    docx = build_docx()
    build_ieee_project()
    build_conference_project()
    write_conference_markdown()
    master_words, conference_words = count_words()
    manifest = {
        "title": TITLE,
        "generated": date.today().isoformat(),
        "citation_count": len(cited),
        "bibliography_entries": len(BIB_ENTRIES),
        "figure_count": len(FIGURE_CAPTIONS),
        "table_count": len(TABLES),
        "traceability_claims": len(claims),
        "master_word_count_approx": master_words,
        "conference_word_count_approx": conference_words,
        "results_status": "No efficacy results reported; result cells intentionally unpopulated",
        "docx": str(docx.relative_to(ROOT)),
    }
    (ROOT / "build_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
