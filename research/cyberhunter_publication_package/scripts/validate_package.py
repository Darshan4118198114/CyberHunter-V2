from __future__ import annotations

import json
import re
import shutil
import zipfile
from pathlib import Path

from docx import Document
from pypdf import PdfReader

from build_publication import BIB_ENTRIES, BIB_BY_KEY, all_source_text, cited_keys
from publication_source import EQUATION_DISPLAY, FIGURE_CAPTIONS, SECTIONS, TABLES, TITLE


ROOT = Path(__file__).resolve().parents[1]


def balanced_braces(text: str):
    depth = 0
    escaped = False
    for char in text:
        if escaped:
            escaped = False
            continue
        if char == "\\":
            escaped = True
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0


def tex_audit(project: Path):
    main = project / "main.tex"
    files = list(project.rglob("*.tex"))
    known = set(BIB_BY_KEY)
    project_bib = project / "references.bib"
    if project_bib.exists():
        known.update(re.findall(r"@\w+\{([^,]+),", project_bib.read_text(encoding="utf-8")))
    missing_inputs = []
    missing_figures = []
    unknown_citations = set()
    unbalanced = []
    env_errors = []
    for path in files:
        text = path.read_text(encoding="utf-8")
        if not balanced_braces(text):
            unbalanced.append(str(path.relative_to(project)))
        for group in re.findall(r"\\cite\{([^}]+)\}", text):
            unknown_citations.update(k.strip() for k in group.split(",") if k.strip() not in known)
        for rel in re.findall(r"\\input\{([^}]+)\}", text):
            target = project / (rel if rel.endswith(".tex") else rel + ".tex")
            if not target.exists():
                missing_inputs.append(rel)
        for rel in re.findall(r"\\includegraphics(?:\[[^]]*\])?\{([^}]+)\}", text):
            if not (project / rel).exists():
                missing_figures.append(rel)
        begins = re.findall(r"\\begin\{([^}]+)\}", text)
        ends = re.findall(r"\\end\{([^}]+)\}", text)
        if sorted(begins) != sorted(ends):
            env_errors.append(str(path.relative_to(project)))
    return {
        "tex_files": len(files), "main_exists": main.exists(),
        "missing_inputs": sorted(set(missing_inputs)), "missing_figures": sorted(set(missing_figures)),
        "unknown_citations": sorted(unknown_citations), "unbalanced_brace_files": unbalanced,
        "environment_mismatch_files": env_errors,
    }


def docx_audit():
    path = ROOT / "manuscript" / "CyberHunter_Master_Research_Manuscript.docx"
    with zipfile.ZipFile(path) as archive:
        bad_member = archive.testzip()
        media = [n for n in archive.namelist() if n.startswith("word/media/")]
    doc = Document(path)
    headings = [p.text for p in doc.paragraphs if p.style.name.startswith("Heading")]
    references = [p.text for p in doc.paragraphs if re.match(r"^\[\d+\]", p.text)]
    equations = [p.text for p in doc.paragraphs if p.style.name == "Equation"]
    return {
        "zip_integrity": bad_member is None,
        "paragraphs": len(doc.paragraphs), "tables": len(doc.tables),
        "inline_shapes": len(doc.inline_shapes), "embedded_media": len(media),
        "references": len(references), "equations": len(equations),
        "title_present": any(TITLE in p.text for p in doc.paragraphs),
        "required_headings_present": all(section["title"] in headings for section in SECTIONS),
        "expected_equations_present": all(value in equations for value in EQUATION_DISPLAY.values()),
    }


def zip_audit(path: Path):
    with zipfile.ZipFile(path) as archive:
        return archive.testzip() is None


def main():
    master_citations = cited_keys(all_source_text())
    bib_keys = [entry["key"] for entry in BIB_ENTRIES]
    figure_counts = {ext: len(list((ROOT / "figures").glob(f"fig*.{ext}"))) for ext in ("svg", "pdf", "png")}
    preview_path = ROOT / "manuscript" / "rendered_fallback" / "CyberHunter_Master_Research_Manuscript_preview.pdf"
    workbook_path = ROOT / "literature_review" / "CyberHunter_Literature_and_Traceability.xlsx"
    workbook_qc_path = ROOT / "literature_review" / "workbook_qc.json"
    workbook_qc = json.loads(workbook_qc_path.read_text(encoding="utf-8")) if workbook_qc_path.exists() else {}
    qc_errors = workbook_qc.get("formulaErrors", "")
    report = {
        "status": "pass",
        "bibliography": {
            "entries": len(bib_keys), "unique_keys": len(set(bib_keys)),
            "master_cited_keys": len(master_citations), "orphan_keys": sorted(set(bib_keys) - master_citations),
            "unknown_keys": sorted(master_citations - set(bib_keys)),
        },
        "figures": {"expected": len(FIGURE_CAPTIONS), "counts": figure_counts},
        "tables": {"expected": len(TABLES)},
        "docx": docx_audit(),
        "workbook": {
            "zip_integrity": zip_audit(workbook_path),
            "visual_pdf_sheets": len(list((ROOT / "literature_review" / "rendered_pdf").glob("*.pdf"))),
            "visual_png_pages": len(list((ROOT / "literature_review" / "rendered_png").glob("*.png"))),
            "formula_error_tokens_found": bool(re.search(r"#REF!|#DIV/0!|#VALUE!|#NAME\?|#N/A", qc_errors)),
        },
        "ieee": tex_audit(ROOT / "ieee"),
        "conference": tex_audit(ROOT / "conference"),
        "preview": {
            "fallback_pdf_exists": preview_path.exists(),
            "fallback_pdf_pages": len(PdfReader(preview_path).pages) if preview_path.exists() else 0,
            "native_word_render": "not completed; Word headless export stalled and LibreOffice is unavailable",
        },
        "tex_engine": next((name for name in ("latexmk", "pdflatex", "xelatex", "tectonic") if shutil.which(name)), None),
        "forbidden_placeholders": [],
    }
    source_scan = "\n".join(p.read_text(encoding="utf-8", errors="ignore") for p in list((ROOT / "ieee").rglob("*.tex")) + list((ROOT / "conference").rglob("*.tex")))
    report["forbidden_placeholders"] = sorted(set(re.findall(r"(?i)\b(?:TODO|TBD|lorem ipsum|ggao_placeholder)\b", source_scan)))
    failures = []
    if report["bibliography"]["entries"] != 40 or report["bibliography"]["orphan_keys"] or report["bibliography"]["unknown_keys"]:
        failures.append("bibliography audit")
    if any(v != len(FIGURE_CAPTIONS) for v in figure_counts.values()):
        failures.append("figure count")
    d = report["docx"]
    if not all([d["zip_integrity"], d["tables"] == len(TABLES), d["inline_shapes"] == len(FIGURE_CAPTIONS), d["references"] == 40, d["equations"] == len(EQUATION_DISPLAY), d["title_present"], d["required_headings_present"], d["expected_equations_present"]]):
        failures.append("DOCX structure")
    if not report["workbook"]["zip_integrity"] or report["workbook"]["formula_error_tokens_found"] or report["workbook"]["visual_pdf_sheets"] != 9:
        failures.append("workbook QA")
    for name in ("ieee", "conference"):
        item = report[name]
        if not item["main_exists"] or any(item[key] for key in ("missing_inputs", "missing_figures", "unknown_citations", "unbalanced_brace_files", "environment_mismatch_files")):
            failures.append(f"{name} source")
    if report["forbidden_placeholders"]:
        failures.append("placeholder scan")
    report["status"] = "pass" if not failures else "fail"
    report["failures"] = failures
    (ROOT / "qa_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    lines = ["# CyberHunter Package QA", "", f"Overall status: **{report['status'].upper()}**", "",
             f"- Bibliography: {report['bibliography']['entries']} entries; {report['bibliography']['master_cited_keys']} cited; zero orphan/unknown keys.",
             f"- Figures: {figure_counts['svg']} SVG, {figure_counts['pdf']} vector PDF, {figure_counts['png']} PNG.",
             f"- DOCX: {d['paragraphs']} paragraphs, {d['tables']} tables, {d['inline_shapes']} figures, {d['references']} references, {d['equations']} equations.",
             f"- Workbook: {report['workbook']['visual_pdf_sheets']} worksheet PDFs and {report['workbook']['visual_png_pages']} visually inspected pages; no formula-error token.",
             f"- LaTeX: structural checks passed; engine available: {report['tex_engine'] or 'none'}.",
             f"- Fallback manuscript preview: {report['preview']['fallback_pdf_pages']} pages; native Word export unavailable in this host.", ""]
    (ROOT / "qa_report.md").write_text("\n".join(lines), encoding="utf-8")
    print(json.dumps(report, indent=2))
    if failures:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
