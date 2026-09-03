# CyberHunter publication package

This directory contains a research manuscript package for **CyberHunter: A Cyber Evidence Fusion Framework for AI-Assisted Threat Hunting and Probabilistic Attack Attribution**.

The package deliberately separates three evidence levels:

1. **Implemented prototype** — claims grounded in the adjacent CyberHunter source repository and its passing backend test suite.
2. **Proposed research method** — architecture, mathematical model, hypotheses, baselines, and evaluation protocol that are specified but not yet experimentally executed.
3. **Unreported results** — all performance, detection, attribution, analyst-effort, and calibration values remain blank until a reproducible experiment produces them.

## Deliverables

- `manuscript/CyberHunter_Master_Research_Manuscript.docx`: formatted master Word manuscript.
- `manuscript/master_manuscript.md`: readable master source generated from the same controlled prose.
- `ieee/main.tex`: modular IEEE journal-style LaTeX project with `sections/`, `figures/`, `tables/`, and `appendix/`.
- `conference/main.tex`: condensed IEEE conference project; `conference_manuscript.md` is its readable companion.
- `bibliography/references.bib`: 40-source verified BibTeX database.
- `figures/`: 12 original figures, each supplied as SVG, vector PDF, and 300-DPI PNG.
- `literature_review/CyberHunter_Literature_and_Traceability.xlsx`: nine-sheet literature, question, claim, experiment, metric, dataset, figure, and citation register.
- `traceability/`: claim matrix, limitations, implementation evidence, and frozen evaluation protocol.
- `qa_report.md` and `qa_report.json`: machine-readable and human-readable package integrity audit.

## Current verification status

- Repository audit date: 2026-07-14.
- Backend tests: 16 passed; one Starlette/httpx deprecation warning.
- Empirical security evaluation: not yet executed.
- Citation audit: 40/40 BibTeX entries cited in the master manuscript; zero orphan or unknown keys.
- Figure/table audit: 12 embedded Word figures, nine Word tables, seven equations, and 40 formatted references.
- Workbook visual QA: all nine sheets exported through Microsoft Excel and inspected across ten rendered pages; no formula error token found.
- LaTeX structural audit: all inputs, figures, citations, braces, and environments resolved; compilation requires an external TeX distribution because none is installed in the workspace.
- Word visual QA: the native headless Word export stalled and LibreOffice is unavailable. An 18-page deterministic PDF proxy generated from the same source was inspected page by page; the DOCX itself passed ZIP, media, heading, equation, table, and reference integrity checks and is formatted to the requested 20–25-page Word target.

See `traceability/claims_and_limitations.md` before adapting the manuscript for submission. Results cells are intentionally marked not reported until the frozen protocol is executed.
