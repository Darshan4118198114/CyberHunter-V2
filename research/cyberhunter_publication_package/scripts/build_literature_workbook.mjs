import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { SpreadsheetFile, Workbook } from "@oai/artifact-tool";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");
const inputPath = path.join(root, "literature_review", "workbook_data.json");
const outputDir = path.join(root, "literature_review");
const renderDir = path.join(outputDir, "rendered");
const data = JSON.parse(await fs.readFile(inputPath, "utf8"));

const wb = Workbook.create();
const palette = {
  navy: "#16324F", blue: "#2F6F9F", paleBlue: "#DDEBFA", paleCyan: "#DDF4F2",
  paleGreen: "#E2F2E8", paleAmber: "#FFF1D6", paleRose: "#F9E3E8",
  ink: "#203040", muted: "#5B6B7B", grid: "#CBD7E1", white: "#FFFFFF",
  stripe: "#F3F7FA",
};

function columnName(n) {
  let value = "";
  while (n > 0) {
    n -= 1;
    value = String.fromCharCode(65 + (n % 26)) + value;
    n = Math.floor(n / 26);
  }
  return value;
}

function applyTitle(sheet, title, subtitle, lastCol) {
  sheet.showGridLines = false;
  sheet.getRange(`A1:${lastCol}1`).merge();
  sheet.getRange("A1").values = [[title]];
  sheet.getRange(`A1:${lastCol}1`).format = {
    fill: palette.navy,
    font: { bold: true, color: palette.white, size: 16 },
    verticalAlignment: "center",
    rowHeight: 30,
  };
  sheet.getRange(`A2:${lastCol}2`).merge();
  sheet.getRange("A2").values = [[subtitle]];
  sheet.getRange(`A2:${lastCol}2`).format = {
    fill: palette.paleBlue,
    font: { italic: true, color: palette.muted, size: 10 },
    wrapText: true,
    rowHeight: 28,
    verticalAlignment: "center",
  };
}

function addDataSheet(name, spec, subtitle, widths) {
  const sheet = wb.worksheets.add(name);
  const cols = spec.headers.length;
  const lastCol = columnName(cols);
  applyTitle(sheet, name, subtitle, lastCol);
  const headerRange = sheet.getRange(`A4:${lastCol}4`);
  headerRange.values = [spec.headers];
  headerRange.format = {
    fill: palette.blue,
    font: { bold: true, color: palette.white, size: 9 },
    horizontalAlignment: "center",
    verticalAlignment: "center",
    wrapText: true,
    rowHeight: 34,
    borders: { preset: "all", style: "thin", color: palette.grid },
  };
  if (spec.rows.length) {
    const endRow = 4 + spec.rows.length;
    const body = sheet.getRange(`A5:${lastCol}${endRow}`);
    body.values = spec.rows;
    body.format = {
      font: { color: palette.ink, size: 9 },
      verticalAlignment: "top",
      wrapText: true,
      borders: { preset: "all", style: "thin", color: palette.grid },
    };
    for (let r = 5; r <= endRow; r += 1) {
      if (r % 2 === 0) sheet.getRange(`A${r}:${lastCol}${r}`).format.fill = palette.stripe;
    }
  }
  widths.forEach((width, idx) => {
    sheet.getRange(`${columnName(idx + 1)}:${columnName(idx + 1)}`).format.columnWidth = width;
  });
  sheet.getRange("1:2").format.rowHeight = 28;
  sheet.freezePanes.freezeRows(4);
  return sheet;
}

const overview = wb.worksheets.add("Overview");
applyTitle(overview, "CyberHunter Research Evidence Register", data.overview.status, "H");
overview.getRange("A4:B4").values = [["Package property", "Value"]];
overview.getRange("A4:B4").format = {
  fill: palette.blue, font: { bold: true, color: palette.white },
  borders: { preset: "all", style: "thin", color: palette.grid },
};
overview.getRange("A5:A12").values = [["Working title"], ["Generated"], ["Verified references"], ["References cited"], ["Original figures"], ["Traceable claims"], ["Planned experiments"], ["Reported efficacy results"]];
overview.getRange("B5:B6").values = [[data.overview.title], [data.overview.generated]];
overview.getRange("A5:B12").format = {
  wrapText: true, verticalAlignment: "top",
  borders: { preset: "all", style: "thin", color: palette.grid },
};
overview.getRange("A5:A12").format = { fill: palette.paleBlue, font: { bold: true, color: palette.navy }, wrapText: true, borders: { preset: "all", style: "thin", color: palette.grid } };
overview.getRange("B12").format = { fill: palette.paleAmber, font: { bold: true, color: palette.navy }, borders: { preset: "all", style: "thin", color: palette.grid } };
overview.getRange("D4:H4").merge();
overview.getRange("D4").values = [["Interpretation boundary"]];
overview.getRange("D4:H4").format = { fill: palette.navy, font: { bold: true, color: palette.white }, horizontalAlignment: "center" };
overview.getRange("D5:H8").merge();
overview.getRange("D5").values = [["The workbook verifies source metadata, citation coverage, research-question mapping, and evaluation readiness. It contains no detection, reconstruction, attribution, scalability, or analyst efficacy measurements. Any result must remain ‘Not reported’ until a frozen experiment is executed and independently checked."]];
overview.getRange("D5:H8").format = { fill: palette.paleAmber, font: { color: palette.ink, size: 10 }, wrapText: true, verticalAlignment: "center", horizontalAlignment: "left", borders: { preset: "outside", style: "medium", color: "#D6A84A" } };
overview.getRange("D10:H10").merge();
overview.getRange("D10").values = [["Research questions"]];
overview.getRange("D10:H10").format = { fill: palette.blue, font: { bold: true, color: palette.white }, horizontalAlignment: "center" };
overview.getRange("D11:H15").values = data.research_questions.rows.map(row => [`${row[0]} — ${row[1]}`, null, null, null, null]);
for (let r = 11; r <= 15; r += 1) overview.getRange(`D${r}:H${r}`).merge();
overview.getRange("D11:H15").format = { fill: palette.paleCyan, font: { color: palette.ink, size: 9 }, wrapText: true, borders: { preset: "all", style: "thin", color: palette.grid } };
overview.getRange("A:A").format.columnWidth = 25;
overview.getRange("B:B").format.columnWidth = 60;
for (const col of ["C", "D", "E", "F", "G", "H"]) overview.getRange(`${col}:${col}`).format.columnWidth = col === "C" ? 3 : 20;
overview.freezePanes.freezeRows(2);

addDataSheet("Literature Database", data.literature,
  "Forty verified scholarly, standards, guidance, and dataset records; each row states a contribution, limitation, and CyberHunter role.",
  [7, 21, 8, 13, 42, 36, 30, 20, 38, 38, 34, 24, 48, 18]);
addDataSheet("Research Questions", data.research_questions,
  "Every research question maps to manuscript sections, traceable claims, and a planned experiment.",
  [8, 56, 38, 15, 38]);
addDataSheet("Claims Traceability", data.claims,
  "Claims are separated by maturity; C8 is explicitly not claimed because efficacy experiments have not been executed.",
  [10, 58, 18, 34, 42, 34]);
addDataSheet("Experiments", data.experiments,
  "Planned experiments, baselines, primary metrics, and current execution status.",
  [9, 25, 38, 38, 42, 38]);
addDataSheet("Metrics", data.metrics,
  "Primary metrics are paired with guardrails to prevent larger outputs or closed-set rankings from being mistaken for validity.",
  [27, 45, 39, 21]);
addDataSheet("Dataset Matrix", data.datasets,
  "Dataset roles are bounded; no public dataset is treated as a complete SOC or real-world attribution surrogate.",
  [27, 38, 44, 48]);
addDataSheet("Figures", data.figures,
  "Original vector-style illustrations generated specifically for this research package.",
  [9, 34, 90, 26, 16]);
addDataSheet("Citation Audit", data.citation_audit,
  "All 40 BibTeX entries are cited in the master manuscript; there are no orphan references.",
  [9, 28, 10, 58, 26]);

// Add cross-sheet formulas only after every referenced worksheet exists.
overview.getRange("B7:B12").formulas = [
  ["=COUNTA('Literature Database'!A5:A44)"],
  ["=COUNTIF('Citation Audit'!C5:C44,\"Yes\")"],
  ["=COUNTA(Figures!A5:A16)"],
  ["=COUNTA('Claims Traceability'!A5:A12)"],
  ["=COUNTA(Experiments!A5:A9)"],
  ["=0"],
];

// Status emphasis after data write.
for (let r = 5; r <= 9; r += 1) {
  const value = data.experiments.rows[r - 5][5];
  const cell = wb.worksheets.getItem("Experiments").getRange(`F${r}`);
  cell.format.fill = value.includes("Not executed") ? palette.paleRose : palette.paleAmber;
  cell.format.font = { bold: true, color: palette.navy, size: 9 };
}
for (let r = 5; r <= 12; r += 1) {
  const value = data.claims.rows[r - 5][5];
  const cell = wb.worksheets.getItem("Claims Traceability").getRange(`F${r}`);
  cell.format.fill = value.includes("verified") || value.includes("implemented") ? palette.paleGreen : value.includes("Not claimed") ? palette.paleRose : palette.paleAmber;
  cell.format.font = { bold: true, color: palette.navy, size: 9 };
}

await fs.mkdir(outputDir, { recursive: true });
await fs.mkdir(renderDir, { recursive: true });
const sheets = ["Overview", "Literature Database", "Research Questions", "Claims Traceability", "Experiments", "Metrics", "Dataset Matrix", "Figures", "Citation Audit"];
const summary = await wb.inspect({ kind: "sheet,formula", maxChars: 6000, tableMaxRows: 4, tableMaxCols: 8 });
const errors = await wb.inspect({ kind: "match", searchTerm: "#REF!|#DIV/0!|#VALUE!|#NAME\\?|#N/A", options: { useRegex: true, maxResults: 100 }, maxChars: 3000 });
await fs.writeFile(path.join(outputDir, "workbook_qc.json"), JSON.stringify({ sheets, summary: summary.ndjson, formulaErrors: errors.ndjson }, null, 2));

const output = await SpreadsheetFile.exportXlsx(wb);
await output.save(path.join(outputDir, "CyberHunter_Literature_and_Traceability.xlsx"));
console.log(`Workbook exported with ${sheets.length} worksheets; run the renderer against the exported file for visual QA.`);
