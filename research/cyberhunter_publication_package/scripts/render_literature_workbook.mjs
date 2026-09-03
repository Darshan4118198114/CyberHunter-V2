import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { FileBlob, SpreadsheetFile } from "@oai/artifact-tool";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");
const inputPath = path.join(root, "literature_review", "CyberHunter_Literature_and_Traceability.xlsx");
const renderDir = path.join(root, "literature_review", "rendered");
const sheets = ["Overview", "Literature Database", "Research Questions", "Claims Traceability", "Experiments", "Metrics", "Dataset Matrix", "Figures", "Citation Audit"];

await fs.mkdir(renderDir, { recursive: true });
const input = await FileBlob.load(inputPath);
const workbook = await SpreadsheetFile.importXlsx(input);
for (const name of sheets) {
  const preview = await workbook.render({ sheetName: name, autoCrop: "all", scale: 1, format: "png" });
  const bytes = new Uint8Array(await preview.arrayBuffer());
  await fs.writeFile(path.join(renderDir, `${name.replaceAll(" ", "_")}.png`), bytes);
}
console.log(`Rendered ${sheets.length} worksheets to ${renderDir}`);
