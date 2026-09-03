import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const markdownPath = path.join(scriptDir, "CTO_ENTERPRISE_REDESIGN.md");
const outputPath = path.join(scriptDir, "artifact.json");
const markdown = fs.readFileSync(markdownPath, "utf8").trim();
const generatedAt = new Date().toISOString();
const reviewArtifactPath = path.resolve(scriptDir, "..", "..", "launch-review", "artifact.json");
const reviewArtifact = JSON.parse(fs.readFileSync(reviewArtifactPath, "utf8"));
const readinessScores = reviewArtifact.snapshot.datasets.scores;

const sections = markdown
  .split(/\n(?=## )/g)
  .map((body) => body.trim())
  .filter(Boolean);

const markdownBlocks = sections.map((body, index) => {
  const heading = body.match(/^##\s+(.+)$/m)?.[1] ?? "title";
  const slug = heading
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .slice(0, 64);
  const block = {
    id: `section_${String(index).padStart(2, "0")}_${slug || "title"}`,
    type: "markdown",
    body,
  };
  if (heading.startsWith("Baseline scores show")) {
    block.sourceId = "review_dataset";
  }
  return block;
});

const blocks = [];
for (const block of markdownBlocks) {
  blocks.push(block);
  if (block.id.includes("baseline_scores_show")) {
    blocks.push({
      id: "readiness_baseline_visual",
      type: "chart",
      chartId: "readiness_baseline_chart",
    });
  }
}

const sources = [
  {
    id: "launch_review",
    label: "CyberHunter Hospital Launch-Gate Review",
    path: "launch-review/CyberHunter_Hospital_Launch_Gate_Review.html",
  },
  {
    id: "review_evidence",
    label: "CyberHunter launch-review evidence notes",
    path: "launch-review/evidence.md",
  },
  {
    id: "review_dataset",
    label: "Launch-review canonical dataset provenance",
    path: "launch-review/dataset-provenance.sql",
  },
  {
    id: "repo_readme",
    label: "CyberHunter README",
    path: "README.md",
  },
  {
    id: "current_models",
    label: "Current SQLAlchemy models",
    path: "backend/src/cyberhunter/infrastructure/models.py",
  },
  {
    id: "current_queue",
    label: "Current Redis queue implementation",
    path: "backend/src/cyberhunter/infrastructure/queue.py",
  },
  {
    id: "current_worker",
    label: "Current background worker",
    path: "backend/src/cyberhunter/worker.py",
  },
  {
    id: "current_compose",
    label: "Current Docker Compose topology",
    path: "docker-compose.yml",
  },
  {
    id: "current_ci",
    label: "Current CI workflow",
    path: ".github/workflows/ci.yml",
  },
  {
    id: "current_openapi",
    label: "Current generated OpenAPI contract",
    path: "docs/openapi.json",
  },
  {
    id: "target_schema",
    label: "CyberHunter enterprise target relational reference schema",
    path: "docs/enterprise/reference-schema.sql",
  },
  {
    id: "target_openapi",
    label: "CyberHunter enterprise target OpenAPI v2 skeleton",
    path: "docs/enterprise/openapi-v2.yaml",
  },
  {
    id: "ocsf",
    label: "Open Cybersecurity Schema Framework",
    href: "https://github.com/ocsf/ocsf-schema",
  },
  {
    id: "kafka",
    label: "Apache Kafka documentation",
    href: "https://kafka.apache.org/documentation/",
  },
  {
    id: "otel",
    label: "OpenTelemetry Collector documentation",
    href: "https://opentelemetry.io/docs/collector/",
  },
  {
    id: "keycloak",
    label: "Keycloak server administration and identity brokering",
    href: "https://www.keycloak.org/docs/latest/server_admin/",
  },
  {
    id: "stix_taxii",
    label: "OASIS STIX and TAXII documentation",
    href: "https://oasis-open.github.io/cti-documentation/",
  },
];

const artifact = {
  surface: "report",
  manifest: {
    version: 1,
    surface: "report",
    title: "CyberHunter Enterprise Platform Redesign",
    description:
      "CTO architecture decision record and delivery blueprint that converts every launch-gate weakness into a production, hospital-safety, security, and assurance workstream.",
    generatedAt,
    cards: [],
    charts: [
      {
        id: "readiness_baseline_chart",
        title: "Launch-gate readiness scores by dimension",
        subtitle:
          "Expert assessment of the reviewed repository on 2026-07-30; 0 means absent or concept-only and 10 means independently validated and repeatable.",
        intent: "comparison",
        question: "Which reviewed dimensions most constrain a hospital production launch?",
        rationale:
          "A ranked horizontal bar chart makes the gap between research value and hospital/market readiness directly comparable on the review's common scale.",
        comparisonContext: {
          grain: "One expert-assessed launch dimension",
          unit: "Score out of 10",
          semanticFamily: "launch-gate readiness",
        },
        type: "horizontalBar",
        dataset: "readiness_scores",
        sourceId: "review_dataset",
        valueFormat: "number",
        unit: "/10",
        encodings: {
          x: { field: "dimension", type: "nominal", label: "Dimension" },
          y: { field: "score", type: "quantitative", label: "Score", unit: "/10" },
          tooltip: [
            { field: "dimension", label: "Dimension" },
            { field: "score", label: "Score", format: "number", unit: "/10" },
            { field: "basis", label: "Evidence basis" },
          ],
        },
        xAxisTitle: "Score out of 10",
        layout: "full",
        labels: { values: "all" },
        palette: { kind: "sequential", name: "blue" },
        settings: {
          sort: "descending",
          showValues: true,
          categoryLabelPolicy: "wrap",
        },
        surface: {
          surface: "export",
          viewMode: "both",
          showControls: false,
        },
      },
    ],
    tables: [],
    sources,
    blocks,
  },
  snapshot: {
    version: 1,
    generatedAt,
    status: "ready",
    datasets: {
      readiness_scores: readinessScores,
    },
  },
  sources,
};

fs.writeFileSync(outputPath, `${JSON.stringify(artifact, null, 2)}\n`, "utf8");
console.log(
  JSON.stringify({
    output: outputPath,
    sections: markdownBlocks.length,
    blocks: blocks.length,
    sources: sources.length,
    bytes: fs.statSync(outputPath).size,
  }),
);
