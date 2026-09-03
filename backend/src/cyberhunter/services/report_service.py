from html import escape
from io import BytesIO
from uuid import UUID

from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas

from cyberhunter.infrastructure.models import Case, Evidence, Observation


class ReportService:
    def build_case_payload(
        self,
        *,
        case: Case,
        evidence: list[Evidence],
        observations: list[Observation],
        risk: dict,
        recommendations: list[dict],
        attack_dna: list[dict],
    ) -> dict:
        return {
            "case": {
                "id": str(case.id),
                "title": case.title,
                "description": case.description,
                "severity": case.severity.value,
                "status": case.status.value,
            },
            "risk": risk,
            "evidence": [
                {
                    "id": str(item.id),
                    "summary": item.summary,
                    "source": item.source,
                    "confidence": item.confidence,
                    "tags": item.tags,
                }
                for item in evidence
            ],
            "observations": [
                {
                    "id": str(item.id),
                    "value": item.value,
                    "source": item.source,
                    "evidence_id": str(item.evidence_id) if item.evidence_id else None,
                }
                for item in observations
            ],
            "recommendations": recommendations,
            "attack_dna_matches": attack_dna,
        }

    def to_html(self, payload: dict) -> str:
        case = payload["case"]
        evidence_items = "".join(
            f"<li><strong>{escape(str(item['summary']))}</strong> - "
            f"{escape(str(item['source']))} "
            f"(confidence {item['confidence']})</li>"
            for item in payload["evidence"]
        )
        recommendation_items = "".join(
            f"<li><strong>{escape(str(item['action']))}</strong> "
            f"{escape(str(item['target']))}: {escape(str(item['reasoning']))}</li>"
            for item in payload["recommendations"]
        )
        return (
            "<!doctype html><html><head><meta charset='utf-8'>"
            f"<title>CYBERHUNTER Case Report {escape(str(case['id']))}</title>"
            "<style>body{font-family:Arial,sans-serif;margin:32px;line-height:1.5}"
            "h1,h2{color:#123}li{margin:8px 0}</style></head><body>"
            f"<h1>{escape(str(case['title']))}</h1>"
            f"<p>{escape(str(case['description']))}</p>"
            f"<h2>Risk</h2><p>{escape(str(payload['risk']))}</p>"
            f"<h2>Supporting Evidence</h2><ul>{evidence_items}</ul>"
            f"<h2>Defensive Recommendations</h2><ul>{recommendation_items}</ul>"
            "</body></html>"
        )

    def to_pdf(self, payload: dict) -> bytes:
        buffer = BytesIO()
        pdf = canvas.Canvas(buffer, pagesize=letter)
        width, height = letter
        y = height - 48
        lines = [
            "CYBERHUNTER Investigation Report",
            payload["case"]["title"],
            f"Severity: {payload['case']['severity']}",
            f"Status: {payload['case']['status']}",
            f"Risk: {payload['risk']}",
            "Supporting evidence:",
        ]
        for item in payload["evidence"][:12]:
            lines.append(f"- {item['summary']} ({item['source']})")
        lines.append("Defensive recommendations:")
        for item in payload["recommendations"][:8]:
            lines.append(f"- {item['action']}: {item['target']}")
        for line in lines:
            if y < 48:
                pdf.showPage()
                y = height - 48
            pdf.drawString(48, y, line[:110])
            y -= 18
        pdf.save()
        return buffer.getvalue()


def report_filename(case_id: UUID, extension: str) -> str:
    return f"cyberhunter-case-{case_id}.{extension}"
