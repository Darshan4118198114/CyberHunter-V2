from __future__ import annotations

import math
import textwrap
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont
from reportlab.pdfbase.pdfmetrics import stringWidth
from reportlab.pdfgen import canvas


ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "figures"
OUT.mkdir(parents=True, exist_ok=True)

W, H = 1200, 700
SCALE = 2
INK = "#16324F"
MUTED = "#52677B"
LINE = "#4F6D85"
BG = "#F7FAFC"
WHITE = "#FFFFFF"
COLORS = {
    "blue": "#DDEBFA",
    "cyan": "#DDF4F2",
    "green": "#E2F2E8",
    "amber": "#FFF1D6",
    "rose": "#F9E3E8",
    "violet": "#ECE5FA",
    "gray": "#EAF0F4",
    "navy": "#D9E2EC",
}


def font(size: int, bold: bool = False):
    name = "arialbd.ttf" if bold else "arial.ttf"
    path = Path("C:/Windows/Fonts") / name
    return ImageFont.truetype(str(path), size * SCALE) if path.exists() else ImageFont.load_default()


def wrap(text: str, width: int) -> list[str]:
    return textwrap.wrap(text, width=max(8, width), break_long_words=False) or [""]


def svg_escape(value: str) -> str:
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def edge_points(a, b):
    ax, ay, aw, ah = a[1:5]
    bx, by, bw, bh = b[1:5]
    ac = (ax + aw / 2, ay + ah / 2)
    bc = (bx + bw / 2, by + bh / 2)
    dx, dy = bc[0] - ac[0], bc[1] - ac[1]
    if abs(dx) >= abs(dy):
        start = (ax + aw if dx >= 0 else ax, ac[1])
        end = (bx if dx >= 0 else bx + bw, bc[1])
    else:
        start = (ac[0], ay + ah if dy >= 0 else ay)
        end = (bc[0], by if dy >= 0 else by + bh)
    return start, end


def render(slug, title, subtitle, nodes, edges, lanes=None, note=None):
    node_map = {n[0]: n for n in nodes}

    # SVG master.
    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">',
        "<defs><marker id=\"arrow\" markerWidth=\"10\" markerHeight=\"8\" refX=\"9\" refY=\"4\" orient=\"auto\"><path d=\"M0,0 L10,4 L0,8 z\" fill=\"#4F6D85\"/></marker></defs>",
        f'<rect width="{W}" height="{H}" fill="{BG}"/>',
        f'<text x="50" y="52" font-family="Arial" font-size="26" font-weight="700" fill="{INK}">{svg_escape(title)}</text>',
        f'<text x="50" y="79" font-family="Arial" font-size="14" fill="{MUTED}">{svg_escape(subtitle)}</text>',
    ]
    if lanes:
        for label, x, y, w, h, fill in lanes:
            svg.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="16" fill="{fill}" stroke="#CBD7E1" stroke-width="1"/>')
            svg.append(f'<text x="{x + 14}" y="{y + 24}" font-family="Arial" font-size="13" font-weight="700" fill="{MUTED}">{svg_escape(label)}</text>')
    for src, dst, label, dashed in edges:
        start, end = edge_points(node_map[src], node_map[dst])
        dash = ' stroke-dasharray="8 6"' if dashed else ""
        svg.append(f'<line x1="{start[0]}" y1="{start[1]}" x2="{end[0]}" y2="{end[1]}" stroke="{LINE}" stroke-width="2" marker-end="url(#arrow)"{dash}/>')
        if label:
            mx, my = (start[0] + end[0]) / 2, (start[1] + end[1]) / 2 - 7
            svg.append(f'<rect x="{mx - 38}" y="{my - 13}" width="76" height="18" rx="8" fill="{BG}"/>')
            svg.append(f'<text x="{mx}" y="{my}" text-anchor="middle" font-family="Arial" font-size="11" fill="{MUTED}">{svg_escape(label)}</text>')
    for _, x, y, w, h, label, color, kind in nodes:
        radius = 30 if kind == "pill" else 13
        stroke = "#244E70" if kind != "decision" else "#8A5A00"
        svg.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{radius}" fill="{COLORS[color]}" stroke="{stroke}" stroke-width="1.6"/>')
        lines = wrap(label, int(w / 9))
        base = y + h / 2 - (len(lines) - 1) * 9
        for i, line in enumerate(lines):
            svg.append(f'<text x="{x + w / 2}" y="{base + i * 18 + 5}" text-anchor="middle" font-family="Arial" font-size="13" font-weight="600" fill="{INK}">{svg_escape(line)}</text>')
    if note:
        svg.append(f'<text x="50" y="675" font-family="Arial" font-size="11" fill="{MUTED}">{svg_escape(note)}</text>')
    svg.append("</svg>")
    (OUT / f"{slug}.svg").write_text("\n".join(svg), encoding="utf-8")

    # High-resolution PNG companion for Word.
    img = Image.new("RGB", (W * SCALE, H * SCALE), BG)
    d = ImageDraw.Draw(img)
    d.text((50 * SCALE, 28 * SCALE), title, font=font(26, True), fill=INK)
    d.text((50 * SCALE, 61 * SCALE), subtitle, font=font(14), fill=MUTED)
    if lanes:
        for label, x, y, w, h, fill in lanes:
            d.rounded_rectangle((x*SCALE, y*SCALE, (x+w)*SCALE, (y+h)*SCALE), radius=16*SCALE, fill=fill, outline="#CBD7E1", width=2)
            d.text(((x+14)*SCALE, (y+8)*SCALE), label, font=font(13, True), fill=MUTED)
    for src, dst, label, dashed in edges:
        start, end = edge_points(node_map[src], node_map[dst])
        s = (int(start[0]*SCALE), int(start[1]*SCALE)); e = (int(end[0]*SCALE), int(end[1]*SCALE))
        if dashed:
            dx, dy = e[0] - s[0], e[1] - s[1]
            length = max(1.0, math.hypot(dx, dy))
            dash_len, gap_len = 14 * SCALE, 8 * SCALE
            cursor = 0.0
            while cursor < length:
                stop = min(cursor + dash_len, length)
                p1 = (int(s[0] + dx * cursor / length), int(s[1] + dy * cursor / length))
                p2 = (int(s[0] + dx * stop / length), int(s[1] + dy * stop / length))
                d.line((p1, p2), fill=LINE, width=4)
                cursor += dash_len + gap_len
        else:
            d.line((s, e), fill=LINE, width=4)
        angle = math.atan2(e[1]-s[1], e[0]-s[0])
        al = 18*SCALE
        pts = [e, (int(e[0]-al*math.cos(angle-0.45)), int(e[1]-al*math.sin(angle-0.45))), (int(e[0]-al*math.cos(angle+0.45)), int(e[1]-al*math.sin(angle+0.45)))]
        d.polygon(pts, fill=LINE)
        if label:
            mx, my = (s[0]+e[0])//2, (s[1]+e[1])//2 - 16*SCALE
            box = d.textbbox((0,0), label, font=font(11))
            tw = box[2]-box[0]
            d.rounded_rectangle((mx-tw//2-8*SCALE, my-3*SCALE, mx+tw//2+8*SCALE, my+16*SCALE), radius=7*SCALE, fill=BG)
            d.text((mx-tw//2, my), label, font=font(11), fill=MUTED)
    for _, x, y, w, h, label, color, kind in nodes:
        d.rounded_rectangle((x*SCALE, y*SCALE, (x+w)*SCALE, (y+h)*SCALE), radius=(30 if kind=="pill" else 13)*SCALE, fill=COLORS[color], outline="#244E70", width=3)
        lines = wrap(label, int(w/9))
        lh = 18*SCALE
        total = len(lines)*lh
        for i, line in enumerate(lines):
            bb = d.textbbox((0,0), line, font=font(13, True)); tw=bb[2]-bb[0]
            d.text(((x+w/2)*SCALE-tw/2, (y+h/2)*SCALE-total/2+i*lh), line, font=font(13, True), fill=INK)
    if note:
        d.text((50*SCALE, 652*SCALE), note, font=font(11), fill=MUTED)
    img.save(OUT / f"{slug}.png", dpi=(300,300), optimize=True)

    # Vector PDF companion for LaTeX.
    pdf = canvas.Canvas(str(OUT / f"{slug}.pdf"), pagesize=(864, 504))
    sx, sy = 864/W, 504/H
    pdf.setFillColor(BG); pdf.rect(0,0,864,504,stroke=0,fill=1)
    pdf.setFillColor(INK); pdf.setFont("Helvetica-Bold", 18); pdf.drawString(36, 504-38, title)
    pdf.setFillColor(MUTED); pdf.setFont("Helvetica", 9.5); pdf.drawString(36, 504-57, subtitle)
    if lanes:
        for label,x,y,w,h,fill in lanes:
            pdf.setFillColor(fill); pdf.setStrokeColor("#CBD7E1"); pdf.roundRect(x*sx,(H-y-h)*sy,w*sx,h*sy,10,stroke=1,fill=1)
            pdf.setFillColor(MUTED); pdf.setFont("Helvetica-Bold",8); pdf.drawString((x+14)*sx,(H-y-22)*sy,label)
    for src,dst,label,dashed in edges:
        start,end=edge_points(node_map[src],node_map[dst]); x1,y1=start; x2,y2=end
        pdf.setStrokeColor(LINE); pdf.setLineWidth(1.4); pdf.setDash(5,4) if dashed else pdf.setDash()
        pdf.line(x1*sx,(H-y1)*sy,x2*sx,(H-y2)*sy)
        angle=math.atan2((H-y2)*sy-(H-y1)*sy,x2*sx-x1*sx); al=8
        ex,ey=x2*sx,(H-y2)*sy
        pdf.setFillColor(LINE); pdf.setStrokeColor(LINE)
        path=pdf.beginPath(); path.moveTo(ex,ey); path.lineTo(ex-al*math.cos(angle-0.45),ey-al*math.sin(angle-0.45)); path.lineTo(ex-al*math.cos(angle+0.45),ey-al*math.sin(angle+0.45)); path.close(); pdf.drawPath(path,stroke=0,fill=1)
        if label:
            mx,my=((x1+x2)/2)*sx,(H-(y1+y2)/2)*sy+4
            pdf.setFillColor(BG); pdf.roundRect(mx-27,my-5,54,12,5,stroke=0,fill=1)
            pdf.setFillColor(MUTED); pdf.setFont("Helvetica",7); pdf.drawCentredString(mx,my-1,label)
    for _,x,y,w,h,label,color,kind in nodes:
        pdf.setFillColor(COLORS[color]); pdf.setStrokeColor("#244E70"); pdf.setLineWidth(1.1); pdf.roundRect(x*sx,(H-y-h)*sy,w*sx,h*sy,10 if kind!="pill" else 20,stroke=1,fill=1)
        lines=wrap(label,int(w/9)); pdf.setFillColor(INK); pdf.setFont("Helvetica-Bold",8.5)
        base=(H-y-h/2)*sy+(len(lines)-1)*5
        for i,line in enumerate(lines):
            pdf.drawCentredString((x+w/2)*sx,base-i*10-3,line)
    if note:
        pdf.setFillColor(MUTED); pdf.setFont("Helvetica",7); pdf.drawString(36,18,note)
    pdf.showPage(); pdf.save()


def n(i,x,y,w,h,label,color="blue",kind="box"):
    return (i,x,y,w,h,label,color,kind)


FIGURES = [
    ("fig01_overall_architecture", "CyberHunter evidence-centric architecture", "Control flow, data stores, reasoning services, and analyst governance", [
        n("src",55,145,155,82,"Telemetry and CTI sources","gray"), n("ing",260,145,155,82,"Validated ingestion and normalization","cyan"),
        n("ledger",465,130,180,112,"Immutable evidence ledger and case context","green"), n("graph",700,120,175,92,"Typed evidence graph","violet"),
        n("fusion",700,255,175,92,"Evidence fusion and uncertainty","amber"), n("hunt",925,120,190,92,"Threat hunting and reconstruction","blue"),
        n("attr",925,255,190,92,"Probabilistic attribution support","rose"), n("analyst",700,430,415,90,"Analyst review, approval, audit, and feedback","navy","pill"),
        n("stores",260,430,385,90,"PostgreSQL | Neo4j | Elasticsearch | Redis","gray","pill")],
     [("src","ing","parse",False),("ing","ledger","normalize",False),("ledger","graph","project",False),("graph","hunt","reason",False),("ledger","fusion","context",False),("graph","fusion","structure",False),("fusion","attr","calibrate",False),("hunt","analyst","explain",False),("attr","analyst","rank",False),("ledger","stores","persist",False),("stores","analyst","retrieve",True)], None,
     "Solid arrows denote the proposed operational path; dashed arrows denote retrieval or feedback."),

    ("fig02_evidence_fusion_workflow", "Cyber evidence fusion workflow", "A staged workflow that preserves provenance and exposes conflict", [
        n("acq",45,200,145,74,"Acquire evidence","gray"), n("val",225,200,145,74,"Validate integrity","cyan"), n("norm",405,200,145,74,"Normalize schema","blue"),
        n("enr",585,200,145,74,"Enrich context","violet"), n("ded",765,200,145,74,"Cluster dependencies","amber"), n("fus",945,200,175,74,"Fuse belief and conflict","green"),
        n("hold",405,365,325,78,"Quarantine malformed or low-integrity items","rose"), n("rev",765,365,355,78,"Analyst adjudication and provenance-aware revision","navy")],
     [("acq","val","hash + time",False),("val","norm","accepted",False),("norm","enr","entities",False),("enr","ded","lineage",False),("ded","fus","independent groups",False),("val","hold","reject",True),("fus","rev","conflict",False),("rev","enr","feedback",True)], None,
     "No source is allowed to increase confidence twice through duplicated or derived observations."),

    ("fig03_threat_intelligence_pipeline", "Threat intelligence and IOC generation pipeline", "Structured and unstructured intelligence enter a controlled enrichment path", [
        n("feed",55,130,160,70,"STIX/TAXII and trusted feeds","blue"), n("report",55,260,160,70,"Analyst and incident reports","gray"),
        n("parse",270,195,160,80,"Parse, validate, and label source","cyan"), n("extract",485,195,160,80,"Extract IOCs, entities, and TTPs","violet"),
        n("map",700,130,170,70,"Map ATT&CK techniques","amber"), n("score",700,260,170,70,"Score reliability and freshness","green"),
        n("publish",930,195,190,80,"Versioned IOC objects and evidence links","navy"), n("retire",930,365,190,70,"Expire, revoke, or supersede","rose")],
     [("feed","parse","structured",False),("report","parse","unstructured",False),("parse","extract","canonical text",False),("extract","map","behavior",False),("extract","score","indicator",False),("map","publish","techniques",False),("score","publish","confidence",False),("publish","retire","lifecycle",False)], None,
     "Indicator generation is evidence-linked and lifecycle-managed; it is not an irreversible blacklist action."),

    ("fig04_normalization_workflow", "Evidence normalization workflow", "Source-specific fields are mapped into a minimal canonical evidence contract", [
        n("raw",50,155,170,85,"Raw Sysmon, Zeek, Suricata, Windows, or generic record","gray"), n("plugin",275,155,160,85,"Source parser plugin","cyan"),
        n("time",490,105,165,70,"UTC time and clock quality","blue"), n("entity",490,205,165,70,"Typed entity extraction","violet"), n("sem",490,305,165,70,"Action and outcome semantics","amber"),
        n("canon",720,155,185,120,"Canonical evidence item with raw payload reference","green"), n("version",965,155,180,85,"Immutable version and lineage edge","navy"),
        n("error",275,435,380,70,"Validation error with parser diagnostics","rose")],
     [("raw","plugin","decode",False),("plugin","time","timestamp",False),("plugin","entity","observables",False),("plugin","sem","event type",False),("time","canon","quality",False),("entity","canon","entities",False),("sem","canon","relation",False),("canon","version","persist",False),("plugin","error","invalid",True)], None,
     "The canonical record retains a pointer to the original payload so normalization remains auditable."),

    ("fig05_correlation_pipeline", "Evidence correlation pipeline", "Candidate generation is separated from confidence assignment", [
        n("evidence",55,180,155,80,"Normalized evidence set","gray"), n("keys",260,115,165,70,"Entity and observable keys","cyan"), n("time",260,220,165,70,"Temporal windows","blue"), n("case",260,325,165,70,"Case and hypothesis scope","violet"),
        n("cand",485,180,185,90,"Candidate relationship generation","amber"), n("rules",735,110,165,70,"Deterministic rules","green"), n("graph",735,215,165,70,"Graph motifs","violet"), n("prob",735,320,165,70,"Probabilistic factors","rose"),
        n("rel",960,180,180,105,"Typed, scored, and explained relationship","navy")],
     [("evidence","keys","index",False),("evidence","time","order",False),("evidence","case","scope",False),("keys","cand","join",False),("time","cand","window",False),("case","cand","filter",False),("cand","rules","evaluate",False),("cand","graph","match",False),("cand","prob","estimate",False),("rules","rel","support",False),("graph","rel","context",False),("prob","rel","confidence",False)], None,
     "Each relationship stores its rule, supporting evidence IDs, time window, and uncertainty contribution."),

    ("fig06_knowledge_graph_model", "CyberHunter knowledge graph model", "Entity, activity, evidence, investigation, and CTI layers remain distinguishable", [
        n("host",65,145,130,62,"Host","blue","pill"), n("user",65,255,130,62,"User","blue","pill"), n("proc",260,145,140,62,"Process","cyan","pill"), n("file",260,255,140,62,"File / hash","cyan","pill"),
        n("net",455,145,150,62,"IP / domain","violet","pill"), n("event",455,255,150,62,"Evidence event","green","pill"), n("tech",680,145,160,62,"ATT&CK technique","amber","pill"), n("actor",680,255,160,62,"Threat actor hypothesis","rose","pill"),
        n("inv",920,145,165,62,"Investigation","navy","pill"), n("case",920,255,165,62,"Case","navy","pill"), n("prov",350,420,500,74,"Version, source, collection time, integrity, reliability, and lineage","gray","pill")],
     [("host","proc","executes",False),("user","proc","launches",False),("proc","file","reads/writes",False),("proc","net","connects",False),("event","proc","observes",False),("event","net","observes",False),("event","tech","indicates",False),("tech","actor","supports",True),("event","inv","supports",False),("inv","case","belongs to",False),("event","prov","qualified by",False),("actor","inv","hypothesis",True)], None,
     "Dashed edges represent defeasible analytical hypotheses rather than asserted ground truth."),

    ("fig07_attack_reconstruction", "Attack reconstruction workflow", "The reconstruction is a ranked explanation graph, not a single forced timeline", [
        n("seed",55,200,150,75,"Seed alert, IOC, or analyst hypothesis","gray"), n("expand",255,200,160,75,"Bidirectional graph expansion","cyan"), n("prune",465,115,165,70,"Causal and temporal pruning","blue"), n("align",465,220,165,70,"ATT&CK and CTI alignment","violet"), n("alt",465,325,165,70,"Alternative-path retention","amber"),
        n("rank",700,200,175,90,"Rank candidate subgraphs","green"), n("explain",930,135,190,75,"Evidence-cited narrative","navy"), n("unc",930,260,190,75,"Uncertainty and missing-evidence view","rose"), n("query",700,380,420,75,"Analyst pivots, constraints, and counterfactual checks","gray","pill")],
     [("seed","expand","start",False),("expand","prune","dependencies",False),("expand","align","semantics",False),("expand","alt","branches",False),("prune","rank","valid paths",False),("align","rank","behavior match",False),("alt","rank","alternatives",False),("rank","explain","top paths",False),("rank","unc","conflict",False),("explain","query","review",False),("unc","query","review",False)], None,
     "Alternative explanations are retained until evidence or analyst constraints justify pruning."),

    ("fig08_hunting_lifecycle", "Evidence-centric threat hunting lifecycle", "Hypothesis formation and analyst decision are connected by reproducible evidence transformations", [
        n("scope",55,155,150,70,"Scope assets and question","blue"), n("hyp",255,155,150,70,"State falsifiable hypothesis","violet"), n("collect",455,155,150,70,"Acquire and normalize","cyan"), n("analyze",655,155,150,70,"Fuse and graph reason","green"), n("decide",855,155,150,70,"Analyst decision","amber"),
        n("act",1025,155,130,70,"Approved defensive action","rose"), n("learn",655,340,350,80,"Document outcome, labels, gaps, and reusable hunt logic","navy"), n("stop",255,340,350,80,"Reject hypothesis with an auditable rationale","gray")],
     [("scope","hyp","question",False),("hyp","collect","requirements",False),("collect","analyze","evidence",False),("analyze","decide","ranked findings",False),("decide","act","approve",False),("decide","stop","reject",False),("act","learn","outcome",False),("stop","learn","negative result",False)], None,
     "The lifecycle records negative findings and analyst overrides to reduce confirmation bias and support reuse."),

    ("fig09_deployment_architecture", "System deployment architecture", "Prototype services and stores mapped to trust boundaries", [
        n("browser",55,155,150,70,"Analyst web console","blue"), n("proxy",255,155,150,70,"Nginx web tier","gray"), n("api",455,155,150,70,"FastAPI service","cyan"), n("worker",455,295,150,70,"Background worker","cyan"),
        n("pg",690,90,150,70,"PostgreSQL evidence ledger","green"), n("neo",690,190,150,70,"Neo4j evidence graph","violet"), n("es",690,290,150,70,"Elasticsearch retrieval","amber"), n("redis",690,390,150,70,"Redis cache and queue","rose"),
        n("collect",950,155,175,70,"Telemetry upload and plugins","navy"), n("intel",950,295,175,70,"Threat-intelligence plugins","navy"), n("boundary",255,485,870,65,"Container network | environment-driven credentials | RBAC | audit events | request IDs","gray","pill")],
     [("browser","proxy","HTTPS",False),("proxy","api","/api/v1",False),("collect","api","upload",False),("intel","api","enrich",False),("api","pg","transactions",False),("api","neo","Cypher",False),("api","es","search",False),("api","redis","cache/queue",False),("redis","worker","jobs",False),("worker","pg","persist",False),("worker","es","index",False),("api","boundary","controls",True)], None,
     "The diagram documents the repository's prototype deployment; production hardening remains deployment-specific."),

    ("fig10_experimental_workflow", "Reproducible experimental workflow", "The evaluation separates functional correctness, analytic validity, calibration, and analyst utility", [
        n("freeze",50,135,145,100,"Freeze code, configs, and data manifests","gray"), n("split",235,135,145,100,"Scenario and time-based splits","cyan"), n("run",420,135,145,100,"Run baselines and ablations","blue"), n("measure",605,135,145,100,"Measure detection, graph, and system metrics","green"), n("cal",790,135,145,100,"Assess attribution calibration","amber"), n("human",975,135,175,100,"Counterbalanced analyst study","violet"),
        n("audit",420,330,330,80,"Artifact, seed, version, and failure log","navy"), n("report",790,330,360,80,"Confidence intervals, null results, and validity threats","rose")],
     [("freeze","split","preregister",False),("split","run","holdout",False),("run","measure","outputs",False),("measure","cal","probabilities",False),("cal","human","cases",False),("run","audit","record",False),("measure","audit","record",False),("human","report","analyze",False),("audit","report","reproduce",False)], None,
     "No result cell is populated until the frozen protocol has been executed and independently checked."),

    ("fig11_attribution_workflow", "Probabilistic attribution support", "Actor ranking is conditioned on evidence quality, alternatives, and explicit non-identity outcomes", [
        n("e",55,180,150,75,"Evidence groups with lineage","gray"), n("feat",255,155,150,125,"Behavioral, infrastructure, temporal, and victimology features","cyan"), n("qual",455,95,160,70,"Reliability and freshness weights","green"), n("conf",455,205,160,70,"Conflict and dependency penalties","amber"), n("miss",455,315,160,70,"Missingness indicators","rose"),
        n("model",690,180,175,90,"Calibrated multinomial or Bayesian factor model","violet"), n("rank",930,115,190,75,"Ranked actor hypotheses","blue"), n("unknown",930,225,190,75,"Unknown / insufficient evidence","gray"), n("why",930,335,190,75,"Feature contribution and counterevidence","navy")],
     [("e","feat","group",False),("feat","qual","quality",False),("feat","conf","dependence",False),("feat","miss","gaps",False),("qual","model","weight",False),("conf","model","discount",False),("miss","model","condition",False),("model","rank","posterior",False),("model","unknown","abstain",False),("model","why","explain",False)], None,
     "Outputs assist investigation prioritization; they do not establish legal or political attribution."),

    ("fig12_execution_pipeline", "System execution and analyst decision pipeline", "End-to-end control path with explicit approval and feedback gates", [
        n("upload",45,170,135,70,"Upload or ingest","gray"), n("job",215,170,135,70,"Create durable job","cyan"), n("ev",385,170,135,70,"Create immutable evidence","green"), n("detect",555,170,135,70,"Detect and correlate","blue"), n("graph",725,170,135,70,"Graph sync and hunt","violet"), n("assist",895,170,135,70,"Assistant explanation","amber"), n("approve",1060,170,100,70,"Analyst approval","rose","decision"),
        n("audit",385,340,305,75,"Audit event and evidence citations","navy"), n("noact",895,340,265,75,"No autonomous containment or hack-back","gray")],
     [("upload","job","validate",False),("job","ev","normalize",False),("ev","detect","run",False),("detect","graph","project",False),("graph","assist","context",False),("assist","approve","recommend",False),("ev","audit","lineage",False),("detect","audit","support",False),("approve","audit","decision",False),("approve","noact","gate",False)], None,
     "Only an authorized analyst can convert a recommendation into an approved defensive workflow."),
]


def main() -> None:
    for figure in FIGURES:
        render(*figure)

    manifest = ["slug,title,coverage"]
    coverage = [
        "overall architecture; framework modules", "evidence acquisition; enrichment; fusion", "threat intelligence pipeline; IOC generation",
        "evidence normalization workflow", "evidence correlation pipeline", "knowledge graph model", "attack reconstruction; graph reasoning",
        "threat hunting lifecycle; analyst decision workflow", "system deployment architecture", "experimental workflow; research methodology",
        "threat attribution workflow", "system execution pipeline"
    ]
    for fig, cov in zip(FIGURES, coverage):
        manifest.append(f'{fig[0]},"{fig[1]}","{cov}"')
    (OUT / "figure_manifest.csv").write_text("\n".join(manifest) + "\n", encoding="utf-8")

    print(f"Generated {len(FIGURES)} figures in SVG, PDF, and PNG formats at {OUT}")


if __name__ == "__main__":
    main()
