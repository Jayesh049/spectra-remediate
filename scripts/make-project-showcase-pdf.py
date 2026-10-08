"""Generate a recruiter-facing SPECTRA Remediate project PDF (2 pages)."""
from pathlib import Path

from reportlab.lib.colors import HexColor
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    HRFlowable,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

OUT = Path(__file__).resolve().parents[1] / "docs" / "SPECTRA-Remediate-Project-Showcase.pdf"

INK = HexColor("#1a1410")
MUTED = HexColor("#5c534c")
ACCENT = HexColor("#8a5a2b")
LINE = HexColor("#d9cfc4")
BG_SOFT = HexColor("#f7f3ee")
CARD = HexColor("#fffaf5")


def build() -> Path:
    OUT.parent.mkdir(parents=True, exist_ok=True)
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="Eyebrow", fontName="Helvetica", fontSize=8.5, textColor=ACCENT, spaceAfter=4, leading=11))
    styles.add(ParagraphStyle(name="Hero", fontName="Helvetica-Bold", fontSize=24, textColor=INK, leading=28, spaceAfter=6))
    styles.add(ParagraphStyle(name="Tag", fontName="Helvetica", fontSize=10.5, textColor=MUTED, leading=14.5, spaceAfter=8))
    styles.add(ParagraphStyle(name="H2", fontName="Helvetica-Bold", fontSize=11.5, textColor=INK, spaceBefore=9, spaceAfter=5, leading=14))
    styles.add(ParagraphStyle(name="Body", fontName="Helvetica", fontSize=9.5, textColor=INK, leading=13.5, alignment=TA_JUSTIFY, spaceAfter=5))
    styles.add(ParagraphStyle(name="BulletItem", fontName="Helvetica", fontSize=9.5, textColor=INK, leading=13, leftIndent=4, spaceAfter=2))
    styles.add(ParagraphStyle(name="Small", fontName="Helvetica", fontSize=8.5, textColor=MUTED, leading=11, spaceAfter=3))
    styles.add(ParagraphStyle(name="Cell", fontName="Helvetica", fontSize=8.5, textColor=INK, leading=11.5))
    styles.add(ParagraphStyle(name="CellBold", fontName="Helvetica-Bold", fontSize=8.5, textColor=INK, leading=11.5))
    styles.add(ParagraphStyle(name="Footer", fontName="Helvetica", fontSize=8, textColor=MUTED, alignment=TA_CENTER))
    styles.add(ParagraphStyle(name="Quote", fontName="Helvetica-Oblique", fontSize=10, textColor=INK, leading=14, spaceBefore=2, spaceAfter=6))

    story = []
    story.append(Paragraph("PROJECT SHOWCASE  ·  FULL-STACK / SECURITY ENGINEERING", styles["Eyebrow"]))
    story.append(Paragraph("SPECTRA Remediate", styles["Hero"]))
    story.append(
        Paragraph(
            "Multi-tenant AppSec platform: detect -&gt; explain -&gt; fix -&gt; human review -&gt; verify. "
            "A finding is not fixed until it is proven fixed.",
            styles["Tag"],
        )
    )
    story.append(
        Paragraph(
            "<b>Remember this:</b> scanners write tickets  -  SPECTRA writes the fix, keeps humans in the loop, "
            "and proves the hole is closed.",
            styles["Quote"],
        )
    )
    story.append(HRFlowable(width="100%", thickness=1, color=LINE, spaceAfter=8))

    story.append(Paragraph("The problem", styles["H2"]))
    story.append(
        Paragraph(
            "Security tools excel at finding holes and dumping them into a backlog. Teams drown. "
            "SPECTRA owns the second half  -  <b>fix + review + verify</b>  -  so status only becomes "
            "<b>verified_fixed</b> after the check runs again on the patched code.",
            styles["Body"],
        )
    )

    story.append(Paragraph("What I shipped", styles["H2"]))
    for b in [
        "<b>Hero</b>  -  six-stage marketing walkthrough that sells the loop in one scroll.",
        "<b>Frontend</b>  -  Next.js console: signup/login, Remediate, findings, upload, downloads.",
        "<b>Backend</b>  -  Fastify API + Postgres with true tenant isolation (row-level security).",
        "<b>Engine</b>  -  scoped fixes for Node/Mongo, React, Angular, .NET/EF; human approval required.",
        "<b>Delivery</b>  -  ZIP/folder (originals untouched) or GitHub App (one PR per finding, no auto-merge).",
        "<b>Cloud</b>  -  Render (hero + console + API) + Neon Postgres + private GitHub monorepo.",
    ]:
        story.append(Paragraph("•  " + b, styles["BulletItem"]))

    story.append(Paragraph("Senior design choices", styles["H2"]))
    rows = [
        [
            Paragraph("<b>Area</b>", styles["CellBold"]),
            Paragraph("<b>Decision</b>", styles["CellBold"]),
            Paragraph("<b>Signal</b>", styles["CellBold"]),
        ],
        [
            Paragraph("Tenancy", styles["Cell"]),
            Paragraph("Postgres RLS; app role has no BYPASSRLS", styles["Cell"]),
            Paragraph("DB enforces isolation  -  not trust in app filters", styles["Cell"]),
        ],
        [
            Paragraph("Auth", styles["Cell"]),
            Paragraph("JWT login + self-serve signup; OIDC stub", styles["Cell"]),
            Paragraph("Demo-ready now; enterprise path designed in", styles["Cell"]),
        ],
        [
            Paragraph("Product", styles["Cell"]),
            Paragraph("Hero linked to real console + API", styles["Cell"]),
            Paragraph("Not a slide deck  -  a clickable system", styles["Cell"]),
        ],
        [
            Paragraph("Proof", styles["Cell"]),
            Paragraph("Re-verify after patch; no silent merges", styles["Cell"]),
            Paragraph("Companies pay for proof, not hope", styles["Cell"]),
        ],
    ]
    t = Table(rows, colWidths=[1.0 * inch, 2.7 * inch, 3.0 * inch])
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), BG_SOFT),
                ("BACKGROUND", (0, 1), (-1, -1), CARD),
                ("BOX", (0, 0), (-1, -1), 0.6, LINE),
                ("INNERGRID", (0, 0), (-1, -1), 0.35, LINE),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(t)

    story.append(PageBreak())
    story.append(Paragraph("SPECTRA Remediate  ·  interviewer cheat sheet", styles["Eyebrow"]))

    story.append(Paragraph("60-second demo", styles["H2"]))
    for i, step in enumerate(
        [
            "Open hero -&gt; show the six-stage loop.",
            "Click <b>Open the console</b> -&gt; login or <b>Create an account</b>.",
            "Enter Remediate -&gt; upload a vulnerable sample.",
            "Walk analyze -&gt; fix -&gt; review -&gt; verify.",
            "Download fixed bundle / one PR per finding.",
        ],
        start=1,
    ):
        story.append(Paragraph(f"<b>{i}.</b>  {step}", styles["BulletItem"]))

    story.append(Paragraph("Links to show", styles["H2"]))
    links = [
        [Paragraph("<b>Surface</b>", styles["CellBold"]), Paragraph("<b>URL</b>", styles["CellBold"])],
        [Paragraph("Hero", styles["Cell"]), Paragraph("https://spectra-remediate-site.onrender.com", styles["Cell"])],
        [Paragraph("Frontend", styles["Cell"]), Paragraph("https://spectra-remediate-web-fxmi.onrender.com", styles["Cell"])],
        [Paragraph("Backend", styles["Cell"]), Paragraph("https://spectra-api-ip1n.onrender.com", styles["Cell"])],
        [Paragraph("Local", styles["Cell"]), Paragraph("Hero :8080 · Console :3000 · API :4000", styles["Cell"])],
        [Paragraph("Repo", styles["Cell"]), Paragraph("Private GitHub: Jayesh049/spectra-remediate (v0.1.0)", styles["Cell"])],
    ]
    lt = Table(links, colWidths=[1.2 * inch, 5.5 * inch])
    lt.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), BG_SOFT),
                ("BOX", (0, 0), (-1, -1), 0.6, LINE),
                ("INNERGRID", (0, 0), (-1, -1), 0.35, LINE),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(lt)

    story.append(Paragraph("Skills this proves in an interview", styles["H2"]))
    for b in [
        "<b>System design</b>  -  multi-tenant SaaS, RLS, audit log, fail-closed auth.",
        "<b>Full-stack</b>  -  Next.js + Fastify + workers + marketing site + Render deploy.",
        "<b>Security</b>  -  injection/XSS detection, scoped patches, verification loop.",
        "<b>Product</b>  -  hero -> console handoff, signup, loaders for cold starts.",
        "<b>Quality</b>  -  TypeScript monorepo, CI, remediation/scan tests.",
        "<b>Ops</b>  -  Neon secrets, CORS across services, real cloud hosting.",
    ]:
        story.append(Paragraph("•  " + b, styles["BulletItem"]))

    story.append(Paragraph("Stack", styles["H2"]))
    story.append(
        Paragraph(
            "TypeScript · Next.js · Fastify · PostgreSQL / Neon · RLS · JWT · npm workspaces · "
            "Semgrep-oriented rules · .NET Roslyn · Render · GitHub App",
            styles["Body"],
        )
    )

    story.append(Paragraph("Why this is not a tutorial app", styles["H2"]))
    story.append(
        Paragraph(
            "Product-shaped system with tenancy, audit, human-gated remediation, verification, "
            "linked marketing + console, and cloud deploy. Those are the hard parts companies pay for.",
            styles["Body"],
        )
    )

    story.append(Spacer(1, 6))
    story.append(HRFlowable(width="100%", thickness=1, color=LINE, spaceAfter=6))
    story.append(
        Paragraph(
            "<b>Interview prompt:</b> ask me how RLS blocks cross-tenant reads, how a finding becomes "
            "<b>verified_fixed</b>, why PRs never auto-merge, and how the hero hands off into Remediate.",
            styles["Body"],
        )
    )
    story.append(Spacer(1, 10))
    story.append(Paragraph("Built by Jayesh  ·  SPECTRA Remediate  ·  © 2026 AI Security / SPECTRA Remediate", styles["Footer"]))
    story.append(Paragraph("Confidential recruiting brief  -  private project, not a public release.", styles["Footer"]))

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setStrokeColor(LINE)
        canvas.setLineWidth(0.6)
        canvas.line(0.7 * inch, 0.5 * inch, letter[0] - 0.7 * inch, 0.5 * inch)
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(MUTED)
        canvas.drawString(0.7 * inch, 0.32 * inch, "SPECTRA Remediate  -  Project Showcase")
        canvas.drawRightString(letter[0] - 0.7 * inch, 0.32 * inch, f"Page {doc.page}")
        canvas.restoreState()

    doc = SimpleDocTemplate(
        str(OUT),
        pagesize=letter,
        leftMargin=0.7 * inch,
        rightMargin=0.7 * inch,
        topMargin=0.55 * inch,
        bottomMargin=0.65 * inch,
        title="SPECTRA Remediate  -  Project Showcase",
        author="Jayesh",
        subject="Recruiter-facing project brief for SPECTRA Remediate",
    )
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return OUT


if __name__ == "__main__":
    path = build()
    print(path)
    print("bytes", path.stat().st_size)
