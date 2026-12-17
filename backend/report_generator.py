"""CSV (pandas) and PDF (ReportLab) reports built from stored scan records."""
import json
from xml.sax.saxutils import escape
import pandas as pd
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer
import config

def make_csv(scan):
    path = config.REPORT_DIR / f"{scan['id']}.csv"
    row = {"project": config.PROJECT_NAME, "scan_id": scan["id"], "type": scan["scan_type"], "target": scan["target"],
           "date": scan["created_at"], "classification": scan["classification"], "summary": scan["summary"],
           "evidence": " | ".join(scan["evidence"]), "limitations": " | ".join(scan["details"].get("limitations", []))}
    pd.DataFrame([row]).to_csv(path, index=False); return path

def make_pdf(scan):
    path = config.REPORT_DIR / f"{scan['id']}.pdf"; st = getSampleStyleSheet()
    P = lambda t, s="BodyText": Paragraph(escape(str(t)), st[s])
    d = scan["details"]; story = [P(config.PROJECT_NAME, "Title"), P(config.PROJECT_TITLE), Spacer(1, 12),
        P(f"Scan ID: {scan['id']}"), P(f"Date: {scan['created_at']}"), P(f"Type: {scan['scan_type']}"), P(f"Target: {scan['target']}"),
        P(f"Classification: {scan['classification']}", "Heading2"), P(scan["summary"]), P("Evidence", "Heading3")]
    story += [P("- " + e) for e in scan["evidence"]]
    if d.get("comparison"): story += [P("Similarity score", "Heading3"), P(json.dumps(d["comparison"]))]
    if d.get("flagged_permissions"): story += [P("Permissions to review", "Heading3")] + [P(f"- {k}: {v}") for k, v in d["flagged_permissions"].items()]
    story += [P("Limitations", "Heading3")] + [P("- " + l) for l in d.get("limitations", [])]
    story += [P("Conclusion", "Heading3"), P("This result is an indicator based on the listed evidence. It is not a confirmed clone determination.")]
    SimpleDocTemplate(str(path), pagesize=A4).build(story); return path
