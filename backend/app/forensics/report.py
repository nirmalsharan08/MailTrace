"""Forensic PDF report generation for MailTrace."""

import io
import logging
from datetime import datetime, timezone
from typing import Optional
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

logger = logging.getLogger(__name__)

DISCLAIMER = (
    "Geolocation and attribution are probabilistic indicators, not proof of identity. "
    "Corroborate with ISP/legal process before action."
)


class ReportGenerator:
    """Generate forensic PDF reports for email analysis."""

    def __init__(self, template: Optional[SimpleDocTemplate] = None):
        """Initialize the report generator."""
        self.styles = getSampleStyleSheet()
        self._setup_styles()

    def _setup_styles(self) -> None:
        """Configure custom paragraph styles."""
        self.styles.add(
            ParagraphStyle(
                "Header1",
                parent=self.styles["Heading1"],
                fontSize=18,
                spaceBefore=24,
                spaceAfter=12,
                textColor=colors.HexColor("#3b82f6"),
            )
        )
        self.styles.add(
            ParagraphStyle(
                "Header2",
                parent=self.styles["Heading2"],
                fontSize=14,
                spaceBefore=18,
                spaceAfter=8,
                textColor=colors.black,
            )
        )
        self.styles.add(
            ParagraphStyle(
                "VerdictBanner",
                parent=self.styles["Heading1"],
                fontSize=16,
                textColor=colors.white,
                backColor=colors.HexColor("#ef4444"),
                alignment=TA_CENTER,
                spaceBefore=0,
                spaceAfter=8,
                leftIndent=12,
                rightIndent=12,
            )
        )
        self.styles.add(
            ParagraphStyle(
                "Label",
                parent=self.styles["Normal"],
                fontSize=10,
                textColor=colors.HexColor("#64748b"),
                spaceBefore=4,
            )
        )
        self.styles.add(
            ParagraphStyle(
                "ReportCode",
                parent=self.styles["Normal"],
                fontName="Courier",
                fontSize=8,
                textColor=colors.HexColor("#94a3b8"),
                spaceBefore=4,
            )
        )
        self.styles.add(
            ParagraphStyle(
                "Footer",
                parent=self.styles["Normal"],
                fontSize=8,
                textColor=colors.HexColor("#64748b"),
                alignment=TA_CENTER,
                spaceBefore=24,
            )
        )
        self.styles.add(
            ParagraphStyle(
                "Verbatim",
                parent=self.styles["ReportCode"],
                backgroundColor=colors.HexColor("#1e293b"),
                leftIndent=12,
                rightIndent=12,
                leftPadding=8,
                rightPadding=8,
                spaceBefore=8,
                spaceAfter=8,
            )
        )
        self.styles.add(
            ParagraphStyle(
                "FindingText",
                parent=self.styles["Normal"],
                fontSize=8,
            )
        )

    def _make_table(
        self,
        data: list,
        col_widths: Optional[list] = None,
        halign: str = "LEFT",
    ) -> Table:
        """Create a styled table."""
        table = Table(data, colWidths=col_widths, repeatRows=1)
        table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#334155")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("ALIGN", (0, 0), (-1, -1), halign),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("BOTTOMPADDING", (0, 0), (-1, 0), 8),
                    ("TOPPADDING", (0, 0), (-1, 0), 8),
                    ("BOTTOMPADDING", (0, 1), (-1, -1), 4),
                    ("TOPPADDING", (0, 1), (-1, -1), 4),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#475569")),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ]
            )
        )
        return table

    def generate(
        self,
        email_detail: dict,
        analysis_response: dict,
        audit_log: list,
        sha256: str,
    ) -> bytes:
        """Generate the complete forensic report."""
        buffer = io.BytesIO()
        doc = SimpleDocTemplate(
            buffer,
            pagesize=LETTER,
            rightMargin=36,
            leftMargin=36,
            topMargin=36,
            bottomMargin=36,
        )

        story = []

        # Cover page
        story.extend(self._make_cover(email_detail, sha256))
        story.append(PageBreak())

        # Executive Summary
        story.extend(self._make_executive_summary(email_detail))

        # Findings
        story.extend(self._make_findings(email_detail, analysis_response))

        # Authentication Results
        story.extend(self._make_auth_results(analysis_response))

        # Header Analysis
        story.extend(self._make_header_analysis(analysis_response))

        # Origin Trace
        story.extend(self._make_origin_trace(analysis_response, doc))

        # IP Intelligence
        story.extend(self._make_ip_intel(analysis_response))

        # Domain Intelligence
        story.extend(self._make_domain_intel(analysis_response))

        # URLs and Attachments
        story.extend(self._make_urls_attachments(analysis_response))

        # Content Analysis
        story.extend(self._make_content_analysis(analysis_response))

        # Campaign Linkage
        story.extend(self._make_campaign_linkage(email_detail, analysis_response))

        # Chain of Custody
        story.extend(self._make_custody(sha256, audit_log))

        # Methodology and Limitations
        story.extend(self._make_methodology())

        # Appendices
        story.extend(self._make_appendices(analysis_response))

        def _draw_footer(canvas, doc_obj):
            canvas.saveState()
            canvas.setFont("Helvetica-Oblique", 7)
            canvas.setFillColor(colors.HexColor("#64748b"))
            canvas.drawCentredString(LETTER[0] / 2.0, 18, DISCLAIMER)
            canvas.drawRightString(LETTER[0] - 36, 18, f"Page {doc_obj.page}")
            canvas.restoreState()

        doc.build(story, onFirstPage=_draw_footer, onLaterPages=_draw_footer)
        return buffer.getvalue()

    def _make_cover(self, email_detail: dict, sha256: str) -> list:
        """Create cover page."""
        story = []

        case_id = email_detail.get("sha256", "unknown")[:12]

        story.append(Spacer(1, 2 * inch))
        story.append(
            Paragraph(
                "MAILTRACE<br/>FORENSIC ANALYSIS REPORT",
                ParagraphStyle(
                    "CoverTitle",
                    parent=self.styles["Title"],
                    fontSize=24,
                    textColor=colors.HexColor("#3b82f6"),
                    alignment=TA_CENTER,
                    spaceAfter=48,
                ),
            )
        )

        # Case info
        data = [
            ["Case ID:", case_id],
            ["Generated:", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")],
            ["Evidence Hash (SHA-256):", sha256],
        ]

        table = self._make_table(data, col_widths=[1.5 * inch, 4.5 * inch])
        story.append(table)

        story.append(Spacer(1, 0.5 * inch))

        # Analyst signature line
        story.append(
            Paragraph(
                "<b>Analyst:</b> [Name/Organization]",
                ParagraphStyle("Analyst", parent=self.styles["Normal"]),
            )
        )
        story.append(Spacer(1, 2 * inch))

        return story

    def _make_executive_summary(self, email_detail: dict) -> list:
        """Create executive summary section."""
        story = []

        story.append(Paragraph("Executive Summary", self.styles["Header1"]))

        risk_score = email_detail.get("risk_score", 0)
        verdict = email_detail.get("verdict", "unknown")
        confidence = email_detail.get("confidence", 0)
        summary = email_detail.get("summary", "")

        verdict_colors = {
            "legitimate": colors.HexColor("#22c55e"),
            "suspicious": colors.HexColor("#f59e0b"),
            "likely phishing": colors.HexColor("#f97316"),
            "high-risk": colors.HexColor("#ef4444"),
            "phishing": colors.HexColor("#ef4444"),
            "bec": colors.HexColor("#f97316"),
        }
        base_verdict = str(verdict).split(" (")[0].lower()
        fallback_color = colors.HexColor("#ef4444")
        verd_color = verdict_colors.get(base_verdict, verdict_colors.get(verdict.lower(), fallback_color))

        banner_txt = (
            f"Verdict: {verdict.upper()} | Risk Score: {risk_score:.1f}% | "
            f"Confidence: {confidence:.0%}"
        )
        story.append(
            Paragraph(
                escape(banner_txt),
                ParagraphStyle(
                    "VerdictValue",
                    parent=self.styles["VerdictBanner"],
                    backColor=verd_color,
                ),
            )
        )

        story.append(Spacer(1, 0.25 * inch))

        if summary:
            story.append(Paragraph(escape(str(summary)), self.styles["Normal"]))

        story.append(Spacer(1, 0.25 * inch))

        # Key facts
        story.append(Paragraph("Key Facts:", self.styles["Header2"]))
        facts = [
            ["From:", email_detail.get("from_addr", "N/A")],
            ["Subject:", email_detail.get("subject", "N/A")[:80]],
            ["Received:", email_detail.get("received_at", "N/A")],
        ]
        story.append(self._make_table(facts))

        return story

    def _make_findings(self, email_detail: dict, analysis_response: dict) -> list:
        """Create findings section."""
        story = []

        story.append(Paragraph("Ranked Findings", self.styles["Header1"]))

        signals = analysis_response.get("signals", [])
        if not signals:
            story.append(Paragraph("No significant findings.", self.styles["Normal"]))
            return story

        # Sort by severity
        severity_order = {"high": 0, "med": 1, "low": 2, "info": 3}
        signals_sorted = sorted(
            signals,
            key=lambda s: severity_order.get(s.get("severity", "info"), 4),
        )

        for signal in signals_sorted[:10]:  # Top 10 findings
            severity = signal.get("severity", "info")
            severity_colors = {
                "high": "#ef4444",
                "med": "#f59e0b",
                "low": "#3b82f6",
                "info": "#64748b",
            }
            color = severity_colors.get(severity, colors.gray)

            story.append(Spacer(1, 0.15 * inch))
            finding_name = escape(str(signal.get("name", "Unknown Finding")))
            story.append(
                Paragraph(
                    f"<b>[{escape(severity.upper())}]</b> {finding_name}",
                    ParagraphStyle(
                        "FindingTitle",
                        parent=self.styles["Normal"],
                        textColor=colors.HexColor(color),
                        spaceAfter=4,
                    ),
                )
            )
            story.append(
                Paragraph(
                    escape(str(signal.get("evidence", ""))),
                    self.styles["FindingText"],
                )
            )

        return story

    def _make_auth_results(self, analysis_response: dict) -> list:
        """Create authentication results section."""
        story = []

        story.append(Paragraph("Authentication Results", self.styles["Header1"]))

        auth = analysis_response.get("auth_result") or analysis_response.get("auth_results") or {}

        if not auth:
            story.append(Paragraph("No authentication results available.", self.styles["Normal"]))
            return story

        data = [
            ["Check", "Result", "Status"],
            ["SPF", auth.get("spf", "neutral"), self._auth_status(auth, "spf")],
            ["DKIM", auth.get("dkim", "neutral"), self._auth_status(auth, "dkim")],
            ["DMARC", auth.get("dmarc", "none"), self._auth_status(auth, "dmarc")],
        ]

        table = self._make_table(data)
        story.append(table)

        # Alignment details
        story.append(Spacer(1, 0.25 * inch))
        story.append(Paragraph("Alignment:", self.styles["Header2"]))
        alignment_data = [
            ["SPF Aligned", str(auth.get("spf_aligned", False))],
            ["DKIM Aligned", str(auth.get("dkim_aligned", False))],
        ]
        story.append(self._make_table(alignment_data))

        return story

    def _auth_status(self, auth: dict, key: str) -> str:
        """Get CSS class for auth status color."""
        result = auth.get(key, "").lower()
        if result == "pass":
            return "pass"
        elif result in ("fail", "permanentfail"):
            return "fail"
        else:
            return "neutral"

    def _make_header_analysis(self, analysis_response: dict) -> list:
        """Create header analysis section."""
        story = []

        story.append(Paragraph("Header Analysis", self.styles["Header1"]))

        # Key headers
        story.append(Paragraph("Key Headers:", self.styles["Header2"]))

        emails = analysis_response.get("parsed", {})
        key_headers = [
            ("Return-Path", emails.get("return_path", "N/A")),
            ("Reply-To", emails.get("reply_to", "N/A") or "Not set"),
            ("Message-ID", emails.get("message_id", "N/A")),
        ]

        for label, value in key_headers:
            val_esc = escape(str(value))
            story.append(
                Paragraph(f"{escape(label)}: <font face='Courier'>{val_esc}</font>", self.styles["Normal"])
            )

        # Anomaly flags
        signals = analysis_response.get("signals", [])
        header_signals = [
            s for s in signals
            if "header" in s.get("name", "").lower() or s.get("category") == "header"
        ]

        if header_signals:
            story.append(Spacer(1, 0.25 * inch))
            story.append(Paragraph("Header Anomaly Flags:", self.styles["Header2"]))
            for s in header_signals:
                sig_style = ParagraphStyle("Sig", parent=self.styles["Normal"], fontSize=7)
                sig_name = escape(str(s.get("name")))
                sig_ev = escape(str(s.get("evidence")))
                story.append(Paragraph(f"• {sig_name}: {sig_ev}", sig_style))

        return story

    def _make_origin_trace(self, analysis_response: dict, doc) -> list:
        """Create origin trace section with diagram."""
        story = []

        story.append(Paragraph("Origin Trace", self.styles["Header1"]))
        story.append(
            Paragraph(
                "Timeline of receiving hops with geographic information.",
                ParagraphStyle("Sub", parent=self.styles["Normal"], fontSize=9, spaceBefore=4),
            )
        )

        hops = analysis_response.get("hops", [])

        if hops:
            # Create hop table
            data = [["#", "From Host", "From IP", "By Host", "Timestamp", "Flags"]]

            for i, hop in enumerate(hops):
                flags = []
                if hop.get("is_private"):
                    flags.append("Private")
                if hop.get("is_trusted"):
                    flags.append("Trusted")
                if hop.get("is_suspicious"):
                    flags.append("Suspicious")
                geo = hop.get("geo") or hop.get("geo_json") or {}
                country = hop.get("country") or geo.get("country", "")
                if country:
                    flags.append(f"[{country}]")

                ts_disp = str(hop.get("timestamp_str") or hop.get("timestamp") or "N/A")[:26]
                row = [
                    str(i),
                    str(hop.get("from_host") or "N/A")[:28],
                    str(hop.get("from_ip") or "N/A"),
                    str(hop.get("by_host") or "N/A")[:28],
                    ts_disp,
                    ", ".join(flags) if flags else "",
                ]
                data.append(row)

            table = self._make_table(data)
            story.append(table)
        else:
            story.append(Paragraph("No hop information available.", self.styles["Normal"]))

        # Visual diagram placeholder (text-based since images are tricky)
        story.append(Spacer(1, 0.25 * inch))
        story.append(Paragraph("Trace Diagram:", self.styles["Header2"]))
        story.append(Paragraph("Origin -> ... -> Received at MTA", self.styles["ReportCode"]))
        if hops:
            for hop in hops:
                ip = hop.get("from_ip", "?")
                host = hop.get("by_host", "MTA")
                story.append(Paragraph(f"  [{ip}] via {host}", self.styles["ReportCode"]))

        return story

    def _make_ip_intel(self, analysis_response: dict) -> list:
        """Create IP intelligence section."""
        story = []

        story.append(Paragraph("IP Intelligence", self.styles["Header1"]))

        ip_intel = analysis_response.get("ip_intel", [])
        if not ip_intel:
            story.append(Paragraph("No IP intelligence available.", self.styles["Normal"]))
            return story

        data = [["IP", "Country", "ASN", "ISP", "Flags", "Confidence"]]

        for ip in ip_intel[:10]:  # Limit to 10
            geo = ip.get("geo") or {}
            flags = []
            if ip.get("is_tor_exit"):
                flags.append("Tor")
            if ip.get("is_vpn_proxy"):
                flags.append("VPN")
            if ip.get("is_cloud"):
                flags.append("Cloud")

            row = [
                ip.get("ip", "N/A"),
                str(geo.get("country") or "N/A"),
                str(ip.get("asn") or geo.get("asn") or "N/A"),
                str(ip.get("asn_org") or geo.get("asn_org") or "N/A")[:30],
                ", ".join(flags) if flags else "None",
                f"{ip.get('confidence', 0.5):.0%}",
            ]
            data.append(row)

        story.append(self._make_table(data))

        return story

    def _make_domain_intel(self, analysis_response: dict) -> list:
        """Create domain intelligence section."""
        story = []

        story.append(Paragraph("Domain Intelligence", self.styles["Header1"]))

        domain_intel = analysis_response.get("domain_intel", [])
        if not domain_intel:
            story.append(Paragraph("No domain intelligence available.", self.styles["Normal"]))
            return story

        data = [["Domain", "Age (days)", "Registrar", "Lookalike"]]

        for d in domain_intel[:10]:
            age = d.get("age_days")
            age_str = f"{age}" if age is not None else "N/A"
            row = [
                str(d.get("domain") or "N/A"),
                age_str,
                str(d.get("registrar") or "N/A")[:30],
                "Yes" if d.get("is_lookalike") else "No",
            ]
            data.append(row)

        story.append(self._make_table(data))

        # Lookalike warnings
        lookalikes = [d for d in domain_intel if d.get("is_lookalike")]
        if lookalikes:
            story.append(Spacer(1, 0.25 * inch))
            warning_style = ParagraphStyle(
                "Title", parent=self.styles["Normal"], textColor=colors.HexColor("#ef4444")
            )
            story.append(Paragraph("⚠ Lookalike Domains Detected:", warning_style))
            lk_style = ParagraphStyle("LK", parent=self.styles["Normal"], fontSize=8)
            for d in lookalikes:
                match = d.get("lookalike_match", "unknown")
                story.append(Paragraph(f"• {d.get('domain')} - Match: {match}", lk_style))

        return story

    def _make_urls_attachments(self, analysis_response: dict) -> list:
        """Create URLs and attachments section."""
        story = []

        # URLs
        story.append(Paragraph("URLs", self.styles["Header1"]))

        urls = analysis_response.get("url_results", [])
        if urls:
            data = [["URL", "Domain", "Suspicious"]]
            for url in urls[:15]:
                row = [
                    url.get("url", "N/A")[:60],
                    url.get("domain", "N/A"),
                    "Yes" if url.get("is_suspicious") else "No",
                ]
                data.append(row)
            story.append(self._make_table(data))
        else:
            story.append(Paragraph("No URLs detected.", self.styles["Normal"]))

        story.append(Spacer(1, 0.5 * inch))

        # Attachments
        story.append(Paragraph("Attachments", self.styles["Header1"]))

        attachments = analysis_response.get("attachments", [])
        if attachments:
            data = [["Name", "Type", "SHA-256", "Suspicious"]]
            for att in attachments:
                att_name = att.get("filename") or att.get("name") or "N/A"
                is_bad = bool(att.get("is_dangerous") or att.get("flags"))
                row = [
                    str(att_name)[:40],
                    str(att.get("content_type") or "N/A")[:30],
                    str(att.get("sha256") or "N/A")[:16] + "...",
                    "Yes" if is_bad else "No",
                ]
                data.append(row)
            story.append(self._make_table(data))
        else:
            story.append(Paragraph("No attachments detected.", self.styles["Normal"]))

        return story

    def _make_content_analysis(self, analysis_response: dict) -> list:
        """Create content analysis section."""
        story = []

        story.append(Paragraph("Content Analysis", self.styles["Header1"]))

        ml = analysis_response.get("ml_result", {})
        if ml:
            story.append(Paragraph("ML Classification:", self.styles["Header2"]))
            label = ml.get("label", "unknown")
            probs = ml.get("probabilities", {})
            story.append(Paragraph(f"Label: <b>{label}</b>", self.styles["Normal"]))

            if probs:
                story.append(Spacer(1, 0.1 * inch))
                sub_style = ParagraphStyle("Sub", parent=self.styles["Normal"], fontSize=9, spaceBefore=4)
                story.append(Paragraph("Probabilities:", sub_style))
                sub_item_style = ParagraphStyle("SubItem", parent=self.styles["Normal"], fontSize=8)
                for lbl, prob in probs.items():
                    story.append(Paragraph(f"  {lbl}: {prob:.1%}", sub_item_style))

            # BEC patterns
            bec_patterns = analysis_response.get("bec_patterns", [])
            if bec_patterns:
                story.append(Spacer(1, 0.25 * inch))
                story.append(Paragraph("BEC/Social Engineering Patterns Detected:", self.styles["Header2"]))
                bec_style = ParagraphStyle("BEC", parent=self.styles["Normal"], fontSize=8)
                for p in bec_patterns[:10]:
                    txt = f"{p.get('type', '')}: {p.get('evidence', '')}" if isinstance(p, dict) else str(p)
                    story.append(Paragraph(f"• {escape(txt)}", bec_style))

            # Top terms
            top_terms = ml.get("top_terms", [])
            if top_terms:
                story.append(Spacer(1, 0.25 * inch))
                story.append(Paragraph("Top Contributing Terms:", self.styles["Header2"]))
                term_style = ParagraphStyle("Term", parent=self.styles["Normal"], fontSize=8)
                for term in top_terms[:5]:
                    story.append(Paragraph(f"• {escape(str(term))}", term_style))

        else:
            story.append(Paragraph("No ML content analysis available.", self.styles["Normal"]))

        return story

    def _make_campaign_linkage(self, email_detail: dict, analysis_response: dict) -> list:
        """Create campaign linkage section."""
        story = []

        story.append(Paragraph("Campaign Linkage", self.styles["Header1"]))

        campaign_id = email_detail.get("campaign_id") or analysis_response.get("campaign_id")
        if campaign_id:
            story.append(Paragraph(
                f"This email is linked to Campaign: <b>{campaign_id}</b>", self.styles["Normal"]
            ))
        else:
            story.append(Paragraph("No campaign linkage found.", self.styles["Normal"]))

        return story

    def _make_custody(self, sha256: str, audit_log: list) -> list:
        """Create chain of custody section."""
        story = []

        story.append(Paragraph("Chain of Custody", self.styles["Header1"]))

        story.append(Paragraph("Evidence handling trail:", self.styles["Normal"]))

        if audit_log:
            data = [["#ID", "Timestamp", "Actor", "Action", "Entry Hash"]]
            for entry in audit_log[:20]:  # Limit to 20
                eid = str(entry.get("id", "?"))
                ts = entry.get("ts", "?")
                actor = entry.get("actor", "?")
                action = entry.get("action", "?")
                ehash = str(entry.get("entry_hash", "?"))[:16] + "..."
                data.append([eid[:8], ts, actor, action, ehash])
            story.append(self._make_table(data))
        else:
            story.append(Paragraph("No audit log entries recorded.", self.styles["Normal"]))

        story.append(Spacer(1, 0.25 * inch))
        hash_style = ParagraphStyle("Hash", parent=self.styles["ReportCode"], fontSize=8)
        story.append(Paragraph(f"Evidence File SHA-256: {sha256}", hash_style))

        return story

    def _make_methodology(self) -> list:
        """Create methodology and limitations section."""
        story = []

        story.append(Paragraph("Methodology & Limitations", self.styles["Header1"]))

        lim_style = ParagraphStyle("Lim", parent=self.styles["Normal"], fontSize=9)

        limitations = [
            "<b>Probabilistic Attribution:</b> IP geolocation and attribution are "
            "probabilistic indicators based on available data sources. The location "
            "reflects the infrastructure, not necessarily the actor.",
            "<b>Offline Mode:</b> Some analyses may use cached or simulated data "
            "when network access is unavailable.",
            "<b>Confidence Levels:</b> Risk scores and verdicts are based on "
            "confidence-weighted signals. Corroboration with additional evidence is recommended.",
            "<b>Privacy:</b> PII may be masked in reports. Raw evidence files are "
            "preserved for forensic use.",
            f"<b>{DISCLAIMER}</b>",
        ]

        for lim in limitations:
            story.append(Paragraph(lim, lim_style))

        return story

    def _make_appendices(self, analysis_response: dict) -> list:
        """Create appendices section."""
        story = []

        story.append(Paragraph("Appendices", self.styles["Header1"]))
        story.append(PageBreak())

        # Appendix A: Raw Headers
        story.append(Paragraph("Appendix A: Raw Headers", self.styles["Header2"]))
        story.append(Spacer(1, 0.1 * inch))

        raw_headers = analysis_response.get("raw_headers", "")
        if raw_headers:
            max_lines = 200
            lines = raw_headers.split("\n")[:max_lines]
            header_text = "\n".join(lines)
            if len(lines) == max_lines:
                header_text += "\n... (truncated)"
            story.append(
                Paragraph(
                    escape(header_text).replace("\n", "<br/>"),
                    ParagraphStyle("RawH", parent=self.styles["Verbatim"], spaceBefore=0),
                )
            )
        else:
            story.append(Paragraph("No raw headers available.", self.styles["Normal"]))

        return story


def generate_pdf_report(
    email_detail: dict,
    analysis_response: dict,
    audit_log: list,
    sha256: str,
) -> bytes:
    """Generate a forensic PDF report.

    Args:
        email_detail: Email metadata from database
        analysis_response: Full analysis response
        audit_log: Audit log entries
        sha256: Evidence file hash

    Returns:
        PDF file as bytes
    """
    generator = ReportGenerator()
    return generator.generate(email_detail, analysis_response, audit_log, sha256)
