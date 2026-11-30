#!/usr/bin/env python3
"""Builds the detailed English phishing report (kept outside any git repository)."""
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.lib import colors
from reportlab.platypus import BaseDocTemplate, PageTemplate, Frame, Spacer, PageBreak, NextPageTemplate
from reportlab.platypus.tableofcontents import TableOfContents
from lib import *
import part1, part2, part3

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "phishing-email-threats-2026.pdf")
os.makedirs(os.path.dirname(OUT), exist_ok=True)


class Doc(BaseDocTemplate):
    def __init__(self, path):
        super().__init__(path, pagesize=A4, leftMargin=20 * mm, rightMargin=20 * mm, topMargin=22 * mm,
                         bottomMargin=20 * mm,
                         title="Phishing & Mass-Phishing Email: How Email Works, Vulnerabilities, Techniques "
                               "and Indicators (2025-2026)",
                         author="Prepared with Claude for a forensic email-analysis project",
                         subject="Defensive threat reference for email forensics")
        f = Frame(self.leftMargin, self.bottomMargin, self.width, self.height, id="f")
        self.addPageTemplates([PageTemplate("cover", [f], onPage=self.cover),
                               PageTemplate("body", [f], onPage=self.chrome)])

    def afterFlowable(self, fl):
        if isinstance(fl, Heading):
            self.notify("TOCEntry", (1, fl.getPlainText().replace("&", "&amp;"), self.page))
        elif isinstance(fl, PartHeading):
            self.notify("TOCEntry", (0, fl.getPlainText().replace("&", "&amp;"), self.page))

    @staticmethod
    def cover(c, d):
        w, h = A4
        c.saveState()
        c.setFillColor(NAVY)
        c.rect(0, h - 128 * mm, w, 128 * mm, stroke=0, fill=1)
        c.setFillColor(AMBER)
        c.rect(20 * mm, h - 128 * mm, 36 * mm, 2.2 * mm, stroke=0, fill=1)
        c.setFillColor(colors.HexColor("#9fb0c8"))
        c.setFont("Sans-B", 9)
        c.drawString(20 * mm, h - 32 * mm, "THREAT REFERENCE  ·  EMAIL FORENSICS")
        c.setFillColor(colors.white)
        c.setFont("Sans-B", 27)
        for i, line in enumerate(["Phishing & Mass-Phishing", "Email"]):
            c.drawString(20 * mm, h - (52 + i * 12) * mm, line)
        c.setFont("Sans", 13.5)
        c.setFillColor(colors.HexColor("#d9e1ec"))
        c.drawString(20 * mm, h - 84 * mm, "How email works, and the vulnerabilities, techniques")
        c.drawString(20 * mm, h - 91 * mm, "and indicators observed in 2025 – 2026")
        c.setFont("Sans", 9.5)
        c.setFillColor(colors.HexColor("#9fb0c8"))
        c.drawString(20 * mm, h - 112 * mm, "Edition 2: November 2026   ·   Research cut-off: 28 November 2026")
        c.restoreState()

    @staticmethod
    def chrome(c, d):
        w, h = A4
        c.saveState()
        c.setStrokeColor(LINE)
        c.setLineWidth(0.5)
        c.line(20 * mm, h - 14 * mm, w - 20 * mm, h - 14 * mm)
        c.setFont("Sans", 7.5)
        c.setFillColor(MUTED)
        c.drawString(20 * mm, h - 11.5 * mm, "Phishing & Mass-Phishing Email — Threat Reference")
        c.drawRightString(w - 20 * mm, h - 11.5 * mm, "November 2026")
        c.line(20 * mm, 13 * mm, w - 20 * mm, 13 * mm)
        c.drawString(20 * mm, 9 * mm, "Defensive use: detection, triage and forensic analysis")
        c.drawRightString(w - 20 * mm, 9 * mm, f"{d.page}")
        c.restoreState()


S = [Spacer(1, 128 * mm), NextPageTemplate("body")]
S.append(P("About this document", "h2"))
S.append(P("This reference is written for analysts who open suspicious messages (.eml, .msg, PST/OST). "
           "<b>Part I</b> explains how an email is built and transported: envelope, headers, MIME, relays "
           "and IP addresses, SPF, DKIM, DMARC and ARC. <b>Part II</b> summarises the 2026 threat landscape. "
           "<b>Part III</b> describes each attack in detail: how it works, what the message looks like, "
           "the indicators, the artefacts to collect and the defences. <b>Part IV</b> gives a triage "
           "checklist, an ATT&amp;CK mapping and references."))
S.append(P("It deliberately contains <b>no exploit code or step-by-step attack instructions</b>. Examples "
           "use reserved documentation domains (.example) and IP ranges (192.0.2.0/24, 198.51.100.0/24, "
           "203.0.113.0/24)."))
S.append(callout("<b>Reading the figures.</b> Volumes come from vendor telemetry (mainly Microsoft Threat "
                 "Intelligence quarterly email reports) and reflect what each vendor sees. They show trends, "
                 "not a census. CVE details come from vendor advisories, NVD and the researchers who disclosed "
                 "them; where only secondary sources were available this is stated."))
S.append(PageBreak())

S.append(Paragraph("Contents", ss["h1"]))
toc = TableOfContents()
toc.levelStyles = [ss["toc0"], ss["toc1"]]
toc.dotsMinLevel = 1
S.append(toc)
S.append(PageBreak())

# executive summary
S += h1("Executive summary")
S.append(P("Email remains the first stage of most intrusions, but the payload has moved. In 2026 the typical "
           "phishing email no longer carries malware: it carries a <b>path to a session</b> — a link, a QR "
           "code, a device code or a copy-paste command — that lets the attacker steal an authenticated token "
           "or make the victim run code themselves."))
S.append(stats([("8.3 B", "phishing threats detected by Microsoft, Q1 2026"), ("7.6 B", "phishing threats, Q2 2026"),
                ("78 %", "link-based threats, Q1 2026"), ("+146 %", "QR-code phishing, Jan → Mar 2026")]))
S.append(Spacer(1, 8))
S.append(P("Key trends", "h2"))
S += bullets([
    "<b>AiTM kits defeat classic MFA</b> by proxying the real login page and stealing the session cookie "
    "(Tycoon2FA, disrupted in March 2026; Kratos). → C1",
    "<b>Device-code and OAuth phishing need no password</b>: EvilTokens compromised more than 12,000 inboxes "
    "before its September 2026 takedown; tokens survive a password reset. → C4, C5",
    "<b>The victim becomes the exploit</b>: ClickFix lures reached 52 % of Push Security detections through "
    "Q2 2026 and 67 % in August. → C6",
    "<b>Carriers rotate</b>: HTML, PDF, SVG, DOCX, ICS, nested .eml and QR codes alternate month to month. → D",
    "<b>Authentication can pass and the mail still be fake</b>: DKIM replay, Direct Send, look-alike "
    "domains and compromised accounts. → Part I, B",
    "<b>Mail clients remain targets</b>: Outlook/Word preview bugs, NTLM leaks, webmail XSS in the CISA KEV "
    "catalogue. → A",
    "<b>AI assistants are a new reader of the inbox</b>: hidden instructions steer Copilot-style summaries. → F",
    "<b>BEC needs no payload</b>: 9 million messages in April 2026 (+121 %). → E",
])
S.append(P("What changed for analysts", "h2"))
S += bullets([
    "A DMARC pass is no longer evidence of legitimacy; it only proves the From domain authorised the path.",
    "The decisive evidence is often outside the message: sign-in logs (device code, token replay), "
    "network logs (outbound SMB), endpoint logs (Run dialog, Office child processes).",
    "Every link and attachment must be unwrapped: redirectors, QR codes in documents, nested messages, "
    "CAPTCHA-gated pages.",
])

S += part1.build()
S += part2.landscape()
S += part2.section_a()
S += part2.section_b()
S += part2.section_c()
S += part2.section_d()
S += part2.section_e()
S += part2.section_f()
S += part2.section_g()
S += part3.build()

Doc(OUT).multiBuild(S)
print(OUT)
