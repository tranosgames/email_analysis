"""Part IV: checklist, ATT&CK, appendix, sources."""
from reportlab.lib.units import mm
from reportlab.platypus import Spacer, Table, TableStyle, Paragraph
from reportlab.lib.styles import ParagraphStyle
from lib import *


def build():
    S = part("Part IV — Analysis and references", "Triage checklist, defensive controls, MITRE ATT&amp;CK mapping, coverage in Email Analysis, glossary and sources.")
    S += h1("Analyst triage checklist", "Section H")
    S.append(P("Work on a copy, hash the original first (SHA-256) and keep the raw source. Do not click "
               "links or open attachments outside an isolated environment."))
    groups = [
        ("1. Preserve", ["Export the original (.eml with full headers, or .msg / PST item) and record its hash.",
                         "Note where it came from: mailbox, folder, time of export, tool."]),
        ("2. Path", ["Read Received headers top-down to the trust boundary; note the connecting IP, its rDNS, "
                     "ASN and country.", "Check time gaps and regressions; compare with Date and DKIM t=.",
                     "Look for Resent-*, X-Forwarded-*, ARC sets, Direct Send markers (AuthAs: Anonymous)."]),
        ("3. Authentication", ["Read Authentication-Results from your own boundary server only.",
                               "Write down SPF domain, DKIM d= and From domain; decide alignment yourself.",
                               "Verify the DKIM body hash; look for l= and unsigned headers."]),
        ("4. Identity", ["Compare From, Sender, Reply-To, Return-Path and Message-ID domains.",
                         "Check the display name, look-alike distance, punycode, domain age."]),
        ("5. Body", ["Render as text and as HTML; diff the two alternatives.", "Search for hidden text, "
                     "zero-width characters, instructions to an AI.", "List every URL (href, src, form action, "
                     "CSS, QR) and compare text with target; unwrap redirectors.",
                     "Note requests to type a code, paste a command, scan a QR, or move to another channel."]),
        ("6. Attachments", ["Hash each file; identify the real type by magic bytes.", "Recurse into archives, "
                            "nested .eml/.msg, TNEF, OLE and OOXML parts.", "Decode QR codes; look for scripts, "
                            "macros, remote templates, UNC paths, forms posting externally."]),
        ("7. Scope", ["Search the mail store for the same sender, subject, URL, IP or attachment hash.",
                      "Sign-in logs: device-code, new IPs, token replay after delivery.",
                      "Mailbox rules, forwarding, OAuth consents of recipients.",
                      "Client and webmail versions at receipt vs. the CVEs in Section A."]),
    ]
    rows = [[Paragraph(f"<b>{t}</b>", ss["cellb"]),
             Paragraph("<br/>".join("☐ " + i for i in items), ss["cell"])] for t, items in groups]
    t = Table(rows, colWidths=[30 * mm, 140 * mm])
    t.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), 0.5, LINE),
                           ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                           ("BACKGROUND", (0, 0), (0, -1), TINT)]))
    S.append(t)
    S.append(P("Defensive controls that address 2026 techniques", "h2"))
    S += table([
        ["Control", "Stops or limits"],
        ["Phishing-resistant MFA (FIDO2, passkeys)", "AiTM kits (C1)"],
        ["Block device-code flow where not needed; revoke refresh tokens in IR", "Device-code phishing (C4)"],
        ["Restrict user consent to OAuth apps", "Consent phishing, ConsentFix (C5, C6)"],
        ["Reject Direct Send; DMARC p=reject (+ np=reject) on all owned domains", "B2, B3"],
        ["Block outbound SMB/WebDAV; restrict outgoing NTLM", "A1, A4, A5"],
        ["Restrict Run dialog / PowerShell; EDR rule explorer → powershell", "ClickFix family (C6)"],
        ["Patch Outlook, Word, Windows and webmail; track CISA KEV deadlines", "Section A"],
        ["Out-of-band verification of any bank-detail change", "BEC (E1, E2)"],
        ["Limit AI assistants' access to untrusted mail; show sources in summaries", "F1"],
    ], [100, 70], bold_first=False)

    S += h1("MITRE ATT&amp;CK mapping", "Section I")
    S += table([
        ["Technique ID", "Name", "Examples in this report"],
        ["T1566.001", "Phishing: Spearphishing Attachment", "D1–D9"],
        ["T1566.002", "Phishing: Spearphishing Link", "C1–C3, C7, C8"],
        ["T1566.003", "Phishing: Spearphishing via Service", "Teams vishing, LLMshare"],
        ["T1598", "Phishing for Information", "E1, E3"],
        ["T1204.001 / .002", "User Execution: Malicious Link / File", "C6, D8"],
        ["T1204.004", "User Execution: Malicious Copy and Paste", "ClickFix, FileFix, TerminalFix"],
        ["T1557", "Adversary-in-the-Middle", "C1 (Tycoon2FA, Kratos)"],
        ["T1528", "Steal Application Access Token", "C4 (EvilTokens), C5"],
        ["T1550.001", "Use Alternate Authentication Material: Application Access Token", "Token replay after reset"],
        ["T1539", "Steal Web Session Cookie", "C1"],
        ["T1187", "Forced Authentication", "A1, A4, A5"],
        ["T1203", "Exploitation for Client Execution", "A2, A3"],
        ["T1027.006", "Obfuscated Files or Information: HTML Smuggling", "D1, D2"],
        ["T1553.005", "Subvert Trust Controls: Mark-of-the-Web Bypass", "D7"],
        ["T1221", "Template Injection", "D4"],
        ["T1656", "Impersonation", "B3–B5, E1"],
        ["T1534", "Internal Spearphishing", "B7 (compromised accounts)"],
        ["T1564.008", "Hide Artifacts: Email Hiding Rules", "E4"],
    ], [30, 80, 60])

    S += h1("Appendix — coverage in Email Analysis", "Appendix")
    S.append(P("How the techniques in this report map to findings already produced by the Email Analysis "
               "engine (eml, msg, PST/OST), and where gaps remain."))
    S += table([
        ["Technique", "Existing finding codes", "Gap / idea"],
        ["Authentication, DKIM tampering (B1, B3)", "auth_spf_*, auth_dkim_*, auth_dmarc_*, "
         "dkim_body_hash_mismatch, dkim_not_aligned", "Flag DKIM l=; replay heuristic (old t=, recipient not "
         "in To/Cc, Resent-*)"],
        ["Direct Send (B2)", "auth_* failures for own domain", "Rule: From = own domain + AuthAs Anonymous + "
         "DMARC fail"],
        ["Sender identity (B4–B6)", "display_name_brand, sender_lookalike_domain, reply_to_domain_mismatch, "
         "return_path_domain_mismatch, message_id_foreign_domain", "Address inside display name"],
        ["Forged headers (B8)", "hop_time_regression, date_in_future", "Trust-boundary detection"],
        ["Link deception (C7, C8, G3)", "link_text_target_mismatch, url_lookalike_domain, url_mixed_script, "
         "url_punycode, url_raw_ip, url_redirector_abuse, url_credentials", "Trusted-cloud hosting list "
         "(Workers, Vercel, Lambda URLs, IPFS)"],
        ["QR codes (C3)", "attachment_qr_code, url_qr_code", "QR inside DOCX/PDF; HTML-table QR"],
        ["HTML/SVG (D1, D2)", "attachment_html, attachment_credential_form, attachment_exfiltration, "
         "attachment_auto_redirect, attachment_obfuscated_script, attachment_recipient_prefill",
         "SVG animate / foreignObject checks"],
        ["File-name tricks (D8)", "attachment_double_extension, attachment_bidi_name, attachment_type_mismatch",
         "Flag .library-ms, .url, .searchConnector-ms, UNC paths"],
        ["Archives, macros, TNEF (D4, D7, D9)", "attachment_encrypted_archive, attachment_macros, attachment_tnef",
         "Remote template detection"],
        ["Device-code (C4)", "—", "devicelogin URL + “enter code” wording"],
        ["ClickFix (C6)", "—", "Win+R / paste instructions, clipboard-writing script"],
        ["ICS (D5, A7)", "—", "Parse ICS: URLs, HTML in fields, organiser mismatch"],
        ["AI prompt injection (F1)", "—", "Hidden text with instruction-like wording"],
        ["Signed mail", "signature_*, smime_untrusted_ca", "—"],
    ], [38, 74, 58])

    S += h1("Glossary", "Appendix")
    S += table([
        ["Term", "Meaning"],
        ["AiTM", "Adversary-in-the-middle: a proxy between victim and real site that steals the session."],
        ["BEC", "Business email compromise: fraud by impersonating executives, suppliers or employees."],
        ["CISA KEV", "US Known Exploited Vulnerabilities catalogue; federal agencies must patch by a deadline."],
        ["Envelope", "SMTP-level sender and recipients (MAIL FROM, RCPT TO), distinct from header From/To."],
        ["MotW", "Mark-of-the-Web: Windows flag on files from the internet that enables extra protections."],
        ["MSA / MTA / MDA / MUA", "Submission agent, transfer agent (relay), delivery agent, user agent (client)."],
        ["NTLM", "Windows challenge-response authentication; its hashes can be cracked or relayed."],
        ["PhaaS", "Phishing-as-a-service: kits and infrastructure rented to criminals."],
        ["Trust boundary", "The first Received header written by your own infrastructure about an external host."],
        ["XPIA", "Cross-prompt injection attack: instructions smuggled into content an AI reads."],
    ], [34, 136])

    S += h1("Sources", "References")
    srcs = [
        ("RFC 5321 — Simple Mail Transfer Protocol", "https://www.rfc-editor.org/rfc/rfc5321"),
        ("RFC 5322 — Internet Message Format", "https://www.rfc-editor.org/rfc/rfc5322"),
        ("RFC 7208 — Sender Policy Framework (SPF)", "https://www.rfc-editor.org/rfc/rfc7208"),
        ("RFC 6376 — DomainKeys Identified Mail (DKIM) Signatures", "https://www.rfc-editor.org/rfc/rfc6376"),
        ("RFC 9989 — DMARC (replaces RFC 7489), May 2026", "https://www.rfc-editor.org/rfc/rfc9989"),
        ("DMARC.org — IETF publishes updated DMARC specification (May 2026)",
         "https://dmarc.org/2026/05/ietf-publishes-updated-dmarc-specification/"),
        ("RFC 8617 — Authenticated Received Chain (ARC)", "https://www.rfc-editor.org/rfc/rfc8617"),
        ("RFC 8601 — Authentication-Results header field", "https://www.rfc-editor.org/rfc/rfc8601"),
        ("Microsoft — Outlook requirements for high-volume senders (2025)",
         "https://techcommunity.microsoft.com/blog/exchange/strengthening-email-ecosystem-outlooks-new-requirements-for-high-volume-senders/4399730"),
        ("Microsoft Threat Intelligence — Email threat landscape: Q1 2026 (30 Apr 2026)",
         "https://www.microsoft.com/en-us/security/blog/2026/04/30/email-threat-landscape-q1-2026-trends-and-insights/"),
        ("Microsoft Threat Intelligence — Email threat landscape: Q2 2026 (23 Jul 2026)",
         "https://www.microsoft.com/en-us/security/blog/2026/07/23/email-threat-landscape-q2-2026-trends-and-insights/"),
        ("BleepingComputer — EvilTokens PhaaS disrupted after compromising 12,000 Microsoft accounts",
         "https://www.bleepingcomputer.com/news/security/eviltokens-phaas-disrupted-after-compromising-12-000-microsoft-accounts/"),
        ("The Hacker News — Microsoft takes down EvilTokens device-code phishing service (Sep 2026)",
         "https://thehackernews.com/2026/09/microsoft-takes-down-eviltokens-device.html"),
        ("BleepingComputer — ClickFix has never been bigger, and AI tools are its most convincing lure yet",
         "https://www.bleepingcomputer.com/news/security/clickfix-has-never-been-bigger-and-ai-tools-are-its-most-convincing-lure-yet/"),
        ("Push Security — The state of ClickFix, by detection data",
         "https://pushsecurity.com/blog/the-state-of-clickfix-by-detection-data"),
        ("Permiso — Copilot prompt injection and AI email phishing (CVE-2026-26133)",
         "https://permiso.io/blog/copilot-prompt-injection-ai-email-phishing"),
        ("NVD — CVE-2026-26133", "https://nvd.nist.gov/vuln/detail/CVE-2026-26133"),
        ("SecurityWeek — EchoLeak AI attack enabled theft of sensitive data via Microsoft 365 Copilot",
         "https://www.securityweek.com/echoleak-ai-attack-enabled-theft-of-sensitive-data-via-microsoft-365-copilot/"),
        ("SOC Prime — CVE-2026-124194: Outlook zero-day exploited to steal NTLM hashes", "https://socprime.com/?p=57962"),
        ("Action1 — CVE-2026-124194 Microsoft Outlook Spoofing Vulnerability",
         "https://www.action1.com/vulnerabilities/cve-2026-124194"),
        ("Field Effect — Word RCE via Outlook emails (CVE-2026-40361)", "https://fieldeffect.com/blog/word-rce-via-outlook-emails"),
        ("The Hacker News — CISA adds two actively exploited Roundcube flaws to KEV (Feb 2026)",
         "https://thehackernews.com/2026/02/cisa-adds-two-actively-exploited.html"),
        ("NVD — CVE-2025-68461", "https://nvd.nist.gov/vuln/detail/CVE-2025-68461"),
        ("NVD — CVE-2025-27915", "https://nvd.nist.gov/vuln/detail/CVE-2025-27915"),
        ("The Hacker News — Zimbra zero-day exploited to target Brazilian military via ICS files",
         "https://thehackernews.com/2025/10/zimbra-zero-day-exploited-to-target.html"),
        ("Check Point Research — CVE-2025-24054, NTLM exploit in the wild",
         "https://research.checkpoint.com/2025/cve-2025-24054-ntlm-exploit-in-the-wild/"),
        ("NVD — CVE-2025-21298", "https://nvd.nist.gov/vuln/detail/CVE-2025-21298"),
        ("NVD — CVE-2024-21413", "https://nvd.nist.gov/vuln/detail/CVE-2024-21413"),
        ("Varonis — Ongoing campaign abuses Microsoft 365's Direct Send", "https://www.varonis.com/blog/direct-send-exploit"),
        ("EasyDMARC — Google spoofed via DKIM replay attack: a technical breakdown",
         "https://easydmarc.com/blog/google-spoofed-via-dkim-replay-attack-a-technical-breakdown/"),
        ("MITRE ATT&amp;CK — Enterprise techniques", "https://attack.mitre.org/techniques/enterprise/"),
        ("CISA — Known Exploited Vulnerabilities catalog", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"),
    ]
    st = ParagraphStyle("src", parent=ss["body"], fontSize=8, leading=10.6, spaceAfter=2.4, leftIndent=14,
                        firstLineIndent=-14)
    for i, (t_, u) in enumerate(srcs, 1):
        S.append(Paragraph(f'{i}. {t_}<br/><font name="Mono" size="6.8" color="#2d5a8a">'
                           f'<link href="{u}">{u}</link></font>', st))
    S.append(Spacer(1, 4))
    S.append(P("Sources consulted up to 28 November 2026. Threat data changes quickly; confirm current "
               "advisories before relying on patch status.", "small"))
    return S
