# Research

## Phishing & Mass-Phishing Email — Threat Reference (November 2026)

[`phishing-email-threats-2026.pdf`](phishing-email-threats-2026.pdf) — 38 pages, English.

A defensive reference for analysts using this tool:

- **Part I — How an email works**: envelope, headers and MIME; `Received` headers, relays and IP
  addresses; SPF, DKIM, DMARC (RFC 9989) and ARC.
- **Part II — The 2026 threat landscape**: volumes and notable campaigns.
- **Part III — The attacks in detail**: mail-client and webmail CVEs, authentication bypass and
  spoofing, AiTM / device-code / ClickFix, malicious attachments, BEC, AI prompt injection, evasion.
- **Part IV**: triage checklist, MITRE ATT&CK mapping, coverage by Email Analysis findings, sources.

No exploit code. Examples use reserved documentation domains and IP ranges. Research cut-off:
28 November 2026.

### Rebuilding the PDF

```sh
pip install reportlab          # DejaVu fonts expected in /usr/share/fonts/truetype/dejavu/
python3 docs/research/source/build.py
```
