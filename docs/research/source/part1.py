"""Part I: how an email works (anatomy, relays, SPF, DKIM, DMARC, ARC)."""
from reportlab.graphics.shapes import Drawing, Rect, String, Line, Polygon
from reportlab.lib.units import mm
from reportlab.platypus import Spacer, PageBreak
from lib import *


def _box(d, x, y, w, h, title, sub, fill=TINT, stroke=NAVY):
    d.add(Rect(x, y, w, h, rx=4, ry=4, fillColor=fill, strokeColor=stroke, strokeWidth=0.8))
    d.add(String(x + w / 2, y + h - 13, title, fontName="Sans-B", fontSize=7.6, fillColor=NAVY,
                 textAnchor="middle"))
    for i, s in enumerate(sub):
        d.add(String(x + w / 2, y + h - 24 - i * 9, s, fontName="Cond", fontSize=6.6, fillColor=MUTED,
                     textAnchor="middle"))


def _arrow(d, x1, y1, x2, y2, label=None, color=NAVY, above=True):
    d.add(Line(x1, y1, x2, y2, strokeColor=color, strokeWidth=1))
    import math
    a = math.atan2(y2 - y1, x2 - x1)
    l = 5
    p1 = (x2 - l * math.cos(a - 0.4), y2 - l * math.sin(a - 0.4))
    p2 = (x2 - l * math.cos(a + 0.4), y2 - l * math.sin(a + 0.4))
    d.add(Polygon([x2, y2, p1[0], p1[1], p2[0], p2[1]], fillColor=color, strokeColor=color))
    if label:
        d.add(String((x1 + x2) / 2, (y1 + y2) / 2 + (4 if above else -10), label, fontName="Cond",
                     fontSize=6.3, fillColor=color, textAnchor="middle"))


def flow_diagram():
    w, h = W * mm, 64 * mm
    d = Drawing(w, h)
    bw, bh, gap = 74, 50, 28
    xs = [2 + i * (bw + gap) for i in range(5)]
    y = h - bh - 22
    titles = [("Sender's client", ["MUA: Outlook,", "webmail, script"]),
              ("Submission", ["MSA, port 587/465", "user logs in"]),
              ("Outbound MTA", ["sender's relays", "DKIM signs here"]),
              ("Inbound MX", ["receiver gateway", "auth checks run"]),
              ("Mailbox", ["filters, rules,", "storage (MDA)"])]
    for x, (t, s_) in zip(xs, titles):
        _box(d, x, y, bw, bh, t, s_)
    labels = ["auth", "relay", "port 25", "deliver"]
    for i in range(4):
        _arrow(d, xs[i] + bw, y + bh / 2, xs[i + 1], y + bh / 2, labels[i])
    mx = xs[3] + bw / 2
    _box(d, mx - 70, 4, 140, 40, "DNS lookups by receiver", ["MX, SPF and DMARC TXT,", "DKIM public key"],
         fill=AMBER_TINT, stroke=AMBER)
    _arrow(d, mx, y, mx, 44, None, color=AMBER)
    d.add(String(2, 34, "Each server that handles the message adds a", fontName="Cond", fontSize=7, fillColor=INK))
    d.add(String(2, 24, "Received: header ON TOP of the existing ones.", fontName="Cond-B", fontSize=7,
                 fillColor=INK))
    d.add(String(2, 14, "Read them from the bottom up to follow the path.", fontName="Cond", fontSize=7,
                 fillColor=INK))
    d.add(String(2, h - 10, "Figure 1 — The journey of a message", fontName="Sans-B", fontSize=7.6,
                 fillColor=MUTED))
    return d


def dmarc_diagram():
    w, h = W * mm, 58 * mm
    d = Drawing(w, h)
    _box(d, 2, 50, 120, 48, "Header From domain", ["what the user sees", "e.g. northwind.example"],
         fill=AMBER_TINT, stroke=AMBER)
    _box(d, 170, 100, 140, 36, "SPF result + domain", ["MAIL FROM (Return-Path) domain"])
    _box(d, 170, 26, 140, 36, "DKIM result + domain", ["d= of each valid signature"])
    _box(d, 360, 52, 118, 44, "DMARC pass?", ["pass if at least ONE", "aligned pass"])
    _arrow(d, 122, 74, 170, 118, "aligned?")
    _arrow(d, 122, 74, 170, 44, "aligned?", above=False)
    _arrow(d, 310, 118, 360, 84)
    _arrow(d, 310, 44, 360, 64)
    d.add(String(362, 40, "fail: apply p= (none,", fontName="Cond", fontSize=6.8, fillColor=RED))
    d.add(String(362, 31, "quarantine or reject)", fontName="Cond", fontSize=6.8, fillColor=RED))
    d.add(String(2, h - 10, "Figure 2 — How DMARC combines SPF and DKIM", fontName="Sans-B", fontSize=7.6,
                 fillColor=MUTED))
    return d


LEGIT = r"""
Received: from mbx01.contoso.example (10.20.0.5) by mbx02.contoso.example
    with Microsoft SMTP Server; Tue, 10 Nov 2026 09:14:08 +0000                 [4]
Received: from mx1.contoso.example (mx1.contoso.example [203.0.113.10])
    by mbx01.contoso.example with ESMTPS; Tue, 10 Nov 2026 09:14:07 +0000         [3]
Received: from smtp-out.northwind.example (smtp-out.northwind.example [198.51.100.25])
    by mx1.contoso.example with ESMTPS id 4F2A1C
    for <alice@contoso.example>; Tue, 10 Nov 2026 09:14:05 +0000                  [2]
Received: from [192.168.1.44] (unknown [192.0.2.77])
    by smtp-out.northwind.example with ESMTPSA id 9C3E0;
    Tue, 10 Nov 2026 09:14:03 +0000                                                [1]
Authentication-Results: mx1.contoso.example;
    spf=pass (domain of bounces.northwind.example designates 198.51.100.25
       as permitted sender) smtp.mailfrom=bounces.northwind.example;
    dkim=pass header.d=northwind.example header.s=s2026;
    dmarc=pass (p=reject sp=reject) header.from=northwind.example
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=northwind.example;
    s=s2026; h=from:from:to:subject:date:message-id:mime-version:content-type;
    bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=; b=dGhpcyBpcyBub3Qg...
Return-Path: <b-7731@bounces.northwind.example>
From: "Bob Martin" <bob@northwind.example>
To: alice@contoso.example
Subject: Q4 order confirmation
Date: Tue, 10 Nov 2026 10:14:01 +0100
Message-ID: <20261110091401.4F2A@northwind.example>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="==b1=="
"""

MIME = r"""
multipart/mixed                      <- the whole message
 |-- multipart/alternative           <- two versions of the same text
 |    |-- text/plain; charset=utf-8          (what a text-only client shows)
 |    `-- text/html; charset=utf-8           (what most clients render)
 |         `-- may reference cid:logo01 ---------------.
 |-- multipart/related                                  |
 |    `-- image/png; Content-ID: <logo01>  <------------'  inline image
 |-- application/pdf; name="order.pdf"
 |       Content-Disposition: attachment; filename="order.pdf"
 |       Content-Transfer-Encoding: base64
 `-- message/rfc822                  <- a complete e-mail attached inside (nested .eml)
"""

SPF_REC = r"""
northwind.example.  TXT  "v=spf1 ip4:198.51.100.0/27 include:_spf.mailer.example
                          include:spf.protection.outlook.com -all"
"""

DKIM_KEY = r"""
s2026._domainkey.northwind.example.  TXT  "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEF..."
"""

DMARC_REC = r"""
_dmarc.northwind.example.  TXT  "v=DMARC1; p=reject; sp=reject; np=reject; adkim=r; aspf=r;
                                 rua=mailto:dmarc-reports@northwind.example; fo=1"
"""

ARC = r"""
ARC-Seal: i=1; a=rsa-sha256; cv=none; d=lists.example; s=arc1; b=...
ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=lists.example; s=arc1;
    h=from:to:subject:date:message-id; bh=...; b=...
ARC-Authentication-Results: i=1; lists.example;
    spf=pass smtp.mailfrom=northwind.example; dkim=pass header.d=northwind.example;
    dmarc=pass header.from=northwind.example
"""

MS_HDRS = r"""
X-MS-Exchange-Organization-AuthAs: Anonymous          <- Internal = sent by an authenticated user
X-MS-Exchange-CrossTenant-AuthAs: Anonymous
X-MS-Exchange-CrossTenant-Id: 9f1c...                  <- tenant that processed the message
X-MS-Exchange-Organization-MessageDirectionality: Incoming     (Originating = sent from inside)
X-Forefront-Antispam-Report: CIP:198.51.100.25;CTRY:FR;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;
    H:smtp-out.northwind.example;PTR:smtp-out.northwind.example;CAT:NONE;DIR:INB;
X-Microsoft-Antispam: BCL:0;
Authentication-Results: spf=pass ...; dkim=pass ...; dmarc=pass action=none
    header.from=northwind.example;compauth=pass reason=100
"""


def build():
    S = []
    S += part("Part I — How an email works", "Envelope, headers and MIME; relays and IP addresses; SPF, DKIM, DMARC and ARC. Everything the later sections rely on to tell a real message from a forged one.")
    # ------------------------------------------------------------ anatomy
    S += h1("The journey and anatomy of an email", "Primer 1")
    S.append(P("Every forensic finding about a phishing email depends on knowing which parts of a "
               "message the sender controls and which parts were added by servers along the way. "
               "This primer explains the path of a message, its three layers, and the authentication "
               "mechanisms that receivers use to judge it."))
    S.append(flow_diagram())
    S.append(Spacer(1, 6))
    S.append(P("The three layers of a message", "h2"))
    S += table([
        ["Layer", "Defined by", "Contains", "Who controls it", "Visible to the user?"],
        ["Envelope", "RFC 5321 (SMTP)", f"{M('HELO/EHLO')} name, {M('MAIL FROM')} (bounce address), "
         f"{M('RCPT TO')} (real recipients)", "The sending server at each hop", "No. Only traces survive: "
         f"{M('Return-Path')}, {M('Received')}, {M('Delivered-To')}"],
        ["Header", "RFC 5322", f"{M('From')}, {M('To')}, {M('Cc')}, {M('Subject')}, {M('Date')}, "
         f"{M('Message-ID')}, {M('Reply-To')}, plus trace and authentication headers",
         "The sender writes most of it; servers prepend trace headers", "Partly: From, To, Subject, Date"],
        ["Body", "RFC 2045–2049 (MIME)", "Text, HTML, inline images, attachments, nested messages",
         "Entirely the sender", "Yes"],
    ], [20, 26, 52, 36, 36])
    S.append(callout("<b>Key point.</b> The address in the envelope ("
                     f"{M('MAIL FROM')}) and the address the user sees ({M('From:')}) are "
                     "independent. Nothing in SMTP itself forces them to match. SPF checks the first, "
                     "users read the second, and DMARC exists to tie them together."))
    S.append(P("An annotated legitimate message", "h2"))
    S.append(P("The example below uses reserved documentation domains and IP ranges. The numbers in "
               "brackets show the order in which the Received headers were added: [1] is the oldest "
               "and is at the bottom."))
    S += code(LEGIT, "Raw headers of a legitimate message (newest header first)")
    S += table([
        ["Header", "Meaning", "Can the sender forge it?"],
        ["Received [1]", "Client 192.0.2.77 (behind a home router 192.168.1.44) submitted the mail to "
         f"its provider. {M('ESMTPSA')} = authenticated submission.", "Written by the sender's own server; "
         "trustworthy only if that server is honest."],
        ["Received [2]", "The receiving gateway mx1 accepted the connection from 198.51.100.25. This is "
         "the <b>first hop you can trust</b>: written by your own server, about a TCP connection it saw.",
         "No (your own server wrote it)."],
        ["Received [3]–[4]", "Internal hops inside the recipient's organisation.", "No."],
        ["Authentication-Results", "Verdicts computed by mx1 (RFC 8601). Only trust the one stamped by "
         "your own boundary server (check the authserv-id, here mx1.contoso.example).",
         "A sender can insert a fake one; receivers should strip those."],
        ["DKIM-Signature", "Cryptographic signature by northwind.example over the listed headers and "
         "body.", "Can be copied, but not altered without breaking it."],
        ["Return-Path", f"Copy of the envelope {M('MAIL FROM')}, added at final delivery. Bounces go here.",
         "Chosen by the sender (that is what SPF checks)."],
        ["From / To / Subject / Date", "What the user sees. Date is written by the sender's client "
         "(here 10:14:01 +01:00 = 09:14:01 UTC).", "Yes, freely."],
        ["Message-ID", "Unique identifier, normally generated by the sender's system with its own "
         "domain on the right of the @.", "Yes, but mismatches are a useful clue."],
    ], [32, 92, 46])
    S.append(P("MIME structure", "h2"))
    S.append(P(f"The body is a tree of parts. Each part has a {M('Content-Type')}, an optional "
               f"{M('Content-Disposition')} (inline or attachment, with a file name), and a "
               f"{M('Content-Transfer-Encoding')} (7bit, quoted-printable or base64). Filters and "
               "analysts must walk the whole tree: phishing often hides in the HTML alternative, in "
               "an attachment whose declared type differs from its real content, or inside a nested "
               f"{M('message/rfc822')} part."))
    S += code(MIME, "Typical MIME tree")
    S += bullets([
        "The text/plain and text/html alternatives can say different things. Compare them: a benign "
        "plain-text part with a malicious HTML part is a classic filter-evasion trick.",
        f"File names can be encoded (RFC 2231 {M('filename*=')} or RFC 2047 {M('=?utf-8?B?...?=')}). "
        "Always decode before judging an extension.",
        "Outlook .msg files store the same information in a binary Compound File format (MAPI "
        "properties). Transport headers are kept in a single property, so a .msg converted from a "
        "PST may lack them.",
    ])

    # ------------------------------------------------------------ received
    S += h1("Received headers, relays and IP addresses", "Primer 2")
    S.append(P("Each server that accepts a message adds one Received header at the top. Its general "
               "form is:"))
    S += code(r"""
Received: from <HELO name the client announced> (<reverse DNS of the IP> [<connecting IP>])
          by <host that wrote this line> with <protocol> id <queue id>
          for <recipient>; <date and time when it was received>
""")
    S += table([
        ["Part", "What it tells you", "Reliability"],
        ["from (HELO name)", "The name the connecting machine claimed.", "Free text chosen by the client."],
        ["(rDNS [IP])", "The real IP of the TCP connection and its reverse-DNS name, as seen by the "
         "receiving host.", "Reliable when written by a server you trust."],
        ["by", "The server that wrote the line.", "Reliable only for your own servers."],
        ["with", f"{M('SMTP')}, {M('ESMTP')}, {M('ESMTPS')} (TLS), {M('ESMTPA')} / {M('ESMTPSA')} "
         f"(authenticated user), {M('LMTP')}, {M('HTTP')} (webmail)…", "As above."],
        ["for", "The envelope recipient for that hop. Useful for Bcc and list expansion.", "As above."],
        ["date", "Time at which this server received the message.", "Depends on that server's clock."],
    ], [30, 92, 48])
    S.append(P("How to find the real origin", "h2"))
    S += steps([
        "Start at the <b>top</b> and walk down through the Received headers written by your own "
        "infrastructure (your MX, your gateway, Microsoft 365 or Google Workspace for your tenant).",
        "The first header whose <i>by</i> is yours and whose <i>from</i> is outside is the "
        "<b>trust boundary</b>. The IP in brackets there is the last external server, the one SPF "
        "evaluated. In Microsoft 365 it is also the CIP value in X-Forefront-Antispam-Report.",
        "Headers below the boundary were written by systems you do not control. They may be true, "
        "but they may also be invented by the attacker. Use them as leads, not as proof.",
        f"Webmail and authenticated submissions sometimes reveal the client IP ({M('X-Originating-IP')}, "
        "the first ESMTPSA hop). Many large providers remove it for privacy.",
    ])
    S.append(P("Red flags in the relay chain", "h2"))
    S += bullets([
        "<b>Time going backwards</b> between consecutive hops, or a Date header later than the first "
        "trusted Received. Clocks can drift by seconds; hours or days indicate forgery or a held message.",
        "<b>Large delay</b> between submission and delivery: typical of mass-mailing queues or messages "
        "replayed later (DKIM replay).",
        "<b>HELO name that does not match the rDNS</b>, or claims to be your own domain from an external IP.",
        "<b>Private addresses</b> (10/8, 172.16/12, 192.168/16) on the outside of the trust boundary that "
        "claim to be your internal servers.",
        "<b>Consumer hosting or VPS ranges</b>, residential IPs, or IPs geolocated far from the claimed sender.",
        "<b>Too many or too few hops</b>: a mail claiming to come from a large bank but having a single "
        "hop from a VPS.",
        "<b>Received lines inserted above the trust boundary</b> by the sender are impossible; if you see "
        "your own server names below an external hop, they were forged.",
    ])
    S.append(P("Microsoft 365 trace headers worth reading", "h2"))
    S += code(MS_HDRS, "Selected Exchange Online headers (abridged)")
    S += bullets([
        f"{M('CIP')}: connecting IP at the Microsoft edge. {M('SFV')}: spam filter verdict "
        f"({M('NSPM')} not spam, {M('SPM')} spam, {M('SKN')}/{M('SKA')} allowed by rule or allow list). "
        f"{M('SCL')}: spam confidence level (−1 to 9). {M('BCL')}: bulk level.",
        f"{M('compauth')}: Microsoft's composite authentication, which can pass a message even when "
        "DMARC fails (implicit authentication), or fail it when no DMARC record exists.",
        f"{M('AuthAs: Anonymous')} on a message whose From is one of your own users means it did "
        f"<b>not</b> come from an authenticated mailbox. Combined with {M('MessageDirectionality: Incoming')} "
        "it is the signature of Direct Send abuse or plain spoofing.",
    ])

    # ------------------------------------------------------------ SPF
    S += h1("SPF — Sender Policy Framework", "Primer 3")
    S.append(P("SPF (RFC 7208) lets a domain publish, in DNS, the list of IP addresses allowed to "
               f"send mail using that domain in the <b>envelope</b> {M('MAIL FROM')}. The receiver "
               "compares the connecting IP with that list."))
    S += code(SPF_REC, "Example SPF record")
    S += table([
        ["Element", "Meaning"],
        [M("v=spf1"), "Version. Exactly one SPF record per domain; two records cause a permerror."],
        [M("ip4: / ip6:"), "Authorised addresses or ranges."],
        [M("a / mx"), "Authorise the IPs of the domain's A or MX records."],
        [M("include:"), "Also authorise whatever another domain's SPF authorises (a mailing service, "
         "Microsoft 365, Google)."],
        [M("redirect= / exists:"), "Use another domain's record entirely / authorise if a DNS name exists "
         "(used for macros)."],
        [M("-all / ~all / ?all / +all"), f"What to do with everyone else: {M('-')} fail, {M('~')} softfail, "
         f"{M('?')} neutral, {M('+')} pass. {M('+all')} authorises the whole internet and is a misconfiguration."],
    ], [38, 132], bold_first=False)
    S.append(P("Results and limits", "h2"))
    S += bullets([
        f"Results: {M('pass')}, {M('fail')}, {M('softfail')}, {M('neutral')}, {M('none')} (no record), "
        f"{M('temperror')} (DNS timeout), {M('permerror')} (broken record). They appear in "
        f"{M('Received-SPF')} or {M('Authentication-Results: spf=')}.",
        "At most <b>10 DNS-querying mechanisms</b> (include, a, mx, exists, redirect, ptr) and 2 "
        "void lookups per evaluation; beyond that the result is permerror. Large organisations "
        "regularly break this, and receivers then treat their mail as unauthenticated.",
        f"If {M('MAIL FROM')} is empty (bounces), SPF is checked against the HELO name instead.",
    ])
    S.append(P("What SPF does not do", "h2"))
    S += bullets([
        f"It does not look at the visible {M('From:')}. An attacker can pass SPF for "
        f"{M('attacker.example')} while displaying {M('ceo@yourcompany.example')}.",
        "It breaks on forwarding: the forwarder's IP is not in the original domain's list. That is "
        "why DKIM and ARC exist.",
        f"Broad includes (a whole cloud provider or a mailing platform shared by thousands of "
        f"customers) mean that <i>anyone</i> on that platform passes SPF for your domain.",
    ])

    # ------------------------------------------------------------ DKIM
    S += h1("DKIM — DomainKeys Identified Mail", "Primer 4")
    S.append(P("DKIM (RFC 6376) adds a digital signature to the message. The signing domain "
               f"({M('d=')}) publishes its public key in DNS under a selector ({M('s=')}). The "
               "receiver fetches the key, recomputes a hash of the body and of the listed headers, "
               "and checks the signature. A valid signature proves that the domain in d= took "
               "responsibility for the message and that the signed parts were not modified."))
    S += code("DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=northwind.example; s=s2026;\n"
              "    t=1794302041; x=1794906841; h=from:from:to:subject:date:message-id;\n"
              "    bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=; b=dGhpcyBpcyBub3Qg...\n\n"
              + DKIM_KEY.strip("\n"), "Signature header and the matching public key in DNS")
    S += table([
        ["Tag", "Meaning", "Forensic interest"],
        [M("d="), "Signing domain.", "Must align with From for DMARC. A third-party d= (a mailing "
         "service) is normal for newsletters but not for a CEO's personal mail."],
        [M("s="), "Selector: DNS label of the key.", "Old selectors whose keys were leaked or are weak "
         "(512/1024-bit RSA) can be abused."],
        [M("h="), "Signed headers, in order.", f"If {M('from')} is listed twice (“oversigning”), a second "
         "From cannot be added later. Unsigned headers (Reply-To, To, Subject) can be changed by anyone."],
        [M("bh="), "Hash of the canonicalised body.", "A mismatch means the body was modified after signing."],
        [M("b="), "The signature itself.", "—"],
        [M("c="), f"Canonicalisation: {M('simple')} or {M('relaxed')} (tolerates whitespace and header "
         "case changes).", "—"],
        [M("t= / x="), "Signing time / expiry (Unix time).", "Compare with Received dates: an old "
         "signature on a recent delivery suggests replay."],
        [M("l="), "Number of body bytes covered.", "Dangerous: content added after l bytes is not "
         "covered, so an attacker can append text to a validly signed message."],
        [M("i="), "Identity (user or subdomain) on whose behalf the domain signed.", "—"],
    ], [18, 64, 88], bold_first=False)
    S.append(P("Results and limits", "h2"))
    S += bullets([
        f"Results: {M('pass')}, {M('fail')} (signature or body hash wrong), {M('neutral')}, {M('none')} "
        f"(unsigned), {M('policy')}, {M('temperror')}, {M('permerror')} (key missing or malformed).",
        "DKIM survives forwarding as long as signed content is untouched; mailing lists that add a "
        "footer or a subject tag break it.",
        "<b>DKIM does not stop replay.</b> A message legitimately signed by a reputable domain can be "
        "re-sent to millions of recipients unchanged and will still verify. Only the signature time "
        "and the delivery path betray it (see Section B1).",
        "A pass says nothing about content: attackers sign their own look-alike domains with perfectly "
        "valid DKIM keys.",
    ])

    # ------------------------------------------------------------ DMARC
    S += h1("DMARC — tying authentication to the visible From", "Primer 5")
    S.append(P(f"DMARC asks one question: did SPF or DKIM pass <b>for a domain that aligns with the "
               f"{M('From:')} domain</b> the user sees? It also lets the domain owner say what receivers "
               "should do with failures and where to send reports. Since May 2026 the specification is "
               "RFC 9989 (core protocol), RFC 9990 (aggregate reports) and RFC 9991 (failure reports), "
               "which replace RFC 7489."))
    S.append(dmarc_diagram())
    S += code(DMARC_REC, "Example DMARC record")
    S += table([
        ["Tag", "Meaning"],
        [M("p="), f"Policy for the domain: {M('none')} (monitor only), {M('quarantine')} (junk), "
         f"{M('reject')} (refuse during SMTP)."],
        [M("sp= / np="), "Policy for existing subdomains / for non-existent subdomains (np is new in "
         "RFC 9989 and blocks phishing from invented subdomains such as secure-login.northwind.example)."],
        [M("adkim= / aspf="), f"Alignment mode: {M('r')} relaxed (same organisational domain, so "
         f"mail.northwind.example aligns with northwind.example) or {M('s')} strict (exact match)."],
        [M("rua= / ruf="), "Addresses for aggregate (daily XML) and failure reports."],
        [M("fo="), "When to send failure reports."],
        [M("t="), f"Testing mode ({M('t=y')}), new in RFC 9989; it replaces the removed {M('pct=')} tag."],
        [M("psd="), "Marks a public-suffix operator's record; replaces the Public Suffix List with a "
         "DNS tree walk to find the organisational domain."],
    ], [30, 140], bold_first=False)
    S.append(P("Reading DMARC results in practice", "h2"))
    S += table([
        ["SPF", "DKIM", "DMARC", "Likely explanation"],
        ["pass (aligned)", "pass (aligned)", "pass", "Normal, well-configured sender. Still check the content: "
         "compromised accounts pass everything."],
        ["pass (not aligned)", "none", "fail", "Sent through a service using its own bounce domain without "
         "DKIM for your domain, or a spoof using the attacker's own envelope domain."],
        ["fail", "pass (aligned)", "pass", "Forwarded message whose signature survived. Usually fine."],
        ["fail", "fail / none", "fail", "Spoofing, Direct Send abuse, or a broken forwarder. Look at the "
         "connecting IP."],
        ["pass", "pass (d= third party)", "fail", "Legitimate brand domain in From, but mail actually sent by "
         "someone else (mailing platform not configured, or impersonation)."],
        ["fail", "pass (aligned, old t=)", "pass", "Possible DKIM replay: genuine signed message re-sent "
         "later through unrelated servers."],
    ], [28, 32, 18, 92])
    S.append(callout(f"<b>A DMARC pass is not a verdict of safety.</b> It proves only that the From "
                     "domain authorised the sending path. Look-alike domains, compromised mailboxes, "
                     "DKIM replay and abuse of trusted platforms all pass DMARC."))

    # ------------------------------------------------------------ ARC and others
    S += h1("ARC, transport security and sender requirements", "Primer 6")
    S.append(P("ARC — Authenticated Received Chain", "h2"))
    S.append(P("ARC (RFC 8617, experimental) lets an intermediary such as a mailing list or a "
               "forwarding service record the authentication results it saw before it modified the "
               "message, and seal them. The final receiver can then decide to trust those earlier "
               "results even though SPF and DKIM now fail."))
    S += code(ARC, "One ARC set (instance i=1)")
    S += bullets([
        f"Each intermediary adds a numbered set: ARC-Authentication-Results, ARC-Message-Signature and "
        f"ARC-Seal. {M('cv=')} records whether the previous chain validated ({M('none')} for the first, "
        f"then {M('pass')} or {M('fail')}).",
        "ARC only helps if the receiver trusts the sealing domain. An attacker can build a valid ARC "
        "chain on their own domain; it means nothing unless that sealer is on the receiver's trust list.",
    ])
    S.append(P("Other controls you will meet in headers and DNS", "h2"))
    S += table([
        ["Control", "Purpose", "Relevance to phishing"],
        ["STARTTLS / ESMTPS", "Encrypts each SMTP hop opportunistically.", "Protects confidentiality in "
         "transit, says nothing about the sender's honesty."],
        ["MTA-STS (RFC 8461)", "Tells senders to require valid TLS when delivering to a domain.",
         "Prevents downgrade and interception of mail to that domain."],
        ["TLS-RPT (RFC 8460)", "Reports TLS delivery failures to the domain owner.", "Detects interception "
         "attempts."],
        ["BIMI", "Shows a verified brand logo next to mail that passes DMARC at enforcement.", "Users may "
         "over-trust the logo; it does not cover look-alike domains."],
        ["Bulk-sender rules", "Gmail and Yahoo (since February 2024) and Outlook.com (since May 2025) "
         "require senders of more than 5,000 messages a day to use SPF, DKIM and DMARC (at least p=none, "
         "aligned).", "Pushes attackers towards compromised or freshly authenticated domains rather than "
         "raw spoofing."],
    ], [32, 70, 68])
    S.append(P("Quick reference: where each identity lives", "h2"))
    S += table([
        ["Identity", "Where you see it", "Checked by"],
        ["Connecting IP", "Received (trust boundary), CIP, Received-SPF", "SPF, reputation lists"],
        ["HELO name", "Received “from” part", "SPF (when MAIL FROM is empty), reputation"],
        ["Envelope sender", f"{M('Return-Path')}, {M('smtp.mailfrom=')}", "SPF"],
        ["Signing domain", f"{M('DKIM-Signature d=')}, {M('header.d=')}", "DKIM"],
        ["Visible author", f"{M('From:')}, {M('header.from=')}", "DMARC (via alignment)"],
        ["Reply destination", M("Reply-To:"), "Nothing; must be checked by the analyst"],
        ["Display name", f"text before {M('&lt;address&gt;')} in From", "Nothing; must be checked by the analyst"],
    ], [34, 76, 60])
    return S
