"""Shared styles and flowable helpers for the phishing report."""
from html import escape
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.lib import colors
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfbase.pdfmetrics import registerFontFamily
from reportlab.platypus import (Paragraph, Spacer, Table, TableStyle, XPreformatted, KeepTogether,
                                CondPageBreak)

D = "/usr/share/fonts/truetype/dejavu/"
for name, f in [("Sans", "DejaVuSans"), ("Sans-B", "DejaVuSans-Bold"), ("Sans-I", "DejaVuSans-Oblique"),
                ("Sans-BI", "DejaVuSans-BoldOblique"), ("Cond", "DejaVuSansCondensed"),
                ("Cond-B", "DejaVuSansCondensed-Bold"), ("Cond-I", "DejaVuSansCondensed-Oblique"),
                ("Mono", "DejaVuSansMono"), ("Mono-B", "DejaVuSansMono-Bold")]:
    pdfmetrics.registerFont(TTFont(name, D + f + ".ttf"))
registerFontFamily("Sans", normal="Sans", bold="Sans-B", italic="Sans-I", boldItalic="Sans-BI")
registerFontFamily("Cond", normal="Cond", bold="Cond-B", italic="Cond-I", boldItalic="Cond-B")
registerFontFamily("Mono", normal="Mono", bold="Mono-B", italic="Mono", boldItalic="Mono-B")

NAVY = colors.HexColor("#14243d")
INK = colors.HexColor("#1d2430")
MUTED = colors.HexColor("#5b6472")
AMBER = colors.HexColor("#c97a0a")
RED = colors.HexColor("#a8322d")
GREEN = colors.HexColor("#2f7d4f")
BLUE = colors.HexColor("#2d5a8a")
LINE = colors.HexColor("#d7dbe2")
TINT = colors.HexColor("#f3f5f8")
AMBER_TINT = colors.HexColor("#fdf4e5")
CODE_BG = colors.HexColor("#f6f7f9")
W = 170  # text width in mm

ss = {}
ss["body"] = ParagraphStyle("body", fontName="Sans", fontSize=9.2, leading=13.4, textColor=INK, spaceAfter=5)
ss["small"] = ParagraphStyle("small", parent=ss["body"], fontSize=8, leading=11, textColor=MUTED)
ss["h1"] = ParagraphStyle("h1", fontName="Sans-B", fontSize=17, leading=21, textColor=NAVY, spaceBefore=2,
                          spaceAfter=8)
ss["h2"] = ParagraphStyle("h2", fontName="Sans-B", fontSize=11.5, leading=15, textColor=NAVY, spaceBefore=10,
                          spaceAfter=4)
ss["h2"].keepWithNext = 1
ss["h3"] = ParagraphStyle("h3", fontName="Sans-B", fontSize=9.8, leading=13, textColor=INK, spaceBefore=7,
                          spaceAfter=2)
ss["label"] = ParagraphStyle("label", fontName="Sans-B", fontSize=7.4, leading=10, textColor=AMBER,
                             spaceBefore=5, spaceAfter=1)
ss["label"].keepWithNext = 1
ss["kicker"] = ParagraphStyle("kicker", fontName="Sans-B", fontSize=8, leading=10, textColor=AMBER, spaceAfter=2)
ss["bullet"] = ParagraphStyle("bullet", parent=ss["body"], leftIndent=11, bulletIndent=1, spaceAfter=2.5)
ss["num"] = ParagraphStyle("num", parent=ss["body"], leftIndent=14, bulletIndent=0, spaceAfter=2.5)
ss["cell"] = ParagraphStyle("cell", fontName="Cond", fontSize=7.9, leading=10.2, textColor=INK)
ss["cellb"] = ParagraphStyle("cellb", parent=ss["cell"], fontName="Cond-B")
ss["head"] = ParagraphStyle("head", parent=ss["cell"], fontName="Cond-B", textColor=colors.white)
ss["callout"] = ParagraphStyle("callout", parent=ss["body"], fontSize=8.8, leading=12.6, spaceAfter=0)
ss["code"] = ParagraphStyle("code", fontName="Mono", fontSize=7.1, leading=9.3, textColor=INK)
ss["toc1"] = ParagraphStyle("toc1", fontName="Sans", fontSize=9.3, leading=14.2, textColor=INK)
ss["toc0"] = ParagraphStyle("toc0", fontName="Sans-B", fontSize=9.6, leading=16, textColor=NAVY, spaceBefore=6)


def P(t, s="body"):
    return Paragraph(t, ss[s])


def bullets(items):
    return [Paragraph(i, ss["bullet"], bulletText="•") for i in items]


def steps(items):
    return [Paragraph(i, ss["num"], bulletText=f"{n}.") for n, i in enumerate(items, 1)]


class Heading(Paragraph):
    """Level-1 heading registered in the table of contents."""


class PartHeading(Paragraph):
    """Part title registered as level 0 in the table of contents."""


ss["part"] = ParagraphStyle("part", fontName="Sans-B", fontSize=24, leading=30, textColor=NAVY, spaceBefore=60,
                            spaceAfter=10)


def part(title, blurb):
    from reportlab.platypus import PageBreak
    return [PageBreak(), PartHeading(title, ss["part"]),
            Paragraph(blurb, ParagraphStyle("pb", parent=ss["body"], fontSize=10.5, leading=15,
                                            textColor=MUTED)), PageBreak()]


def h1(text, kicker=None):
    out = [CondPageBreak(60 * mm)]
    if kicker:
        out.append(P(kicker.upper(), "kicker"))
    out.append(Heading(text, ss["h1"]))
    return out


def M(t):
    """Inline monospace."""
    return f'<font name="Mono" size="8">{t}</font>'


def callout(text, tint=AMBER_TINT, bar=AMBER):
    t = Table([[P(text, "callout")]], colWidths=[W * mm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), tint), ("LINEBEFORE", (0, 0), (0, -1), 3, bar),
        ("LEFTPADDING", (0, 0), (-1, -1), 9), ("RIGHTPADDING", (0, 0), (-1, -1), 9),
        ("TOPPADDING", (0, 0), (-1, -1), 7), ("BOTTOMPADDING", (0, 0), (-1, -1), 7)]))
    return t


def code(text, caption=None, marks=()):
    """Monospace block. `marks` are substrings highlighted in red bold."""
    body = escape(text.strip("\n"))
    for m in marks:
        body = body.replace(escape(m), f'<font name="Mono-B" color="#a8322d">{escape(m)}</font>')
    x = XPreformatted(body, ss["code"])
    rows = [[x]]
    if caption:
        rows.insert(0, [Paragraph(caption, ParagraphStyle("cap", fontName="Sans-B", fontSize=7.4, leading=9,
                                                          textColor=MUTED))])
    t = Table(rows, colWidths=[W * mm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), CODE_BG), ("BOX", (0, 0), (-1, -1), 0.5, LINE),
        ("LEFTPADDING", (0, 0), (-1, -1), 7), ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 6)]))
    return [Spacer(1, 2), KeepTogether([t]), Spacer(1, 6)]


def table(rows, widths, bold_first=True, mono_cols=()):
    data = [[Paragraph(c, ss["head"]) for c in rows[0]]]
    for r in rows[1:]:
        cells = []
        for i, c in enumerate(r):
            if i in mono_cols:
                c = f'<font name="Mono" size="7.2">{c}</font>'
            cells.append(Paragraph(c, ss["cellb"] if (i == 0 and bold_first) else ss["cell"]))
        data.append(cells)
    t = Table(data, colWidths=[w * mm for w in widths], repeatRows=1)
    st = [("BACKGROUND", (0, 0), (-1, 0), NAVY), ("VALIGN", (0, 0), (-1, -1), "TOP"),
          ("LINEBELOW", (0, 1), (-1, -1), 0.4, LINE),
          ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
          ("TOPPADDING", (0, 0), (-1, -1), 3.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5)]
    for i in range(2, len(data), 2):
        st.append(("BACKGROUND", (0, i), (-1, i), TINT))
    t.setStyle(TableStyle(st))
    return [t, Spacer(1, 6)]


def stats(items):
    cells = [[Paragraph(f'<font name="Sans-B" size="17" color="#14243d">{v}</font><br/>'
                        f'<font size="7.6" color="#5b6472">{l}</font>',
                        ParagraphStyle("st", fontName="Sans", fontSize=8, leading=11)) for v, l in items]]
    w = W / len(items)
    t = Table(cells, colWidths=[w * mm] * len(items))
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), TINT), ("LINEABOVE", (0, 0), (-1, 0), 2, AMBER),
                           ("LINEAFTER", (0, 0), (-2, -1), 0.6, colors.white),
                           ("LEFTPADDING", (0, 0), (-1, -1), 7), ("TOPPADDING", (0, 0), (-1, -1), 7),
                           ("BOTTOMPADDING", (0, 0), (-1, -1), 7), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    return t


def card(title, summary, parts):
    """An attack card: title, one-line summary, then labelled parts.

    parts: list of (label, content) where content is a str (paragraph), a list of str (bullets),
    ("steps", [..]) for numbered steps, or a list of flowables (e.g. from code()).
    """
    out = [CondPageBreak(45 * mm), Paragraph(title, ss["h2"])]
    if summary:
        out.append(Paragraph(f'<i>{summary}</i>', ParagraphStyle("sum", parent=ss["body"], textColor=MUTED)))
    for label, content in parts:
        head = Paragraph(label.upper(), ss["label"])
        if isinstance(content, str):
            out.append(KeepTogether([head, P(content)]))
        elif isinstance(content, tuple) and content[0] == "steps":
            s = steps(content[1])
            out.append(KeepTogether([head, s[0]]))
            out += s[1:]
        elif content and isinstance(content[0], str):
            b = bullets(content)
            out.append(KeepTogether([head, b[0]]))
            out += b[1:]
        else:
            out.append(KeepTogether([head] + list(content)))
    return out
