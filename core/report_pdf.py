"""The PDF report of a scan."""
import ipaddress
import logging
from collections import Counter
from functools import lru_cache
from io import BytesIO
from pathlib import Path
from urllib.parse import urlsplit
from xml.sax.saxutils import escape, quoteattr

from reportlab.lib.colors import HexColor, white
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.lib.utils import ImageReader
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (BaseDocTemplate, CondPageBreak, Flowable, Frame, Image, KeepTogether, NextPageTemplate,
                                PageBreak, PageTemplate, Paragraph, Preformatted, Spacer, Table, TableStyle)

from core import advice, findings as fi, review

log = logging.getLogger("recon-audit")

WIDTH, HEIGHT = A4
MARGIN = 1.8 * cm
INNER = WIDTH - 2 * MARGIN

# Same identity as the light theme of the app
TEXT, SOFT, MUTED = HexColor("#221b1b"), HexColor("#4f4545"), HexColor("#685d5e")
LINE, RAISED = HexColor("#dfd9d9"), HexColor("#f8f4f4")
ACCENT = HexColor("#c51a38")
NIGHT, NIGHT_SOFT, NIGHT_ACCENT = HexColor("#0f0b0b"), HexColor("#b7afaf"), HexColor("#f47a7d")
# (background, text) of the labels, and the color of the bars
TONES = {
    "critical": (ACCENT, white), "high": (HexColor("#ffdedc"), HexColor("#a21921")),
    "medium": (HexColor("#fce9c2"), HexColor("#754b10")), "low": (HexColor("#d5f5de"), HexColor("#095c34")),
    "info": (HexColor("#dceefa"), HexColor("#12557c")), "potential": (HexColor("#f6e4fa"), HexColor("#763584")),
    "none": (HexColor("#eee9e9"), SOFT),
}
BARS = {"critical": ACCENT, "high": HexColor("#e6443a"), "medium": HexColor("#e4a339"), "low": HexColor("#3f9b65"),
        "info": HexColor("#508db7")}

SANS, BOLD = "Inter", "Inter-SemiBold"
PREPARED = "Analysis report prepared by"  # the network mapping plugin looks for it
MAX_ROWS = 600
MAX_CVES = 40


def _load_personalization():
    # Resolve personalization folder from stable project locations first,
    # then fall back to current working directory.
    candidates = []
    try:
        project_root = Path(__file__).resolve().parents[1]
        candidates.append(project_root / "personalize_pdf")
    except Exception:
        pass

    candidates.append(Path.cwd() / "personalize_pdf")
    candidates.append(Path("personalize_pdf").resolve())

    unique_candidates = []
    seen = set()
    for c in candidates:
        rc = c.resolve()
        key = str(rc).lower()
        if key not in seen:
            seen.add(key)
            unique_candidates.append(rc)

    base = None
    for c in unique_candidates:
        if c.exists() and c.is_dir():
            base = c
            break

    logo_path = None
    sign_path = None
    name = None

    if base and base.exists():

        # logo
        for ext in ["png", "jpg", "jpeg", "PNG", "JPG", "JPEG"]:
            p = base / f"logo.{ext}"
            if p.exists():
                logo_path = p
                break

        # signature
        for ext in ["png", "jpg", "jpeg", "PNG", "JPG", "JPEG"]:
            p = base / f"sign.{ext}"
            if p.exists():
                sign_path = p
                break

        # name
        name_file = base / "name.txt"
        if name_file.exists():
            with open(name_file, "r", encoding="utf-8-sig") as f:
                name = f.read().strip()

    return logo_path, sign_path, name


# ── Text ──────────────────────────────────────────────────────────────────────

@lru_cache(maxsize=1)
def _glyphs() -> frozenset:
    """Register the fonts. Returns the characters they can write."""
    folder = Path(__file__).with_name("fonts")
    regular = TTFont(SANS, str(folder / "Inter-Regular.ttf"))
    pdfmetrics.registerFont(regular)
    pdfmetrics.registerFont(TTFont(BOLD, str(folder / "Inter-SemiBold.ttf")))
    pdfmetrics.registerFontFamily(SANS, normal=SANS, bold=BOLD, italic=SANS, boldItalic=BOLD)
    return frozenset(map(chr, regular.face.charToGlyph))


def clean(value, limit=600) -> str:
    """Text found by a scan, on one line, with only what the font can write."""
    text = " ".join(str("" if value is None else value).split())
    known = _glyphs()
    text = "".join(c if c in known else "?" for c in text)
    return text if len(text) <= limit else text[:limit].rstrip() + "…"


def _style(name, size, leading, color=TEXT, font=SANS, **more) -> ParagraphStyle:
    return ParagraphStyle(name, fontName=font, fontSize=size, leading=leading, textColor=color, splitLongWords=1, **more)


BODY = _style("body", 9, 13)
SMALL = _style("small", 8, 11)
MUTE = _style("mute", 8, 11, MUTED)
HEAD = _style("head", 7.5, 10, MUTED, BOLD)
H1 = _style("h1", 20, 25, font=BOLD, spaceBefore=30, spaceAfter=8)
H2 = _style("h2", 13, 17, font=BOLD, spaceBefore=16, spaceAfter=5)
H3 = _style("h3", 10, 14, font=BOLD, spaceBefore=11, spaceAfter=3)
STEP = _style("step", 9, 13, leftIndent=14, firstLineIndent=-14)
STRONG = _style("strong", 9, 13, font=BOLD)
NUMBER = _style("number", 17, 21, font=BOLD)


def P(value, style=BODY, limit=600) -> Paragraph:
    return Paragraph(escape(clean(value, limit)), style)


def link(url, text=None, style=SMALL, limit=300) -> Paragraph:
    shown = escape(clean(text or url, limit))
    if urlsplit(str(url)).scheme not in ("http", "https"):
        return Paragraph(shown, style)
    return Paragraph(f"<a href={quoteattr(str(url))}>{shown}</a>", style)


def plural(count: int, word: str, many: str = None) -> str:
    return f"{count:,} {word if count == 1 else many or word + 's'}"


# ── Building blocks ───────────────────────────────────────────────────────────

class Label(Flowable):
    """A small colored label: a severity, a risk, a status."""

    def __init__(self, text, tone="none"):
        super().__init__()
        self.text, self.tone = clean(text, 40), TONES[tone]
        _glyphs()
        self.width, self.height = pdfmetrics.stringWidth(self.text, BOLD, 7.5) + 10, 12

    def wrap(self, *_):
        return self.width, self.height

    def draw(self):
        background, color = self.tone
        self.canv.setFillColor(background)
        self.canv.roundRect(0, 0, self.width, self.height, 3, stroke=0, fill=1)
        self.canv.setFillColor(color)
        self.canv.setFont(BOLD, 7.5)
        self.canv.drawString(5, 3.4, self.text)


def severity(name) -> Label:
    return Label(name.capitalize(), name)


def risk_label(risk) -> Flowable:
    if not risk or risk.get("score") is None:
        return Label("Not scored")
    level = str(risk.get("level") or "LOW").lower()
    return Label(f"{level.capitalize()} {risk['score']}", level if level in TONES else "none")


class SeverityBar(Flowable):
    """How many findings of each severity, as one proportional bar with its legend."""

    def __init__(self, counts):
        super().__init__()
        self.counts = [(name, counts.get(name, 0)) for name in fi.SEVERITIES]

    def wrap(self, width, _):
        self.width = width
        return width, 42

    def draw(self):
        canvas, present = self.canv, [(n, c) for n, c in self.counts if c]
        total = sum(c for _, c in present)
        if total:
            # Even one finding among hundreds must be visible
            least, gap = 7, 2
            room = self.width - gap * (len(present) - 1) - least * len(present)
            x = 0
            for name, count in present:
                width = least + room * count / total
                canvas.setFillColor(BARS[name])
                canvas.roundRect(x, 28, width, 13, 2, stroke=0, fill=1)
                x += width + gap
        else:
            canvas.setFillColor(LINE)
            canvas.roundRect(0, 28, self.width, 13, 2, stroke=0, fill=1)
        step = self.width / len(self.counts)
        for index, (name, count) in enumerate(self.counts):
            x = index * step
            canvas.setFillColor(BARS[name])
            canvas.circle(x + 3.5, 10.5, 3.5, stroke=0, fill=1)
            canvas.setFillColor(TEXT if count else MUTED)
            canvas.setFont(BOLD, 10)
            canvas.drawString(x + 12, 7, str(count))
            canvas.setFont(SANS, 9)
            canvas.drawString(x + 16 + pdfmetrics.stringWidth(str(count), BOLD, 10), 7, name.capitalize())


class Heading(Paragraph):
    """A title that is also a bookmark and the target of links."""

    def __init__(self, text, style, key, level):
        super().__init__(escape(clean(text, 160)), style)
        self.bookmark = (key, clean(text, 160), level)

    def draw(self):
        key, text, level = self.bookmark
        self.canv.bookmarkHorizontal(key, 0, self.height + 20)
        self.canv.addOutlineEntry(text, key, level, closed=level > 0)
        super().draw()


def table(head, rows, widths, limit=MAX_ROWS) -> list:
    """Rows separated by thin lines. The header comes back on every page."""
    total = sum(widths)
    data = [[P(name, HEAD) for name in head]] if head else []
    data += [[cell if isinstance(cell, (Flowable, list)) else P(cell, SMALL) for cell in row] for row in rows[:limit]]
    if not rows:
        return []
    made = Table(data, colWidths=[INNER * w / total for w in widths], repeatRows=1 if head else 0)
    made.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE),
        ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    more = len(rows) - limit
    return [made] + ([Spacer(1, 3), P(f"{more:,} more in report.json.", MUTE)] if more > 0 else [])


def facts(pairs) -> list:
    """Name and value, on two columns. Unknown values are left out."""
    known = [(name, value) for name, value in pairs if value not in (None, "", [])]
    cells = [[P(name, MUTE), value if isinstance(value, Flowable) else P(value, SMALL)] for name, value in known]
    if not cells:
        return []
    if len(cells) % 2:
        cells.append(["", ""])
    rows = [cells[i] + cells[i + 1] for i in range(0, len(cells), 2)]
    made = Table(rows, colWidths=[INNER * w for w in (0.15, 0.35, 0.15, 0.35)])
    made.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 2.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5),
    ]))
    return [made]


def notice(text, tone="medium") -> Table:
    background, color = TONES[tone]
    made = Table([[Paragraph(escape(clean(text, 1500)), ParagraphStyle("notice", parent=SMALL, textColor=color))]], colWidths=[INNER])
    made.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), background), ("ROUNDEDCORNERS", [4] * 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 10), ("RIGHTPADDING", (0, 0), (-1, -1), 10),
        ("TOPPADDING", (0, 0), (-1, -1), 7), ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
    ]))
    return made


def columns(values, limit=300) -> list:
    """A long list of short texts, on three columns."""
    shown = [P(value, SMALL, 80) for value in values[:limit]]
    height = -(-len(shown) // 3)
    rows = [[shown[c * height + r] if c * height + r < len(shown) else "" for c in range(3)] for r in range(height)]
    made = Table(rows, colWidths=[INNER / 3] * 3)
    made.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 0),
                              ("TOPPADDING", (0, 0), (-1, -1), 1), ("BOTTOMPADDING", (0, 0), (-1, -1), 1)]))
    more = len(values) - limit
    return [made] + ([P(f"{more:,} more in report.json.", MUTE)] if more > 0 else [])


def titled(title, content, style=H2) -> list:
    """A title that never stays alone at the bottom of a page. Nothing without content."""
    content = [item for item in content if item]
    return [CondPageBreak(3.2 * cm), P(title, style), *content] if content else []


# ── Pages ─────────────────────────────────────────────────────────────────────

def _fit(image: ImageReader, width, height):
    w, h = image.getSize()
    scale = min(width / w, height / h)
    return w * scale, h * scale


def _dark(image: ImageReader) -> bool:
    """Whether a transparent logo is too dark for the dark cover."""
    picture = image._image.convert("RGBA").resize((40, 40))
    pixels = [(r + g + b) / 3 for r, g, b, a in picture.getdata() if a > 128]
    return len(pixels) < 1500 and bool(pixels) and sum(pixels) / len(pixels) < 110


def draw_cover(canvas, target, date, client, counts, identity):
    logo_path, _, name = identity
    canvas.saveState()
    canvas.setFillColor(NIGHT)
    canvas.rect(0, 0, WIDTH, HEIGHT, stroke=0, fill=1)

    if logo_path:
        try:
            logo = ImageReader(str(logo_path))
            w, h = _fit(logo, 6.5 * cm, 2.6 * cm)
            x, y = 2.4 * cm, HEIGHT - 2.4 * cm - h
            if _dark(logo):
                canvas.setFillColor(white)
                canvas.roundRect(x - 8, y - 8, w + 16, h + 16, 6, stroke=0, fill=1)
            canvas.drawImage(logo, x, y, w, h, mask="auto")
        except Exception as e:
            log.warning("The logo could not be used: %s", e)

    # The target, framed like in a viewfinder
    left, right, middle = 2.4 * cm, WIDTH - 2.4 * cm, HEIGHT * 0.53
    text, size = clean(target, 120), 34
    room = right - left - 2.4 * cm
    while size > 13 and pdfmetrics.stringWidth(text, BOLD, size) > room:
        size -= 1
    while pdfmetrics.stringWidth(text, BOLD, size) > room:
        text = text[:-2].rstrip("…") + "…"
    top, bottom, arm = middle + 2.1 * cm, middle - 1.7 * cm, 0.8 * cm
    canvas.setStrokeColor(NIGHT_ACCENT)
    canvas.setLineWidth(2.2)
    for x, dx in ((left, arm), (right, -arm)):
        for y, dy in ((top, -arm), (bottom, arm)):
            path = canvas.beginPath()
            path.moveTo(x + dx, y)
            path.lineTo(x, y)
            path.lineTo(x, y + dy)
            canvas.drawPath(path)
    canvas.setFillColor(white)
    canvas.setFont(BOLD, size)
    canvas.drawString(left + 1.2 * cm, middle - size * 0.18, text)

    canvas.setFont(BOLD, 15)
    canvas.drawString(left, top + 1.1 * cm, "Security audit report")

    y = bottom - 1.5 * cm
    for label, value in (("Client", client), ("Date", date), ("Prepared by", name)):
        if value:
            canvas.setFont(SANS, 10)
            canvas.setFillColor(NIGHT_SOFT)
            canvas.drawString(left, y, label)
            canvas.setFillColor(white)
            canvas.drawString(left + 2.8 * cm, y, clean(value, 70))
            y -= 0.65 * cm

    total = sum(counts.values())
    if total:
        x, width = left, right - left - 2 * (len([c for c in counts.values() if c]) - 1)
        for name_ in fi.SEVERITIES:
            if counts.get(name_):
                part = width * counts[name_] / total
                canvas.setFillColor(BARS[name_])
                canvas.rect(x, 3.1 * cm, part, 4, stroke=0, fill=1)
                x += part + 2
    canvas.setFont(SANS, 9)
    canvas.setFillColor(NIGHT_SOFT)
    canvas.drawString(left, 2.3 * cm, "Confidential")
    canvas.drawRightString(right, 2.3 * cm, "Made with AutoRecon")
    canvas.restoreState()


def draw_footer(canvas, number, target="", identity=None):
    _glyphs()
    logo_path, _, name = identity or _load_personalization()
    canvas.saveState()
    canvas.setStrokeColor(LINE)
    canvas.setLineWidth(0.5)
    canvas.line(MARGIN, 1.55 * cm, WIDTH - MARGIN, 1.55 * cm)
    x, y = MARGIN, 1.0 * cm
    if logo_path:
        try:
            logo = ImageReader(str(logo_path))
            w, h = _fit(logo, 1.6 * cm, 0.5 * cm)
            canvas.drawImage(logo, x, y - 0.12 * cm, w, h, mask="auto")
            x += w + 6
        except Exception:
            pass  # already reported for the cover
    canvas.setFont(SANS, 8)
    canvas.setFillColor(MUTED)
    canvas.drawString(x, y, clean(name or "AutoRecon", 60))
    canvas.drawCentredString(WIDTH / 2, y, clean(target, 60))
    canvas.drawRightString(WIDTH - MARGIN, y, f"Page {number}")
    canvas.restoreState()


# ── Summary ───────────────────────────────────────────────────────────────────

def _summary(report, hosts, every, pages, changes, aside) -> list:
    counts = Counter(f["severity"] for _, f in every)
    urgent = counts["critical"] + counts["high"]
    if not hosts:
        verdict = "No host was analysed, so this report says nothing about the security of the target."
    elif urgent:
        touched = len({name for name, f in every if f["severity"] in ("critical", "high")})
        verdict = (f"{plural(urgent, 'critical or high finding')} to deal with first, "
                   f"on {touched} of {plural(len(hosts), 'host')}.")
    elif counts["medium"]:
        verdict = f"No critical or high finding. {plural(counts['medium'], 'medium finding')} should still be looked at."
    else:
        verdict = "The checks that ran found no serious problem."
    scored = [(h["risk"]["score"], name, h["risk"]) for name, h in hosts.items() if (h.get("risk") or {}).get("score") is not None]
    if scored:
        score, worst, risk = max(scored, key=lambda item: item[0])
        verdict += f" The highest risk score is {score} out of 100 ({str(risk.get('level')).lower()}), on {worst}."

    story = [Heading("Summary", H1, "summary", 0), P(verdict, _style("verdict", 11.5, 17, SOFT)), Spacer(1, 14), SeverityBar(counts)]
    if changes:
        story += [Spacer(1, 10), Paragraph(f"Since the scan of {escape(fi.date_text(changes['date']))}: {_change_counts(changes)}. "
                                           f"<a href=\"#changes\"><b>See page {pages.get('changes', '')}</b></a>", BODY)]
    if aside:
        story += [Spacer(1, 6), Paragraph(f"{plural(aside, 'finding')} set aside by hand and not counted here. "
                                          f"<a href=\"#aside\"><b>See page {pages.get('aside', '')}</b></a>", BODY)]
    if report.get("partial"):
        story += [Spacer(1, 10), notice("This scan was stopped before the end. Only the finished hosts are in this report.")]

    figures = [
        (len(hosts), "Hosts"),
        (sum(len(_ports(h)) for h in hosts.values()), "Open ports"),
        (sum(len(fi.site_map(h)) for h in hosts.values()), "Web addresses"),
        (len({cve.get("id") for h in hosts.values() for cve in h.get("cves") or []}), "Possible CVEs"),
        (len({email for h in hosts.values() for email in (h.get("theharvester") or {}).get("emails") or []}), "Email addresses"),
    ]
    grid = Table([[P(f"{value:,}", NUMBER) for value, _ in figures], [P(label, MUTE) for _, label in figures]], colWidths=[INNER / 5] * 5)
    grid.setStyle(TableStyle([("LEFTPADDING", (0, 0), (-1, -1), 0), ("TOPPADDING", (0, 0), (-1, -1), 0),
                              ("BOTTOMPADDING", (0, 0), (-1, -1), 1), ("LINEABOVE", (0, 0), (-1, 0), 0.4, LINE),
                              ("TOPPADDING", (0, 0), (-1, 0), 10)]))
    story += [Spacer(1, 12), grid]

    first = {}
    for name, f in every:
        if f["severity"] in ("critical", "high", "medium"):
            first.setdefault((fi.SEVERITIES.index(f["severity"]), f["category"], f["title"]), []).append(name)
    rows = []
    for (rank, category, title), names in sorted(first.items(), key=lambda item: item[0][0])[:8]:
        names = list(dict.fromkeys(names))
        where = names[0] + (f" and {len(names) - 1} more" if len(names) > 1 else "")
        rows.append([severity(fi.SEVERITIES[rank]), P(title, SMALL, 140), P(where, SMALL, 90), _page(pages, f"category-{category}")])
    story += titled("Fix first", table(["Severity", "Finding", "Host", "Page"], rows, [12, 50, 28, 7]))

    rows = [[_inside(f"host-{name}", name), risk_label(h.get("risk")), str(len(_ports(h))), str(len(fi.site_map(h))),
             str(sum(1 for n, f in every if n == name and f["severity"] != "info")), _page(pages, f"host-{name}")]
            for name, h in sorted(hosts.items(), key=lambda item: -((item[1].get("risk") or {}).get("score") or 0))]
    story += titled("Hosts", table(["Host", "Risk", "Ports", "Web addresses", "Findings", "Page"], rows, [42, 18, 9, 15, 10, 7], 2000))

    gaps = {}
    for name, h in hosts.items():
        for check in fi.merged_checks(h):
            if check["state"] != "done":
                gaps.setdefault((check["name"], check["reason"] or "", check["state"]), []).append(name)
    words = {"failed": "Failed", "skipped": "Did not run", "partial": "Incomplete"}
    rows = [[P(check, SMALL), words[state], P(reason, SMALL, 200), "Every host" if len(names) == len(hosts) else plural(len(names), "host")]
            for (check, reason, state), names in gaps.items()]
    if rows:
        story += titled("What this scan did not check", [
            P("A problem in these areas would not appear in this report.", MUTE), Spacer(1, 2),
            *table(["Check", "Result", "Reason", "Where"], rows, [20, 13, 50, 14], 40)])
    return story


def _ports(host) -> list:
    return (host.get("nmap_structured") or {}).get("open_ports") or []


def _inside(key, text) -> Paragraph:
    return Paragraph(f"<a href={quoteattr('#' + key)}>{escape(clean(text, 120))}</a>", ParagraphStyle("inside", parent=SMALL, fontName=BOLD))


def _page(pages, key) -> Paragraph:
    return Paragraph(f"<a href={quoteattr('#' + key)}>{pages.get(key, '')}</a>", SMALL)


# ── Scope ─────────────────────────────────────────────────────────────────────

def _scope(scope) -> list:
    """What was agreed before the scan, and what came of it."""
    if not isinstance(scope, dict):
        return []
    lines = lambda name: [P(item, SMALL, 400) for item in scope.get(name) or []]
    applied = scope.get("rules") or []
    states = {"ok": ("Signed in", "low"), "failed": ("Failed", "high"), "unused": ("Not used", "none")}
    accounts = [[P(a.get("login"), SMALL), link(a.get("url")), Label(*states.get(a.get("state"), states["unused"])), a.get("reason") or ""]
                for a in scope.get("credentials") or []]
    skipped = [[item.get("host"), item.get("reason")] for item in scope.get("skipped") or []]
    return [
        PageBreak(), Heading("Scope", H1, "scope", 0),
        P("What was agreed for this target. Addresses out of scope were not contacted.", MUTE),
        *titled("Targets", lines("targets") or [P("No list: the target and its subdomains.", SMALL)]),
        *titled("Known technologies", lines("technologies")), *titled("Out of scope", lines("outOfScope")),
        *titled("Forbidden", [*lines("forbidden"), applied and P(f"Left out by the scan: {', '.join(applied).lower()}.", MUTE)]),
        *titled("Accounts used", table(["Login", "Page", "Result", "Reason"], accounts, [18, 42, 14, 26])),
        *titled("Hosts left out", table(["Host", "Reason"], skipped, [40, 60])),
    ]


# ── Changes ───────────────────────────────────────────────────────────────────

def _change_counts(changes) -> str:
    return ", ".join([f"{len(changes['new'])} new", f"{changes['known']} still there", f"{len(changes['gone'])} no longer found",
                      *([f"{len(changes['unchecked'])} not checked again"] if changes["unchecked"] else [])])


def _changes(changes, every) -> list:
    """What is different from the previous scan of this target."""
    if not changes:
        return []
    cells = lambda f: [severity(f["severity"]), P(f["title"], SMALL, 200), [P(f["host"], SMALL), f["where"] and link(f["where"], limit=160) or Spacer(1, 0)]]
    new = [[*cells(f), changes["new"][f["key"]] and P(f"{changes['new'][f['key']]}.", MUTE, 200) or ""] for _, f in every if f["key"] in changes["new"]]
    unchecked = [[*cells(f), P(f["reason"], SMALL, 200)] for f in changes["unchecked"]]
    widths = [12, 38, 28, 22]
    return [
        PageBreak(), Heading("Changes", H1, "changes", 0),
        P(f"Compared with the scan of {fi.date_text(changes['date'])}: {_change_counts(changes)}.", MUTE),
        *titled("New", table(["Severity", "Finding", "Where", "About the previous scan"], new, widths)),
        *titled("No longer found", [P("This scan looked for them again and did not find them.", MUTE),
                                    *table(["Severity", "Finding", "Where"], [cells(f) for f in changes["gone"]], [12, 50, 38])] if changes["gone"] else []),
        *titled("Not checked again", [P("This scan cannot tell whether they are fixed.", MUTE),
                                      *table(["Severity", "Finding", "Where", "Reason"], unchecked, widths)] if unchecked else []),
    ]


# ── Findings ──────────────────────────────────────────────────────────────────

def _code(example) -> Table:
    """A few lines to copy, in a pale box."""
    text = Preformatted(example["code"], ParagraphStyle("code", fontName="Courier", fontSize=7.5, leading=10.5, textColor=TEXT))
    made = Table([[[P(example["for"], HEAD), text]]], colWidths=[INNER])
    made.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), RAISED), ("ROUNDEDCORNERS", [4] * 4), ("LEFTPADDING", (0, 0), (-1, -1), 10),
                              ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 7)]))
    return made


def _advice(category, lang) -> list:
    """What this kind of finding means and what to do, in the language of the reports."""
    known, words = advice.of(category, lang), advice.LABELS[lang]
    steps = [Paragraph(f"{number}.&nbsp;&nbsp;{escape(step)}", STEP) for number, step in enumerate(known["steps"], 1)]
    return [P(known["meaning"]), Spacer(1, 5), KeepTogether([P(words["fix"], STRONG), *steps]),
            *([Spacer(1, 4), _code(known["example"])] if known["example"] else []),
            Spacer(1, 5), KeepTogether([P(words["check"], STRONG), P(known["check"])]), Spacer(1, 7)]


def _set_aside(aside) -> list:
    """Findings that someone looked at and decided not to deal with."""
    if not aside:
        return []
    rows = [[severity(f["severity"]), [P(f["title"], SMALL, 200), P(f["evidence"], MUTE, 200)], [P(name, SMALL), f["where"] and link(f["where"], limit=160) or Spacer(1, 0)],
             [Label(review.STATES[f["state"]], "none"), P(f["note"], SMALL, review.MAX_NOTE)]] for name, f in aside]
    return [CondPageBreak(5 * cm), Heading("Set aside", H2, "aside", 1),
            P("Someone looked at these findings and decided that they need no work. They are not counted in this report, but the risk score "
              "of the hosts still includes them.", MUTE), Spacer(1, 3), *table(["Severity", "Finding", "Where", "Decision"], rows, [12, 34, 26, 28])]


def _findings(hosts, every, aside, lang) -> list:
    story = [PageBreak(), Heading("Findings", H1, "findings", 0)]
    if not every:
        return story + [P("Nothing is left to deal with." if aside else "The checks that ran found nothing to report."), *_set_aside(aside)]
    story.append(P("Grouped by type, the most serious first. Each group says what the problem is and how to fix it.", MUTE))
    categories = {}
    for name, f in every:
        categories.setdefault(f["category"], []).append((name, f))
    rank = lambda item: min(fi.SEVERITIES.index(f["severity"]) for _, f in item[1])
    for category, items in sorted(categories.items(), key=rank):
        items.sort(key=lambda item: fi.SEVERITIES.index(item[1]["severity"]))
        rows = []
        for name, f in items:
            text = [P(f["title"], SMALL, 200)]
            if f["evidence"]:
                text.append(P(f["evidence"], MUTE, 420))
            if f["fix"]:
                text.append(P(f"Fix: {f['fix']}", SMALL, 400))
            text += [link(url, style=MUTE, limit=110) for url in f["links"]]
            if f["note"]:
                text.append(P(f"Note: {f['note']}", SMALL, review.MAX_NOTE))
            if f["state"] == "confirmed":
                text.append(P("Confirmed by hand", SMALL))
            elif not f["confirmed"]:
                text.append(P("To confirm by hand", ParagraphStyle("doubt", parent=MUTE, textColor=TONES["potential"][1])))
            place = [_inside(f"host-{name}", name)]
            if f["where"]:
                place.append(link(f["where"], limit=220))
            rows.append([severity(f["severity"]), text, place])
        story += [CondPageBreak(5 * cm), Heading(category, H2, f"category-{category}", 1), *_advice(category, lang),
                  *table(["Severity", "Finding", "Where"], rows, [12, 50, 38])]
        if category == "Vulnerable software":
            story += _cves(hosts, items)
    return story + _set_aside(aside)


def _cves(hosts, items) -> list:
    services = {}
    for name, f in items:
        for cve in fi.cves_of(hosts[name], f):
            services.setdefault(f["service"], {})[cve.get("id")] = cve
    story = []
    for service, cves in services.items():
        ordered = sorted(cves.values(), key=fi.danger)
        rows = []
        for cve in ordered[:MAX_CVES]:
            score = fi.cvss(cve)
            risk = fi.attack_risk(cve)
            notes = [text for text, true in ((f"{risk[:1].upper()}{risk[1:]}.", risk),
                                             ("Fix available.", cve.get("patch_available")),
                                             ("Version not confirmed.", cve.get("confirmed") is False)) if true]
            rows.append([link(f"https://nvd.nist.gov/vuln/detail/{cve.get('id')}", cve.get("id")),
                         Label(f"{score:.1f}" if score else "None", fi.severity_from_cvss(score)),
                         [P(cve.get("description") or cve.get("summary"), SMALL, 240)] + ([P(" ".join(notes), MUTE)] if notes else [])])
        rest = [str(cve.get("id")) for cve in ordered[MAX_CVES:]]
        story += titled(f"CVEs of {service}", [
            *table(["CVE", "CVSS", "Summary"], rows, [17, 9, 74]),
            rest and Spacer(1, 4), rest and P(f"Also, less likely to be used in attacks: {', '.join(rest)}", MUTE, 9000)], H3)
    return story


# ── Hosts ─────────────────────────────────────────────────────────────────────

def _reasons(risk) -> list:
    """Reasons of the score, each once, without the brackets and quotes of Python lists."""
    texts = [str(r if isinstance(r, str) else (r or {}).get("detail") or "") for r in risk.get("reasons") or []]
    return [text.replace("['", "").replace("']", "").replace("', '", ", ").replace("[", "").replace("]", "") for text in dict.fromkeys(texts)]


def _host(name, host, base: Path) -> list:
    risk = host.get("risk") or {}
    # Hosts with nothing open are short: several fit on a page
    story = [PageBreak() if _ports(host) or host.get("pages") else CondPageBreak(9 * cm), Heading(name, H1, f"host-{name}", 0), risk_label(risk), Spacer(1, 8)]
    story += [Paragraph("•&nbsp;&nbsp;" + escape(clean(reason, 300)), BODY) for reason in _reasons(risk)]
    for section in (_identity, _open_ports, _certificate, _dns, _web, _addresses, _screenshots, _inputs, _intelligence, _checks):
        try:
            story += section(host, base)
        except Exception as e:
            # One unexpected answer of a tool must not cost the whole report
            log.warning("Section %s of %s left out of the PDF: %s", section.__name__, name, e, exc_info=True)
            story += [Spacer(1, 8), notice("A part of the results could not be shown here. It is in report.json.")]
    return story


def _identity(host, _) -> list:
    technologies = [str(t).split(":", 1)[-1].strip() for t in host.get("cms") or []]
    technologies += [str(t) for page in host.get("httpx") or [] for t in page.get("tech") or []]
    story = titled("Identity", facts([
        ("Addresses", ", ".join(host.get("resolved_ips") or [])),
        ("Reverse DNS", ", ".join(dict.fromkeys(filter(None, [(host.get("nmap_structured") or {}).get("rdns")]
                                                       + [ip.get("reverse_dns") for ip in host.get("ip_enrichment") or []])))),
        ("Technologies", ", ".join(dict.fromkeys(technologies))),
        ("Firewall", ", ".join(host.get("waf") or [])),
        ("System", ", ".join(dict.fromkeys(p["os"] for p in _ports(host) if p.get("os")))),
        ("Points to", (host.get("takeover") or {}).get("cname")),
    ]))
    rows = []
    for ip in host.get("ip_enrichment") or []:
        geo, rdap = ip.get("geo") or {}, ip.get("rdap") or {}
        try:
            if not ipaddress.ip_address(ip.get("ip")).is_global:
                continue  # a private network has no public owner
        except ValueError:
            continue
        network = rdap.get("name") or ""
        if rdap.get("startAddress"):
            network += f" ({rdap['startAddress']} - {rdap.get('endAddress')})"
        rows.append([ip.get("ip"), ", ".join(filter(None, [geo.get("city"), geo.get("country")])),
                     geo.get("isp") or geo.get("org") or "", geo.get("as") or "", network])
    if any(any(row[1:]) for row in rows):
        story += titled("Hosting", table(["Address", "Place", "Provider", "AS", "Network"], rows, [16, 18, 18, 20, 28]), H3)
    return story


def _open_ports(host, _) -> list:
    nmap, ports = host.get("nmap_structured") or {}, _ports(host)
    content = [notice(f"The port scan failed: {str(nmap['error']).removeprefix('[nmap_error]')}")] if nmap.get("error") else []
    rows = [[Paragraph(f"<b>{p.get('port')}</b>/{escape(clean(p.get('proto')))}", SMALL), p.get("service") or "", p.get("product") or "",
             p.get("version") or "", p.get("extrainfo") or ""] for p in ports]
    content += table(["Port", "Service", "Software", "Version", "Details"], rows, [11, 15, 26, 16, 32])
    if not content:
        content = [P("No open port was found.", MUTE)]
    fast = sorted({port for found in (host.get("masscan") or {}).values() for port in found} - {p.get("port") for p in ports})
    if fast:
        content += [Spacer(1, 4), P(f"Also seen by the fast scan, not confirmed by Nmap: {', '.join(map(str, fast[:200]))}", MUTE, 1500)]
    story = titled("Open ports", content)
    scripts = [(f"{p.get('port')}/{p.get('proto')}", s) for p in ports for s in p.get("scripts") or []]
    scripts += [("Host", s) for s in nmap.get("scripts") or []]
    story += titled("Nmap scripts", table(["Port", "Script", "Answer"], [[port, s.get("name"), P(s.get("output"), SMALL, 700)]
                                                                         for port, s in scripts], [11, 24, 65]), H3)
    checks = [(service.upper(), c) for service, c in (host.get("service_checks") or {}).items() if isinstance(c, dict)]
    rows = [[service, c.get("warning") or c.get("note") or "Nothing found", P(c.get("banner"), MUTE, 200)] for service, c in checks if c.get("checked")]
    return story + titled("Service checks", table(["Service", "Result", "Greeting"], rows, [11, 48, 41]), H3)


def _names(value) -> str:
    """The subject of a certificate, as nested tuples or lists."""
    try:
        parts = {key: text for group in value or [] for key, text in group}
    except (TypeError, ValueError):
        return ""
    return ", ".join(dict.fromkeys(filter(None, [parts.get("commonName"), parts.get("organizationName")])))


def _certificate(host, _) -> list:
    tls = host.get("tls") or {}
    problem = fi.tls_problem(tls)
    if not tls.get("protocol") and not problem:
        return []
    cipher = tls.get("cipher")
    alternatives = tls.get("san") or []
    return titled("Certificate", [
        problem and notice(problem), problem and Spacer(1, 4),
        *facts([("Issued to", _names(tls.get("cert_subject"))), ("Issued by", _names(tls.get("cert_issuer"))),
                ("Valid from", tls.get("not_before")), ("Valid until", tls.get("not_after")),
                ("Protocol", tls.get("protocol")), ("Encryption", cipher[0] if isinstance(cipher, (list, tuple)) and cipher else cipher)]),
        alternatives and P(f"Names in the certificate: {', '.join(alternatives)}", SMALL, 1500)])


def _dns(host, _) -> list:
    dns = host.get("dns_audit") or {}
    if not dns:
        return []
    zone, rows = dns.get("zone_transfer") or {}, []
    if zone.get("nameservers"):
        rows.append(["Name servers", Label("Zone exposed", "high") if zone.get("vulnerable") else Label("Closed", "low"), ", ".join(zone["nameservers"])])
    for name, check in (dns.get("email_security") or {}).items():
        check = check or {}
        tone = ("Missing", "medium") if not check.get("present") else ("Weak", "medium") if check.get("warning") else ("Present", "low")
        rows.append([name.upper(), Label(*tone), check.get("record") or check.get("warning") or ""])
    wildcard = dns.get("wildcard") or {}
    if wildcard.get("wildcard"):
        rows.append(["Any subdomain", Label("Answers", "info"), f"Every name resolves to {wildcard.get('resolves_to')}"])
    return titled("DNS and email", table(["Record", "State", "Value"], rows, [16, 17, 67]))


def _web(host, _) -> list:
    rows = [[link(page.get("url")), _status(page.get("status_code")), page.get("title") or "", page.get("webserver") or "",
             ", ".join(map(str, page.get("tech") or []))] for page in host.get("httpx") or []]
    story = titled("Web services", table(["Address", "Status", "Title", "Server", "Technologies"], rows, [32, 10, 22, 16, 20]))
    if not rows:
        return story
    headers = host.get("security_headers") or {}
    rows = [[h.get("header"), Label("Missing", "medium" if h.get("risk") in ("HIGH", "MEDIUM") else "none"),
             _sentence(str(h.get("desc") or "").split("—")[-1])] for h in headers.get("missing") or []]
    rows += [[h.get("header"), Label("Reveals", "info"), h.get("value")] for h in headers.get("leaky") or []]
    present = headers.get("present") or []
    story += titled("Response headers", [*table(["Header", "State", "Detail"], rows, [32, 13, 55]), rows and present and Spacer(1, 4),
                                         present and P(f"Protections in place: {', '.join(present)}", SMALL)], H3)
    rows = [[c.get("name"), ", ".join(c.get("missing_flags") or []), ". ".join(c.get("risks") or [])] for c in host.get("cookies") or []]
    return story + titled("Cookies", table(["Name", "Missing", "Risk"], rows, [22, 24, 54]), H3)


def _sentence(text) -> str:
    text = text.strip()
    return text[:1].upper() + text[1:]


def _status(code) -> Flowable:
    if not code:
        return P("Not visited", MUTE)
    return Label(code, {2: "low", 3: "info", 4: "medium", 5: "high"}.get(int(code) // 100, "none"))


def _addresses(host, _) -> list:
    """Every page, document and hidden address, site by site."""
    entries = fi.site_map(host)
    sites = {}
    for entry in entries:
        parts = urlsplit(entry["url"])
        sites.setdefault(f"{parts.scheme}://{parts.netloc}", []).append(entry)
    names = {"start": "Start", "link": "Link", "script": "Script", "sitemap": "Sitemap", "robots.txt": "robots.txt", "directory search": "Search",
             "scope": "Scope", "account": "Account"}
    content = []
    for site, items in sites.items():
        rows = []
        for entry in items:
            about = entry.get("title") or entry.get("type") or ""
            if entry.get("redirects_to"):
                about = f"Redirects to {entry['redirects_to']}"
            rows.append([link(entry["url"], entry["url"][len(site):] or "/"), _status(entry.get("status")), P(about, SMALL, 160),
                         ", ".join(names.get(found, found) for found in entry["found"])])
        content += [CondPageBreak(3 * cm), P(f"{site} ({plural(len(items), 'address', 'addresses')})", H3),
                    *table(["Path", "Status", "Title or content", "Found by"], rows, [42, 12, 30, 16])]
    if content:
        visited = sum(1 for entry in entries if entry.get("status"))
        content.insert(0, P(f"{plural(len(entries), 'address', 'addresses')} known, {visited:,} visited. “Search” means that no page links "
                            "to it: it was found by trying common names.", MUTE))
    return [CondPageBreak(6 * cm), *titled("Pages found", content)] if content else []


def _screenshots(host, base) -> list:
    cells, width = [], INNER / 2 - 5
    for shot in host.get("screenshots") or []:
        path = base / str(shot.get("screenshot_path") or "")
        if path.is_file():
            try:
                w, h = _fit(ImageReader(str(path)), width, 7 * cm)
            except Exception:
                continue
            frame = Table([[Image(str(path), w, h)]], colWidths=[w], rowHeights=[h])
            frame.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.5, LINE), ("LEFTPADDING", (0, 0), (-1, -1), 0), ("TOPPADDING", (0, 0), (-1, -1), 0),
                                       ("BOTTOMPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 0)]))
            frame.hAlign = "LEFT"
            cells.append([frame, Spacer(1, 3), link(shot.get("url") or path.name, style=MUTE, limit=90)])
    if not cells:
        return []
    cells += [""] * (len(cells) % 2)
    grid = Table([cells[i:i + 2] for i in range(0, len(cells), 2)], colWidths=[INNER / 2] * 2)
    grid.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 8)]))
    return [CondPageBreak(9 * cm), *titled("Screenshots", [grid])]


def _inputs(host, _) -> list:
    """Where the application takes data from the visitor."""
    rows = [[link(form.get("page") or form.get("url")), form.get("action") or "Same page", str(form.get("method") or "get").upper()]
            for form in host.get("login_forms") or []]
    story = titled("Login forms", table(["Page", "Sends to", "Method"], rows, [50, 38, 12]), H3)
    rows = [[link(entry.get("url")), entry.get("method") or "GET", ", ".join(map(str, entry.get("parameters") or []))]
            for entry in host.get("param_discovery") or []]
    story += titled("Hidden parameters", table(["Address", "Method", "Names"], rows, [42, 12, 46]), H3)
    rows = [[link(b.get("url")), "Public" if b.get("public") else "Does not exist" if b.get("missing") else "Private", "Link in a page" if b.get("source") == "page_reference" else "Guessed name"]
            for b in host.get("cloud_buckets") or [] if b.get("own") or b.get("source") == "page_reference"]
    story += titled("Cloud storage", table(["Address", "Access", "Found by"], rows, [60, 18, 22]), H3)
    return titled("Forms, parameters and storage", story[:]) if story else []


def _intelligence(host, _) -> list:
    harvest, story = host.get("theharvester") or {}, []
    if harvest.get("emails"):
        story += titled(f"Email addresses ({len(harvest['emails'])})", columns(harvest["emails"]), H3)
    if harvest.get("subdomains"):
        story += titled(f"Names under this domain ({len(harvest['subdomains'])})", columns(harvest["subdomains"]), H3)
    for ip, data in (host.get("shodan") or {}).items():
        if not isinstance(data, dict) or data.get("error"):
            continue
        rows = [[str(b.get("port")), P(b.get("banner"), SMALL, 200)] for b in data.get("banners") or []]
        story += titled(f"Shodan: {ip}", [
            *facts([("Organisation", data.get("org")), ("System", data.get("os")), ("Ports", ", ".join(map(str, data.get("open_ports") or []))),
                    ("Tags", ", ".join(data.get("tags") or [])), ("Names", ", ".join(data.get("hostnames") or [])), ("Seen on", data.get("last_update"))]),
            data.get("vulns") and P(f"CVEs reported by Shodan: {', '.join(data['vulns'])}", SMALL, 2500), *table(["Port", "Greeting"], rows, [10, 90], 30)], H3)
    return titled("Public information", story)


def _checks(host, _) -> list:
    words = {"partial": ("Incomplete", "medium"), "skipped": ("Did not run", "none"), "failed": ("Failed", "high")}
    checks = fi.merged_checks(host)
    rows = [[c["name"], Label(*words[c["state"]]), c.get("reason") or ""] for c in checks if c["state"] != "done"]
    done = [c["name"] for c in checks if c["state"] == "done"]
    return titled("Checks of this host", [*table(["Check", "Result", "Reason"], rows, [24, 16, 60]), rows and done and Spacer(1, 4),
                                          done and P(f"Completed: {', '.join(done)}.", SMALL, 1500)])


# ── Last page ─────────────────────────────────────────────────────────────────

def _about(date, identity) -> list:
    _, sign_path, name = identity
    levels = {
        "critical": "Can be used right now to take control or read data. Deal with it today.",
        "high": "Serious, and likely to be used by an attacker. Deal with it this week.",
        "medium": "Helps an attacker, or needs particular conditions. Plan a fix.",
        "low": "A missing protection. Fix it with the next update.",
        "info": "Not a problem in itself, useful to know.",
    }
    story = [PageBreak(), Heading("About this report", H1, "about", 0),
             P("This report comes from automatic checks made at one moment. Some findings can be wrong, and a tool can miss a problem: "
               "check a finding by hand before acting on it, and scan again after a fix."),
             *titled("Severity", table(None, [[severity(level), text] for level, text in levels.items()], [14, 86])),
             *titled("Risk of a host", [P("From 0 to 100, from everything found on the host: low under 25, medium under 60, then high. "
                                          "“Potential” means that the version of a service is unknown, so its vulnerabilities could not be confirmed.")]),
             Spacer(1, 30)]
    signature = [P(f"{PREPARED} {name or 'the AutoRecon operator'}.", _style("author", 11, 16, font=BOLD)), P(date, MUTE)]
    if sign_path:
        try:
            w, h = _fit(ImageReader(str(sign_path)), 6 * cm, 2.6 * cm)
            picture = Image(str(sign_path), w, h, mask="auto")
            picture.hAlign = "LEFT"
            signature += [Spacer(1, 10), picture]
        except Exception as e:
            log.warning("The signature could not be used: %s", e)
    return story + [KeepTogether(signature)]


# ── Document ──────────────────────────────────────────────────────────────────

class _Document(BaseDocTemplate):
    def __init__(self, file, cover, footer, **more):
        super().__init__(file, pagesize=A4, leftMargin=MARGIN, rightMargin=MARGIN, topMargin=1.7 * cm, bottomMargin=2 * cm, **more)
        self.pages = {}
        frame = Frame(MARGIN, 2 * cm, INNER, HEIGHT - 3.7 * cm, 0, 0, 0, 0)
        self.addPageTemplates([PageTemplate("cover", [frame], onPage=cover), PageTemplate("page", [frame], onPage=footer)])

    def afterFlowable(self, flowable):
        if isinstance(flowable, Heading):
            self.pages[flowable.bookmark[0]] = self.page


def write_pdf(report: dict, pdf_path: Path, saved: dict = None, changes: dict = None):
    """
    Write the report. Screenshots are read next to pdf_path.
    saved, changes: decisions about the findings, and differences with the previous scan (see core/review.py).
    """
    _glyphs()
    pdf_path = Path(pdf_path)
    hosts = {name: host for name, host in (report.get("subdomains") or {}).items() if isinstance(host, dict)}
    found = [(f["host"], f) for f in review.reviewed(report, saved or {})]
    every = [item for item in found if item[1]["state"] not in review.SET_ASIDE]
    aside = [item for item in found if item[1]["state"] in review.SET_ASIDE]
    lang = advice.language()
    counts = Counter(f["severity"] for _, f in every)
    target = str(report.get("input_target") or report.get("target") or "Unknown target")
    folder = pdf_path.resolve().parent  # results/<client>/<target>
    client = report.get("client") or (folder.parent.name if folder.parent.parent.name == "results" else None)
    date, identity = fi.date_text(report.get("generated_at")), _load_personalization()

    def cover(canvas, _):
        draw_cover(canvas, target, date, client, counts, identity)

    def footer(canvas, doc):
        draw_footer(canvas, doc.page, target, identity)

    pages = {}
    for _ in range(2):  # the first time tells on which page everything is
        out = BytesIO()
        doc = _Document(out, cover, footer, title=f"Security audit report: {clean(target, 200)}", subject=clean(target, 200),
                        author=clean(identity[2] or "AutoRecon", 200), creator="AutoRecon")
        story = [Spacer(1, 1), NextPageTemplate("page"), PageBreak(), *_summary(report, hosts, every, pages, changes, len(aside)),
                 *_changes(changes, every), *_scope(report.get("scope")), *_findings(hosts, every, aside, lang)]
        for name, host in hosts.items():
            story += _host(name, host, pdf_path.parent)
        doc.build(story + _about(date, identity))
        pages = doc.pages
    pdf_path.write_bytes(out.getvalue())
