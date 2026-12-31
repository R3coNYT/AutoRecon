"""Puts the pages of a network map in the PDF report of a scan, before its signature page."""
from io import BytesIO
from pathlib import Path

from pypdf import PdfReader, PdfWriter
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import cm
from reportlab.pdfgen import canvas as rl_canvas

from core.report_pdf import PREPARED, draw_footer

TITLE = "Network map"


def _signature_page(report: PdfReader) -> int:
    """Index of the signature page, which is at the end."""
    for i in range(len(report.pages) - 1, 0, -1):
        try:
            if PREPARED.lower() in " ".join((report.pages[i].extract_text() or "").split()).lower():
                return i
        except Exception:
            continue
    return len(report.pages)


def _footer(page_number: int, target: str) -> PdfReader:
    """The footer of the report with a new page number, on a white band that hides the former one."""
    packet = BytesIO()
    c = rl_canvas.Canvas(packet, pagesize=A4)
    c.setFillColor(colors.white)
    c.rect(0, 0, A4[0], 1.8 * cm, fill=1, stroke=0)
    draw_footer(c, page_number, target)
    c.showPage()
    c.save()
    packet.seek(0)
    return PdfReader(packet)


def insert(report_pdf: Path, pages) -> PdfWriter:
    """The report with these pages (a path or a stream) in it. Nothing is written."""
    report = PdfReader(BytesIO(Path(report_pdf).read_bytes()))
    at = _signature_page(report)
    target = (report.metadata.subject if report.metadata else None) or ""

    # A copy of the report keeps its bookmarks and its links between pages
    writer = PdfWriter(clone_from=report)
    writer.merge(at, pages if isinstance(pages, BytesIO) else str(pages), import_outline=False)
    writer.add_outline_item(title=TITLE, page_number=at)
    # The pages before keep their number
    for index in range(at, len(writer.pages)):
        writer.pages[index].merge_page(_footer(index + 1, target).pages[0])
    return writer


def of(report_pdf: Path) -> BytesIO | None:
    """The map pages that were added to a report, to put them in a new version of it."""
    report = PdfReader(BytesIO(Path(report_pdf).read_bytes()))
    starts = [report.get_destination_page_number(item) for item in report.outline
              if not isinstance(item, list) and item.title == TITLE]
    if not starts:
        return None
    writer = PdfWriter()
    writer.append(report, pages=(min(starts), _signature_page(report)), import_outline=False)
    pages = BytesIO()
    writer.write(pages)
    pages.seek(0)
    return pages
