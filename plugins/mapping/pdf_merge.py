import sys
from pathlib import Path

_PLUGIN_DIR = Path(__file__).parent
if str(_PLUGIN_DIR) not in sys.path:
    sys.path.insert(0, str(_PLUGIN_DIR))

import os
import re
import shutil
from datetime import datetime
from io import BytesIO

import questionary
from pypdf import PdfReader, PdfWriter
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import cm
from reportlab.pdfgen import canvas as rl_canvas

from ui import draw_header, safe_ask, console
from core.report_pdf import PREPARED, draw_footer


# ── Helpers ────────────────────────────────────────────────────────────────────

def safe_name(s: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]", "_", s or "")


def list_mapping_runs(results_base: Path) -> list:
    """Return a list of mapping runs that have an executive_report.pdf."""
    runs = []
    if not results_base.exists():
        return runs
    for client_dir in sorted([p for p in results_base.iterdir() if p.is_dir()], key=lambda p: p.name.lower()):
        for target_dir in sorted([p for p in client_dir.iterdir() if p.is_dir()], key=lambda p: p.name.lower()):
            mapping_pdf = target_dir / "executive_report.pdf"
            if mapping_pdf.exists():
                runs.append({
                    "client": client_dir.name,
                    "target": target_dir.name,
                    "path":   target_dir,
                })
    return runs


def find_recon_pdf_candidates(client_name: str, target_name: str) -> dict:
    """Search common locations for a matching Recon PDF."""
    candidates = {"match": None, "all_pdfs": [], "searched_roots": []}

    roots = []
    try:
        roots.append(Path(__file__).resolve().parents[2] / "results")
    except Exception:
        pass
    roots.append(Path.cwd() / "results")
    roots.append(Path("results").resolve())

    unique_roots: list = []
    seen_roots:   set  = set()
    for r in roots:
        rr  = r.resolve()
        key = str(rr).lower()
        if key not in seen_roots:
            seen_roots.add(key)
            unique_roots.append(rr)

    seen_pdf: set = set()

    for root in unique_roots:
        candidates["searched_roots"].append(str(root))
        client_dir = root / client_name
        if not (client_dir.exists() and client_dir.is_dir()):
            continue

        direct = client_dir / target_name / "report.pdf"
        if direct.exists() and candidates["match"] is None:
            candidates["match"] = direct

        for pdf in client_dir.rglob("*.pdf"):
            p = pdf.resolve()
            k = str(p).lower()
            if k not in seen_pdf:
                seen_pdf.add(k)
                candidates["all_pdfs"].append(p)

    return candidates


def find_insert_index_before_author(recon_reader: PdfReader) -> int:
    """Return the index of the signature page, which is at the end."""
    for i in range(len(recon_reader.pages) - 1, 0, -1):
        try:
            if PREPARED.lower() in " ".join((recon_reader.pages[i].extract_text() or "").split()).lower():
                return i
        except Exception:
            continue
    return len(recon_reader.pages)


def create_footer_overlay(page_number: int, target: str = "") -> PdfReader:
    """The footer of the report with a new page number, on a white band that hides the former one."""
    packet = BytesIO()
    c      = rl_canvas.Canvas(packet, pagesize=A4)
    c.setFillColor(colors.white)
    c.rect(0, 0, A4[0], 1.8 * cm, fill=1, stroke=0)
    draw_footer(c, page_number, target)
    c.showPage()
    c.save()
    packet.seek(0)
    return PdfReader(packet)


def _merge(recon_pdf: Path, mapping_pdf: Path) -> PdfWriter:
    recon_reader = PdfReader(str(recon_pdf))
    insert_at    = find_insert_index_before_author(recon_reader)
    target       = (recon_reader.metadata.subject if recon_reader.metadata else None) or ""

    # A copy of the report keeps its bookmarks and its links between pages
    writer = PdfWriter(clone_from=recon_reader)
    writer.merge(insert_at, str(mapping_pdf), import_outline=False)
    writer.add_outline_item(title="Network map", page_number=insert_at)
    # The pages before keep their number
    for index in range(insert_at, len(writer.pages)):
        writer.pages[index].merge_page(create_footer_overlay(index + 1, target).pages[0])
    return writer


def merge_mapping_into_recon_pdf(recon_pdf: Path, mapping_pdf: Path) -> Path:
    """
    Insert the mapping PDF pages into the recon PDF (before the author page).
    Creates a timestamped backup before writing.
    Returns the backup path.
    """
    if not recon_pdf.exists():
        raise FileNotFoundError(f"Recon PDF not found: {recon_pdf}")
    if not mapping_pdf.exists():
        raise FileNotFoundError(f"Mapping PDF not found: {mapping_pdf}")

    writer = _merge(recon_pdf, mapping_pdf)

    ts          = datetime.now().strftime("%Y%m%d-%H%M%S")
    backup_path = recon_pdf.with_suffix(f".backup_{ts}.pdf")
    shutil.copy2(recon_pdf, backup_path)

    # The report may be open in a reader: replace it in one go, or leave it as it was
    temporary = recon_pdf.with_suffix(".pdf.tmp")
    try:
        with open(temporary, "wb") as f:
            writer.write(f)
        os.replace(temporary, recon_pdf)
    except OSError:
        temporary.unlink(missing_ok=True)
        backup_path.unlink(missing_ok=True)
        raise

    return backup_path


# ── Interactive CLI flow ───────────────────────────────────────────────────────

def add_cartography_to_recon(results_base: Path) -> None:
    """Interactive CLI wizard to merge a mapping PDF into an existing Recon PDF."""
    runs = list_mapping_runs(results_base)

    if not runs:
        draw_header("Add Cartography to a Recon")
        console.print("[yellow]No mapping cartography found yet.[/yellow]")
        questionary.press_any_key_to_continue().ask()
        return

    draw_header("Add Cartography to a Recon")
    choices = [f"{r['client']}  |  {r['target']}" for r in runs]

    selected = safe_ask(
        questionary.select(
            "Select a cartography (mapping) to attach:",
            choices=choices + ["⬅ Back"],
            pointer="➤",
        )
    )

    if selected == "⬅ Back":
        return

    idx         = choices.index(selected)
    run         = runs[idx]
    mapping_pdf = run["path"] / "executive_report.pdf"
    cands       = find_recon_pdf_candidates(run["client"], run["target"])
    match       = cands["match"]
    all_pdfs    = cands["all_pdfs"]
    searched_roots = [Path(p) for p in cands.get("searched_roots", [])]

    recon_pdf = None

    if match:
        draw_header("Recon PDF Found")
        if questionary.confirm(
            f"Found matching Recon PDF:\n{match}\n\nAttach cartography to this PDF?",
            default=True,
        ).ask():
            recon_pdf = match

    if recon_pdf is None:
        draw_header("Select Recon PDF")
        if not all_pdfs:
            console.print(f"[red]No PDF found for client '{run['client']}'.[/red]")
            for root in searched_roots:
                console.print(f" - {root}")
            questionary.press_any_key_to_continue().ask()
            return

        display_map: dict = {}
        for p in all_pdfs:
            label = str(p)
            for root in searched_roots:
                try:
                    label = str(p.relative_to(root))
                    break
                except Exception:
                    pass
            if label in display_map:
                label = f"{label}  ({p})"
            display_map[label] = p

        pick = questionary.select(
            "Select a Recon PDF to attach cartography to:",
            choices=list(display_map.keys()) + ["⬅ Back"],
            pointer="➤",
        ).ask()

        if pick == "⬅ Back":
            return
        recon_pdf = display_map[pick]

    draw_header("Merging PDFs")
    console.print("[*] Recon PDF:   ", recon_pdf)
    console.print("[*] Mapping PDF: ", mapping_pdf)

    try:
        backup = merge_mapping_into_recon_pdf(recon_pdf, mapping_pdf)
        console.print("[green][+] Cartography added successfully![/green]")
        console.print(f"[green][+] Backup: {backup}[/green]")
    except Exception as e:
        console.print(f"[red]❌ Failed to merge PDFs: {e}[/red]")

    questionary.press_any_key_to_continue().ask()
