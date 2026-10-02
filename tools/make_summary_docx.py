"""Build a Word summary (top findings, root cause, action plan) from an Access Log Analyzer report.md.

Usage:
    python tools/make_summary_docx.py "<OUTPUT_DIR>/report.md" [--out summary.docx]
"""
import argparse
import re
import sys
from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Pt, RGBColor

# Report sections (by number) copied into the summary, with the heading used in Word.
SECTIONS = {
    "1": "Executive summary",
    "3": "Top findings",
    "4": "Root cause analysis",
    "7": "Prioritized action plan",
}

INLINE = re.compile(r"(\*\*[^*]+\*\*|\*[^*\s][^*]*\*|`[^`]+`|\[[^\]]+\]\([^)]+\))")


def add_inline(par, text):
    for part in INLINE.split(text):
        if not part:
            continue
        if part.startswith("**") and part.endswith("**"):
            par.add_run(part[2:-2]).bold = True
        elif part.startswith("`") and part.endswith("`"):
            run = par.add_run(part[1:-1])
            run.font.name = "Consolas"
            run.font.size = Pt(9)
        elif part.startswith("[") and "](" in part:
            par.add_run(part[1:part.index("](")])
        elif part.startswith("*") and part.endswith("*") and len(part) > 2:
            par.add_run(part[1:-1]).italic = True
        else:
            par.add_run(part)


def shade(cell, hex_fill):
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_fill)
    tc_pr.append(shd)


def add_table(doc, rows):
    header, body = rows[0], rows[1:]
    table = doc.add_table(rows=1, cols=len(header))
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, text in enumerate(header):
        cell = table.rows[0].cells[i]
        cell.text = ""
        p = cell.paragraphs[0]
        p.add_run(re.sub(r"[*`]", "", text)).bold = True
        shade(cell, "D9E2F3")
    for row in body:
        cells = table.add_row().cells
        for i in range(len(header)):
            cells[i].text = ""
            add_inline(cells[i].paragraphs[0], row[i] if i < len(row) else "")
    for row in table.rows:
        for cell in row.cells:
            for p in cell.paragraphs:
                for r in p.runs:
                    r.font.size = Pt(9)
    doc.add_paragraph()


def split_row(line):
    return [c.strip() for c in line.strip().strip("|").split("|")]


def render(doc, lines):
    table = []
    for raw in lines + [""]:
        line = raw.rstrip()
        if line.lstrip().startswith("|"):
            if not re.fullmatch(r"\|?[\s:|-]+\|?", line.strip()):
                table.append(split_row(line))
            continue
        if table:
            add_table(doc, table)
            table = []
        stripped = line.strip()
        if not stripped:
            continue
        indent = len(line) - len(line.lstrip())
        if stripped.startswith("### "):
            doc.add_heading(stripped[4:], level=2)
        elif re.match(r"[-*] ", stripped):
            style = "List Bullet 2" if indent >= 2 else "List Bullet"
            add_inline(doc.add_paragraph(style=style), stripped[2:])
        elif re.match(r"\d+\. ", stripped):
            add_inline(doc.add_paragraph(style="List Number"), stripped.split(". ", 1)[1])
        else:
            add_inline(doc.add_paragraph(), stripped)


def parse_report(text):
    title, meta, sections, current = "Troubleshooting Report", "", {}, None
    for line in text.splitlines():
        if line.startswith("# "):
            title = line[2:].strip()
        elif line.startswith("Generated:") and not meta:
            meta = line.strip()
        elif line.startswith("## "):
            m = re.match(r"##\s+(\d+)\.", line)
            current = m.group(1) if m and m.group(1) in SECTIONS else None
            if current:
                sections[current] = []
        elif current:
            sections[current].append(line)
    return title, meta, sections


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("report", help="Path to report.md produced by the agent")
    ap.add_argument("--out", help="Output .docx path (default: <report folder>/summary.docx)")
    args = ap.parse_args()

    report = Path(args.report).resolve()
    if not report.is_file():
        sys.exit(f"ERROR: report not found: {report}")
    title, meta, sections = parse_report(report.read_text(encoding="utf-8"))
    missing = [SECTIONS[k] for k in SECTIONS if k not in sections]
    if missing:
        sys.exit(f"ERROR: report.md is missing sections: {', '.join(missing)}")

    doc = Document()
    doc.styles["Normal"].font.name = "Calibri"
    doc.styles["Normal"].font.size = Pt(10.5)
    doc.add_heading(title.replace("Troubleshooting Report", "Troubleshooting Summary", 1), level=0)
    if meta:
        p = doc.add_paragraph()
        run = p.add_run(meta)
        run.italic = True
        run.font.size = Pt(9)
        run.font.color.rgb = RGBColor(0x59, 0x59, 0x59)
    for key, heading in SECTIONS.items():
        doc.add_heading(heading, level=1)
        render(doc, sections[key])
    note = doc.add_paragraph()
    note.add_run(
        "AI-assisted analysis. Verify findings against the cited file:line evidence in report.md before acting."
    ).italic = True

    out = Path(args.out).resolve() if args.out else report.with_name("summary.docx")
    doc.save(out)
    print(f"DOCX: {out}")


if __name__ == "__main__":
    main()
