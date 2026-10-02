#!/usr/bin/env python3
"""Pre-scan a folder tree of system logs, configs and spreadsheets and write a digest for the Log Analyzer agent.

Usage:
    python tools/scan_folder.py "<folder to analyze>" [--out reports] [--dayfirst] [--gap-minutes 10] [--max-rows 5000]

Outputs (in <out>/<folder>_<timestamp>/):
    digest.md       human/agent-readable summary of errors, anomalies, timeline, config issues
    findings.json   full machine-readable results
    extracted/      text dumps of Excel workbooks (so they can be read like any text file)
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

try:
    from defusedxml import ElementTree as ET  # safer XML parsing when available
except ImportError:
    import xml.etree.ElementTree as ET

HERE = Path(__file__).resolve().parent

CONFIG_EXT = {".ini", ".cfg", ".conf", ".config", ".xml", ".json", ".yaml", ".yml",
              ".properties", ".reg", ".toml", ".settings", ".inf"}
WORKBOOK_EXT = {".xlsx", ".xlsm", ".xls"}
ARCHIVE_EXT = {".zip", ".7z", ".rar", ".gz", ".tar", ".cab"}
BINARY_EXT = {".evtx", ".dmp", ".mdmp", ".exe", ".dll", ".sys", ".png", ".jpg", ".jpeg", ".bmp", ".gif",
              ".pdf", ".mdb", ".accdb", ".db", ".sqlite", ".bak", ".docx", ".doc", ".pptx", ".msi"}

SEVERITIES = ("fatal", "error", "warning")
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
EXCEL_ERRORS = {"#N/A", "#REF!", "#VALUE!", "#DIV/0!", "#NAME?", "#NUM!", "#NULL!"}

MAX_LINE = 300
MAX_MARKERS = 3000

SECRET_KEY = re.compile(r"pass(word|wd)?|pwd|secret|token|api[_-]?key|credential|connectionstring|private", re.I)
PLACEHOLDER = re.compile(r"^(todo|tbd|changeme|change_me|xxx+|<[^>]*>|\$\{[^}]*\})$", re.I)

TS_PATTERNS = [
    (re.compile(r"(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})[ T_]+(\d{1,2}):(\d{2}):(\d{2})"), "ymd"),
    (re.compile(r"(\d{1,2})[/.-](\d{1,2})[/.-](\d{4})[ ,T]+(\d{1,2}):(\d{2}):(\d{2})(?:[.,]\d+)?\s*([AaPp][Mm])?"), "mdy"),
    (re.compile(r"(\d{1,2})[- ]([A-Za-z]{3})[- ](\d{4})[ :]+(\d{1,2}):(\d{2}):(\d{2})"), "dmony"),
]
MONTHS = {m: i for i, m in enumerate(["jan", "feb", "mar", "apr", "may", "jun",
                                      "jul", "aug", "sep", "oct", "nov", "dec"], 1)}

GUID = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
NUM = re.compile(r"(?<![0-9A-Za-z_])\d+(?:\.\d+)?")
CODE_CTX = re.compile(r"(code|error|err|status|alarm|fault|event)\s*[:=#]?\s*$", re.I)
WS = re.compile(r"\s+")


def load_patterns() -> dict:
    data = json.loads((HERE / "patterns.json").read_text(encoding="utf-8"))
    return {k: re.compile("|".join(f"(?:{p})" for p in data[k]), re.I)
            for k in ("fatal", "error", "warning", "ignore", "markers")}


def clip(s: str, n: int = MAX_LINE) -> str:
    s = s.strip()
    return s if len(s) <= n else s[: n - 3] + "..."


def md(s: str, n: int = MAX_LINE) -> str:
    return clip(str(s), n).replace("|", "\\|").replace("\n", " ")


def fmt_ts(ts) -> str:
    return ts.isoformat(sep=" ") if ts else "-"


def _keep_codes(m: re.Match) -> str:
    pre = m.string[max(0, m.start() - 15):m.start()]
    return m.group(0) if CODE_CTX.search(pre) else "#"


def signature(text: str) -> str:
    s = GUID.sub("<guid>", text)
    s = NUM.sub(_keep_codes, s)
    return WS.sub(" ", s).strip()[:200]


def parse_ts(line: str, dayfirst: bool):
    head = line[:80]
    for rx, kind in TS_PATTERNS:
        m = rx.search(head)
        if not m:
            continue
        g = m.groups()
        try:
            if kind == "ymd":
                y, mo, d = int(g[0]), int(g[1]), int(g[2])
            elif kind == "mdy":
                a, b, y = int(g[0]), int(g[1]), int(g[2])
                mo, d = (b, a) if (a > 12 or dayfirst) else (a, b)
            else:
                d, mo, y = int(g[0]), MONTHS.get(g[1].lower(), 0), int(g[2])
            h, mi, se = int(g[3]), int(g[4]), int(g[5])
            if kind == "mdy" and g[6]:
                h = h % 12 + (12 if g[6].lower() == "pm" else 0)
            return dt.datetime(y, mo, d, h, mi, se), m.end()
        except ValueError:
            continue
    return None, 0


def sniff_encoding(path: Path):
    """Return a text encoding for the file, or None if it looks binary."""
    with open(path, "rb") as f:
        head = f.read(8192)
    if head.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig"
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "utf-16"
    if b"\x00" in head:
        return "utf-16-le" if head[1::2].count(0) > len(head) // 4 else None
    try:
        head.decode("utf-8")
        return "utf-8"
    except UnicodeDecodeError as e:
        return "utf-8" if e.start >= len(head) - 4 else "cp1252"


class Stats:
    def __init__(self, pat: dict, args):
        self.pat = pat
        self.args = args
        self.sigs: dict = {}
        self.markers: list = []
        self.per_minute: Counter = Counter()
        self.per_minute_sigs: dict = defaultdict(Counter)
        self.files: list = []
        self.skipped: list = []
        self.configs: dict = {}
        self.config_issues: list = []
        self.sheets: list = []

    def marker(self, ts, rel, n, text):
        if len(self.markers) < MAX_MARKERS:
            self.markers.append({"ts": ts, "file": rel, "line": n, "text": clip(text)})

    def line(self, rel, n, line, ts, body=None):
        clean = self.pat["ignore"].sub(" ", line)
        sev = next((s for s in SEVERITIES if self.pat[s].search(clean)), None)
        if sev is None:
            if self.pat["markers"].search(line):
                self.marker(ts, rel, n, line)
            return None
        sig = signature(body if body is not None else line)
        ev = {"ts": ts, "file": rel, "line": n, "text": clip(line)}
        rec = self.sigs.get((sev, sig))
        if rec is None:
            self.sigs[(sev, sig)] = {"severity": sev, "signature": sig, "count": 1,
                                     "files": {rel}, "first": ev, "last": ev}
        else:
            rec["count"] += 1
            rec["files"].add(rel)
            if ts and (rec["first"]["ts"] is None or ts < rec["first"]["ts"]):
                rec["first"] = ev
            if ts is None or rec["last"]["ts"] is None or ts >= rec["last"]["ts"]:
                rec["last"] = ev
        if ts and sev != "warning":
            minute = ts.replace(second=0, microsecond=0)
            self.per_minute[minute] += 1
            self.per_minute_sigs[minute][sig] += 1
        return sev


def file_info(path: Path, rel: str, kind: str) -> dict:
    return {"path": rel, "type": kind, "size": path.stat().st_size, "lines": 0,
            "fatal": 0, "error": 0, "warning": 0, "first_ts": None, "last_ts": None,
            "largest_gaps": [], "clock_resets": 0}


def scan_text(path: Path, rel: str, kind: str, st: Stats, enc: str):
    info = file_info(path, rel, kind)
    prev = None
    gaps = []
    n = 0
    with open(path, encoding=enc, errors="replace") as f:
        for n, raw in enumerate(f, 1):
            line = raw.rstrip("\r\n")
            if not line.strip():
                continue
            ts, end = parse_ts(line, st.args.dayfirst)
            if ts:
                if prev:
                    delta = (ts - prev).total_seconds()
                    if delta < -60:
                        info["clock_resets"] += 1
                        st.marker(ts, rel, n, f"[time went backwards from {fmt_ts(prev)}] {line}")
                    elif delta >= st.args.gap_minutes * 60:
                        gaps.append({"minutes": round(delta / 60, 1), "from": prev, "to": ts, "line": n})
                info["first_ts"] = info["first_ts"] or ts
                info["last_ts"] = ts if not info["last_ts"] or ts > info["last_ts"] else info["last_ts"]
                prev = ts
            sev = st.line(rel, n, line, ts or prev, line[end:] if ts else line)
            if sev:
                info[sev] += 1
    info["lines"] = n
    info["largest_gaps"] = sorted(gaps, key=lambda g: -g["minutes"])[:5]
    st.files.append(info)


def dump_sheets(path: Path, rel: str, st: Stats, extract_dir: Path, sheets_iter):
    info = file_info(path, rel, "workbook")
    target = extract_dir / (rel + ".txt")
    target.parent.mkdir(parents=True, exist_ok=True)
    with open(target, "w", encoding="utf-8") as out:
        for name, rows in sheets_iter:
            label = f"{rel}#{name}"
            nrows, truncated, errs = 0, False, Counter()
            out.write(f"\n=== Sheet: {name} === (columns: row number, then cell values separated by TAB)\n")
            for r, row in enumerate(rows, 1):
                if r > st.args.max_rows:
                    truncated = True
                    break
                vals = ["" if v is None else str(v) for v in row]
                while vals and vals[-1] == "":
                    vals.pop()
                if not vals:
                    continue
                nrows += 1
                errs.update(v for v in vals if v in EXCEL_ERRORS)
                ts = next((v for v in row if isinstance(v, dt.datetime)), None)
                text = "\t".join(vals)
                out.write(f"{r}\t{text}\n")
                sev = st.line(label, r, text, ts)
                if sev:
                    info[sev] += 1
            info["lines"] += nrows
            st.sheets.append({"file": rel, "sheet": name, "rows": nrows, "truncated": truncated,
                              "excel_errors": dict(errs), "extracted": str(target)})
    st.files.append(info)


def scan_workbook(path: Path, rel: str, st: Stats, extract_dir: Path):
    if path.suffix.lower() == ".xls":
        try:
            import xlrd
        except ImportError:
            st.skipped.append({"path": rel, "reason": "xlrd not installed (pip install -r tools/requirements.txt)"})
            return
        book = xlrd.open_workbook(str(path), on_demand=True)
        try:
            dump_sheets(path, rel, st, extract_dir,
                        ((sh.name, (sh.row_values(i) for i in range(sh.nrows))) for sh in book.sheets()))
        finally:
            book.release_resources()
        return
    try:
        import openpyxl
    except ImportError:
        st.skipped.append({"path": rel, "reason": "openpyxl not installed (pip install -r tools/requirements.txt)"})
        return
    wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
    try:
        dump_sheets(path, rel, st, extract_dir,
                    ((ws.title, ws.iter_rows(values_only=True)) for ws in wb.worksheets))
    finally:
        wb.close()


def flatten(o, p=""):
    if isinstance(o, dict):
        for k, v in o.items():
            yield from flatten(v, f"{p}.{k}" if p else str(k))
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from flatten(v, f"{p}[{i}]")
    else:
        yield p, "" if o is None else str(o)


def xml_pairs(elem, prefix=""):
    tag = elem.tag.split("}")[-1] if isinstance(elem.tag, str) else "node"
    path = f"{prefix}/{tag}"
    attrs = dict(elem.attrib)
    if "key" in attrs and "value" in attrs:
        yield f"{path}[{attrs['key']}]", attrs["value"]
    else:
        for a, v in attrs.items():
            yield f"{path}@{a}", v
    children = list(elem)
    if not children and elem.text and elem.text.strip():
        yield path, elem.text.strip()
    for c in children:
        yield from xml_pairs(c, path)


def kv_lines(text: str):
    section = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";", "//")):
            continue
        m = re.match(r"^\[(.+)\]$", line)
        if m:
            section = m.group(1).strip() + "."
            continue
        m = re.match(r"^([^=:#;]+?)\s*[=:]\s*(.*)$", line)
        if m:
            yield section + m.group(1).strip(), m.group(2).strip().strip('"')


def parse_config(text: str, path: Path):
    ext = path.suffix.lower()
    err = None
    pairs = None
    try:
        if ext == ".json":
            pairs = list(flatten(json.loads(text)))
        elif ext in (".xml", ".config") or text.lstrip("\ufeff \t\r\n").startswith("<"):
            pairs = list(xml_pairs(ET.parse(str(path)).getroot()))
    except Exception as e:  # malformed config is itself a finding
        err = f"{type(e).__name__}: {e}"
    if pairs is None:
        pairs = list(kv_lines(text))
    kv = {}
    for k, v in pairs:
        key, i = k, 2
        while key in kv:
            key, i = f"{k}#{i}", i + 1
        kv[key] = v
    return kv, err


def scan_config(path: Path, rel: str, st: Stats, enc: str):
    info = file_info(path, rel, "config")
    text = path.read_text(encoding=enc, errors="replace")
    info["lines"] = text.count("\n") + 1
    kv, err = parse_config(text, path)
    if err:
        st.config_issues.append({"file": rel, "issue": "parse error (possibly malformed)", "detail": clip(err)})
    kv = {k: ("***" if SECRET_KEY.search(k) and v else v) for k, v in kv.items()}
    info["keys"] = len(kv)
    empties = [k for k, v in kv.items() if v == ""]
    if empties:
        st.config_issues.append({"file": rel, "issue": f"{len(empties)} empty value(s)",
                                 "detail": ", ".join(empties[:15]) + (" ..." if len(empties) > 15 else "")})
    for k, v in kv.items():
        if PLACEHOLDER.match(v):
            st.config_issues.append({"file": rel, "issue": "placeholder value", "detail": f"{k} = {v}"})
    st.configs[rel] = kv
    st.files.append(info)


def compare_configs(configs: dict):
    by_name = defaultdict(list)
    for rel in configs:
        by_name[Path(rel).name.lower()].append(rel)
    conflicts, missing = [], []
    for name, rels in by_name.items():
        if len(rels) < 2:
            continue
        keys = set().union(*(configs[r].keys() for r in rels))
        for k in sorted(keys):
            present = {r: configs[r][k] for r in rels if k in configs[r]}
            if len(set(present.values())) > 1:
                conflicts.append({"file_name": name, "key": k, "values": present})
            if 0 < len(present) < len(rels):
                missing.append({"file_name": name, "key": k, "missing_in": [r for r in rels if r not in present]})
    return conflicts, missing


def write_digest(out_dir: Path, root: Path, st: Stats, conflicts, missing, started):
    sigs = sorted(st.sigs.values(), key=lambda r: (SEV_RANK[r["severity"]], -r["count"]))
    kinds = Counter(f["type"] for f in st.files)
    stamps = [t for f in st.files for t in (f["first_ts"], f["last_ts"]) if t]
    tot = Counter()
    for f in st.files:
        tot.update({s: f[s] for s in SEVERITIES})
    bursts = [(m, c) for m, c in st.per_minute.most_common(10) if c >= 5]

    L = [f"# Scan digest: {root}", "",
         f"- Generated: {started:%Y-%m-%d %H:%M:%S} (scan took {(dt.datetime.now() - started).seconds}s)",
         f"- Files scanned: {len(st.files)} ({', '.join(f'{k}: {v}' for k, v in kinds.items()) or 'none'}); skipped: {len(st.skipped)}",
         f"- Total size scanned: {sum(f['size'] for f in st.files) / 1_048_576:.1f} MB",
         f"- Time range in data: {fmt_ts(min(stamps)) if stamps else '-'} -> {fmt_ts(max(stamps)) if stamps else '-'}",
         f"- Matched lines: fatal {tot['fatal']}, error {tot['error']}, warning {tot['warning']}; "
         f"distinct signatures: {len(sigs)}",
         f"- Date format assumption for ambiguous dates: {'day/month' if st.args.dayfirst else 'month/day'} "
         "(rerun with --dayfirst if wrong)",
         "- References are `path:line` (1-based). Workbook refs are `path#sheet:row`; "
         "read workbooks via their text dump in `extracted/`.", ""]

    L += ["## 1. Top error signatures (fatal/error first, then by count)", "",
          "| # | Sev | Count | Files | First seen | Last seen | First occurrence | Example |",
          "|---|-----|------:|------:|------------|-----------|------------------|---------|"]
    for i, r in enumerate([s for s in sigs if s["severity"] != "warning"][:60], 1):
        L.append(f"| E{i} | {r['severity']} | {r['count']} | {len(r['files'])} | {fmt_ts(r['first']['ts'])} | "
                 f"{fmt_ts(r['last']['ts'])} | `{md(r['first']['file'], 80)}:{r['first']['line']}` | {md(r['first']['text'], 200)} |")

    L += ["", "## 2. Top warning signatures", "",
          "| # | Count | Files | First seen | Last seen | First occurrence | Example |",
          "|---|------:|------:|------------|-----------|------------------|---------|"]
    for i, r in enumerate([s for s in sigs if s["severity"] == "warning"][:30], 1):
        L.append(f"| W{i} | {r['count']} | {len(r['files'])} | {fmt_ts(r['first']['ts'])} | {fmt_ts(r['last']['ts'])} | "
                 f"`{md(r['first']['file'], 80)}:{r['first']['line']}` | {md(r['first']['text'], 200)} |")

    first_errs = sorted((s for s in sigs if s["severity"] != "warning" and s["first"]["ts"]),
                        key=lambda r: r["first"]["ts"])[:60]
    L += ["", "## 3. Chronological first occurrence of each fatal/error signature",
          "_The earliest distinct errors are often closest to the root cause; later ones are frequently symptoms._", ""]
    L += [f"- {fmt_ts(r['first']['ts'])} [{r['severity']}] `{md(r['first']['file'], 80)}:{r['first']['line']}` "
          f"(x{r['count']}) {md(r['first']['text'], 220)}" for r in first_errs] or ["- none with timestamps"]

    L += ["", "## 4. Error bursts (minutes with most fatal/error lines)", ""]
    for m, c in bursts:
        top = "; ".join(f"{md(s, 90)} (x{n})" for s, n in st.per_minute_sigs[m].most_common(3))
        L.append(f"- {fmt_ts(m)}: {c} lines -> {top}")
    if not bursts:
        L.append("- no bursts of >=5 errors per minute")

    L += ["", "## 5. State markers (startup / shutdown / restart / login / version / clock jumps)", ""]
    markers = sorted(st.markers, key=lambda x: (x["ts"] is None, x["ts"] or dt.datetime.min))
    L += [f"- {fmt_ts(x['ts'])} `{md(x['file'], 80)}:{x['line']}` {md(x['text'], 200)}" for x in markers[:150]] or ["- none"]
    if len(markers) > 150:
        L.append(f"- ... {len(markers) - 150} more in findings.json")

    L += ["", "## 6. Per-file overview (sorted by fatal+error count)", "",
          "| File | Type | Size KB | Lines | Fatal | Error | Warn | First ts | Last ts | Largest gap (min) | Clock resets |",
          "|------|------|--------:|------:|------:|------:|-----:|----------|---------|------------------:|-------------:|"]
    for f in sorted(st.files, key=lambda f: -(f["fatal"] * 1000 + f["error"]))[:200]:
        gap = f["largest_gaps"][0]["minutes"] if f["largest_gaps"] else ""
        L.append(f"| `{md(f['path'], 100)}` | {f['type']} | {f['size'] // 1024} | {f['lines']} | {f['fatal']} | "
                 f"{f['error']} | {f['warning']} | {fmt_ts(f['first_ts'])} | {fmt_ts(f['last_ts'])} | {gap} | {f['clock_resets']} |")
    if len(st.files) > 200:
        L.append(f"\n_{len(st.files) - 200} more files in findings.json_")

    gaps = sorted(({"file": f["path"], **g} for f in st.files for g in f["largest_gaps"]), key=lambda g: -g["minutes"])[:20]
    L += ["", f"## 7. Logging gaps (>= {st.args.gap_minutes} min without log lines)", ""]
    L += [f"- {g['minutes']} min in `{md(g['file'], 100)}` from {fmt_ts(g['from'])} to {fmt_ts(g['to'])} (resumes at line {g['line']})"
          for g in gaps] or ["- none"]

    L += ["", "## 8. Configuration findings", "", f"Config files parsed: {len(st.configs)} (secret-like values masked as ***)", ""]
    L += ["### Issues", ""] + ([f"- `{md(c['file'], 100)}`: {c['issue']} - {md(c['detail'], 250)}" for c in st.config_issues[:100]] or ["- none"])
    L += ["", "### Same-named config files with different values", ""]
    for c in conflicts[:80]:
        vals = "; ".join(f"`{md(r, 80)}` = {md(v, 60)}" for r, v in c["values"].items())
        L.append(f"- **{md(c['file_name'])}** `{md(c['key'], 120)}`: {vals}")
    if not conflicts:
        L.append("- none")
    L += ["", "### Keys present in some copies but missing in others", ""]
    L += [f"- **{md(m['file_name'])}** `{md(m['key'], 120)}` missing in: {', '.join(md(r, 80) for r in m['missing_in'])}"
          for m in missing[:60]] or ["- none"]

    L += ["", "## 9. Workbooks", ""]
    L += [f"- `{md(s['file'], 100)}#{md(s['sheet'], 50)}`: {s['rows']} rows{' (TRUNCATED)' if s['truncated'] else ''}"
          f"{', Excel errors ' + str(s['excel_errors']) if s['excel_errors'] else ''} -> `{s['extracted']}`"
          for s in st.sheets] or ["- none"]

    L += ["", "## 10. Skipped / unsupported files", ""]
    reasons = Counter(s["reason"] for s in st.skipped)
    L += [f"- {r}: {n}" for r, n in reasons.most_common()] or ["- none"]
    L += [f"  - `{md(s['path'], 120)}` ({s['reason']})" for s in st.skipped[:50]]

    (out_dir / "digest.md").write_text("\n".join(L) + "\n", encoding="utf-8")

    def enc(o):
        if isinstance(o, (dt.datetime, dt.date)):
            return o.isoformat()
        if isinstance(o, set):
            return sorted(o)
        return str(o)

    findings = {"root": str(root), "generated": started, "files": st.files, "signatures": sigs,
                "markers": markers, "bursts": [{"minute": m, "count": c} for m, c in bursts],
                "config_issues": st.config_issues, "config_conflicts": conflicts, "config_missing_keys": missing,
                "workbooks": st.sheets, "skipped": st.skipped}
    (out_dir / "findings.json").write_text(json.dumps(findings, default=enc, indent=1), encoding="utf-8")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("folder", help="Folder to analyze (scanned recursively, never modified)")
    ap.add_argument("--out", default=str(HERE.parent / "reports"), help="Where to write results (default: ./reports)")
    ap.add_argument("--dayfirst", action="store_true", help="Treat ambiguous dates like 03/04/2025 as day/month")
    ap.add_argument("--gap-minutes", type=float, default=10, help="Report logging gaps at least this long")
    ap.add_argument("--max-rows", type=int, default=5000, help="Max rows per worksheet to extract")
    args = ap.parse_args()

    root = Path(args.folder).expanduser().resolve()
    if not root.is_dir():
        sys.exit(f"ERROR: folder not found: {root}")
    started = dt.datetime.now()
    safe = re.sub(r"[^\w.-]+", "_", root.name) or "scan"
    out_dir = Path(args.out).resolve() / f"{safe}_{started:%Y%m%d_%H%M%S}"
    extract_dir = out_dir / "extracted"
    out_dir.mkdir(parents=True, exist_ok=True)

    st = Stats(load_patterns(), args)
    for path in sorted(root.rglob("*")):
        if not path.is_file() or out_dir in path.parents:
            continue
        rel = path.relative_to(root).as_posix()
        ext = path.suffix.lower()
        try:
            if ext in WORKBOOK_EXT:
                scan_workbook(path, rel, st, extract_dir)
            elif ext in ARCHIVE_EXT:
                st.skipped.append({"path": rel, "reason": "archive - extract it first to include its contents"})
            elif ext in BINARY_EXT:
                st.skipped.append({"path": rel, "reason": f"binary/unsupported type ({ext})"})
            else:
                enc = sniff_encoding(path)
                if enc is None:
                    st.skipped.append({"path": rel, "reason": "binary content"})
                elif ext in CONFIG_EXT:
                    scan_config(path, rel, st, enc)
                else:
                    scan_text(path, rel, "csv" if ext in (".csv", ".tsv") else "log/text", st, enc)
        except Exception as e:
            st.skipped.append({"path": rel, "reason": f"read error: {type(e).__name__}: {clip(str(e), 150)}"})

    conflicts, missing = compare_configs(st.configs)
    write_digest(out_dir, root, st, conflicts, missing, started)
    print(f"Scanned {len(st.files)} files, skipped {len(st.skipped)}, {len(st.sigs)} distinct signatures.")
    print(f"OUTPUT_DIR: {out_dir}")
    print(f"DIGEST: {out_dir / 'digest.md'}")


if __name__ == "__main__":
    main()
