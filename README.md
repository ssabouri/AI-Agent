# Access Log Analyzer (VS Code + GitHub Copilot agent)

An AI agent that scans a folder of Access system logs, configuration files, Excel/CSV/text files (including subfolders), finds errors and anomalies, correlates them across files, identifies probable root causes, and writes a troubleshooting report with a prioritized action plan.

## How it works
1. `tools/scan_folder.py` pre-scans the folder quickly and deterministically (handles large logs, Excel, UTF-16, nested folders) and writes `digest.md`, `findings.json` and text dumps of workbooks to `reports/<folder>_<timestamp>/`.
2. The **Access Log Analyzer** Copilot agent reads the digest, opens the original files around the key lines, correlates evidence, and writes `report.md` in the same output folder.
3. `tools/make_summary_docx.py` turns `report.md` into `summary.docx` (executive summary, top findings, root cause analysis, action plan) for sharing with customers or colleagues. Run it manually with `python tools/make_summary_docx.py "<output folder>/report.md"`.

The analyzed folder is never modified.

## Setup (once per person)
1. Install [VS Code](https://code.visualstudio.com/) with the GitHub Copilot extension, and Python 3.9+.
2. Get this folder (shared OneDrive folder or Git repo).
3. Install dependencies:
   ```
   python -m pip install -r tools/requirements.txt
   ```
4. In VS Code: **File > Open Folder...** and open this folder (the agent relies on `.github/` and `tools/` being in the workspace).

## Usage
- **Option A:** In Copilot Chat, pick **Access Log Analyzer** from the agent dropdown, then type e.g.
  `Analyze C:\Data\Run_2026-09-28 — run aborted around 14:30`
- **Option B:** In Copilot Chat type `/analyze-logs` and fill in the folder path and optional context.

VS Code may ask permission to read files outside the workspace or to run the scanner — allow it.
Tip: to avoid those prompts, copy the case folder into `cases/` inside this workspace.

The scanner can also be run on its own:
```
python tools/scan_folder.py "C:\path\to\folder" [--dayfirst] [--gap-minutes 10] [--max-rows 5000]
```

## Customizing
- **Error keywords / instrument error codes:** edit `tools/patterns.json` (regular expressions, case-insensitive).
- **Agent behavior / report format:** edit `.github/agents/access-log-analyzer.agent.md`.
- Zip/7z archives are not scanned — extract them first. Windows `.evtx` files: export to `.txt`/`.csv` in Event Viewer first.

## Data handling
- Results under `reports/` may contain customer or instrument data; they are excluded from Git (`.gitignore`). Share reports only through approved channels.
- Secret-like config values (passwords, tokens, keys, connection strings) are masked in the scan output.
- AI output is decision support — verify findings against the cited `file:line` evidence before acting.
