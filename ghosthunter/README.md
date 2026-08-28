# GhostHunter

**GhostHunter is a lightweight Windows file-forensics tool that analyzes files for suspicious extensions, signature mismatches, unusual filenames, executable characteristics, entropy anomalies, and other static indicators.**

GhostHunter answers one question about any file: **"Does this file look like what it claims to be?"**

It never executes, modifies, deletes, quarantines, or uploads the files it examines. Every finding is explainable — GhostHunter always tells you *why* a file was flagged, never just *that* it was.

> GhostHunter is a defensive static-analysis and forensic utility.
> A suspicious score does not prove that a file is malicious.
> Use the tool only on systems and files you are authorized to examine.

---

## Features

- **File signature (magic-byte) detection** — identifies real file type regardless of extension
- **Extension mismatch detection** — flags `holiday.jpg` that's secretly a ZIP
- **Double extension detection** — catches `invoice.pdf.exe`, `resume.pdf.lnk`, etc.
- **Suspicious extension classification** — executables, scripts, installers, shortcuts
- **Hidden / system / read-only attribute detection**
- **Suspicious location awareness** — Downloads, Temp, AppData, Startup, Recycle Bin
- **Shannon entropy analysis** — flags packed/encrypted/compressed content
- **PE (EXE/DLL) static analysis** — architecture, sections, imports, publisher metadata, section entropy (via `pefile`, never executed)
- **Script static analysis** — pattern-based indicators in `.ps1`/`.bat`/`.vbs`/`.js`/etc. (never executed)
- **Safe archive inspection** — lists ZIP contents without extracting, with zip-bomb protection
- **Unusual filename heuristics** — hidden Unicode, RTL-override tricks, trailing dots, excessive length
- **Recently-created file tracking** — `--recent 24` or `--recent 7d`
- **Explainable 0–100 risk scoring** with every contributing factor recorded
- **SQLite persistence**, **offline HTML reports**, **JSON export**, **CSV export**
- **Demo mode** — see the tool in action on synthetic data, no real files touched

---

## Installation

Requires **Python 3.11+**.

```bash
git clone https://github.com/yourname/ghosthunter.git
cd ghosthunter
pip install -r requirements.txt
pip install -e .
```

This installs the `ghosthunter` command. You can also run it without installing:

```bash
python -m ghosthunter --help
```

---

## Usage

```bash
ghosthunter scan Downloads
ghosthunter scan "C:\Users\User\Downloads"
ghosthunter scan . --no-recursive
ghosthunter scan Downloads --recent 24
ghosthunter scan Downloads --no-hash
ghosthunter file "C:\Users\User\Downloads\invoice.pdf.exe"
ghosthunter investigate
ghosthunter hash "C:\Users\User\Downloads\file.exe"
ghosthunter demo
ghosthunter report --format html
ghosthunter report --format json
ghosthunter export --format csv
```

### Example scan

```
Downloads/
├── invoice.pdf
├── invoice.pdf.exe
├── photo.jpg
├── update.ps1
└── normal.zip
```

```
HIGH RISK
────────────────────────────────────────────
invoice.pdf.exe

Extension: .exe
Detected: PE Executable

Reasons:
• Double extension ending in executable/script type
• Executable/script located in Downloads
• Executable/script created or modified very recently

SHA256: 96b5d74d79587db679756bb33a34a05335e8337c3efc1978989a78263cae61
```

```
GHOSTHUNTER SCAN COMPLETE
════════════════════════════════════
Files scanned:          5
Files skipped:          0
Executables:             1
Scripts:                 1
Archives:                2

Low risk:                3
Medium risk:             1
High risk:               1
Critical risk:           0

Suspicious findings:     2
```

---

## CLI commands

| Command | Description |
|---|---|
| `ghosthunter scan <path>` | Recursively scan a file or directory |
| `ghosthunter scan <path> --no-recursive` | Scan only the top-level directory |
| `ghosthunter scan <path> --no-hash` | Skip SHA-256 hashing for speed |
| `ghosthunter scan <path> --recent 24` | Only highlight files from the last 24 hours (`7d` also works) |
| `ghosthunter scan <path> --max-size 500MB` | Skip files above a size limit |
| `ghosthunter file <path>` | Analyze one file and print full details |
| `ghosthunter investigate` | Interactive single-file investigation prompt |
| `ghosthunter hash <path>` | SHA-256 (and optional MD5) hash, streamed in chunks |
| `ghosthunter report --format html\|json` | Generate an offline report from the last scan |
| `ghosthunter export --format csv` | Export findings to CSV |
| `ghosthunter demo` | Run against synthetic data — no real files touched |
| `ghosthunter version` | Show version |

---

## Risk scoring

Scores are additive, capped at 100, and every contributing factor is stored and shown:

| Score | Level |
|---|---|
| 0–24 | LOW |
| 25–49 | MEDIUM |
| 50–74 | HIGH |
| 75–100 | CRITICAL |

Example factors: double extension (+20), extension/signature mismatch (+20), executable in Startup (+20), executable in Downloads (+15), hidden executable (+10), recently created executable (+10), suspicious script indicators (up to +20), high PE section entropy (+10), missing PE publisher metadata (+8).

GhostHunter never produces an automatic "this is malware" verdict — only an explainable, reviewable score.

---

## Supported file formats

**Executables:** EXE, DLL, SYS (PE format)
**Documents:** PDF, DOC/XLS/PPT (legacy OLE), DOCX/XLSX/PPTX (ZIP-based)
**Images:** JPEG, PNG, GIF, BMP, WEBP, ICO
**Archives:** ZIP, RAR, 7-Zip, GZIP, Windows Cabinet
**Other:** Windows Shortcut (LNK), MSI, ISO, SQLite, WAV, MP3, MP4

New signatures can be added in `src/ghosthunter/detectors/signatures.py`.

---

## Architecture

```
ghosthunter/
├── src/ghosthunter/
│   ├── cli.py            # Typer CLI: scan, file, investigate, hash, report, export, demo
│   ├── scanner.py         # Orchestrates all detectors per file / per directory
│   ├── models.py          # FileRecord, RiskFactor, ScanSummary dataclasses
│   ├── config.py          # config.json loading with sensible defaults
│   ├── detectors/         # signatures, extensions, filenames, entropy, pe, scripts, archives
│   ├── analysis/          # metadata collection + explainable risk scoring
│   ├── database/          # SQLite schema + access layer
│   ├── reports/           # HTML (Jinja2), JSON, CSV generators
│   └── utils/             # chunked hashing, timestamp parsing, Windows attributes
├── templates/report.html  # Offline HTML report template
├── tests/                 # pytest unit tests (42 tests, synthetic data only)
└── config.json            # Default configuration
```

---

## Privacy

GhostHunter works entirely **offline**. It:

- Never uploads files or hashes to any external service by default
- Never executes, modifies, renames, deletes, or quarantines files
- Never disables security controls or modifies the registry
- Stores only metadata and findings locally in SQLite — never file contents

An optional `ghosthunter lookup <hash>` VirusTotal integration may be added in a future version; it would require the user's own API key and would never upload the file automatically. It is intentionally **not** included in v1 to keep the core tool fully offline by default.

---

## Limitations

- GhostHunter is **not antivirus software** and does not remove or quarantine anything
- A suspicious score is a static heuristic indicator, **not proof of maliciousness**
- Heuristics can and will produce **false positives** on legitimate software
- Some checks (hidden/system attributes, Startup folder paths) are most meaningful on Windows; on other platforms GhostHunter falls back to POSIX conventions for development purposes
- RAR/7-Zip/ISO signature detection is magic-byte only — full content inspection for these formats is not implemented in v1

---

## Testing

```bash
pytest
```

42 tests covering signature detection, extension mismatch, double-extension detection, entropy calculation, risk scoring, SHA-256 hashing, and end-to-end scanner behavior — all using temporary/synthetic files, never real malware samples.

---

## Future improvements

- Optional VirusTotal hash lookup (`ghosthunter lookup`) with user-supplied API key
- RAR/7-Zip full member listing (currently magic-byte detection only)
- YARA rule integration for community-maintained static indicators
- Scheduled/background scanning with a lightweight tray notifier

---

## License

MIT — see [LICENSE](LICENSE).
