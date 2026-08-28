# GhostHunter

GhostHunter is a Windows file forensics and static analysis tool for identifying suspicious files and unusual file characteristics.

It analyzes files without executing or modifying them and provides a risk score based on multiple static indicators.

## Features

* File metadata analysis
* SHA-256 and MD5 hashing
* File signature detection
* Extension and signature mismatch detection
* Double extension detection
* Suspicious extension detection
* Hidden file detection
* Suspicious location detection
* Entropy analysis
* PE file analysis
* Static script analysis
* Archive analysis
* Risk scoring
* SQLite storage
* HTML, JSON, and CSV reports
* Demo mode
* Command-line interface

## Requirements

* Windows
* Python 3.11 or newer

## Installation

Clone the repository:

```bash
git clone https://github.com/lakjos49/ghosthunter.git
cd ghosthunter
```

Create a virtual environment:

```powershell
python -m venv .venv
```

Activate it:

```powershell
.venv\Scripts\Activate.ps1
```

Install dependencies:

```powershell
pip install -r requirements.txt
pip install -e .
```

## Usage

Show help:

```powershell
ghosthunter --help
```

Scan a directory:

```powershell
ghosthunter scan "C:\Users\User\Downloads"
```

Scan without calculating hashes:

```powershell
ghosthunter scan "C:\Users\User\Downloads" --no-hash
```

Analyze a single file:

```powershell
ghosthunter file "C:\Users\User\Downloads\example.exe"
```

Calculate a file hash:

```powershell
ghosthunter hash "C:\Users\User\Downloads\example.exe"
```

Run demo mode:

```powershell
ghosthunter demo
```

Generate an HTML report:

```powershell
ghosthunter report --format html
```

Generate a JSON report:

```powershell
ghosthunter report --format json
```

Export findings as CSV:

```powershell
ghosthunter export --format csv
```

## Risk Levels

|  Score | Level    |
| -----: | -------- |
|   0-24 | Low      |
|  25-49 | Medium   |
|  50-74 | High     |
| 75-100 | Critical |

The risk score is based on static heuristics such as extension mismatches, double extensions, executable locations, suspicious scripts, entropy, and file attributes.

A high score does not prove that a file is malicious.

## Example

```text
GHOSTHUNTER SCAN COMPLETE

Files scanned:       1284
Executables:           31
Scripts:               17
Archives:              44
Suspicious files:      19

Highest risk: HIGH
```

A suspicious file may produce findings such as:

```text
invoice.pdf.exe

Detected type: PE Executable
Risk: HIGH

Reasons:
- Double extension
- Executable file
- Located in Downloads
- Recently created
```

## Reports

Reports are generated in the `reports` directory.

Supported formats:

* HTML
* JSON
* CSV

HTML reports can be opened locally in a web browser and do not require an internet connection.

## Safety

GhostHunter performs static analysis only.

It does not:

* Execute files
* Execute scripts
* Modify files
* Delete files
* Quarantine files
* Extract passwords
* Disable security software
* Upload files
* Modify system settings

Use GhostHunter only on systems and files you are authorized to analyze.

## Limitations

Detection is based on static analysis and heuristics. The tool can produce false positives and false negatives.

Available file metadata and Windows artifacts may vary depending on:

* Windows version
* User permissions
* File permissions
* File format
* Browser configuration

GhostHunter is not an antivirus or malware detection engine.

## Testing

Run:

```powershell
pytest
```

## Project Structure

```text
ghosthunter/
├── src/
│   └── ghosthunter/
├── tests/
├── templates/
├── reports/
├── data/
├── requirements.txt
├── pyproject.toml
├── config.json
├── LICENSE
└── README.md
```

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
