"""GhostHunter command-line interface."""
from __future__ import annotations

import datetime
import json
import random
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.progress import BarColumn, Progress, TextColumn, TimeElapsedColumn
from rich.table import Table
from rich.text import Text

from . import __version__
from .config import Config
from .database.database import Database
from .models import ArchiveInfo, FileRecord, PEInfo, RiskFactor, RiskLevel, ScanSummary, ScriptInfo
from .reports.csv_report import write_csv_report
from .reports.html import write_html_report
from .reports.json_report import build_json_report, write_json_report
from .scanner import GhostHunterScanner, ScanOptions
from .utils.timestamps import parse_recent_window

app = typer.Typer(add_completion=False, help="GhostHunter — local file forensics and suspicious file scanner.")
console = Console()

_RISK_COLORS = {
    RiskLevel.LOW: "green",
    RiskLevel.MEDIUM: "yellow",
    RiskLevel.HIGH: "orange3",
    RiskLevel.CRITICAL: "bold red",
}

BANNER = r"""
╔══════════════════════════════════════════════╗
║                 GHOSTHUNTER                   ║
║          File Forensics & Analysis            ║
╚══════════════════════════════════════════════╝
"""


def _print_banner(quiet: bool) -> None:
    if not quiet:
        console.print(Text(BANNER, style="bold cyan"))


@app.command()
def version() -> None:
    """Show the GhostHunter version."""
    console.print(f"GhostHunter v{__version__}")


@app.command()
def scan(
    path: str = typer.Argument(..., help="File or directory to scan."),
    no_recursive: bool = typer.Option(False, "--no-recursive", help="Only scan the top-level directory."),
    no_hash: bool = typer.Option(False, "--no-hash", help="Disable SHA-256 hashing for speed."),
    md5: bool = typer.Option(False, "--md5", help="Also compute MD5 hashes."),
    recent: Optional[str] = typer.Option(None, "--recent", help="Flag files created/modified within this window, e.g. 24 or 7d."),
    max_size: Optional[str] = typer.Option(None, "--max-size", help="Skip files larger than this, e.g. 500MB."),
    quiet: bool = typer.Option(False, "--quiet", help="Minimal output."),
    verbose: bool = typer.Option(False, "--verbose", help="Show every file, not just suspicious ones."),
    as_json: bool = typer.Option(False, "--json", help="Also write a JSON report after scanning."),
    config_path: str = typer.Option("config.json", "--config", help="Path to config.json."),
) -> None:
    """Scan a file or directory for suspicious file characteristics."""
    _print_banner(quiet)

    cfg = Config.load(config_path)
    recent_hours = parse_recent_window(recent) if recent else None
    max_size_mb = _parse_size_mb(max_size) if max_size else None

    options = ScanOptions(
        recursive=not no_recursive,
        compute_hash=not no_hash,
        compute_md5=md5,
        max_size_mb=max_size_mb,
        recent_hours=recent_hours,
    )
    scanner = GhostHunterScanner(cfg, options)

    target = Path(path)
    if not target.exists():
        console.print(f"[bold red]Path not found:[/bold red] {path}")
        raise typer.Exit(code=1)

    if not quiet:
        console.print(f"[bold]Scanning:[/bold] {target.resolve()}\n")

    suspicious_live: list[FileRecord] = []

    if quiet:
        summary, records = scanner.scan(target)
    else:
        with Progress(
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("{task.completed} files"),
            TimeElapsedColumn(),
            console=console,
        ) as progress:
            task = progress.add_task("Scanning...", total=None)

            def on_progress(file_path: Path, record: FileRecord) -> None:
                progress.update(task, advance=1, description=f"Scanning: {file_path.name[:40]}")
                if not record.skipped and record.risk_score >= cfg.get("risk_thresholds")["medium"]:
                    suspicious_live.append(record)

            summary, records = scanner.scan(target, progress_cb=on_progress)

    # -- persist to SQLite --------------------------------------------------------
    db_path = cfg.get("db_path", "data/ghosthunter.db")
    db = Database(db_path)
    scan_id = db.create_scan(str(target.resolve()), summary.started_at)
    summary.scan_id = scan_id
    for record in records:
        if not record.skipped:
            db.save_file_record(scan_id, record)
    db.finalize_scan(summary)
    db.close()

    if not quiet:
        _print_findings(records, verbose=verbose)
        _print_summary(summary, cfg)

    if as_json:
        out_dir = Path(cfg.get("reports_dir", "reports"))
        out_path = out_dir / f"ghosthunter_{datetime.date.today().isoformat()}.json"
        write_json_report(summary, records, out_path)
        if not quiet:
            console.print(f"\n[bold]JSON report:[/bold] {out_path}")


@app.command()
def file(
    target_path: str = typer.Argument(..., help="Path to a single file to analyze."),
    config_path: str = typer.Option("config.json", "--config", help="Path to config.json."),
) -> None:
    """Analyze a single file and print full details (does not open/execute it)."""
    cfg = Config.load(config_path)
    scanner = GhostHunterScanner(cfg, ScanOptions())
    p = Path(target_path)
    if not p.exists() or not p.is_file():
        console.print(f"[bold red]File not found:[/bold red] {target_path}")
        raise typer.Exit(code=1)
    record = scanner.analyze_file(p)
    _print_full_investigation(record)


@app.command()
def investigate(
    config_path: str = typer.Option("config.json", "--config", help="Path to config.json."),
) -> None:
    """Interactively select a file and view a detailed forensic breakdown."""
    _print_banner(False)
    target_path = typer.prompt("File to investigate")
    p = Path(target_path)
    if not p.exists() or not p.is_file():
        console.print(f"[bold red]File not found:[/bold red] {target_path}")
        raise typer.Exit(code=1)
    cfg = Config.load(config_path)
    scanner = GhostHunterScanner(cfg, ScanOptions())
    record = scanner.analyze_file(p)
    _print_full_investigation(record)


@app.command()
def hash(
    target_path: str = typer.Argument(..., help="Path to a file to hash."),
    md5: bool = typer.Option(False, "--md5", help="Also compute MD5."),
) -> None:
    """Compute SHA-256 (and optionally MD5) for a file, streamed in chunks."""
    from .utils.hashing import hash_file
    p = Path(target_path)
    if not p.exists() or not p.is_file():
        console.print(f"[bold red]File not found:[/bold red] {target_path}")
        raise typer.Exit(code=1)
    algos = ("sha256", "md5") if md5 else ("sha256",)
    digests = hash_file(p, algos)
    console.print(f"[bold]SHA256:[/bold]\n{digests.get('sha256')}")
    if md5:
        console.print(f"\n[bold]MD5:[/bold]\n{digests.get('md5')}")


@app.command()
def report(
    fmt: str = typer.Option("html", "--format", help="Report format: html or json."),
    scan_id: Optional[int] = typer.Option(None, "--scan-id", help="Specific scan ID (defaults to latest)."),
    config_path: str = typer.Option("config.json", "--config", help="Path to config.json."),
) -> None:
    """Generate an offline report (HTML or JSON) from a stored scan."""
    cfg = Config.load(config_path)
    db = Database(cfg.get("db_path", "data/ghosthunter.db"))
    scan_row = db.get_scan(scan_id) if scan_id else db.get_latest_scan()
    if not scan_row:
        console.print("[bold red]No scans found. Run 'ghosthunter scan <path>' first.[/bold red]")
        raise typer.Exit(code=1)

    summary = _summary_from_row(scan_row)
    file_rows = db.get_all_files_for_scan(summary.scan_id)
    records = [_record_from_row(db, row) for row in file_rows]
    db.close()

    out_dir = Path(cfg.get("reports_dir", "reports"))
    out_dir.mkdir(parents=True, exist_ok=True)
    today = datetime.date.today().isoformat()

    if fmt == "html":
        out_path = out_dir / f"ghosthunter_{today}.html"
        write_html_report(summary, records, out_path)
    elif fmt == "json":
        out_path = out_dir / f"ghosthunter_{today}.json"
        write_json_report(summary, records, out_path)
    else:
        console.print(f"[bold red]Unknown format:[/bold red] {fmt}")
        raise typer.Exit(code=1)

    console.print(f"[bold green]Report written:[/bold green] {out_path}")


@app.command()
def export(
    fmt: str = typer.Option("csv", "--format", help="Export format (csv)."),
    scan_id: Optional[int] = typer.Option(None, "--scan-id", help="Specific scan ID (defaults to latest)."),
    config_path: str = typer.Option("config.json", "--config", help="Path to config.json."),
) -> None:
    """Export findings from a stored scan."""
    cfg = Config.load(config_path)
    db = Database(cfg.get("db_path", "data/ghosthunter.db"))
    scan_row = db.get_scan(scan_id) if scan_id else db.get_latest_scan()
    if not scan_row:
        console.print("[bold red]No scans found. Run 'ghosthunter scan <path>' first.[/bold red]")
        raise typer.Exit(code=1)
    summary = _summary_from_row(scan_row)
    file_rows = db.get_all_files_for_scan(summary.scan_id)
    records = [_record_from_row(db, row) for row in file_rows]
    db.close()

    if fmt != "csv":
        console.print(f"[bold red]Unknown export format:[/bold red] {fmt}")
        raise typer.Exit(code=1)

    out_dir = Path(cfg.get("reports_dir", "reports"))
    out_path = out_dir / f"ghosthunter_findings_{datetime.date.today().isoformat()}.csv"
    write_csv_report(records, out_path)
    console.print(f"[bold green]CSV exported:[/bold green] {out_path}")


@app.command()
def demo() -> None:
    """Run GhostHunter against synthetic, made-up files. No real files are scanned."""
    _print_banner(False)
    console.print(Panel("[bold yellow]DEMO MODE[/bold yellow]\nNo real files were analyzed. "
                         "All data below is synthetic, for demonstration purposes only.",
                         border_style="yellow"))

    demo_records = _build_demo_records()
    _print_findings(demo_records, verbose=True)

    summary = ScanSummary(
        path="(demo - synthetic data)",
        started_at=datetime.datetime.now().isoformat(timespec="seconds"),
        completed_at=datetime.datetime.now().isoformat(timespec="seconds"),
        duration_seconds=0.42,
    )
    for r in demo_records:
        GhostHunterScanner._update_summary(summary, r)
    _print_summary(summary, Config.load())


# ------------------------------------------------------------------------------
# Presentation helpers
# ------------------------------------------------------------------------------

def _print_findings(records: list[FileRecord], verbose: bool) -> None:
    to_show = records if verbose else [r for r in records if not r.skipped and r.risk_score > 0]
    to_show = sorted(to_show, key=lambda r: r.risk_score, reverse=True)

    for r in to_show:
        if r.skipped:
            console.print(f"[dim][!] Skipped: {r.path}\n    Reason: {r.skip_reason}[/dim]")
            continue
        color = _RISK_COLORS.get(r.risk_level, "white")
        header = f"{r.risk_level.value if hasattr(r.risk_level, 'value') else r.risk_level} RISK" if r.risk_score > 0 else "NORMAL"
        console.rule(f"[{color}]{header}[/{color}]", style=color)
        console.print(f"[bold]{r.filename}[/bold]")
        console.print(f"Extension: {r.extension or '(none)'}    Detected: {r.detected_type or 'Unknown'}")
        if r.risk_factors:
            console.print("Reasons:")
            for f in r.risk_factors:
                console.print(f"  • {f.label}")
        if r.sha256:
            console.print(f"SHA256: {r.sha256}")
        console.print()


def _print_summary(summary: ScanSummary, cfg: Config) -> None:
    console.rule("[bold cyan]GHOSTHUNTER SCAN COMPLETE[/bold cyan]")
    table = Table(show_header=False, box=None)
    table.add_row("Files scanned:", str(summary.files_scanned))
    table.add_row("Files skipped:", str(summary.files_skipped))
    table.add_row("Executables:", str(summary.executables))
    table.add_row("Scripts:", str(summary.scripts))
    table.add_row("Archives:", str(summary.archives))
    table.add_row("Hidden files:", str(summary.hidden_files))
    table.add_row("", "")
    table.add_row("[green]Low risk:[/green]", str(summary.low_risk))
    table.add_row("[yellow]Medium risk:[/yellow]", str(summary.medium_risk))
    table.add_row("[orange3]High risk:[/orange3]", str(summary.high_risk))
    table.add_row("[bold red]Critical risk:[/bold red]", str(summary.critical_risk))
    table.add_row("", "")
    table.add_row("Suspicious findings:", str(summary.suspicious_findings))
    console.print(table)
    if summary.files_skipped:
        console.print(
            "\n[dim]Run with Administrator privileges if you need access to protected locations.[/dim]"
        )


def _print_full_investigation(record: FileRecord) -> None:
    color = _RISK_COLORS.get(record.risk_level, "white")
    console.print(Panel(f"[bold]{record.filename}[/bold]\n{record.path}", title="FILE DETAILS", border_style=color))

    console.print(f"[bold]SIGNATURE[/bold]  Detected: {record.detected_type or 'Unknown'}   "
                  f"Matched: {record.signature_matched}   Mismatch: {record.extension_mismatch}")
    console.print(f"[bold]HASHES[/bold]     SHA256: {record.sha256}" + (f"   MD5: {record.md5}" if record.md5 else ""))
    console.print(f"[bold]TIMESTAMPS[/bold] Created: {record.created}   Modified: {record.modified}   Accessed: {record.accessed}")
    console.print(f"[bold]ATTRIBUTES[/bold] Hidden: {record.is_hidden}   System: {record.is_system}   Read-only: {record.is_readonly}")
    console.print(f"[bold]ENTROPY[/bold]    {record.entropy}/8.00" + ("  [yellow](high)[/yellow]" if record.high_entropy else ""))
    console.print(f"[bold]EXTENSION ANALYSIS[/bold] Double extension: {record.double_extension}   "
                  f"Declared chain: {' -> '.join(record.declared_extensions) or record.extension}")

    if record.pe_info:
        pe = record.pe_info
        console.print("\n[bold]PE ANALYSIS[/bold]")
        if pe.error:
            console.print(f"  {pe.error}")
        else:
            console.print(f"  Architecture: {pe.architecture}   Sections: {pe.num_sections}   Entry point: {pe.entry_point}")
            console.print(f"  Imports: {', '.join(pe.imported_dlls[:8]) or 'none parsed'}")
            console.print(f"  Company: {pe.company_name or 'unknown'}   Product: {pe.product_name or 'unknown'}")
            console.print(f"  Max section entropy: {pe.max_section_entropy}")

    if record.script_info:
        console.print("\n[bold]SCRIPT ANALYSIS[/bold]")
        if record.script_info.indicators:
            for ind in record.script_info.indicators:
                console.print(f"  • {ind}")
        else:
            console.print("  No suspicious static indicators found.")

    if record.archive_info:
        ai = record.archive_info
        console.print("\n[bold]ARCHIVE ANALYSIS[/bold]")
        console.print(f"  Files: {ai.file_count}   Executables: {len(ai.executables_inside)}   Scripts: {len(ai.scripts_inside)}")
        if ai.suspicious_names:
            console.print(f"  Suspicious names: {', '.join(ai.suspicious_names[:10])}")

    console.print(f"\n[bold {color}]RISK SCORE: {record.risk_score}/100 "
                  f"({record.risk_level.value if hasattr(record.risk_level, 'value') else record.risk_level})[/bold {color}]")
    if record.risk_factors:
        console.print("[bold]REASONS[/bold]")
        for f in record.risk_factors:
            console.print(f"  [+{f.points}] {f.label}")
    else:
        console.print("No risk factors identified.")


def _parse_size_mb(value: str) -> float:
    value = value.strip().upper()
    if value.endswith("MB"):
        return float(value[:-2])
    if value.endswith("GB"):
        return float(value[:-2]) * 1024
    if value.endswith("KB"):
        return float(value[:-2]) / 1024
    return float(value)


def _summary_from_row(row) -> ScanSummary:
    return ScanSummary(
        scan_id=row["scan_id"], path=row["path"], started_at=row["started_at"],
        completed_at=row["completed_at"] or "", duration_seconds=row["duration_seconds"] or 0.0,
        files_scanned=row["files_scanned"], files_skipped=row["files_skipped"],
        executables=row["executables"], scripts=row["scripts"], archives=row["archives"],
        hidden_files=row["hidden_files"], low_risk=row["low_risk"], medium_risk=row["medium_risk"],
        high_risk=row["high_risk"], critical_risk=row["critical_risk"],
    )


def _record_from_row(db: Database, row) -> FileRecord:
    level = RiskLevel(row["risk_level"]) if row["risk_level"] else RiskLevel.LOW
    record = FileRecord(
        path=row["path"], filename=row["filename"], extension=row["extension"] or "",
        size_bytes=row["size_bytes"] or 0, created=row["created_ts"], modified=row["modified_ts"],
        accessed=row["accessed_ts"], is_hidden=bool(row["is_hidden"]), is_system=bool(row["is_system"]),
        is_readonly=bool(row["is_readonly"]), sha256=row["sha256"], md5=row["md5"],
        mime_type=row["mime_type"], detected_type=row["detected_type"],
        extension_mismatch=bool(row["extension_mismatch"]), double_extension=bool(row["double_extension"]),
        entropy=row["entropy"], risk_score=row["risk_score"], risk_level=level,
    )
    findings = db.conn.execute(
        "SELECT label, points, category FROM findings WHERE file_id=?", (row["file_id"],)
    ).fetchall()
    record.risk_factors = [RiskFactor(f["label"], f["points"], f["category"]) for f in findings]

    pe_row = db.conn.execute("SELECT * FROM pe_analysis WHERE file_id=?", (row["file_id"],)).fetchone()
    if pe_row:
        record.pe_info = PEInfo(
            architecture=pe_row["architecture"], entry_point=pe_row["entry_point"],
            image_base=pe_row["image_base"], num_sections=pe_row["num_sections"],
            imported_dlls=json.loads(pe_row["imported_dlls"] or "[]"),
            compile_timestamp=pe_row["compile_timestamp"], company_name=pe_row["company_name"],
            product_name=pe_row["product_name"], original_filename=pe_row["original_filename"],
            has_version_info=bool(pe_row["has_version_info"]), max_section_entropy=pe_row["max_section_entropy"],
            unusual_section_names=bool(pe_row["unusual_section_names"]), error=pe_row["error"],
        )

    script_row = db.conn.execute("SELECT * FROM script_analysis WHERE file_id=?", (row["file_id"],)).fetchone()
    if script_row:
        record.script_info = ScriptInfo(
            indicators=json.loads(script_row["indicators"] or "[]"),
            line_count=script_row["line_count"] or 0, error=script_row["error"],
        )

    archive_row = db.conn.execute("SELECT * FROM archive_analysis WHERE file_id=?", (row["file_id"],)).fetchone()
    if archive_row:
        record.archive_info = ArchiveInfo(
            file_count=archive_row["file_count"] or 0,
            total_uncompressed_size=archive_row["total_uncompressed_size"] or 0,
            compression_ratio=archive_row["compression_ratio"],
            extensions_inside=json.loads(archive_row["extensions_inside"] or "[]"),
            nested_archives=json.loads(archive_row["nested_archives"] or "[]"),
            executables_inside=json.loads(archive_row["executables_inside"] or "[]"),
            scripts_inside=json.loads(archive_row["scripts_inside"] or "[]"),
            suspicious_names=json.loads(archive_row["suspicious_names"] or "[]"),
            error=archive_row["error"],
        )
    return record


def _build_demo_records() -> list[FileRecord]:
    now = datetime.datetime.now().isoformat(timespec="seconds")

    r1 = FileRecord(path=r"C:\Users\Demo\Downloads\invoice.pdf.exe", filename="invoice.pdf.exe",
                     extension=".exe", size_bytes=184_320, created=now, modified=now,
                     sha256="8e91c3d4f2a1b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4",
                     detected_type="PE Executable", signature_matched=True, double_extension=True,
                     declared_extensions=[".pdf", ".exe"], location_flags=["Downloads"], recently_created=True,
                     entropy=6.1)
    r1.risk_factors = [
        RiskFactor("Double extension ending in executable/script type", 20, "filename"),
        RiskFactor("Executable/script located in Downloads", 15, "location"),
        RiskFactor("Executable/script created or modified very recently", 10, "timing"),
        RiskFactor("PE file missing version/publisher metadata", 8, "pe"),
    ]
    r1.risk_score = 53
    r1.risk_level = RiskLevel.HIGH
    r1.pe_info = _demo_pe_info()

    r2 = FileRecord(path=r"C:\Users\Demo\Downloads\holiday.jpg", filename="holiday.jpg",
                     extension=".jpg", size_bytes=2_411_200, created=now, modified=now,
                     sha256="1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b",
                     detected_type="ZIP Archive", signature_matched=True, extension_mismatch=True,
                     location_flags=["Downloads"], entropy=7.9, high_entropy=True)
    r2.risk_factors = [
        RiskFactor("Extension does not match detected file signature", 20, "signature"),
        RiskFactor("High file entropy (7.9/8.00) - possibly packed, compressed, or encrypted", 8, "entropy"),
    ]
    r2.risk_score = 28
    r2.risk_level = RiskLevel.MEDIUM

    r3 = FileRecord(path=r"C:\Users\Demo\Downloads\update.ps1", filename="update.ps1",
                     extension=".ps1", size_bytes=4_096, created=now, modified=now,
                     sha256="deadbeef00112233445566778899aabbccddeeff0011223344556677889900",
                     detected_type=None, location_flags=["Downloads"], entropy=4.8)
    r3.script_info = ScriptInfo(
        indicators=["Encoded PowerShell command", "Network download function (DownloadString)",
                    "Dynamic code execution (IEX / Invoke-Expression)"],
        line_count=12,
    )
    r3.risk_factors = [
        RiskFactor("Executable/script located in Downloads", 15, "location"),
        RiskFactor("Suspicious static script indicators (3 found)", 12, "script"),
    ]
    r3.risk_score = 27
    r3.risk_level = RiskLevel.MEDIUM

    r4 = FileRecord(path=r"C:\Users\Demo\Documents\normal_document.pdf", filename="normal_document.pdf",
                     extension=".pdf", size_bytes=98_304, created=now, modified=now,
                     sha256="00ff11ee22dd33cc44bb55aa66998877665544332211ffeeddccbbaa998877",
                     detected_type="PDF", signature_matched=True, entropy=5.2)
    r4.risk_score = 0
    r4.risk_level = RiskLevel.LOW

    r5 = FileRecord(path=r"C:\Users\Demo\Downloads\archive.zip", filename="archive.zip",
                     extension=".zip", size_bytes=1_048_576, created=now, modified=now,
                     sha256="ccddeeff00112233445566778899aabbccddeeff00112233445566778899aa",
                     detected_type="ZIP Archive", signature_matched=True, entropy=7.6, high_entropy=True)
    r5.archive_info = ArchiveInfo(file_count=37, total_uncompressed_size=5_242_880,
                                   executables_inside=["setup.exe"], scripts_inside=["install.cmd"],
                                   extensions_inside=[".txt", ".exe", ".cmd", ".ini"])
    r5.risk_factors = [
        RiskFactor("Archive contains 1 executable(s)", 10, "archive"),
        RiskFactor("High file entropy (7.6/8.00) - possibly packed, compressed, or encrypted", 8, "entropy"),
    ]
    r5.risk_score = 18
    r5.risk_level = RiskLevel.LOW

    r6 = FileRecord(path=r"C:\Users\Demo\AppData\Roaming\hidden.exe", filename="hidden.exe",
                     extension=".exe", size_bytes=51_200, created=now, modified=now,
                     sha256="112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
                     detected_type="PE Executable", signature_matched=True, is_hidden=True,
                     location_flags=["AppData\\Roaming"], recently_created=True, entropy=7.85, high_entropy=True)
    r6.pe_info = _demo_pe_info(entropy=7.9, company=None)
    r6.risk_factors = [
        RiskFactor("Hidden executable/script file", 10, "attributes"),
        RiskFactor("Executable/script created or modified very recently", 10, "timing"),
        RiskFactor("High file entropy (7.85/8.00) - possibly packed, compressed, or encrypted", 8, "entropy"),
        RiskFactor("High entropy PE section (7.9/8.00)", 10, "pe"),
        RiskFactor("PE file missing version/publisher metadata", 8, "pe"),
    ]
    r6.risk_score = 46
    r6.risk_level = RiskLevel.MEDIUM

    return [r1, r2, r3, r4, r5, r6]


def _demo_pe_info(entropy: float = 6.4, company: Optional[str] = "Example Corporation"):
    return PEInfo(
        architecture="x64 (64-bit)", entry_point="0x140001000", image_base="0x140000000",
        num_sections=6, imported_dlls=["kernel32.dll", "advapi32.dll", "user32.dll"],
        compile_timestamp="2026-08-20T10:15:00Z", company_name=company,
        product_name="Example Application" if company else None,
        has_version_info=bool(company), max_section_entropy=entropy,
    )


def main() -> None:
    app()


if __name__ == "__main__":
    main()
