"""Offline HTML report generation using Jinja2."""
from __future__ import annotations

import platform
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .. import __version__
from ..models import FileRecord, RiskLevel, ScanSummary

# Templates are looked up in two places: alongside the package (works once
# installed) and at the project root (works when run from source). Both
# copies are kept in sync in this repository.
_PACKAGE_TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"
_REPO_ROOT_TEMPLATE_DIR = Path(__file__).resolve().parents[3] / "templates"


def _template_env() -> Environment:
    search_dirs = [str(_PACKAGE_TEMPLATE_DIR), str(_REPO_ROOT_TEMPLATE_DIR)]
    return Environment(
        loader=FileSystemLoader(search_dirs),
        autoescape=select_autoescape(["html"]),
    )


def write_html_report(summary: ScanSummary, records: list[FileRecord], output_path: str | Path) -> Path:
    env = _template_env()
    template = env.get_template("report.html")

    suspicious = sorted(
        [r for r in records if not r.skipped and r.risk_score > 0],
        key=lambda r: r.risk_score, reverse=True,
    )
    high_detail = [r for r in suspicious if r.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)]

    html = template.render(
        version=__version__,
        os_name=platform.platform(),
        summary=summary,
        suspicious=suspicious,
        high_detail=high_detail,
        RiskLevel=RiskLevel,
    )

    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(html, encoding="utf-8")
    return output_path
