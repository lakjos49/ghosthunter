"""Explainable, additive risk scoring.

Every point added to a file's score is recorded as a RiskFactor so the
final number can always be explained back to the user. Scoring never
produces an automatic "this is malware" verdict - only a 0-100 score
with a corresponding LOW/MEDIUM/HIGH/CRITICAL band.
"""
from __future__ import annotations

from ..models import FileRecord, RiskFactor, RiskLevel

# Point values. Kept as a module-level dict so they are easy to tune from
# one place (mirrors the weights described in the project spec).
WEIGHTS = {
    "double_extension": 20,
    "extension_mismatch": 20,
    "executable_in_downloads": 15,
    "executable_in_temp": 15,
    "executable_in_startup": 20,
    "hidden_executable": 10,
    "recently_created_executable": 10,
    "suspicious_script_indicators_each": 4,
    "suspicious_script_indicators_cap": 20,
    "high_pe_section_entropy": 10,
    "high_file_entropy": 8,
    "missing_pe_version_info": 8,
    "unusual_pe_sections": 10,
    "unknown_final_extension_executable": 15,
    "unusual_filename_each": 5,
    "unusual_filename_cap": 15,
    "archive_contains_executable": 10,
    "archive_contains_suspicious_names": 8,
    "archive_nested": 5,
}


def score_file(record: FileRecord, thresholds: dict[str, int]) -> None:
    """Populate record.risk_score / risk_level / risk_factors in place."""
    factors: list[RiskFactor] = []

    if record.double_extension:
        final_is_exec = any(
            f.startswith("Executable final extension") for f in record.filename_indicators
        )
        if final_is_exec:
            factors.append(RiskFactor("Double extension ending in executable/script type",
                                       WEIGHTS["double_extension"], "filename"))
        else:
            factors.append(RiskFactor("Double extension",
                                       WEIGHTS["double_extension"] // 2, "filename"))

    if record.extension_mismatch:
        factors.append(RiskFactor("Extension does not match detected file signature",
                                   WEIGHTS["extension_mismatch"], "signature"))

    exec_categories = {"Executable", "Script", "Installer", "Shortcut", "System"}
    from ..detectors.extensions import classify_extension
    category = classify_extension(record.extension)
    is_exec_like = category in exec_categories

    if is_exec_like:
        loc_lower = [loc.lower() for loc in record.location_flags]
        if any("startup" in loc for loc in loc_lower):
            factors.append(RiskFactor("Executable/script located in Startup folder",
                                       WEIGHTS["executable_in_startup"], "location"))
        elif any("temp" in loc for loc in loc_lower):
            factors.append(RiskFactor("Executable/script located in a Temp directory",
                                       WEIGHTS["executable_in_temp"], "location"))
        elif any("download" in loc for loc in loc_lower):
            factors.append(RiskFactor("Executable/script located in Downloads",
                                       WEIGHTS["executable_in_downloads"], "location"))

        if record.is_hidden:
            factors.append(RiskFactor("Hidden executable/script file",
                                       WEIGHTS["hidden_executable"], "attributes"))

        if record.recently_created:
            factors.append(RiskFactor("Executable/script created or modified very recently",
                                       WEIGHTS["recently_created_executable"], "timing"))

    # Filename heuristics beyond double-extension (unicode tricks, length, etc.)
    extra_indicators = [
        f for f in record.filename_indicators
        if f not in ("Double extension",) and not f.startswith("Executable final extension")
    ]
    if extra_indicators:
        pts = min(len(extra_indicators) * WEIGHTS["unusual_filename_each"],
                   WEIGHTS["unusual_filename_cap"])
        factors.append(RiskFactor(
            f"Unusual filename characteristics ({', '.join(extra_indicators)})", pts, "filename"))

    if record.high_entropy:
        factors.append(RiskFactor(
            f"High file entropy ({record.entropy}/8.00) - possibly packed, compressed, or encrypted",
            WEIGHTS["high_file_entropy"], "entropy"))

    if record.script_info and record.script_info.indicators:
        pts = min(len(record.script_info.indicators) * WEIGHTS["suspicious_script_indicators_each"],
                   WEIGHTS["suspicious_script_indicators_cap"])
        factors.append(RiskFactor(
            f"Suspicious static script indicators ({len(record.script_info.indicators)} found)",
            pts, "script"))

    if record.pe_info:
        pe = record.pe_info
        if pe.max_section_entropy and pe.max_section_entropy >= 7.2:
            factors.append(RiskFactor(
                f"High entropy PE section ({pe.max_section_entropy}/8.00)",
                WEIGHTS["high_pe_section_entropy"], "pe"))
        if not pe.has_version_info and not pe.error:
            factors.append(RiskFactor("PE file missing version/publisher metadata",
                                       WEIGHTS["missing_pe_version_info"], "pe"))
        if pe.unusual_section_names:
            factors.append(RiskFactor("Unusual/packer-associated PE section names",
                                       WEIGHTS["unusual_pe_sections"], "pe"))

    if record.archive_info:
        ai = record.archive_info
        if ai.executables_inside:
            factors.append(RiskFactor(
                f"Archive contains {len(ai.executables_inside)} executable(s)",
                WEIGHTS["archive_contains_executable"], "archive"))
        if ai.suspicious_names:
            factors.append(RiskFactor(
                f"Archive contains suspiciously named entries ({len(ai.suspicious_names)})",
                WEIGHTS["archive_contains_suspicious_names"], "archive"))
        if ai.nested_archives:
            factors.append(RiskFactor(
                f"Archive contains nested archive(s) ({len(ai.nested_archives)})",
                WEIGHTS["archive_nested"], "archive"))

    total = min(sum(f.points for f in factors), 100)
    record.risk_factors = factors
    record.risk_score = total
    record.risk_level = RiskLevel.from_score(total, thresholds)
