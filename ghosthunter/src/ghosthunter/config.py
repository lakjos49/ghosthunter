"""Configuration handling for GhostHunter.

Loads config.json if present, otherwise falls back to sensible
defaults. Configuration is never required for normal use.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


DEFAULT_CONFIG: dict[str, Any] = {
    "risk_thresholds": {
        "low": 0,
        "medium": 25,
        "high": 50,
        "critical": 75,
    },
    "ignored_directories": [
        ".git",
        "node_modules",
        "__pycache__",
        "$RECYCLE.BIN",
        "System Volume Information",
        ".venv",
        "venv",
    ],
    "max_file_size_mb": 500,
    "hashing_enabled": True,
    "hash_md5": False,
    "entropy_sample_bytes": 1_048_576,  # 1 MB sample for entropy calc
    "entropy_high_threshold": 7.5,
    "suspicious_extensions": [
        ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
        ".js", ".jse", ".wsf", ".wsh", ".msi", ".msp", ".com", ".cpl",
        ".lnk", ".hta", ".sys",
    ],
    "suspicious_locations": [
        "Temp", "TEMP", "tmp",
        "AppData\\Roaming", "AppData\\Local",
        "ProgramData",
        "Downloads",
        "Startup",
        "Recycle Bin", "$Recycle.Bin",
    ],
    "db_path": "data/ghosthunter.db",
    "reports_dir": "reports",
}


@dataclass
class Config:
    """Runtime configuration, merged from defaults + config.json."""

    data: dict[str, Any] = field(default_factory=lambda: json.loads(json.dumps(DEFAULT_CONFIG)))

    @classmethod
    def load(cls, path: str | Path = "config.json") -> "Config":
        cfg = cls()
        p = Path(path)
        if p.exists():
            try:
                user_cfg = json.loads(p.read_text(encoding="utf-8"))
                cfg.data = _deep_merge(cfg.data, user_cfg)
            except (json.JSONDecodeError, OSError):
                # Fall back silently to defaults; scanning should never
                # break because of a malformed config file.
                pass
        return cfg

    def get(self, key: str, default: Any = None) -> Any:
        return self.data.get(key, default)

    def save_default(self, path: str | Path = "config.json") -> None:
        Path(path).write_text(json.dumps(self.data, indent=2), encoding="utf-8")


def _deep_merge(base: dict, override: dict) -> dict:
    merged = dict(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(merged.get(k), dict):
            merged[k] = _deep_merge(merged[k], v)
        else:
            merged[k] = v
    return merged
