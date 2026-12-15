"""VaultKeeper — zero-dependency secret exposure scanner."""

from .core import Finding, scan_path, scan_text, render_text, render_json, shannon_entropy

__version__ = "0.1.0"

__all__ = [
    "Finding",
    "scan_path",
    "scan_text",
    "render_text",
    "render_json",
    "shannon_entropy",
]
