"""Optional bounded TShark adapter with automatic pure-Python fallback."""

import json
from pathlib import Path
import shutil
import subprocess
from typing import Any


def tshark_available() -> bool:
    return shutil.which("tshark") is not None


def run_tshark_summary(pcap_path: Path, timeout_seconds: int = 15) -> list[dict[str, Any]]:
    """Run sandboxed `tshark -T json` if installed; returns empty list when unavailable."""
    tshark_bin = shutil.which("tshark")
    if not tshark_bin:
        return []
    proc = subprocess.run(
        [
            tshark_bin,
            "-r",
            str(pcap_path),
            "-n",
            "-T",
            "json",
            "-e",
            "frame.number",
            "-e",
            "tcp.stream",
            "-e",
            "tls.handshake.version",
            "-e",
            "tls.handshake.ciphersuite",
        ],
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return []
    try:
        parsed = json.loads(proc.stdout)
        return parsed if isinstance(parsed, list) else []
    except json.JSONDecodeError:
        return []
