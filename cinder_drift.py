#!/usr/bin/env python3
"""
cinder-drift — Cryptographic File-Integrity Monitor (FIM) & Posture Drift Engine.

Builds deterministic SHA-256 + POSIX metadata baselines, seals manifests with
HMAC-SHA256 tamper-evident signatures, and detects unauthorized filesystem drift:
  • CONTENT_MODIFIED — SHA-256 digest mismatch against baseline
  • PERMISSION_ESCALATION — newly introduced SUID/SGID (0o6000) or world-writable (0o002) bits
  • PERMISSION_DRIFT — unauthorized POSIX mode changes
  • ADDED / DELETED — unexpected file creation or baseline file removal
  • MANIFEST_TAMPERED — constant-time HMAC-SHA256 verification failure on the manifest itself

Part of the morrowww Security Stack — Role: Attack-Path & Posture Defense.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import hashlib
import hmac
import json
import os
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

VERSION = "1.0.0"

# ANSI palette — obsidian / crimson / bone-white
RST = "\033[0m"
BOLD = "\033[1m"
CRIMSON = "\033[38;2;217;38;75m"
ROSE = "\033[38;2;242;107;138m"
WHITE = "\033[38;2;240;242;244m"
MUTED = "\033[38;2;140;146;156m"
GREEN = "\033[38;2;46;204;113m"
AMBER = "\033[38;2;245;176;65m"

DEFAULT_IGNORE_DIRS = {".git", "__pycache__", ".venv", "node_modules"}
SENSITIVE_TOKENS = ("sshd_config", "sudoers", "authorized_keys", "passwd", "shadow", "cron", ".sh")


@dataclasses.dataclass
class FileRecord:
    rel_path: str
    sha256: str
    size: int
    mode_int: int
    mode_octal: str
    uid: int
    gid: int
    is_suid: bool
    is_sgid: bool
    world_writable: bool


@dataclasses.dataclass
class DriftEvent:
    event_type: str   # MANIFEST_TAMPERED, PERMISSION_ESCALATION, CONTENT_MODIFIED, PERMISSION_DRIFT, ADDED, DELETED
    severity: str     # CRITICAL, HIGH, MEDIUM, LOW
    path: str
    detail: str


@dataclasses.dataclass
class DriftReport:
    root: str
    baseline_created_at: str
    checked_at: str
    files_baselined: int
    files_scanned: int
    manifest_signature_valid: Optional[bool]
    integrity_score: int
    status: str       # CLEAN, DRIFT_DETECTED, COMPROMISED
    events: List[DriftEvent]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "root": self.root,
            "baseline_created_at": self.baseline_created_at,
            "checked_at": self.checked_at,
            "files_baselined": self.files_baselined,
            "files_scanned": self.files_scanned,
            "manifest_signature_valid": self.manifest_signature_valid,
            "integrity_score": self.integrity_score,
            "status": self.status,
            "events": [dataclasses.asdict(e) for e in self.events],
        }


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break

# Core engine work in progress
