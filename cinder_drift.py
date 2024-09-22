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
            h.update(chunk)
    return h.hexdigest()


def _canonical_payload_bytes(manifest_body: Dict[str, Any]) -> bytes:
    return json.dumps(manifest_body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_manifest(manifest_body: Dict[str, Any], signing_key: bytes) -> str:
    return hmac.new(signing_key, _canonical_payload_bytes(manifest_body), hashlib.sha256).hexdigest()


def verify_manifest_signature(manifest: Dict[str, Any], signing_key: bytes) -> bool:
    sig = manifest.get("hmac_sha256")
    if not isinstance(sig, str) or not sig:
        return False
    body = {k: v for k, v in manifest.items() if k != "hmac_sha256"}
    expected = sign_manifest(body, signing_key)
    return hmac.compare_digest(sig, expected)


def snapshot_directory(root: Path, ignore_dirs: Iterable[str] = DEFAULT_IGNORE_DIRS) -> Dict[str, FileRecord]:
    """Deterministically hash and stat every regular file beneath `root`."""
    ignored = set(ignore_dirs)
    records: Dict[str, FileRecord] = {}
    root = root.resolve()

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in ignored)
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            st = fpath.stat()
            perm = stat.S_IMODE(st.st_mode)
            rel = fpath.relative_to(root).as_posix()
            records[rel] = FileRecord(
                rel_path=rel,
                sha256=_sha256_file(fpath),
                size=st.st_size,
                mode_int=perm,
                mode_octal=f"{perm:04o}",
                uid=st.st_uid,
                gid=st.st_gid,
                is_suid=bool(perm & stat.S_ISUID),
                is_sgid=bool(perm & stat.S_ISGID),
                world_writable=bool(perm & stat.S_IWOTH),
            )
    return records


def build_baseline(root: Path, signing_key: Optional[bytes] = None) -> Dict[str, Any]:
    """Create a baseline manifest (optionally sealed with HMAC-SHA256)."""
    records = snapshot_directory(root)
    body: Dict[str, Any] = {
        "schema": "cinder-drift/v1",
        "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "root": str(root.resolve()),
        "files": {k: dataclasses.asdict(v) for k, v in sorted(records.items())},
    }
    manifest = dict(body)
    if signing_key is not None:
        manifest["hmac_sha256"] = sign_manifest(body, signing_key)
    return manifest


def _is_sensitive(rel_path: str) -> bool:
    low = rel_path.lower()
    return any(tok in low for tok in SENSITIVE_TOKENS)


def compare_against_baseline(
    root: Path,
    manifest: Dict[str, Any],
    signing_key: Optional[bytes] = None,
) -> DriftReport:
    """Compare live directory contents and POSIX permissions against a saved baseline."""
    events: List[DriftEvent] = []
    sig_valid: Optional[bool] = None

    if signing_key is not None:
        sig_valid = verify_manifest_signature(manifest, signing_key)
        if not sig_valid:
            events.append(
                DriftEvent(
                    event_type="MANIFEST_TAMPERED",
                    severity="CRITICAL",
                    path="<manifest>",
                    detail="HMAC-SHA256 signature verification failed — baseline manifest was altered or forged!",
                )
            )

    base_files: Dict[str, Dict[str, Any]] = manifest.get("files", {})
    live_files = snapshot_directory(root)

    # Check modified, permission-drifted, and deleted files
    for rel, base in sorted(base_files.items()):
        live = live_files.get(rel)
        if live is None:
            events.append(
                DriftEvent(
                    event_type="DELETED",
                    severity="HIGH",
                    path=rel,
                    detail=f"Baselined file missing (expected sha256={base['sha256'][:16]}…).",
                )
            )
            continue

        if live.sha256 != base["sha256"]:
            sev = "CRITICAL" if _is_sensitive(rel) else "HIGH"
            events.append(
                DriftEvent(
                    event_type="CONTENT_MODIFIED",
                    severity=sev,
                    path=rel,
                    detail=f"SHA-256 drifted {base['sha256'][:12]}… → {live.sha256[:12]}… (size {base['size']} → {live.size} B).",
                )
            )

        if live.mode_int != base["mode_int"]:
            escalated = (
                (live.is_suid and not base.get("is_suid", False))
                or (live.is_sgid and not base.get("is_sgid", False))
                or (live.world_writable and not base.get("world_writable", False))
            )
            if escalated:
                flags = []
                if live.is_suid and not base.get("is_suid", False):
                    flags.append("SUID")
                if live.is_sgid and not base.get("is_sgid", False):
                    flags.append("SGID")
                if live.world_writable and not base.get("world_writable", False):
                    flags.append("WORLD-WRITABLE")
                events.append(
                    DriftEvent(
                        event_type="PERMISSION_ESCALATION",
                        severity="CRITICAL",
                        path=rel,
                        detail=f"Mode escalated {base['mode_octal']} → {live.mode_octal} ({', '.join(flags)} added!).",
                    )
                )
            else:
                events.append(
                    DriftEvent(
                        event_type="PERMISSION_DRIFT",
                        severity="MEDIUM",
                        path=rel,
                        detail=f"POSIX mode changed {base['mode_octal']} → {live.mode_octal}.",
                    )
                )

    # Check newly added files
    for rel, live in sorted(live_files.items()):
        if rel not in base_files:
            risky = live.is_suid or live.is_sgid or live.world_writable or bool(live.mode_int & 0o111)
            sev = "HIGH" if risky else "MEDIUM"
            events.append(
                DriftEvent(
                    event_type="ADDED",
                    severity=sev,
                    path=rel,
                    detail=f"Untracked file appeared (mode {live.mode_octal}, {live.size} B, sha256={live.sha256[:12]}…).",
                )
            )

    # Compute integrity score
    penalties = {"CRITICAL": 35, "HIGH": 20, "MEDIUM": 10, "LOW": 5}
    score = max(0, 100 - sum(penalties.get(e.severity, 5) for e in events))
    if not events:
        status = "CLEAN"
    elif any(e.severity == "CRITICAL" for e in events):
        status = "COMPROMISED"
    else:
        status = "DRIFT_DETECTED"

    return DriftReport(
        root=str(root.resolve()),
        baseline_created_at=str(manifest.get("created_at", "")),
        checked_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        files_baselined=len(base_files),
        files_scanned=len(live_files),
        manifest_signature_valid=sig_valid,
        integrity_score=score,
        status=status,
        events=events,
    )


# ── Burgundy / Matrix Terminal HUD Rendering ────────────────────────────────

def render_drift_report(report: DriftReport) -> str:
    st_col = GREEN if report.status == "CLEAN" else AMBER if report.status == "DRIFT_DETECTED" else CRIMSON
    hmac_txt = (
        f"{GREEN}VALID{RST}"
        if report.manifest_signature_valid is True
        else f"{CRIMSON}INVALID / TAMPERED{RST}"
        if report.manifest_signature_valid is False
        else f"{MUTED}UNSIGNED{RST}"
    )
    lines = [
        f"{CRIMSON}{BOLD}┌─ CINDER-DRIFT v{VERSION} // CRYPTOGRAPHIC FILE-INTEGRITY MONITOR ──────────────┐{RST}",
        f"{CRIMSON}│{RST} {WHITE}{BOLD}TARGET{RST}    : {WHITE}{report.root}{RST}",
        f"{CRIMSON}│{RST} {WHITE}{BOLD}MANIFEST{RST}  : HMAC-SHA256 {hmac_txt}   {MUTED}|{RST}  Baselined: {WHITE}{report.files_baselined}{RST}  Scanned: {WHITE}{report.files_scanned}{RST}",
        f"{CRIMSON}│{RST} {WHITE}{BOLD}POSTURE{RST}   : {st_col}{BOLD}{report.status}  ({report.integrity_score}/100){RST}",
        f"{CRIMSON}├───────────────────────────────────────────────────────────────────────────────┤{RST}",
    ]
    if not report.events:
        lines.append(f"{CRIMSON}│{RST} {GREEN}{BOLD}[ CLEAN  ]{RST} {WHITE}Zero integrity or permission deviations detected.{RST}")
    else:
        for ev in report.events:
            col = CRIMSON if ev.severity == "CRITICAL" else ROSE if ev.severity == "HIGH" else AMBER
            lines.append(
                f"{CRIMSON}│{RST} {col}{BOLD}[{ev.severity:<8}]{RST} {WHITE}{BOLD}{ev.event_type:<21}{RST} {ROSE}{ev.path}{RST}"
            )
            lines.append(f"{CRIMSON}│{RST}            {MUTED}↳ {ev.detail}{RST}")
    lines.append(f"{CRIMSON}{BOLD}└───────────────────────────────────────────────────────────────────────────────┘{RST}")
    return "\n".join(lines)


def run_demo(as_json: bool = False) -> int:
    """Run an isolated end-to-end FIM baseline + posture drift simulation."""
    demo_key = b"cinder-drift-lab-hmac-key"
    with tempfile.TemporaryDirectory(prefix="cinder_drift_lab_") as tmp:
        root = Path(tmp)
        (root / "etc").mkdir()
        (root / "bin").mkdir()

        sshd = root / "etc" / "sshd_config"
        sshd.write_text("PermitRootLogin no\nPasswordAuthentication no\n", encoding="utf-8")
        os.chmod(sshd, 0o600)

        policy = root / "etc" / "audit.rules"
        policy.write_text("-w /etc/sudoers -p wa -k scope\n", encoding="utf-8")
        os.chmod(policy, 0o640)

        helper = root / "bin" / "backup.sh"
        helper.write_text("#!/bin/sh\necho 'verified backup'\n", encoding="utf-8")
        os.chmod(helper, 0o750)

        # Seal baseline
        manifest = build_baseline(root, signing_key=demo_key)

        # Simulate realistic unauthorized drift
        sshd.write_text("PermitRootLogin yes\nPasswordAuthentication yes\n", encoding="utf-8")
        os.chmod(helper, 0o777)          # world-writable permission escalation!
        policy.unlink()                  # audit policy deleted!
        rogue = root / "bin" / "untracked_cron.sh"
        rogue.write_text("#!/bin/sh\n# untracked persistence test\n", encoding="utf-8")
        os.chmod(rogue, 0o755)

        report = compare_against_baseline(root, manifest, signing_key=demo_key)

    if as_json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(render_drift_report(report))
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cinder-drift",
        description="Cryptographic File-Integrity Monitor (FIM) with HMAC-SHA256 signed baselines.",
    )
    parser.add_argument("--demo", action="store_true", help="Run isolated temporary-directory drift simulation.")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON report.")

    sub = parser.add_subparsers(dest="cmd")
    p_init = sub.add_parser("init", help="Build and save a baseline manifest for a directory.")
    p_init.add_argument("directory", help="Target directory to baseline.")
    p_init.add_argument("-o", "--output", required=True, help="Output JSON manifest path.")
    p_init.add_argument("--key", help="Optional HMAC-SHA256 signing secret.")

    p_verify = sub.add_parser("verify", help="Verify a directory against a saved baseline manifest.")
    p_verify.add_argument("directory", help="Target directory to check.")
    p_verify.add_argument("-m", "--manifest", required=True, help="Baseline JSON manifest path.")
    p_verify.add_argument("--key", help="Optional HMAC-SHA256 signing secret.")

    args = parser.parse_args(argv)

    if args.demo or args.cmd is None:
        return run_demo(as_json=args.json)

    key_bytes = args.key.encode("utf-8") if getattr(args, "key", None) else None

    if args.cmd == "init":
        manifest = build_baseline(Path(args.directory), signing_key=key_bytes)
        Path(args.output).write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        print(f"Baseline sealed: {len(manifest['files'])} files → {args.output}")
        return 0

    if args.cmd == "verify":
        manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
        report = compare_against_baseline(Path(args.directory), manifest, signing_key=key_bytes)
        if args.json:
            print(json.dumps(report.to_dict(), indent=2))
        else:
            print(render_drift_report(report))
        return 0 if report.status == "CLEAN" else 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
