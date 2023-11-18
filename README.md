# cinder-drift

> **Cryptographic File-Integrity Monitor (FIM) & POSIX posture-drift detector** — part of the **MORROWWW Security Stack** (`Attack-Path & Posture Defense`).

`cinder-drift` generates deterministic SHA-256 + POSIX permission baselines, seals them with constant-time **HMAC-SHA256** signatures to prevent manifest tampering, and detects unauthorized file modifications, deletions, untracked drops, and privilege-escalating permission changes (`SUID`, `SGID`, or world-writable `0o002`).

## Capabilities

- **Tamper-Evident Baselines**: canonical JSON manifests sealed with `HMAC-SHA256` (`hmac.compare_digest`).
- **Drift Classification**:
  - `MANIFEST_TAMPERED` (`CRITICAL`) — baseline manifest altered without signing key
  - `PERMISSION_ESCALATION` (`CRITICAL`) — newly set `SUID`, `SGID`, or world-writable bits
  - `CONTENT_MODIFIED` (`CRITICAL` / `HIGH`) — SHA-256 digest drift
  - `DELETED` (`HIGH`) / `ADDED` (`HIGH` / `MEDIUM`) / `PERMISSION_DRIFT` (`MEDIUM`)
- **Zero Dependencies**: pure Python 3 standard library with obsidian/burgundy ANSI terminal HUD and `--json` output for CI/SOAR hooks.

## Quick Start

```bash
