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
# Run isolated end-to-end FIM drift simulation
python3 cinder_drift.py --demo

# Create an HMAC-signed baseline for a directory
python3 cinder_drift.py init /path/to/etc -o baseline.json --key "your-hmac-secret"

# Verify live state against the baseline
python3 cinder_drift.py verify /path/to/etc -m baseline.json --key "your-hmac-secret"

# Run unit tests
python3 -m unittest -v
```

## Version History

| Version | Date | Highlights & Feature Additions |
| :--- | :--- | :--- |
| **`v1.2.0`** | `2026-06` | Refined dark burgundy ANSI HUD, `--json` SOAR report schema, and zero-dependency documentation. |
| **`v1.1.0`** | `2025-07` | Elevated `CONTENT_MODIFIED` severity to `CRITICAL` for sensitive configs (`sshd_config`, `sudoers`, `authorized_keys`) and hardened symlink skipping. |
| **`v1.0.0`** | `2024-09` | First stable release: drift classifier (`PERMISSION_ESCALATION`, `CONTENT_MODIFIED`, `ADDED`, `DELETED`), posture scoring, `--demo`, and unit tests. |
| **`v0.8.0`** | `2023-11` | Implemented canonical JSON `HMAC-SHA256` manifest signing and constant-time tamper detection (`MANIFEST_TAMPERED`). |
| **`v0.4.0`** | `2022-12` | Added POSIX permission, `uid`/`gid`, and `SUID`/`SGID`/world-writable escalation telemetry. |
| **`v0.1.0`** | `2022-04` | Initial deterministic directory SHA-256 baseline snapshot utility. |

## License

MIT — see [LICENSE](LICENSE).
