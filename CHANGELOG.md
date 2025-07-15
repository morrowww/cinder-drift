# Changelog

## [1.1.0] - 2025-07-15
- Elevated `CONTENT_MODIFIED` severity to `CRITICAL` for sensitive configuration paths (`sshd_config`, `sudoers`, `authorized_keys`, `cron`).
- Hardened symlink handling during deterministic directory walks.

## [1.0.0] - 2024-09-21
- Added full drift classification (`PERMISSION_ESCALATION`, `CONTENT_MODIFIED`, `ADDED`, `DELETED`, `MANIFEST_TAMPERED`) and unit test suite.

## [0.8.0] - 2023-11-18
- Added constant-time `HMAC-SHA256` manifest signing and tamper detection.

## [0.4.0] - 2022-12-10
- Added POSIX permission and SUID/SGID/world-writable tracking.

## [0.1.0] - 2022-04-23
- Initial SHA-256 baseline manifest builder.
