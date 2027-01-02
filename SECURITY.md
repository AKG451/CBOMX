# Security Policy

## Supported Versions

Security updates and vulnerability fixes are provided for the following release series of `cbomx`:

| Version | Supported | Notes |
|---|---|---|
| Latest published `0.1.x` alpha or release | Yes | Please reproduce against the latest release if possible |
| Older development snapshots | No | Upgrade to the latest release |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, pull requests, or discussions.**

Because `cbomx` parses untrusted binary executables, static archives, container tarballs, firmware images, JSON CBOMs, and waiver files, we take memory-safety, parser-resilience, policy-bypass, and release-integrity reports seriously.

### Primary Reporting Channel

Report vulnerabilities privately using **GitHub Private Security Advisories**:

- <https://github.com/node451/CBOMX/security/advisories/new>

### Fallback Contact

If you are unable to submit a GitHub Private Security Advisory (for example, due to corporate firewall restrictions or lack of a GitHub account), open a minimal public issue titled `[Security] Request private contact channel` **without including any vulnerability details, exploit payloads, or affected code paths**, or reach out via the repository maintainer profile (`@AKG451`) to arrange an encrypted transfer.

## What to Include in a Report

To help us reproduce and triage the issue quickly, please include:

1. **Affected version and build details**: Output of `cbomx version`, Git commit SHA (if built from source), compiler/OS/architecture, and whether built with `BIN_CBOM_STATIC_LINK=ON` or sanitizers enabled.
2. **Component & vulnerability class**: e.g., out-of-bounds read/write, infinite loop / resource exhaustion in ELF/PE/Mach-O/`ar`/SquashFS/tar/X.509/JSON parsing, policy or waiver evaluation bypass, path traversal, or release artifact integrity issue.
3. **Reproduction steps**: Exact CLI invocation (e.g., `cbomx scan ...`, `cbomx check ...`, `cbomx diff ...`), minimal proof-of-concept input (redacted or minimized binary/tar/CBOM/waiver if possible), and sanitizer/stack trace output if available.
4. **Impact assessment**: What an attacker can achieve (crash/DoS, arbitrary file write, false-negative compliance bypass, etc.).

## Coordinated Disclosure Policy

We follow coordinated vulnerability disclosure:

1. Keep vulnerability details confidential while we investigate, develop, and validate a fix.
2. We will coordinate a remediation release and publish a GitHub Security Advisory detailing affected versions, impact, and upgrade/mitigation guidance (requesting a CVE identifier when appropriate).
3. Reporters are credited in the advisory and `CHANGELOG.md` by default; let us know in your report if you prefer to remain anonymous.
4. We will not take legal action against researchers conducting good-faith, non-destructive security testing on `cbomx` software or public releases.

## Response and Remediation SLAs

| Milestone / Severity | Target Timeline |
|---|---|
| **Initial acknowledgement** | Within **48 hours** of report submission |
| **Triage & severity assessment** | Within **5 business days** |
| **Critical** (e.g., remote/local code execution, arbitrary file overwrite, release signing compromise) | Target fix within **7 days** |
| **High** (e.g., deterministic parser crash/OOB write, complete policy/waiver bypass) | Target fix within **14 days** |
| **Medium** (e.g., bounded resource exhaustion / DoS on malformed input, partial detection evasion) | Target fix within **30 days** |
| **Low** (e.g., minor information disclosure or edge-case non-security crash) | Addressed in the next scheduled minor/patch release (target **90 days**) |

If complex architectural changes require additional time, we will provide status updates at least every **7 days** during active remediation.

## Verifying Release Integrity

Official release artifacts published on GitHub Releases include:

- `SHA256SUMS` checksums
- Keyless **Sigstore Cosign** verification bundles (`.sigstore.json`)
- **SLSA** build provenance attestations
- `cbomx`'s own CycloneDX SBOM and self-scanned CBOM
