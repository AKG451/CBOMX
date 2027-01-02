# Changelog

All notable changes to `cbomx` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0]

First regular release, with reproducible artifact inventories and onboarding for CI.

### Added

- A reproducible [OpenSSL walkthrough](docs/DEMO.md) with CycloneDX and SARIF reports, independent symbol checks, and examples for certificates and liboqs.
- An [advisory GitHub Actions workflow](docs/CI_QUICKSTART.md) for collecting and reviewing cryptography reports before enabling policy gates.
- Contribution and agent guidance covering reproducible fixtures, review, and private security reporting.
- Release smoke checks for scan help on freshly unpacked archives.

### Changed

- The repository is now hosted at [node451/CBOMX](https://github.com/node451/CBOMX). In calling workflows, update existing `uses: AKG451/CBOMX@…` entries to `uses: node451/CBOMX@…`.

### Fixed

- `cbomx scan --help` and `cbomx scan -h` show scan options and exit successfully.
- SARIF reports link to the official OASIS schema and the CBOMx repository.
- Intel macOS release builds use the runner's CMake and install only the required Homebrew libraries.

### Verification

- A local Linux x86-64 package passed the clean install smoke test and evaluated a CBOM produced by the published alpha.1 binary.
- Independent clean-machine checks on Ubuntu x86-64 and Windows x86-64 covered alpha.1. Independent macOS package testing is requested.
- The release workflow builds and smoke-tests packages for Linux x86-64 and ARM64, macOS Apple silicon and Intel, and Windows x86-64 before publishing.

## [0.1.0-alpha.1]

First public alpha.

### Added

- Scan coverage in summaries, CBOM metadata and SARIF. Strict gates return exit code 4 when inspection is partial or unsupported, and invalid policy input returns exit code 5.
- Evidence classes and policy filters for identifier references, imports, defined symbols, constant signatures and certificate parameters.
- Multi-image Docker and multi-platform OCI inspection, platform selection and a distributed-layer scan mode.
- Checksum-verified tagged Action installation, a development Homebrew formula and a reproducible detection matrix.

### Fixed

- CycloneDX 1.6 and 1.7 output against pinned schemas across every catalog entry, including certificate and algorithm properties.
- False algorithm matches on generic crypto APIs, split SHA-1 IV detection on x86-64 and weak EC certificate handling.
- Coverage reporting for incomplete archives, missing layers, unparsed binaries and directories with no scannable files.
- Release packaging now requires passing tests, sanitizers, schema validation, detection benchmarks and fresh-runner installation checks.

### Scanner and CLI

- **Pure-C++20 Executable & Static Archive Parsers**:
  - `ELF32` / `ELF64` (little- and big-endian): `.symtab`, `.dynsym`, `DT_NEEDED`, `.rodata`/`.text` section mapping, and `.note.gnu.build-id`.
  - `PE` / `PE32+`: Import Directory (IAT/ILT), Delay-Load Imports, Export Directory, and Authenticode PKCS#7 certificate extraction.
  - `Mach-O` 32/64 & Universal Fat: `LC_SEGMENT*`, `LC_SYMTAB` (including `MH_TWOLEVEL`), `LC_LOAD*_DYLIB`, `LC_UUID`, `LC_CODE_SIGNATURE`, and per-slice isolation.
  - UNIX `ar` static libraries (`.a`): SysV (`/`/`//`) and BSD (`#1/<len>`) long-name archive parsing aggregating `.o`/`.obj` members.
- **Multi-Layer Cryptographic Detection Scanners**:
  - **Symbol & Import Scanner**: Matches OpenSSL 1.x/3.x, BoringSSL, LibreSSL, mbedTLS, wolfSSL, libsodium, libgcrypt, Nettle, Windows CNG (`BCrypt*`), Apple CommonCrypto (`CCCrypt*`), `liboqs` / `PQClean`, Go `crypto/*`, and Rust `ring` / `rustls` / `pqcrypto`.
  - **ASN.1 OID Scanner**: Detects DER-encoded (`0x06` TLV) and ASCII dotted OIDs across classical, elliptic-curve, hash, and NIST post-quantum algorithms (ML-KEM, ML-DSA, all 12 FIPS 205 SLH-DSA sets, LMS, XMSS).
  - **Cryptographic Constant Scanner**: Recovers algorithms from stripped and statically linked binaries using AES S-boxes/Te0 tables, SHA-1/2/3 & MD5 constants, ChaCha20/Salsa20, BLAKE2, SM3/SM4, Camellia, Blowfish, Ed25519/NIST P-256/P-384/P-521/secp256k1 primes, and ML-KEM/ML-DSA NTT twiddle zeta tables.
  - **X.509 Certificate & Private Key Scanner**: Pure-C++ ASN.1 DER and PEM parser extracting Subject, Issuer, Serial Number, Validity, Signature Algorithm & Public Key OIDs/bit sizes, SHA-256 fingerprints, and embedded private keys.
  - **Protocol & Cipher Suite Scanner**: Single-pass scanner for TLS 1.0–1.3, SSL 3.0, hybrid PQC (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), weak suites (`RC4`, `3DES`, `CBC_SHA`), and SSH 1.x/2.0/PQC markers.
- **Container & Firmware Inspection**:
  - **Docker (`docker save`) & OCI Image Tarballs**: Tar inspection supporting `manifest.json`, multi-arch/nested `index.json`, `.tar` / `.tar.gz` / `.tar.zst` / `.tar.xz` layers, OCI whiteouts (`.wh.*`), parallel layer scanning, and layer provenance (`layer[N]:/path`).
  - **Firmware Images**: Pure-C++ SquashFS v4 reader (LE/BE; uncompressed, gzip, xz, zstd), U-Boot `uImage`, CPIO initramfs, FDT, compressed stream carving, extent-bounded embedded ELF carving, and raw bare-metal blob scanning.
- **CycloneDX CBOM, Official Schema Validation & Compliance Engine**:
  - Standards-compliant **CycloneDX 1.7 (ECMA-424)** default output alongside **1.6** support and **2.0** preview (`--spec 1.6|1.7|2.0`).
  - Official CycloneDX `1.6` and `1.7` JSON schema validator script (`scripts/validate_cbom.py`) using `jsonschema` + `referencing`.
  - Policy evaluation engine for **U.S. Executive Order 14412 / NSA CNSA 2.0** and **India RBI Q-SAFE / DST** (`CRYPTO-DEPRECATED-001`, `BIN-KEY-001`, `EO14412-CNSA2-001`, `EO14412-CNSA2-SYM-002`, `RBI-QSAFE-001`), **SARIF 2.1.0** output, and exit-code gating (`--fail-on-broken` -> `2`, `--fail-on-quantum-vulnerable` -> `3`).
- **Waivers / Suppressions & Baseline Diff Gating**:
  - JSON waiver files (`--waiver <file>`, repeatable) supporting `rule_id`, `asset_id`, `asset_name`, `artifact_path` globbing, expiration dates (`expires`), and mandatory `justification`.
  - Baseline diff / PR-only gating via `--baseline <cbom.json>` on `scan`/`check` and the `cbomx diff <baseline.cbom.json> <current.cbom.json>` subcommand so CI gates fail only on newly introduced or unwaived findings.
- **CLI, GitHub Action & Static Cross-Platform Releases**:
  - `cbomx` CLI (`scan`, `check`, `diff`, `catalog`, `version`) and composite GitHub Action (`action.yml`).
  - Cross-platform CI matrix (`ubuntu-22.04`, `macos-15`, `windows-2022`) and automated tag-triggered static release pipeline (`linux-amd64`, `linux-arm64`, `darwin-arm64`, `darwin-amd64`, `windows-amd64`) publishing `SHA256SUMS`, keyless Sigstore Cosign signatures, SLSA build provenance, SBOM, and self-scanned CBOM.
  - Project documentation and governance templates (`README.md`, `docs/ARCHITECTURE.md`, `docs/COMPLIANCE_EO14412_RBI_QSAFE.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `CHANGELOG.md`, and `.github/` issue/PR templates).

[0.1.0-alpha.1]: https://github.com/node451/CBOMX/releases/tag/v0.1.0-alpha.1
[0.1.0]: https://github.com/node451/CBOMX/releases/tag/v0.1.0
