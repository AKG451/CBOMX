# <img src="docs/assets/cbomx-logo.png" width="48" height="48" alt=""> CBOMx

[![CI](https://github.com/AKG451/CBOMX/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/AKG451/CBOMX/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)
[![Releases](https://img.shields.io/badge/release-v0.1.0--alpha.1-blue)](https://github.com/AKG451/CBOMX/releases)
[![Platform targets](https://img.shields.io/badge/targets-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey)](https://github.com/AKG451/CBOMX/releases)

Discover cryptography in the software you ship. CBOMx is a C++20 CLI that inspects ELF, PE, Mach-O, static libraries, Docker and OCI image archives, and embedded firmware. It generates CycloneDX CBOMs and SARIF reports and can gate builds on deprecated or quantum-vulnerable cryptography.

Visit the [CBOMx website](https://node451.github.io/CBOMx-Website/) for downloads, detection coverage, and CI examples.

CycloneDX 1.7 is the default. CI validates 1.6 and 1.7 against pinned official schemas. The 2.0 serializer is an experimental preview.

## Get started in 60 seconds

Download the archive for your OS and architecture from [GitHub Releases](https://github.com/AKG451/CBOMX/releases), verify it against `SHA256SUMS`, and extract it into a directory.

```sh
./cbomx scan ./my-app --strict --format both -o inventory.cbom.json
./cbomx check inventory.cbom.json --fail-on-broken
```

On Windows, run `.\cbomx.exe` and point it at your executable or artifact directory. Use `--format summary` for terminal output and `--format cyclonedx` for JSON on stdout.

The SHA-1 demo produces a report like this.

```text
Target            : sha1-demo (application)
Scan Coverage     : complete
Policy Gated      : quantum-vulnerable: 0, deprecated/broken: 1, embedded-private-keys: 0

  - SHA-1 [algorithm] OID=1.3.14.3.2.26 (deprecated-broken, NIST-PQ=0) x1
```

Download the [CycloneDX 1.7 sample](examples/sha1-demo-1.7.cbom.json), the [CycloneDX 1.6 sample](examples/sha1-demo-1.6.cbom.json), or the [SARIF sample](examples/sha1-demo.sarif). The [fixture source](examples/sha1_demo.c) calls OpenSSL's SHA-1 API so the default policy has a known finding to report.

[Coverage and limitations](LIMITATIONS.md) and [roadmap](ROADMAP.md).

If you try the alpha, [share your installation or scan result](https://github.com/AKG451/CBOMX/issues/new?template=alpha_feedback.yml).

---

## Why `cbomx`?

CBOMx inspects prebuilt libraries, stripped binaries, container layers, and firmware directly.

- **Multi-format executable & archive parsing (pure C++)**:
  - **ELF32 / ELF64** (Little & Big Endian): `.symtab`, `.dynsym`, `DT_NEEDED`, `.rodata`/`.text` section mapping, `.note.gnu.build-id`
  - **PE / PE32+** (Windows `.exe`/`.dll`): Import Directory (IAT/ILT), Delay-Load Imports, Export Directory, Authenticode PKCS#7 certificate blobs
  - **Mach-O 32/64 & Universal Fat** (macOS/iOS): `LC_SEGMENT*`, `LC_SYMTAB` (including `MH_TWOLEVEL` library ordinals), `LC_LOAD*_DYLIB`, `LC_UUID`, `LC_CODE_SIGNATURE`, per-slice isolation
  - **UNIX `ar` Static Libraries (`.a`)**: SysV (`/`/`//`) and BSD (`#1/<len>`) long-name archive parsing aggregating `.o`/`.obj` members into library CBOM components
- **Multi-layer cryptographic detection**:
  - **Symbol & Import Matching**: Algorithm-specific symbols in libraries and runtimes including OpenSSL, BoringSSL, mbedTLS, wolfSSL, libsodium, Nettle, liboqs, Go, and Rust. Definitions and imports carry distinct evidence.
  - **ASN.1 OID Scanner**: Records algorithm references from both **DER-encoded OIDs** (`0x06 <len> <subids>`, including 5-byte Ed25519/Ed448/X25519/X448 OIDs) and **ASCII dotted OIDs** (RSA, ECDSA curves, AES modes, SHA-2/3, ML-KEM, ML-DSA, all 12 FIPS 205 SLH-DSA parameter sets, LMS, XMSS)
  - **Cryptographic Constant Scanner** (detects matching signatures in stripped and statically linked binaries):
    - AES Forward/Inverse S-box & Te0 tables
    - SHA-256 `K256`, SHA-384/512 IV & `K512`, SHA-1 IV, MD5 sine table, SHA-3/Keccak `RC`
    - ChaCha20/Salsa20 sigma/tau constants, BLAKE2 `SIGMA`, SM3 IV, SM4 S-box, Camellia, Blowfish
    - Ed25519 `d`, NIST P-256 / P-384 / P-521 & secp256k1 prime constants
    - **Post-Quantum NTT Twiddle Tables**: ML-KEM (FIPS 203, `q=3329`) and ML-DSA (FIPS 204, `q=8380417` Montgomery & standard domain) zeta tables
  - **Embedded X.509 Certificate & PEM Key Scanner**: Pure-C++ ASN.1 DER X.509 parser extracting Subject, Issuer, Serial Number, Validity, Signature Algorithm & Public Key OIDs/Bits, and SHA-256 fingerprint, linked to CBOM algorithm/public-key components
  - **Protocol & Cipher Suite Scanner**: Single-pass scanner for TLS 1.0/1.1/1.2/1.3, SSL 3.0, hybrid PQC (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), weak suites (`RC4`, `3DES`, `CBC_SHA`), and SSH 1.x/2.0/PQC markers
- **Container & Firmware Inspection**:
  - **Docker (`docker save`) & OCI Image Tarballs**: In-memory tar inspection supporting `manifest.json` & multi-arch/nested `index.json`, layer tarballs (`.tar`, `.tar.gz`, `.tar.zst`, `.tar.xz`), OCI whiteouts (`.wh.*`), parallel artifact scanning and layer provenance (`layer[N]:/path`)
  - **Firmware Images**: Pure-C++ **SquashFS v4** reader (LE/BE; uncompressed, gzip, xz, zstd — zero external `unsquashfs` required for standard compressions), U-Boot `uImage`, CPIO initramfs, TAR, gzip/xz/zstd stream carving, extent-bounded embedded ELF binaries, and monolithic bare-metal MCU blob scanning
- **CycloneDX 1.7 (default) / 1.6 / 2.0 Preview + SARIF 2.1.0 + Policy Gate**:
  - Emits schema-compliant `cryptographic-asset` components with `evidence.occurrences[]`, `algorithmProperties` (`algorithmFamily`, `ellipticCurve`, `implementationPlatform`, `cryptoFunctions`), `certificateProperties` (`serialNumber`, `relatedCryptographicAssets`), and links between inventoried components
  - Built-in `check` command, SARIF 2.1.0 output (`--sarif` / `--format sarif`), and drop-in GitHub Action (`action.yml`) for **EO 14412 / CNSA 2.0** and **RBI Q-SAFE / DST**

---

## Installing

The Homebrew tap builds the development version from source.

```sh
brew tap akg451/cbomx https://github.com/AKG451/CBOMX
brew install --HEAD akg451/cbomx/cbomx
```

See the [Homebrew tap documentation](https://docs.brew.sh/Taps) for the fully qualified install syntax.

## Building from Source

Tagged releases package standalone Linux binaries, macOS binaries that use system libraries, and Windows executables. Build and install locally with `cmake --install build --prefix ~/.local` after the build below.

### Prerequisites
- C++20 compiler (`g++ >= 11` or `clang++ >= 14`)
- `cmake >= 3.20` and `ninja` or `make`
- `nlohmann-json3-dev`, `zlib1g-dev`
- Optional compression & test libraries: `libzstd-dev`, `liblzma-dev`, `catch2` (v2.13+)

### Ubuntu / Debian
```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake ninja-build nlohmann-json3-dev \
  zlib1g-dev libzstd-dev liblzma-dev catch2

cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

For a static Linux release build, enable `BIN_CBOM_STATIC_LINK`.
```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DBIN_CBOM_STATIC_LINK=ON
cmake --build build
```

---

## Quick Usage

### 1. Scan a compiled binary, static library (`.a`), or shared library
```bash
./build/cbomx scan /usr/bin/openssl -o openssl.cbom.json --format both
./build/cbomx scan /usr/lib/x86_64-linux-gnu/libcrypto.a -o libcrypto.cbom.json --format both
```
`--spec` defaults to `1.7` (ECMA-424). Use `--spec 1.6` for CycloneDX 1.6 or `--spec 2.0` for experimental 2.0 preview.

### 2. Scan a Docker / OCI image tarball
```bash
docker save my-service:latest -o my-service.tar
./build/cbomx scan my-service.tar --spec 1.7 -o service.cbom.json --sarif service.sarif --format both
```

All archived images and platforms are inspected by default. Use `--platform linux/arm64` to select a variant or `--all-layers` to include files removed by later layers. The default inventory uses each image’s effective filesystem.

### 3. Scan a firmware image or bare-metal `.bin`
```bash
./build/cbomx scan router-firmware.bin --spec 1.7 -o firmware.cbom.json --format both
```

### 4. Evaluate an existing CBOM in CI/CD
```bash
./build/cbomx check service.cbom.json --policy all --fail-on-broken --fail-on-quantum-vulnerable --sarif policy.sarif
```

Use `--strict` to require complete inspection. Scans report coverage in CycloneDX metadata and in the terminal summary. The broken and quantum-vulnerable gates also fail on partial or unsupported inspection. Use `--include-identifier-references` to apply policy to bare OIDs.

Exit codes

- `0` means no enabled gate triggered. A best-effort scan may still report partial or unsupported coverage.
- `1` means CLI usage or I/O error.
- `2` means `--fail-on-broken` triggered (MD5, SHA-1, DES, 3DES, RC4, ECB mode, RSA < 2048, weak TLS/SSH, or embedded private key)
- `3` means `--fail-on-quantum-vulnerable` triggered (Shor-vulnerable classical asymmetric cryptography: RSA, ECDSA, ECDH, Ed25519, DH, DSA)
- `4` means a coverage gate detected partial or unsupported inspection.
- `5` means an input CBOM is malformed or lacks the structure required by the policy engine.

### 5. Drop-In GitHub Action
```yaml
- uses: AKG451/CBOMX@v0.1.0-alpha.1
  with:
    target: ./build/my-app
    spec: '1.7'
    policy: 'all'
    output: 'cbom.json'
    sarif: 'cbom.sarif'
    fail-on-broken: 'true'

- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: cbom.sarif
```

The Action enables strict coverage by default. Exact release tags install the matching binary after verifying its SHA-256 checksum. On Linux and macOS, a local checkout (`uses: ./`) or an untagged ref builds from source. Set `release-version` to use a published release with a branch or major-version ref.

### 6. List supported algorithms & OIDs
```bash
./build/cbomx catalog
```

---

## Documentation
- [Detection coverage and limitations](docs/DETECTION_COVERAGE.md)
- [Reproducing benchmarks](docs/BENCHMARKS.md)
- [Architecture Overview](docs/ARCHITECTURE.md)
- [EO 14412, CNSA 2.0 & RBI Q-SAFE Policy Guide](docs/COMPLIANCE_EO14412_RBI_QSAFE.md)

## License
Apache License 2.0 — see [LICENSE](LICENSE).
