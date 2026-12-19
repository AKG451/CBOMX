# `bin-cbom` — Open-Source Binary, Container & Firmware CBOM Generator

`bin-cbom` is a fast, zero-runtime-dependency C++20 CLI and library that inspects compiled **ELF**, **PE/PE32+**, **Mach-O / Universal Fat** binaries, **static libraries (`.a`)**, **Docker / OCI container tarballs**, and **embedded firmware blobs** to generate standards-compliant **CycloneDX 1.7 (ECMA-424)** Cryptographic Bills of Materials (with **1.6** support and **2.0** preview), **SARIF 2.1.0** findings, and post-quantum / compliance gating against **U.S. Executive Order 14412 / CNSA 2.0** and **India's RBI Q-SAFE / DST** guidelines.

---

## Why `bin-cbom`?

Source-code CBOM scanners miss cryptography compiled inside prebuilt third-party C/C++ libraries, stripped vendor SDKs, static binaries, container base layers, and microcontroller/router firmware images. `bin-cbom` inspects the **actual shipped artifacts**:

- **Multi-format executable & archive parsing (pure C++)**:
  - **ELF32 / ELF64** (Little & Big Endian): `.symtab`, `.dynsym`, `DT_NEEDED`, `.rodata`/`.text` section mapping, `.note.gnu.build-id`
  - **PE / PE32+** (Windows `.exe`/`.dll`): Import Directory (IAT/ILT), Delay-Load Imports, Export Directory, Authenticode PKCS#7 certificate blobs
  - **Mach-O 32/64 & Universal Fat** (macOS/iOS): `LC_SEGMENT*`, `LC_SYMTAB` (including `MH_TWOLEVEL` library ordinals), `LC_LOAD*_DYLIB`, `LC_UUID`, `LC_CODE_SIGNATURE`, per-slice isolation
  - **UNIX `ar` Static Libraries (`.a`)**: SysV (`/`/`//`) and BSD (`#1/<len>`) long-name archive parsing aggregating `.o`/`.obj` members into library CBOM components
- **Multi-layer cryptographic detection**:
  - **Symbol & Import Matching**: OpenSSL 1.x/3.x, BoringSSL, LibreSSL, mbedTLS, wolfSSL, libsodium, libgcrypt, Nettle, Windows CNG (`BCrypt*`), Apple CommonCrypto (`CCCrypt*`), `liboqs` / `PQClean`, Go `crypto/*`, Rust `ring` / `rustls` / `pqcrypto`
  - **ASN.1 OID Scanner**: Scans binary sections for both **DER-encoded OIDs** (`0x06 <len> <subids>`, including 5-byte Ed25519/Ed448/X25519/X448 OIDs) and **ASCII dotted OIDs** (RSA, ECDSA curves, AES modes, SHA-2/3, ML-KEM, ML-DSA, all 12 FIPS 205 SLH-DSA parameter sets, LMS, XMSS)
  - **Cryptographic Constant Scanner** (works even on **stripped** & statically-linked binaries):
    - AES Forward/Inverse S-box & Te0 tables
    - SHA-256 `K256`, SHA-384/512 IV & `K512`, SHA-1 IV, MD5 sine table, SHA-3/Keccak `RC`
    - ChaCha20/Salsa20 sigma/tau constants, BLAKE2 `SIGMA`, SM3 IV, SM4 S-box, Camellia, Blowfish
    - Ed25519 `d`, NIST P-256 / P-384 / P-521 & secp256k1 prime constants
    - **Post-Quantum NTT Twiddle Tables**: ML-KEM (FIPS 203, `q=3329`) and ML-DSA (FIPS 204, `q=8380417` Montgomery & standard domain) zeta tables
  - **Embedded X.509 Certificate & PEM Key Scanner**: Pure-C++ ASN.1 DER X.509 parser extracting Subject, Issuer, Serial Number, Validity, Signature Algorithm & Public Key OIDs/Bits, and SHA-256 fingerprint, linked to CBOM algorithm/public-key components
  - **Protocol & Cipher Suite Scanner**: Single-pass scanner for TLS 1.0/1.1/1.2/1.3, SSL 3.0, hybrid PQC (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), weak suites (`RC4`, `3DES`, `CBC_SHA`), and SSH 1.x/2.0/PQC markers
- **Container & Firmware Inspection**:
  - **Docker (`docker save`) & OCI Image Tarballs**: Single-pass streaming tar walker supporting `manifest.json` & multi-arch/nested `index.json`, layer tarballs (`.tar`, `.tar.gz`, `.tar.zst`, `.tar.xz`), OCI whiteouts (`.wh.*`), parallel layer scanning, and layer provenance (`layer[N]:/path`)
  - **Firmware Images**: Pure-C++ **SquashFS v4** reader (LE/BE; uncompressed, gzip, xz, zstd — zero external `unsquashfs` required for standard compressions), U-Boot `uImage`, CPIO initramfs, TAR, gzip/xz/zstd stream carving, extent-bounded embedded ELF binaries, and monolithic bare-metal MCU blob scanning
- **CycloneDX 1.7 (default) / 1.6 / 2.0 Preview + SARIF 2.1.0 + Policy Gate**:
  - Emits schema-compliant `cryptographic-asset` components with `evidence.occurrences[]`, `algorithmProperties` (`algorithmFamily`, `ellipticCurve`, `implementationPlatform`, `cryptoFunctions`), `certificateProperties` (`serialNumber`, `relatedCryptographicAssets`), and complete dependency graphs
  - Built-in `check` command, SARIF 2.1.0 output (`--sarif` / `--format sarif`), and drop-in GitHub Action (`action.yml`) for **EO 14412 / CNSA 2.0** and **RBI Q-SAFE / DST**

---

## Building from Source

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

Optional static standard-library linking on Linux:
```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DBIN_CBOM_STATIC_LINK=ON
cmake --build build
```

---

## Quick Usage

### 1. Scan a compiled binary, static library (`.a`), or shared library
```bash
./build/bin-cbom scan /usr/bin/openssl -o openssl.cbom.json --format both
./build/bin-cbom scan /usr/lib/x86_64-linux-gnu/libcrypto.a -o libcrypto.cbom.json --format both
```
`--spec` defaults to `1.7` (ECMA-424). Use `--spec 1.6` for CycloneDX 1.6 or `--spec 2.0` for experimental 2.0 preview.

### 2. Scan a Docker / OCI image tarball
```bash
docker save my-service:latest -o my-service.tar
./build/bin-cbom scan my-service.tar --spec 1.7 -o service.cbom.json --sarif service.sarif --format both
```

### 3. Scan a firmware image or bare-metal `.bin`
```bash
./build/bin-cbom scan router-firmware.bin --spec 1.7 -o firmware.cbom.json --format both
```

### 4. Evaluate an existing CBOM in CI/CD (EO 14412 & RBI Q-SAFE gates)
```bash
./build/bin-cbom check service.cbom.json --policy all --fail-on-broken --fail-on-quantum-vulnerable --sarif policy.sarif
```

Exit codes:
- `0`: Scan/check completed with no gated violations
- `1`: CLI usage or I/O error
- `2`: `--fail-on-broken` triggered (MD5, SHA-1, DES, 3DES, RC4, ECB mode, RSA < 2048, weak TLS/SSH, or embedded private key)
- `3`: `--fail-on-quantum-vulnerable` triggered (Shor-vulnerable classical asymmetric cryptography: RSA, ECDSA, ECDH, Ed25519, DH, DSA)

### 5. Drop-In GitHub Action
```yaml
- uses: ./ # or owner/cbomx@main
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

### 6. List supported algorithms & OIDs
```bash
./build/bin-cbom catalog
```

---

## Documentation
- [Architecture Overview](docs/ARCHITECTURE.md)
- [EO 14412, CNSA 2.0 & RBI Q-SAFE Policy Guide](docs/COMPLIANCE_EO14412_RBI_QSAFE.md)

## License
Apache License 2.0 — see [LICENSE](LICENSE).
