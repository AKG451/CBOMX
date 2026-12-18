# `bin-cbom` — Open-Source Binary, Container & Firmware CBOM Generator

`bin-cbom` is a fast, zero-bloat C++20 CLI and library that inspects compiled **ELF**, **PE/PE32+**, and **Mach-O / Universal Fat** binaries, **Docker / OCI container tarballs**, and **embedded firmware blobs** to generate standards-compliant **CycloneDX 1.6 / 1.7 Cryptographic Bills of Materials (CBOM)** and evaluate post-quantum & compliance posture against **U.S. Executive Order 14412 / CNSA 2.0** and **India's RBI Q-SAFE / DST** guidelines.

---

## Why `bin-cbom`?

Source-code CBOM scanners miss cryptography compiled inside prebuilt third-party C/C++ libraries, stripped vendor SDKs, static binaries, container base layers, and microcontroller/router firmware images. `bin-cbom` inspects the **actual shipped artifacts**:

- **Multi-format executable parsing (pure C++)**:
  - **ELF32 / ELF64** (Little & Big Endian): `.symtab`, `.dynsym`, `DT_NEEDED`, `.rodata`/`.text` section mapping, `.note.gnu.build-id`
  - **PE / PE32+** (Windows `.exe`/`.dll`): Import Directory (IAT/ILT), Delay-Load Imports, Export Directory, Authenticode PKCS#7 certificate blobs
  - **Mach-O 32/64 & Universal Fat** (macOS/iOS): `LC_SEGMENT*`, `LC_SYMTAB`, `LC_LOAD_DYLIB`, `LC_UUID`, `LC_CODE_SIGNATURE`
- **Multi-layer cryptographic detection**:
  - **Symbol & Import Matching**: OpenSSL, BoringSSL, LibreSSL, mbedTLS, wolfSSL, libsodium, libgcrypt, Nettle, Windows CNG (`BCrypt*`), Apple CommonCrypto (`CCCrypt*`), `liboqs` / `PQClean`, Go `crypto/*`, Rust `ring` / `rustls`
  - **ASN.1 OID Scanner**: Scans binary sections for both **DER-encoded OIDs** (`0x06 <len> <subids>`) and **ASCII dotted OIDs** (RSA, ECDSA curves, AES modes, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA, LMS, XMSS)
  - **Cryptographic Constant Scanner** (works even on **stripped** & statically-linked binaries!):
    - AES Forward/Inverse S-box & Te0 tables
    - SHA-256 `K256`, SHA-512 `K512`, SHA-1 IV, MD5 sine table, SHA-3/Keccak `RC`
    - ChaCha20/Salsa20 sigma/tau constants, BLAKE2 `SIGMA`, SM3 IV, SM4 S-box, Camellia, Blowfish
    - Ed25519 `d`, NIST P-256 & secp256k1 prime constants
    - **Post-Quantum NTT Twiddle Tables**: ML-KEM (FIPS 203, `q=3329`) and ML-DSA (FIPS 204, `q=8380417`) zeta tables
  - **Embedded X.509 Certificate & PEM Key Scanner**: Pure-C++ ASN.1 DER X.509 parser extracting Subject, Issuer, Validity, Signature Algorithm, Public Key Algorithm/Bits, and SHA-256 fingerprint
  - **Protocol & Cipher Suite Scanner**: TLS 1.2/1.3, hybrid PQC (`X25519MLKEM768`), SSH 2.0 markers
- **Container & Firmware Inspection**:
  - **Docker (`docker save`) & OCI Image Tarballs**: Parses `manifest.json` / `index.json` + layer tarballs (`.tar`, `.tar.gz`, `.tar.zst`, `.tar.xz`), honors OCI whiteouts (`.wh.*`), and tracks layer provenance (`layer[N]:/path`)
  - **Firmware Images**: Carves U-Boot `uImage`, SquashFS (`hsqs`/`sqsh`), CPIO initramfs, TAR, gzip/xz/zstd streams, embedded ELF binaries, and scans monolithic bare-metal MCU blobs directly
- **CycloneDX 1.6 & 1.7 + Policy Gate**:
  - Emits deduplicated `cryptographic-asset` components with `evidence.occurrences[]`, `algorithmProperties`, `oid`, `nistQuantumSecurityLevel`, and dependency graphs
  - Built-in `check` & CI exit codes for **EO 14412 / CNSA 2.0** and **RBI Q-SAFE / DST**

---

## Building from Source

### Prerequisites
- C++20 compiler (`g++ >= 11` or `clang++ >= 14`)
- `cmake >= 3.20` and `ninja` or `make`
- `nlohmann-json3-dev`, `zlib1g-dev`
- Optional compression & test libraries: `libzstd-dev`, `liblzma-dev`, `libzip-dev`, `catch2` (v2.13+), `squashfs-tools` (`unsquashfs` at runtime for SquashFS firmware extraction)

### Ubuntu / Debian
```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake ninja-build nlohmann-json3-dev \
  zlib1g-dev libzstd-dev liblzma-dev libzip-dev catch2 squashfs-tools

cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

---

## Quick Usage

### 1. Scan a compiled binary or shared library
```bash
./build/bin-cbom scan /usr/bin/openssl --spec 1.7 -o openssl.cbom.json --format both
```

### 2. Scan a Docker / OCI image tarball
```bash
docker save my-service:latest -o my-service.tar
./build/bin-cbom scan my-service.tar --spec 1.6 -o service.cbom.json --format both
```

### 3. Scan a firmware image or bare-metal `.bin`
```bash
./build/bin-cbom scan router-firmware.bin --spec 1.7 -o firmware.cbom.json --format both
```

### 4. Evaluate an existing CBOM in CI/CD (EO 14412 & RBI Q-SAFE gates)
```bash
./build/bin-cbom check service.cbom.json --policy all --fail-on-broken --fail-on-quantum-vulnerable
```

Exit codes:
- `0`: Scan/check completed with no gated violations
- `1`: CLI usage or I/O error
- `2`: `--fail-on-broken` triggered (MD5, SHA-1, DES, 3DES, RC4, ECB mode, RSA < 2048, or embedded private key)
- `3`: `--fail-on-quantum-vulnerable` triggered (Shor-vulnerable classical asymmetric cryptography: RSA, ECDSA, ECDH, Ed25519, DH, DSA)

### 5. List supported algorithms & OIDs
```bash
./build/bin-cbom catalog
```

---

## Documentation
- [Architecture Overview](docs/ARCHITECTURE.md)
- [EO 14412, CNSA 2.0 & RBI Q-SAFE Policy Guide](docs/COMPLIANCE_EO14412_RBI_QSAFE.md)

## License
Apache License 2.0 — see [LICENSE](LICENSE).
