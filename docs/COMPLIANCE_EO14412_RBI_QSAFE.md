# Compliance Mapping: EO 14412, CNSA 2.0 & India RBI Q-SAFE / DST

`bin-cbom` maps every detected cryptographic primitive to CycloneDX 1.6/1.7 `classicalSecurityLevel` and `nistQuantumSecurityLevel` fields and evaluates findings against two primary regulatory baselines.

## 1. Classification Tiers

| Classification | Criteria | Examples |
|---|---|---|
| `quantum-safe` | NIST PQC (FIPS 203/204/205), stateful hash sigs, or >=192-bit symmetric / >=384-bit hash | `ML-KEM-768/1024`, `ML-DSA-65/87`, `SLH-DSA`, `LMS`, `XMSS`, `AES-256-GCM`, `ChaCha20-Poly1305`, `SHA-384`, `SHA-512` |
| `transition` | 128-bit symmetric or 256-bit hash (NIST Quantum Category 1/2) | `AES-128-GCM`, `SHA-256`, `SHA3-256` |
| `quantum-vulnerable` | Classical public-key algorithms broken by Shor's algorithm (`nistQuantumSecurityLevel = 0`) | `RSA-2048/3072/4096`, `ECDSA`, `ECDH`, `Ed25519`, `X25519`, `DH`, `DSA` |
| `deprecated-broken` | Classically broken or disallowed algorithms/modes | `MD5`, `SHA-1`, `DES`, `3DES`, `RC4`, `Blowfish`, `RSA-1024`, `*-ECB` |

## 2. Policy Rules

- **`CRYPTO-DEPRECATED-001` (`ERROR`)**: Flags MD5, SHA-1, DES, 3DES, RC4, Blowfish, ECB block cipher mode, and keys < 112 classical bits. Triggered by `--fail-on-broken` (exit code `2`).
- **`BIN-KEY-001` (`ERROR`)**: Flags private key material embedded directly inside binaries, containers, or firmware blobs.
- **`EO14412-CNSA2-001` (`WARN`)**: Flags classical asymmetric algorithms (`nistQuantumSecurityLevel == 0`) requiring inventory and PQC migration planning under Executive Order 14412 and NSA CNSA 2.0. Triggered by `--fail-on-quantum-vulnerable` (exit code `3`).
- **`EO14412-CNSA2-SYM-002` (`INFO`)**: Notes 128-bit symmetric ciphers (`AES-128-*`) where CNSA 2.0 targets 256-bit (`AES-256-GCM`).
- **`RBI-QSAFE-001` (`WARN`)**: Flags quantum-vulnerable public-key primitives requiring crypto-agility and migration toward NIST FIPS 203/204 (`ML-KEM`, `ML-DSA`) under RBI Q-SAFE / DST post-quantum readiness guidance.
