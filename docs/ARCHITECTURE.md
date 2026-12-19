# `bin-cbom` Architecture

## Pipeline Overview

```
Target (Binary / .a Archive / Directory / Docker Tar / Firmware Blob)
   │
   ▼
[TargetScanner] ──► (Pre-sized File Read + Directory Walker + Thread Pool)
   │
   ├──► [DockerScanner]   ──► [ArchiveReader] (single-pass walk_tar/cpio/gzip/zstd/xz + OCI Index + whiteouts)
   ├──► [FirmwareScanner] ──► (uImage, pure-C++ SquashFS v4 LE/BE, FDT, gzip/xz/zstd/ELF carving + raw fallback)
   └──► [BinaryParser]    ──► (UNIX ar .a, ELF32/64 LE/BE, PE/PE32+, Mach-O 32/64 & Universal Fat slice isolation)
           │
           ▼
     [BinaryScanner]
        ├── SymbolScanner   (dynsym/symtab/IAT/LC_SYMTAB + OpenSSL/Go/Rust/libgcrypt/Nettle/PQC libs)
        ├── OidScanner      (DER 0x06 TLV >=5B + ASCII dotted OIDs)
        ├── ConstantScanner (S-boxes, IVs, K256/K512, P-256/384/521, ML-KEM/ML-DSA NTT zetas)
        ├── CertScanner     (PEM + DER X.509 parser + PE Authenticode PKCS#7)
        └── ProtocolScanner (Single-pass Wu-Manber TLS/SSH/Hybrid PQC cipher suite markers)
           │
           ▼
     [CbomBuilder] ──► Deduplicate assets, link cert sig/pubkey refs, guarantee unique bom-refs
           │
           ├──► [CycloneDxWriter] (CycloneDX 1.7 default / 1.6 / 2.0 preview CBOM JSON)
           └──► [PolicyEngine]    (EO 14412 / CNSA 2.0 / RBI Q-SAFE evaluation + SARIF 2.1.0)
```

## Design Principles

1. **Zero external runtime crypto or extraction dependencies**: Binary/archive parsing (`ar`, ELF, PE, Mach-O), ASN.1 X.509 parsing, SquashFS v4 filesystem extraction (uncompressed/gzip/xz/zstd), SHA-256 hashing, and UUID generation are self-contained in pure C++20.
2. **Bounds-checked memory access**: All format parsers operate over `std::span<const uint8_t>` through `ByteReader`, preventing out-of-bounds reads on malformed or fuzzed binaries/firmware.
3. **Stripped-binary resilience**: Even when symbols are stripped (`strip -s`) and libraries are statically linked (`.a` or static ELF), `OidScanner` and `ConstantScanner` recover algorithms from `.rodata`/`.rdata` constant tables and ASN.1 OIDs.
4. **High-throughput container & firmware safety**: `ArchiveReader` supports streaming zero-copy tar walking (`walk_tar`), enforces a 2 GiB default container safety ceiling with explicit truncation warnings, and sanitizes `..` path traversal sequences.
