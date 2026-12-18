# `bin-cbom` Architecture

## Pipeline Overview

```
Target (Binary / Directory / Docker Tar / Firmware Blob)
   │
   ▼
[TargetScanner] ──► (Directory Walker + Thread Pool)
   │
   ├──► [DockerScanner]   ──► [ArchiveReader] (tar/cpio/gzip/zstd/xz + whiteouts)
   ├──► [FirmwareScanner] ──► (uImage, SquashFS, FDT, gzip/xz/zstd/ELF carving + raw fallback)
   └──► [BinaryParser]    ──► (ELF32/64 LE/BE, PE/PE32+, Mach-O 32/64 & Universal Fat)
           │
           ▼
     [BinaryScanner]
        ├── SymbolScanner   (dynsym/symtab/IAT/LC_SYMTAB + library imports)
        ├── OidScanner      (DER 0x06 TLV + ASCII dotted OIDs)
        ├── ConstantScanner (S-boxes, IVs, K256/K512, Curve constants, ML-KEM/ML-DSA NTT zetas)
        ├── CertScanner     (PEM + DER X.509 parser + PE Authenticode PKCS#7)
        └── ProtocolScanner (TLS/SSH/Hybrid PQC cipher suite markers)
           │
           ▼
     [CbomBuilder] ──► Deduplicate assets, merge occurrences, build dependency graph
           │
           ├──► [CycloneDxWriter] (CycloneDX 1.6 / 1.7 CBOM JSON)
           └──► [PolicyEngine]    (EO 14412 / CNSA 2.0 / RBI Q-SAFE evaluation)
```

## Design Principles

1. **Zero external runtime crypto dependencies**: Binary parsing, ASN.1 X.509 parsing, SHA-256 hashing, and UUID generation are self-contained in pure C++20.
2. **Bounds-checked memory access**: All format parsers operate over `std::span<const uint8_t>` through `ByteReader`, preventing out-of-bounds reads on malformed or fuzzed binaries/firmware.
3. **Stripped-binary resilience**: Even when symbols are stripped (`strip -s`) and libraries are statically linked, `OidScanner` and `ConstantScanner` recover algorithms from `.rodata`/`.rdata` constant tables and ASN.1 OIDs.
4. **Decompression safety**: `ArchiveReader` enforces output size ceilings (`256 MiB` default per layer/stream) and sanitizes `..` path traversal sequences.
