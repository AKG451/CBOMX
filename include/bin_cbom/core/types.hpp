#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace bin_cbom {

enum class BinaryFormat {
  Unknown = 0,
  Elf,
  Pe,
  MachO,
  MachOFat,
  RawFirmware,
  DockerTar,
  OciTar,
  SquashFs,
  Archive
};

enum class Endianness {
  Unknown = 0,
  Little,
  Big
};

enum class Architecture {
  Unknown = 0,
  X86,
  X86_64,
  Arm32,
  Arm64,
  RiscV32,
  RiscV64,
  Mips,
  Mips64,
  PowerPc,
  PowerPc64,
  S390x,
  Universal
};

enum class Confidence {
  Low = 1,
  Medium = 2,
  High = 3
};

enum class DetectionMethod {
  Symbol = 0,
  ImportLibrary,
  Asn1OidDer,
  Asn1OidAscii,
  CryptoConstant,
  EmbeddedCertificate,
  EmbeddedKeyMaterial,
  ProtocolMarker,
  ImportedSymbol,
  DataSymbol
};

enum class CryptoAssetType {
  Algorithm = 0,
  Certificate,
  Protocol,
  RelatedCryptoMaterial
};

enum class QuantumSafety {
  Safe = 0,       // PQC (ML-KEM, ML-DSA, SLH-DSA) or >= 256-bit symmetric / >= 384-bit hash
  Transition,     // 128-bit symmetric (AES-128, ChaCha20) or SHA-256 (NIST Cat 1)
  Vulnerable,     // Classical asymmetric broken by Shor's (RSA, ECDSA, ECDH, Ed25519, DH, DSA)
  Broken          // Classically broken / deprecated (MD5, SHA-1, DES, 3DES, RC4, RSA < 2048)
};

struct SectionInfo {
  std::string name;
  uint64_t virtual_address = 0;
  uint64_t file_offset = 0;
  uint64_t size = 0;
  bool executable = false;
  bool readable = true;
  bool writable = false;
  bool has_file_data = true;
};

struct SymbolInfo {
  std::string name;
  std::string demangled_name;
  std::string library;  // For imported symbols (e.g. "libcrypto.so.3", "bcrypt.dll")
  uint64_t address = 0;
  uint64_t size = 0;
  bool is_import = false;
  bool is_export = false;
  bool is_data = false;
};

struct EmbeddedBlob {
  std::string kind;          // e.g., "authenticode-pkcs7", "code-signature"
  uint64_t file_offset = 0;
  std::vector<uint8_t> data;
};

struct ParsedBinary {
  std::string path;          // Virtual or filesystem path (e.g., "layer2:/usr/bin/app")
  BinaryFormat format = BinaryFormat::Unknown;
  Architecture arch = Architecture::Unknown;
  Endianness endian = Endianness::Unknown;
  uint8_t bitness = 0;       // 32 or 64
  bool is_stripped = false;
  bool is_pie = false;
  std::string build_id;
  std::string sha256;
  uint64_t file_size = 0;
  uint64_t slice_offset = 0;
  uint64_t slice_size = 0;

  std::vector<SectionInfo> sections;
  std::vector<SymbolInfo> symbols;
  std::vector<std::string> dependencies;  // Shared libs / DLLs / Dylibs
  std::vector<EmbeddedBlob> embedded_blobs;
  std::vector<std::string> warnings;
};

struct CryptoAlgorithmInfo {
  std::string id;                      // Canonical ID, e.g. "AES-256-GCM", "ML-KEM-768"
  std::string name;                    // Display name, e.g. "AES-256-GCM"
  std::string family;                  // e.g. "AES", "ML-KEM", "RSA"
  std::string primitive;               // CycloneDX enum: ae, block-cipher, stream-cipher, hash, mac, signature, pke, kem, kdf, key-agree, xof, drbg, key-wrap, other
  std::string parameter_set;           // e.g. "256", "768", "2048"
  std::string mode;                    // gcm, cbc, ctr, ecb, xts, ccm, ...
  std::string padding;                 // pkcs7, oaep, pss, ...
  std::string curve;                   // secp256r1, edwards25519, ...
  std::vector<std::string> functions;  // keygen, encrypt, decrypt, sign, verify, digest, tag, encapsulate, decapsulate, keyderive
  int classical_security_bits = 0;
  int nist_quantum_level = 0;          // 0 = broken by Shor's or classically broken; 1..5 = NIST PQC security category
  std::string primary_oid;
  std::vector<std::string> oids;
  QuantumSafety quantum_safety = QuantumSafety::Vulnerable;
  bool deprecated = false;
  std::string compliance_notes;
};

struct CertificateInfo {
  std::string subject;
  std::string issuer;
  std::string serial_hex;
  std::string not_before;
  std::string not_after;
  std::string signature_algorithm;
  std::string signature_algorithm_oid;
  std::string public_key_algorithm;
  std::string public_key_oid;
  std::string public_key_curve_oid;
  int public_key_bits = 0;
  std::string sha256_fingerprint;
};

struct KeyMaterialInfo {
  std::string type;   // "private-key", "public-key", "secret-key"
  std::string format; // "PEM", "DER"
  std::string label;  // e.g., "RSA PRIVATE KEY", "OPENSSH PRIVATE KEY"
  int size_bits = 0;
};

struct DetectionOccurrence {
  std::string location;       // Artifact path / virtual container path
  std::string section;        // Binary section (e.g., ".rodata", ".dynsym")
  uint64_t offset = 0;        // Byte offset in binary
  std::string symbol;         // Symbol name if applicable
  std::string context;        // Human/machine summary of detection
  DetectionMethod method = DetectionMethod::Symbol;
  Confidence confidence = Confidence::Medium;
};

struct CryptoFinding {
  std::string asset_id;  // Matches CryptoAlgorithmInfo::id or unique cert/key/protocol ID
  CryptoAssetType asset_type = CryptoAssetType::Algorithm;
  std::string name;
  std::string oid;
  Confidence confidence = Confidence::Medium;
  DetectionOccurrence occurrence;

  // Optional rich metadata for non-algorithm assets
  std::optional<CertificateInfo> certificate;
  std::optional<KeyMaterialInfo> key_material;
  std::optional<std::string> protocol_version;
  std::vector<std::string> cipher_suites;
};

struct ArtifactScanResult {
  std::string target_id;     // Virtual path or file path
  std::string display_name;
  std::string component_type = "application";  // application, library, firmware, container, file
  std::string sha256;
  uint64_t size_bytes = 0;
  BinaryFormat format = BinaryFormat::Unknown;
  Architecture arch = Architecture::Unknown;
  std::vector<std::string> library_dependencies;
  std::vector<CryptoFinding> findings;
  std::vector<std::string> warnings;
};

struct ScanSummary {
  size_t total_artifacts = 0;
  size_t total_binaries_parsed = 0;
  size_t total_crypto_assets = 0;
  size_t quantum_safe_count = 0;
  size_t quantum_transition_count = 0;
  size_t quantum_vulnerable_count = 0;
  size_t deprecated_count = 0;
  size_t certificates_count = 0;
  size_t key_material_count = 0;
};

std::string to_string(BinaryFormat fmt);
std::string to_string(Architecture arch);
std::string to_string(Endianness endian);
std::string to_string(Confidence conf);
std::string to_string(DetectionMethod method);
std::string evidence_kind(DetectionMethod method);
bool is_identifier_reference(DetectionMethod method);
std::string to_string(CryptoAssetType type);
std::string to_string(QuantumSafety safety);

}  // namespace bin_cbom
