#include "bin_cbom/core/types.hpp"

namespace bin_cbom {

std::string to_string(BinaryFormat fmt) {
  switch (fmt) {
    case BinaryFormat::Elf: return "ELF";
    case BinaryFormat::Pe: return "PE";
    case BinaryFormat::MachO: return "Mach-O";
    case BinaryFormat::MachOFat: return "Mach-O-Fat";
    case BinaryFormat::RawFirmware: return "RawFirmware";
    case BinaryFormat::DockerTar: return "DockerTar";
    case BinaryFormat::OciTar: return "OCITar";
    case BinaryFormat::SquashFs: return "SquashFS";
    case BinaryFormat::Archive: return "Archive";
    case BinaryFormat::Unknown:
    default: return "Unknown";
  }
}

std::string to_string(Architecture arch) {
  switch (arch) {
    case Architecture::X86: return "x86";
    case Architecture::X86_64: return "x86_64";
    case Architecture::Arm32: return "arm32";
    case Architecture::Arm64: return "aarch64";
    case Architecture::RiscV32: return "riscv32";
    case Architecture::RiscV64: return "riscv64";
    case Architecture::Mips: return "mips";
    case Architecture::Mips64: return "mips64";
    case Architecture::PowerPc: return "ppc";
    case Architecture::PowerPc64: return "ppc64";
    case Architecture::S390x: return "s390x";
    case Architecture::Universal: return "universal";
    case Architecture::Unknown:
    default: return "unknown";
  }
}

std::string to_string(Endianness endian) {
  switch (endian) {
    case Endianness::Little: return "little";
    case Endianness::Big: return "big";
    case Endianness::Unknown:
    default: return "unknown";
  }
}

std::string to_string(Confidence conf) {
  switch (conf) {
    case Confidence::High: return "high";
    case Confidence::Medium: return "medium";
    case Confidence::Low: return "low";
    default: return "unknown";
  }
}

std::string to_string(DetectionMethod method) {
  switch (method) {
    case DetectionMethod::Symbol: return "symbol-table";
    case DetectionMethod::ImportedSymbol: return "imported-symbol";
    case DetectionMethod::DataSymbol: return "data-symbol";
    case DetectionMethod::ImportLibrary: return "import-library";
    case DetectionMethod::Asn1OidDer: return "asn1-oid-der";
    case DetectionMethod::Asn1OidAscii: return "asn1-oid-ascii";
    case DetectionMethod::CryptoConstant: return "crypto-constant";
    case DetectionMethod::EmbeddedCertificate: return "embedded-certificate";
    case DetectionMethod::EmbeddedKeyMaterial: return "embedded-key-material";
    case DetectionMethod::ProtocolMarker: return "protocol-marker";
    default: return "unknown";
  }
}

std::string evidence_kind(DetectionMethod method) {
  switch (method) {
    case DetectionMethod::Symbol: return "defined-symbol";
    case DetectionMethod::DataSymbol: return "data-symbol";
    case DetectionMethod::ImportedSymbol:
    case DetectionMethod::ImportLibrary: return "external-dependency";
    case DetectionMethod::Asn1OidAscii: return "ascii-identifier";
    case DetectionMethod::Asn1OidDer: return "encoded-identifier";
    case DetectionMethod::CryptoConstant: return "implementation-signature";
    case DetectionMethod::EmbeddedCertificate: return "certificate-parameters";
    case DetectionMethod::EmbeddedKeyMaterial: return "embedded-key-material";
    case DetectionMethod::ProtocolMarker: return "protocol-marker";
  }
  return "unknown";
}

bool is_identifier_reference(DetectionMethod method) {
  return method == DetectionMethod::Asn1OidAscii || method == DetectionMethod::Asn1OidDer ||
         method == DetectionMethod::DataSymbol;
}

std::string to_string(CryptoAssetType type) {
  switch (type) {
    case CryptoAssetType::Algorithm: return "algorithm";
    case CryptoAssetType::Certificate: return "certificate";
    case CryptoAssetType::Protocol: return "protocol";
    case CryptoAssetType::RelatedCryptoMaterial: return "related-crypto-material";
    default: return "algorithm";
  }
}

std::string to_string(QuantumSafety safety) {
  switch (safety) {
    case QuantumSafety::Safe: return "quantum-safe";
    case QuantumSafety::Transition: return "transition";
    case QuantumSafety::Vulnerable: return "quantum-vulnerable";
    case QuantumSafety::Broken: return "deprecated-broken";
    default: return "unknown";
  }
}

}  // namespace bin_cbom
