#pragma once

#include "bin_cbom/core/types.hpp"
#include "bin_cbom/scanners/target_scanner.hpp"

#include <string>
#include <unordered_map>
#include <vector>

namespace bin_cbom {

struct CbomArtifactComponent {
  std::string bom_ref;
  std::string name;
  std::string path;
  std::string component_type;  // application, library, firmware, data
  std::string sha256;
  uint64_t size_bytes = 0;
  BinaryFormat format = BinaryFormat::Unknown;
  Architecture arch = Architecture::Unknown;
  std::vector<std::string> library_dependencies;
  std::vector<std::string> crypto_refs;
};

struct CbomCryptoComponent {
  std::string bom_ref;
  std::string asset_id;
  CryptoAssetType asset_type = CryptoAssetType::Algorithm;
  std::string name;
  std::string oid;
  Confidence max_confidence = Confidence::Low;
  std::vector<DetectionOccurrence> occurrences;
  std::vector<std::string> platforms;  // Observed implementation platforms (x86_64, aarch64, ...)

  std::optional<CryptoAlgorithmInfo> algorithm_info;
  std::optional<CertificateInfo> certificate;
  std::optional<KeyMaterialInfo> key_material;
  std::optional<std::string> protocol_version;
  std::vector<std::string> cipher_suites;

  // Linked component bom-refs (guaranteed to exist in CbomDocument::crypto_assets)
  std::string cert_sig_algo_ref;
  std::string cert_pk_algo_ref;
  std::string cert_pubkey_ref;
  std::string key_material_algo_ref;

  bool reference_only() const;
};

struct CbomDocument {
  std::string serial_number;
  std::string timestamp;
  std::string target_name;
  std::string target_type;
  std::string target_bom_ref;

  std::vector<CbomArtifactComponent> artifacts;
  std::vector<CbomCryptoComponent> crypto_assets;
  ScanSummary summary;
  ScanCoverage coverage = ScanCoverage::Complete;
  std::vector<std::string> warnings;
};

class CbomBuilder {
 public:
  static CbomDocument build(const TargetScanReport& report);
};

}  // namespace bin_cbom
