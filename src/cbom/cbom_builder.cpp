#include "bin_cbom/cbom/cbom_builder.hpp"
#include "bin_cbom/core/crypto_catalog.hpp"
#include "bin_cbom/core/uuid.hpp"

#include <algorithm>
#include <unordered_map>
#include <unordered_set>

namespace bin_cbom {

CbomDocument CbomBuilder::build(const TargetScanReport& report) {
  CbomDocument doc;
  doc.serial_number = "urn:uuid:" + generate_uuid_v4();
  doc.timestamp = current_iso8601_utc();
  doc.target_name = report.target_name.empty() ? "scanned-target" : report.target_name;
  doc.target_type = report.target_type.empty() ? "application" : report.target_type;
  doc.target_bom_ref = "target-" + generate_deterministic_uuid("target", doc.target_name);
  doc.warnings = report.warnings;

  const auto& catalog = CryptoCatalog::instance();
  std::unordered_map<std::string, size_t> crypto_index;

  for (const auto& art : report.artifacts) {
    CbomArtifactComponent comp;
    comp.bom_ref =
        "artifact-" + generate_deterministic_uuid("artifact", art.target_id + ":" + art.sha256);
    comp.name = art.display_name.empty() ? art.target_id : art.display_name;
    comp.path = art.target_id;
    comp.component_type = art.component_type.empty() ? "application" : art.component_type;
    comp.sha256 = art.sha256;
    comp.size_bytes = art.size_bytes;
    comp.format = art.format;
    comp.arch = art.arch;
    comp.library_dependencies = art.library_dependencies;

    if (art.format == BinaryFormat::Elf || art.format == BinaryFormat::Pe ||
        art.format == BinaryFormat::MachO || art.format == BinaryFormat::MachOFat) {
      ++doc.summary.total_binaries_parsed;
    }

    std::unordered_set<std::string> art_crypto_refs;
    for (const auto& finding : art.findings) {
      const std::string key =
          to_string(finding.asset_type) + "|" + finding.asset_id;
      size_t cidx = 0;
      auto it = crypto_index.find(key);
      if (it == crypto_index.end()) {
        cidx = doc.crypto_assets.size();
        crypto_index[key] = cidx;

        CbomCryptoComponent cc;
        cc.bom_ref = "crypto-" + generate_deterministic_uuid("crypto", key);
        cc.asset_id = finding.asset_id;
        cc.asset_type = finding.asset_type;
        cc.name = finding.name;
        cc.oid = finding.oid;
        cc.max_confidence = finding.confidence;

        if (finding.asset_type == CryptoAssetType::Algorithm) {
          cc.algorithm_info = catalog.find_by_id(finding.asset_id);
          if (cc.oid.empty() && cc.algorithm_info.has_value()) {
            cc.oid = cc.algorithm_info->primary_oid;
          }
        } else if (finding.asset_type == CryptoAssetType::Certificate) {
          cc.certificate = finding.certificate;
        } else if (finding.asset_type == CryptoAssetType::RelatedCryptoMaterial) {
          cc.key_material = finding.key_material;
        } else if (finding.asset_type == CryptoAssetType::Protocol) {
          cc.protocol_version = finding.protocol_version;
        }
        doc.crypto_assets.push_back(std::move(cc));
      } else {
        cidx = it->second;
      }

      auto& cc = doc.crypto_assets[cidx];
      if (static_cast<int>(finding.confidence) > static_cast<int>(cc.max_confidence)) {
        cc.max_confidence = finding.confidence;
      }
      if (art.arch != Architecture::Unknown) {
        const std::string arch_str = to_string(art.arch);
        if (std::find(cc.platforms.begin(), cc.platforms.end(), arch_str) == cc.platforms.end()) {
          cc.platforms.push_back(arch_str);
        }
      }
      for (const auto& cs : finding.cipher_suites) {
        if (std::find(cc.cipher_suites.begin(), cc.cipher_suites.end(), cs) ==
            cc.cipher_suites.end()) {
          cc.cipher_suites.push_back(cs);
        }
      }
      cc.occurrences.push_back(finding.occurrence);

      if (art_crypto_refs.insert(cc.bom_ref).second) {
        comp.crypto_refs.push_back(cc.bom_ref);
      }
    }

    doc.artifacts.push_back(std::move(comp));
  }

  doc.summary.total_artifacts = doc.artifacts.size();
  doc.summary.total_crypto_assets = doc.crypto_assets.size();

  for (const auto& cc : doc.crypto_assets) {
    if (cc.asset_type == CryptoAssetType::Certificate) {
      ++doc.summary.certificates_count;
    } else if (cc.asset_type == CryptoAssetType::RelatedCryptoMaterial) {
      ++doc.summary.key_material_count;
    } else if (cc.asset_type == CryptoAssetType::Algorithm && cc.algorithm_info.has_value()) {
      const auto& info = *cc.algorithm_info;
      if (info.deprecated) ++doc.summary.deprecated_count;
      switch (info.quantum_safety) {
        case QuantumSafety::Safe: ++doc.summary.quantum_safe_count; break;
        case QuantumSafety::Transition: ++doc.summary.quantum_transition_count; break;
        case QuantumSafety::Vulnerable:
        case QuantumSafety::Broken: ++doc.summary.quantum_vulnerable_count; break;
      }
    }
  }

  return doc;
}

}  // namespace bin_cbom
