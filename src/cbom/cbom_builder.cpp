#include "bin_cbom/cbom/cbom_builder.hpp"
#include "bin_cbom/core/crypto_catalog.hpp"
#include "bin_cbom/core/uuid.hpp"

#include <algorithm>
#include <cctype>
#include <unordered_map>
#include <unordered_set>

namespace bin_cbom {

namespace {

std::string to_lower_copy(std::string_view s) {
  std::string out(s);
  for (char& c : out) {
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  }
  return out;
}

std::string make_unique_bom_ref(std::string_view prefix,
                                std::string_view seed,
                                std::unordered_set<std::string>& used_refs) {
  const std::string base =
      std::string(prefix) + "-" + generate_deterministic_uuid(prefix, seed);
  if (used_refs.insert(base).second) {
    return base;
  }
  size_t suffix = 2;
  while (true) {
    const std::string candidate = base + "-" + std::to_string(suffix);
    if (used_refs.insert(candidate).second) {
      return candidate;
    }
    ++suffix;
  }
}

std::optional<CryptoAlgorithmInfo> resolve_catalog_algo(const CryptoCatalog& catalog,
                                                        std::string_view oid,
                                                        std::string_view name,
                                                        bool prefer_name_if_specific) {
  if (prefer_name_if_specific && !name.empty()) {
    if (auto by_id = catalog.find_by_id(name)) {
      return by_id;
    }
  }
  if (!oid.empty()) {
    if (auto by_oid = catalog.find_by_oid(oid)) {
      return by_oid;
    }
  }
  if (!name.empty()) {
    if (auto by_id = catalog.find_by_id(name)) {
      return by_id;
    }
    const std::string lower = to_lower_copy(name);
    if (lower.find("sha256") != std::string::npos || lower.find("sha-256") != std::string::npos) {
      return catalog.find_by_id("SHA-256");
    }
    if (lower.find("sha384") != std::string::npos || lower.find("sha-384") != std::string::npos) {
      return catalog.find_by_id("SHA-384");
    }
    if (lower.find("sha512") != std::string::npos || lower.find("sha-512") != std::string::npos) {
      return catalog.find_by_id("SHA-512");
    }
    if (lower.find("sha1") != std::string::npos || lower.find("sha-1") != std::string::npos) {
      return catalog.find_by_id("SHA-1");
    }
    if (lower.find("md5") != std::string::npos) {
      return catalog.find_by_id("MD5");
    }
    if (lower.find("ed25519") != std::string::npos) {
      return catalog.find_by_id("Ed25519");
    }
    if (lower.find("ed448") != std::string::npos) {
      return catalog.find_by_id("Ed448");
    }
    if (lower.find("x25519") != std::string::npos) {
      return catalog.find_by_id("X25519");
    }
    if (lower.find("x448") != std::string::npos) {
      return catalog.find_by_id("X448");
    }
    if (lower.find("ecdsa") != std::string::npos) {
      return catalog.find_by_id("ECDSA");
    }
    if (lower.find("rsassa-pss") != std::string::npos || lower.find("rsa") != std::string::npos) {
      return catalog.find_by_id("RSA");
    }
    if (lower.find("dsa") != std::string::npos) {
      return catalog.find_by_id("DSA");
    }
  }
  return std::nullopt;
}

std::string ensure_algorithm_component(
    CbomDocument& doc,
    std::unordered_map<std::string, size_t>& crypto_index,
    std::unordered_set<std::string>& used_bom_refs,
    const CryptoCatalog& catalog,
    std::string_view oid,
    std::string_view fallback_name,
    bool prefer_name_if_specific,
    const DetectionOccurrence& occ,
    Confidence conf,
    Architecture arch,
    CbomArtifactComponent& owning_art,
    std::unordered_set<std::string>& art_crypto_refs) {
  if (oid.empty() && fallback_name.empty()) {
    return {};
  }

  auto resolved = resolve_catalog_algo(catalog, oid, fallback_name, prefer_name_if_specific);
  const std::string asset_id = resolved.has_value()
                                   ? resolved->id
                                   : (!fallback_name.empty() ? std::string(fallback_name)
                                                             : std::string(oid));
  const std::string key = to_string(CryptoAssetType::Algorithm) + "|" + asset_id;

  size_t cidx = 0;
  auto it = crypto_index.find(key);
  if (it == crypto_index.end()) {
    cidx = doc.crypto_assets.size();
    crypto_index[key] = cidx;

    CbomCryptoComponent cc;
    cc.bom_ref = make_unique_bom_ref("crypto", key, used_bom_refs);
    cc.asset_id = asset_id;
    cc.asset_type = CryptoAssetType::Algorithm;
    cc.name = resolved.has_value() ? resolved->name : asset_id;
    cc.oid = resolved && !resolved->primary_oid.empty() ? resolved->primary_oid : std::string(oid);
    cc.max_confidence = conf;
    cc.algorithm_info = std::move(resolved);
    doc.crypto_assets.push_back(std::move(cc));
  } else {
    cidx = it->second;
  }

  auto& cc = doc.crypto_assets[cidx];
  if (static_cast<int>(conf) > static_cast<int>(cc.max_confidence)) {
    cc.max_confidence = conf;
  }
  if (arch != Architecture::Unknown) {
    const std::string arch_str = to_string(arch);
    if (std::find(cc.platforms.begin(), cc.platforms.end(), arch_str) == cc.platforms.end()) {
      cc.platforms.push_back(arch_str);
    }
  }
  cc.occurrences.push_back(occ);

  if (art_crypto_refs.insert(cc.bom_ref).second) {
    owning_art.crypto_refs.push_back(cc.bom_ref);
  }
  return cc.bom_ref;
}

}  // namespace

bool CbomCryptoComponent::reference_only() const {
  return !occurrences.empty() &&
         std::all_of(occurrences.begin(), occurrences.end(), [](const auto& occ) {
           return is_identifier_reference(occ.method);
         });
}

CbomDocument CbomBuilder::build(const TargetScanReport& report) {
  CbomDocument doc;
  doc.serial_number = "urn:uuid:" + generate_uuid_v4();
  doc.timestamp = current_iso8601_utc();
  doc.target_name = report.target_name.empty() ? "scanned-target" : report.target_name;
  doc.target_type = report.target_type.empty() ? "application" : report.target_type;
  doc.target_bom_ref = "target-" + generate_deterministic_uuid("target", doc.target_name);
  doc.warnings = report.warnings;
  doc.coverage = report.coverage();

  const auto& catalog = CryptoCatalog::instance();
  std::unordered_map<std::string, size_t> crypto_index;
  std::unordered_set<std::string> used_bom_refs;
  used_bom_refs.insert(doc.target_bom_ref);

  for (const auto& art : report.artifacts) {
    doc.warnings.insert(doc.warnings.end(), art.warnings.begin(), art.warnings.end());
    CbomArtifactComponent comp;
    comp.bom_ref =
        make_unique_bom_ref("artifact", art.target_id + ":" + art.sha256, used_bom_refs);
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
        cc.bom_ref = make_unique_bom_ref("crypto", key, used_bom_refs);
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

      {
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

      // Certificate linking: resolve/synthesize signature algorithm, public-key algorithm,
      // and public-key material components so CycloneDxWriter has zero dangling bom-refs.
      if (finding.asset_type == CryptoAssetType::Certificate && finding.certificate.has_value()) {
        const auto cert = *finding.certificate;
        std::string sig_ref;
        std::string pk_algo_ref;
        std::string pubkey_ref;

        if (!cert.signature_algorithm_oid.empty() || !cert.signature_algorithm.empty()) {
          DetectionOccurrence sig_occ = finding.occurrence;
          sig_occ.context = "X.509 certificate signature algorithm";
          sig_ref = ensure_algorithm_component(
              doc, crypto_index, used_bom_refs, catalog, cert.signature_algorithm_oid,
              cert.signature_algorithm, false, sig_occ, finding.confidence, art.arch, comp,
              art_crypto_refs);
        }

        if (!cert.public_key_oid.empty() || !cert.public_key_algorithm.empty()) {
          DetectionOccurrence pk_occ = finding.occurrence;
          pk_occ.context = "X.509 certificate public-key algorithm";
          pk_algo_ref = ensure_algorithm_component(
              doc, crypto_index, used_bom_refs, catalog, cert.public_key_oid,
              cert.public_key_algorithm, true, pk_occ, finding.confidence, art.arch, comp,
              art_crypto_refs);

          const std::string pk_asset_id = "PUBKEY-" + finding.asset_id;
          const std::string pk_key =
              to_string(CryptoAssetType::RelatedCryptoMaterial) + "|" + pk_asset_id;
          size_t pk_idx = 0;
          auto pk_it = crypto_index.find(pk_key);
          if (pk_it == crypto_index.end()) {
            pk_idx = doc.crypto_assets.size();
            crypto_index[pk_key] = pk_idx;

            CbomCryptoComponent pkc;
            pkc.bom_ref = make_unique_bom_ref("crypto", pk_key, used_bom_refs);
            pkc.asset_id = pk_asset_id;
            pkc.asset_type = CryptoAssetType::RelatedCryptoMaterial;
            std::string pk_name = cert.public_key_algorithm.empty()
                                      ? "X.509 Public Key"
                                      : (cert.public_key_algorithm + " Public Key");
            if (cert.public_key_bits > 0) {
              pk_name += " (" + std::to_string(cert.public_key_bits) + "-bit)";
            }
            pkc.name = std::move(pk_name);
            pkc.oid = cert.public_key_oid;
            pkc.max_confidence = finding.confidence;
            KeyMaterialInfo km;
            km.type = "public-key";
            km.format = "DER";
            km.label = "X.509 SubjectPublicKeyInfo";
            km.size_bits = cert.public_key_bits;
            pkc.key_material = std::move(km);
            pkc.key_material_algo_ref = pk_algo_ref;
            doc.crypto_assets.push_back(std::move(pkc));
          } else {
            pk_idx = pk_it->second;
          }

          auto& pkc = doc.crypto_assets[pk_idx];
          if (pkc.key_material_algo_ref.empty() && !pk_algo_ref.empty()) {
            pkc.key_material_algo_ref = pk_algo_ref;
          }
          DetectionOccurrence spki_occ = finding.occurrence;
          spki_occ.context = "X.509 SubjectPublicKeyInfo";
          pkc.occurrences.push_back(std::move(spki_occ));
          pubkey_ref = pkc.bom_ref;
          if (art_crypto_refs.insert(pubkey_ref).second) {
            comp.crypto_refs.push_back(pubkey_ref);
          }
        }

        // Re-index doc.crypto_assets[cidx] safely after any push_backs
        auto& cert_cc = doc.crypto_assets[cidx];
        if (cert_cc.cert_sig_algo_ref.empty()) cert_cc.cert_sig_algo_ref = sig_ref;
        if (cert_cc.cert_pk_algo_ref.empty()) cert_cc.cert_pk_algo_ref = pk_algo_ref;
        if (cert_cc.cert_pubkey_ref.empty()) cert_cc.cert_pubkey_ref = pubkey_ref;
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
    } else if (cc.asset_type == CryptoAssetType::Algorithm && cc.algorithm_info.has_value() &&
               !cc.reference_only()) {
      const auto& info = *cc.algorithm_info;
      if (info.deprecated || info.quantum_safety == QuantumSafety::Broken) {
        ++doc.summary.deprecated_count;
      } else {
        switch (info.quantum_safety) {
          case QuantumSafety::Safe: ++doc.summary.quantum_safe_count; break;
          case QuantumSafety::Transition: ++doc.summary.quantum_transition_count; break;
          case QuantumSafety::Vulnerable: ++doc.summary.quantum_vulnerable_count; break;
          case QuantumSafety::Broken: ++doc.summary.deprecated_count; break;
        }
      }
    }
  }

  return doc;
}

}  // namespace bin_cbom
