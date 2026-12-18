#include "bin_cbom/cbom/policy_engine.hpp"
#include "bin_cbom/cbom/cyclonedx_writer.hpp"

#include <sstream>

namespace bin_cbom {

namespace {

bool is_pqc_primitive_or_name(std::string_view primitive, std::string_view name) {
  if (primitive == "kem") return true;
  if (name.find("ML-KEM") != std::string_view::npos ||
      name.find("ML-DSA") != std::string_view::npos ||
      name.find("SLH-DSA") != std::string_view::npos ||
      name.find("FN-DSA") != std::string_view::npos ||
      name.find("LMS") != std::string_view::npos ||
      name.find("XMSS") != std::string_view::npos) {
    return true;
  }
  return false;
}

bool is_broken_algorithm(std::string_view name, std::string_view mode, int classical_bits) {
  if (name == "MD5" || name == "SHA-1" || name == "DES" || name == "3DES" ||
      name == "Triple-DES (3DES)" || name == "RC4" || name == "Blowfish" ||
      name == "RSA-1024") {
    return true;
  }
  if (mode == "ecb") return true;
  if (classical_bits > 0 && classical_bits < 112) return true;
  return false;
}

std::string severity_str(PolicySeverity s) {
  switch (s) {
    case PolicySeverity::Error: return "ERROR";
    case PolicySeverity::Warning: return "WARN";
    case PolicySeverity::Info:
    default: return "INFO";
  }
}

}  // namespace

PolicyReport PolicyEngine::evaluate(const CbomDocument& doc, PolicyProfile profile) {
  return evaluate_json(CycloneDxWriter::to_json(doc, CycloneDxSpec::V1_7), profile);
}

PolicyReport PolicyEngine::evaluate_json(const nlohmann::json& cbom_json, PolicyProfile profile) {
  PolicyReport report;
  report.profile = profile;
  if (profile == PolicyProfile::None) return report;

  if (!cbom_json.contains("components") || !cbom_json["components"].is_array()) {
    return report;
  }

  const bool check_eo = (profile == PolicyProfile::Eo14412 || profile == PolicyProfile::All);
  const bool check_rbi = (profile == PolicyProfile::RbiQSafe || profile == PolicyProfile::All);

  for (const auto& comp : cbom_json["components"]) {
    if (comp.value("type", "") != "cryptographic-asset") continue;
    ++report.total_crypto_assets;

    const std::string name = comp.value("name", "");
    const std::string ref = comp.value("bom-ref", "");
    if (!comp.contains("cryptoProperties") || !comp["cryptoProperties"].is_object()) continue;

    const auto& cp = comp["cryptoProperties"];
    const std::string asset_type = cp.value("assetType", "");

    if (asset_type == "related-crypto-material") {
      const std::string ktype = cp.value("relatedCryptoMaterialProperties", nlohmann::json::object())
                                    .value("type", "");
      if (ktype == "private-key") {
        report.violations.push_back({
            "BIN-KEY-001",
            PolicySeverity::Error,
            name,
            ref,
            "Embedded private key material found inside binary/container artifact",
            "Remove hardcoded private keys and provision secrets via HSM/KMS or runtime injection.",
        });
      }
      continue;
    }

    if (asset_type != "algorithm" || !cp.contains("algorithmProperties")) continue;
    const auto& ap = cp["algorithmProperties"];
    const std::string primitive = ap.value("primitive", "");
    const std::string mode = ap.value("mode", "");
    const int classical_bits = ap.value("classicalSecurityLevel", 0);
    const int quantum_lvl = ap.value("nistQuantumSecurityLevel", 0);

    if (is_pqc_primitive_or_name(primitive, name)) {
      report.pqc_algorithms_present = true;
    }

    const bool broken = is_broken_algorithm(name, mode, classical_bits);
    if (broken) {
      ++report.deprecated_broken_assets;
      report.violations.push_back({
          "CRYPTO-DEPRECATED-001",
          PolicySeverity::Error,
          name,
          ref,
          "Classically broken or prohibited algorithm/mode detected (" + name + ")",
          "Replace with SHA-256/SHA-384, AES-256-GCM, ChaCha20-Poly1305, or NIST PQC.",
      });
    }

    const bool asymmetric =
        (primitive == "pke" || primitive == "signature" || primitive == "key-agree" ||
         primitive == "kem");

    if (quantum_lvl == 0 && asymmetric && !broken) {
      ++report.quantum_vulnerable_assets;
      if (check_eo) {
        report.violations.push_back({
            "EO14412-CNSA2-001",
            PolicySeverity::Warning,
            name,
            ref,
            "Shor-vulnerable classical asymmetric algorithm (" + name +
                ", nistQuantumSecurityLevel=0)",
            "Plan migration to ML-KEM (FIPS 203) / ML-DSA (FIPS 204) / LMS under EO 14412 & CNSA 2.0.",
        });
      }
      if (check_rbi) {
        report.violations.push_back({
            "RBI-QSAFE-001",
            PolicySeverity::Warning,
            name,
            ref,
            "Quantum-vulnerable public-key algorithm (" + name +
                ") requires PQC migration inventory under RBI Q-SAFE / DST guidelines",
            "Introduce crypto-agility and hybrid or pure PQC (ML-KEM-768 / ML-DSA-65).",
        });
      }
    } else if (!broken && quantum_lvl >= 1) {
      ++report.quantum_safe_assets;
      if (check_eo && (primitive == "block-cipher" || primitive == "ae") && classical_bits > 0 &&
          classical_bits < 256) {
        report.violations.push_back({
            "EO14412-CNSA2-SYM-002",
            PolicySeverity::Info,
            name,
            ref,
            "Symmetric cipher " + name + " provides " + std::to_string(classical_bits) +
                "-bit classical security (< 256-bit CNSA 2.0 target)",
            "Upgrade to AES-256-GCM for CNSA 2.0 long-term confidentiality.",
        });
      }
    }
  }

  return report;
}

std::string PolicyEngine::format_summary(const CbomDocument& doc, const PolicyReport& policy) {
  std::ostringstream oss;
  oss << "=== bin-cbom Scan Summary ===\n";
  oss << "Target            : " << doc.target_name << " (" << doc.target_type << ")\n";
  oss << "Artifacts Scanned : " << doc.summary.total_artifacts << " ("
      << doc.summary.total_binaries_parsed << " parsed binaries)\n";
  oss << "Crypto Assets     : " << doc.summary.total_crypto_assets
      << " (quantum-safe: " << doc.summary.quantum_safe_count
      << ", transition: " << doc.summary.quantum_transition_count
      << ", quantum-vulnerable: " << doc.summary.quantum_vulnerable_count
      << ", deprecated/broken: " << doc.summary.deprecated_count << ")\n";
  oss << "Certificates      : " << doc.summary.certificates_count
      << " | Key Material: " << doc.summary.key_material_count << "\n";
  oss << "PQC Present       : " << (policy.pqc_algorithms_present ? "yes" : "no") << "\n";

  if (!doc.crypto_assets.empty()) {
    oss << "\nDetected Cryptographic Assets:\n";
    for (const auto& cc : doc.crypto_assets) {
      oss << "  - " << cc.name << " [" << to_string(cc.asset_type) << "]";
      if (!cc.oid.empty()) oss << " OID=" << cc.oid;
      if (cc.algorithm_info.has_value()) {
        oss << " (" << to_string(cc.algorithm_info->quantum_safety)
            << ", NIST-PQ=" << cc.algorithm_info->nist_quantum_level << ")";
      }
      oss << " x" << cc.occurrences.size() << "\n";
    }
  }

  if (!policy.violations.empty()) {
    oss << "\nPolicy Findings (" << policy.violations.size() << "):\n";
    for (const auto& v : policy.violations) {
      oss << "  [" << severity_str(v.severity) << "] " << v.rule_id << " (" << v.asset_name
          << "): " << v.message << "\n";
    }
  }

  return oss.str();
}

nlohmann::json PolicyEngine::to_json(const PolicyReport& policy) {
  nlohmann::json j;
  j["totalCryptoAssets"] = policy.total_crypto_assets;
  j["quantumSafeAssets"] = policy.quantum_safe_assets;
  j["quantumVulnerableAssets"] = policy.quantum_vulnerable_assets;
  j["deprecatedBrokenAssets"] = policy.deprecated_broken_assets;
  j["pqcAlgorithmsPresent"] = policy.pqc_algorithms_present;
  nlohmann::json vlist = nlohmann::json::array();
  for (const auto& v : policy.violations) {
    vlist.push_back({
        {"ruleId", v.rule_id},
        {"severity", severity_str(v.severity)},
        {"assetName", v.asset_name},
        {"assetRef", v.asset_ref},
        {"message", v.message},
        {"remediation", v.remediation},
    });
  }
  j["violations"] = std::move(vlist);
  return j;
}

}  // namespace bin_cbom
