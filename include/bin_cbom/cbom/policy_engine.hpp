#pragma once

#include "bin_cbom/cbom/cbom_builder.hpp"
#include "bin_cbom/cbom/waiver_engine.hpp"

#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <vector>

namespace bin_cbom {

enum class PolicyProfile {
  None = 0,
  Eo14412,
  RbiQSafe,
  All
};

enum class PolicySeverity {
  Info = 0,
  Warning,
  Error
};

struct PolicyViolation {
  std::string rule_id;       // e.g., "EO14412-CNSA2-001", "RBI-QSAFE-001", "CRYPTO-DEPRECATED-001"
  PolicySeverity severity = PolicySeverity::Warning;
  std::string asset_name;
  std::string asset_ref;
  std::string message;
  std::string remediation;
  std::string waiver_id;     // Populated when suppressed by an active waiver
};

struct PolicyEvalOptions {
  WaiverSet waivers;
  std::optional<nlohmann::json> baseline_cbom;
  std::string as_of_date;  // Empty => current UTC timestamp
  bool include_identifier_references = false;
  std::vector<std::string> evidence_kinds;  // Empty uses the default evidence policy.
};

struct PolicyReport {
  PolicyProfile profile = PolicyProfile::All;
  size_t total_crypto_assets = 0;
  size_t quantum_safe_assets = 0;
  size_t transition_assets = 0;
  size_t quantum_vulnerable_assets = 0;
  size_t deprecated_broken_assets = 0;
  size_t embedded_private_keys = 0;
  bool pqc_algorithms_present = false;
  bool include_identifier_references = false;
  std::vector<std::string> evidence_kinds;
  std::vector<PolicyViolation> violations;
  std::vector<PolicyViolation> suppressed_violations;
  std::vector<PolicyViolation> baseline_suppressed_violations;
  size_t expired_waivers = 0;

  bool has_broken() const noexcept {
    return deprecated_broken_assets > 0 || embedded_private_keys > 0;
  }
  bool has_quantum_vulnerable() const noexcept { return quantum_vulnerable_assets > 0; }
};

class PolicyEngine {
 public:
  static PolicyReport evaluate(const CbomDocument& doc, PolicyProfile profile = PolicyProfile::All);
  static PolicyReport evaluate(const CbomDocument& doc,
                               PolicyProfile profile,
                               const PolicyEvalOptions& options);
  static PolicyReport evaluate_json(const nlohmann::json& cbom_json,
                                    PolicyProfile profile = PolicyProfile::All);
  static PolicyReport evaluate_json(const nlohmann::json& cbom_json,
                                    PolicyProfile profile,
                                    const PolicyEvalOptions& options);

  static std::string format_summary(const CbomDocument& doc, const PolicyReport& policy);
  static nlohmann::json to_json(const PolicyReport& policy);
  static nlohmann::json to_sarif(const CbomDocument& doc, const PolicyReport& policy);
  static nlohmann::json to_sarif(const nlohmann::json& cbom_json, const PolicyReport& policy);
};

}  // namespace bin_cbom
