#include "bin_cbom/cbom/policy_engine.hpp"
#include "bin_cbom/cbom/cyclonedx_writer.hpp"
#include "bin_cbom/core/uuid.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <sstream>
#include <stdexcept>
#include <unordered_map>
#include <unordered_set>

namespace bin_cbom {

namespace {

std::string to_lower_str(std::string_view s) {
  std::string out(s);
  for (char& c : out) {
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  }
  return out;
}

std::string to_upper_str(std::string_view s) {
  std::string out(s);
  for (char& c : out) {
    c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  }
  return out;
}

std::string get_component_property(const nlohmann::json& comp, std::string_view prop_name) {
  if (!comp.contains("properties") || !comp["properties"].is_array()) return {};
  for (const auto& p : comp["properties"]) {
    if (p.is_object() && p.value("name", "") == prop_name) {
      return p.value("value", "");
    }
  }
  return {};
}

std::string occurrence_kind(const nlohmann::json& occurrence) {
  const std::string context = occurrence.value("additionalContext", "");
  if (context.starts_with("method=")) {
    auto method = std::string_view(context).substr(7);
    method = method.substr(0, method.find(';'));
    for (const auto candidate : {DetectionMethod::Symbol, DetectionMethod::ImportedSymbol,
                                 DetectionMethod::ImportLibrary, DetectionMethod::DataSymbol,
                                 DetectionMethod::Asn1OidDer,
                                 DetectionMethod::Asn1OidAscii, DetectionMethod::CryptoConstant,
                                 DetectionMethod::EmbeddedCertificate, DetectionMethod::EmbeddedKeyMaterial,
                                 DetectionMethod::ProtocolMarker}) {
      if (method == to_string(candidate)) return evidence_kind(candidate);
    }
  }
  return {};
}

bool is_identifier_kind(std::string_view kind) {
  return kind == "ascii-identifier" || kind == "encoded-identifier" || kind == "data-symbol";
}

bool accepts_evidence(std::string_view kind, bool include_references,
                      const std::vector<std::string>& accepted_kinds) {
  if (accepted_kinds.empty()) return include_references || !is_identifier_kind(kind);
  return std::find(accepted_kinds.begin(), accepted_kinds.end(), kind) != accepted_kinds.end();
}

bool is_reference_only(const nlohmann::json& comp) {
  if (get_component_property(comp, "bin-cbom:reference-only") == "true") return true;
  const auto ev = comp.find("evidence");
  if (ev == comp.end() || !ev->is_object()) return false;
  const auto occurrences = ev->find("occurrences");
  return occurrences != ev->end() && occurrences->is_array() && !occurrences->empty() &&
         std::all_of(occurrences->begin(), occurrences->end(), [](const auto& occ) {
           return occ.is_object() && is_identifier_kind(occurrence_kind(occ));
         });
}

bool accepts_component(const nlohmann::json& comp, const PolicyEvalOptions& options) {
  if (options.evidence_kinds.empty()) {
    return options.include_identifier_references || !is_reference_only(comp);
  }
  for (const auto& prop : comp.value("properties", nlohmann::json::array())) {
    if (prop.is_object() && prop.value("name", "") == "bin-cbom:evidence-kind" &&
        accepts_evidence(prop.value("value", ""), false, options.evidence_kinds)) {
      return true;
    }
  }
  const auto evidence = comp.value("evidence", nlohmann::json::object());
  const auto occurrences = evidence.value("occurrences", nlohmann::json::array());
  return std::any_of(occurrences.begin(), occurrences.end(), [&](const auto& occurrence) {
    return occurrence.is_object() &&
           accepts_evidence(occurrence_kind(occurrence), false, options.evidence_kinds);
  });
}

std::vector<std::string> collect_normalized_locations(const nlohmann::json& comp,
                                                      const PolicyEvalOptions& options) {
  std::vector<std::string> locs;
  if (!comp.contains("evidence") || !comp["evidence"].is_object()) return locs;
  const auto& ev = comp["evidence"];
  if (!ev.contains("occurrences") || !ev["occurrences"].is_array()) return locs;
  std::unordered_set<std::string> seen;
  for (const auto& occ : ev["occurrences"]) {
    if (!occ.is_object() ||
        !accepts_evidence(occurrence_kind(occ), options.include_identifier_references,
                          options.evidence_kinds)) continue;
    const std::string raw = occ.value("location", "");
    if (raw.empty()) continue;
    std::string norm = WaiverEngine::normalize_path(raw);
    if (seen.insert(norm).second) {
      locs.push_back(std::move(norm));
    }
  }
  return locs;
}

std::string make_baseline_key(std::string_view rule_id,
                              std::string_view asset_type,
                              std::string_view asset_key,
                              std::string_view norm_loc) {
  std::string k;
  k.reserve(rule_id.size() + asset_type.size() + asset_key.size() + norm_loc.size() + 3);
  k.append(rule_id).push_back('\0');
  k.append(asset_type).push_back('\0');
  k.append(asset_key).push_back('\0');
  k.append(norm_loc);
  return k;
}

bool is_pqc_algorithm_name(std::string_view name) {
  const std::string uname = to_upper_str(name);
  if (uname.find("ML-KEM") != std::string::npos ||
      uname.find("ML-DSA") != std::string::npos ||
      uname.find("SLH-DSA") != std::string::npos ||
      uname.find("FN-DSA") != std::string::npos ||
      uname.find("KYBER") != std::string::npos ||
      uname.find("DILITHIUM") != std::string::npos ||
      uname.find("SPHINCS") != std::string::npos ||
      uname.find("FALCON") != std::string::npos ||
      uname.find("LMS") != std::string::npos ||
      uname.find("XMSS") != std::string::npos) {
    return true;
  }
  return false;
}

bool has_defined_or_certificate_evidence(const nlohmann::json& comp) {
  bool classified = false;
  for (const auto& prop : comp.value("properties", nlohmann::json::array())) {
    if (!prop.is_object() || prop.value("name", "") != "bin-cbom:evidence-kind") continue;
    classified = true;
    const std::string kind = prop.value("value", "");
    if (kind == "defined-symbol" || kind == "certificate-parameters") return true;
  }
  // External CBOM producers can explicitly declare an algorithm without scanner evidence.
  return !classified;
}

bool is_broken_algorithm(std::string_view name, std::string_view mode, int classical_bits) {
  const std::string lname = to_lower_str(name);
  const std::string lmode = to_lower_str(mode);
  if (lname == "md5" || lname == "hmac-md5" || lname == "sha-1" || lname == "sha1" ||
      lname == "hmac-sha1" || lname == "des" || lname == "3des" ||
      lname == "triple-des (3des)" || lname == "des-ede3" || lname == "rc4" ||
      lname == "blowfish" || lname == "rsa-1024" || lname == "dsa-1024") {
    return true;
  }
  if (lmode == "ecb") return true;
  if (classical_bits > 0 && classical_bits < 112) return true;
  return false;
}

bool has_weak_hash_token(std::string_view s) {
  const std::string ls = to_lower_str(s);
  if (ls.find("md5") != std::string::npos) return true;
  auto pos = ls.find("sha1");
  if (pos != std::string::npos) {
    const size_t after = pos + 4;
    if (after == ls.size() || !std::isdigit(static_cast<unsigned char>(ls[after]))) {
      return true;
    }
  }
  pos = ls.find("sha-1");
  if (pos != std::string::npos) {
    const size_t after = pos + 5;
    if (after == ls.size() || !std::isdigit(static_cast<unsigned char>(ls[after]))) {
      return true;
    }
  }
  return false;
}

bool is_classical_asymmetric_name(std::string_view pk_alg) {
  const std::string l = to_lower_str(pk_alg);
  if (l.empty()) return false;
  if (l.find("ml-dsa") != std::string::npos || l.find("ml-kem") != std::string::npos ||
      l.find("slh-dsa") != std::string::npos || l.find("fn-dsa") != std::string::npos ||
      l.find("lms") != std::string::npos || l.find("xmss") != std::string::npos) {
    return false;
  }
  return l.find("rsa") != std::string::npos || l.find("ecdsa") != std::string::npos ||
         l.find("ed25519") != std::string::npos || l.find("ed448") != std::string::npos ||
         l.find("x25519") != std::string::npos || l.find("x448") != std::string::npos ||
         l.find("dsa") != std::string::npos || l == "dh" ||
         l.find("diffie-hellman") != std::string::npos || l.find("ecdh") != std::string::npos ||
         l.find("sm2") != std::string::npos || l == "ec";
}

bool is_weak_cipher_suite(std::string_view suite) {
  const std::string u = to_upper_str(suite);
  if (u.find("RC4") != std::string::npos || u.find("3DES") != std::string::npos ||
      u.find("DES-CBC") != std::string::npos || u.find("_DES_") != std::string::npos ||
      u.find("_EXPORT_") != std::string::npos || u.find("EXP-") != std::string::npos ||
      u.find("_NULL_") != std::string::npos || u.find("-NULL-") != std::string::npos) {
    return true;
  }
  auto check_cbc_sha = [&](std::string_view pat) {
    size_t pos = u.find(pat);
    while (pos != std::string::npos) {
      const size_t after = pos + pat.size();
      if (after == u.size() || !std::isdigit(static_cast<unsigned char>(u[after]))) {
        return true;
      }
      pos = u.find(pat, after);
    }
    return false;
  };
  return check_cbc_sha("_CBC_SHA") || check_cbc_sha("-CBC-SHA");
}

bool is_classical_kex_suite(std::string_view suite) {
  const std::string u = to_upper_str(suite);
  if (u.find("MLKEM") != std::string::npos || u.find("ML-KEM") != std::string::npos ||
      u.find("KYBER") != std::string::npos || u.find("SNTRUP") != std::string::npos ||
      u.find("MLDSA") != std::string::npos || u.find("ML-DSA") != std::string::npos) {
    return false;
  }
  return u.find("ECDHE-RSA") != std::string::npos || u.find("ECDHE_RSA") != std::string::npos ||
         u.find("ECDHE-ECDSA") != std::string::npos || u.find("ECDHE_ECDSA") != std::string::npos ||
         u.find("DHE-RSA") != std::string::npos || u.find("DHE_RSA") != std::string::npos ||
         u.find("DHE-DSS") != std::string::npos || u.find("DHE_DSS") != std::string::npos ||
         u.find("TLS_RSA_") != std::string::npos || u.find("SSH-RSA") != std::string::npos ||
         u.find("SSH-ED25519") != std::string::npos || u.find("ECDSA-SHA2") != std::string::npos;
}

int parse_int_or_zero(std::string_view sv) {
  if (sv.empty()) return 0;
  int val = 0;
  const char* begin = sv.data();
  const char* end = begin + sv.size();
  auto [ptr, ec] = std::from_chars(begin, end, val);
  if (ec == std::errc{}) return val;
  return 0;
}

std::string severity_str(PolicySeverity s) {
  switch (s) {
    case PolicySeverity::Error: return "ERROR";
    case PolicySeverity::Warning: return "WARN";
    case PolicySeverity::Info:
    default: return "INFO";
  }
}

std::string sarif_level_str(PolicySeverity s) {
  switch (s) {
    case PolicySeverity::Error: return "error";
    case PolicySeverity::Warning: return "warning";
    case PolicySeverity::Info:
    default: return "note";
  }
}

nlohmann::json violations_to_json(const std::vector<PolicyViolation>& list) {
  nlohmann::json arr = nlohmann::json::array();
  for (const auto& v : list) {
    nlohmann::json item = {
        {"ruleId", v.rule_id},
        {"severity", severity_str(v.severity)},
        {"assetName", v.asset_name},
        {"assetRef", v.asset_ref},
        {"message", v.message},
        {"remediation", v.remediation},
    };
    if (!v.waiver_id.empty()) {
      item["waiverId"] = v.waiver_id;
    }
    arr.push_back(std::move(item));
  }
  return arr;
}

nlohmann::json build_sarif_from_lookup(
    const std::string& target_name,
    const std::unordered_map<std::string, std::vector<nlohmann::json>>& ref_locations,
    const std::unordered_map<std::string, std::vector<nlohmann::json>>& name_locations,
    const PolicyReport& policy) {
  nlohmann::json rules = nlohmann::json::array();
  std::unordered_set<std::string> seen_rules;
  nlohmann::json results = nlohmann::json::array();

  for (const auto& v : policy.violations) {
    if (seen_rules.insert(v.rule_id).second) {
      nlohmann::json rule = {
          {"id", v.rule_id},
          {"name", v.rule_id},
          {"shortDescription", {{"text", v.message}}},
          {"defaultConfiguration", {{"level", sarif_level_str(v.severity)}}},
      };
      if (!v.remediation.empty()) {
        rule["help"] = {{"text", v.remediation}};
      }
      rules.push_back(std::move(rule));
    }

    nlohmann::json locs = nlohmann::json::array();
    if (!v.asset_ref.empty()) {
      auto it = ref_locations.find(v.asset_ref);
      if (it != ref_locations.end()) {
        locs = it->second;
      }
    }
    if (locs.empty() && !v.asset_name.empty()) {
      auto it = name_locations.find(v.asset_name);
      if (it != name_locations.end()) {
        locs = it->second;
      }
    }
    if (locs.empty() && !target_name.empty()) {
      locs.push_back({{"physicalLocation", {{"artifactLocation", {{"uri", target_name}}}}}});
    }

    std::string msg_text = v.message;
    if (!v.remediation.empty()) {
      msg_text += " Remediation: " + v.remediation;
    }

    nlohmann::json res = {
        {"ruleId", v.rule_id},
        {"level", sarif_level_str(v.severity)},
        {"message", {{"text", std::move(msg_text)}}},
        {"locations", std::move(locs)},
        {"properties",
         {{"assetName", v.asset_name},
          {"assetRef", v.asset_ref},
          {"remediation", v.remediation}}},
    };
    results.push_back(std::move(res));
  }

  nlohmann::json sarif = {
      {"$schema",
       "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-2.1.0.json"},
      {"version", "2.1.0"},
      {"runs",
       nlohmann::json::array({{{"tool",
                                {{"driver",
                                  {{"name", "cbomx"},
                                   {"version", BIN_CBOM_VERSION},
                                   {"informationUri", "https://github.com/cbomx/cbomx"},
                                   {"rules", std::move(rules)}}}}},
                               {"results", std::move(results)}}})},
  };
  return sarif;
}

enum class ViolationOutcome {
  Active,
  Waived,
  BaselineSuppressed
};

struct ComponentEvalContext {
  std::string comp_key;
  std::string asset_type;
  std::string prop_asset_id;
  std::string baseline_asset_id;
  std::string name;
  std::string ref;
  std::vector<std::string> locs;
};

PolicyReport evaluate_internal(const nlohmann::json& cbom_json,
                               PolicyProfile profile,
                               const PolicyEvalOptions& options,
                               std::unordered_set<std::string>* out_baseline_keys) {
  PolicyReport report;
  report.profile = profile;
  report.include_identifier_references = options.include_identifier_references;
  report.evidence_kinds = options.evidence_kinds;

  const std::string effective_date =
      options.as_of_date.empty() ? current_iso8601_utc() : options.as_of_date;
  if (!options.as_of_date.empty()) {
    WaiverEngine::validate_date_or_timestamp(options.as_of_date);
  }

  std::vector<const WaiverRule*> active_waivers;
  active_waivers.reserve(options.waivers.waivers.size());
  for (const auto& w : options.waivers.waivers) {
    if (w.is_expired(effective_date)) {
      ++report.expired_waivers;
    } else {
      active_waivers.push_back(&w);
    }
  }

  if (profile == PolicyProfile::None) {
    return report;
  }

  if (!cbom_json.is_object() || !cbom_json.contains("components") ||
      !cbom_json["components"].is_array()) {
    return report;
  }

  std::unordered_set<std::string> baseline_keys;
  const bool has_baseline =
      (out_baseline_keys == nullptr) && options.baseline_cbom.has_value();
  if (has_baseline) {
    if (!options.baseline_cbom->is_object()) {
      throw std::invalid_argument("Baseline CBOM must be a JSON object");
    }
    PolicyEvalOptions baseline_options;
    baseline_options.include_identifier_references = options.include_identifier_references;
    baseline_options.evidence_kinds = options.evidence_kinds;
    evaluate_internal(*options.baseline_cbom, profile, baseline_options, &baseline_keys);
  }

  const bool check_eo = (profile == PolicyProfile::Eo14412 || profile == PolicyProfile::All);
  const bool check_rbi = (profile == PolicyProfile::RbiQSafe || profile == PolicyProfile::All);

  std::unordered_map<std::string, const nlohmann::json*> comp_by_ref;
  for (const auto& comp : cbom_json["components"]) {
    if (!comp.is_object()) continue;
    const std::string ref = comp.value("bom-ref", "");
    if (!ref.empty()) {
      comp_by_ref[ref] = &comp;
    }
  }

  auto make_ctx = [&](const nlohmann::json& comp, size_t idx, std::string_view asset_type) {
    ComponentEvalContext ctx;
    ctx.ref = comp.value("bom-ref", "");
    ctx.name = comp.value("name", "");
    ctx.comp_key = !ctx.ref.empty() ? ctx.ref : ("__idx_" + std::to_string(idx));
    ctx.asset_type = std::string(asset_type);
    ctx.prop_asset_id = get_component_property(comp, "bin-cbom:asset-id");
    ctx.baseline_asset_id = !ctx.prop_asset_id.empty()
                                ? ctx.prop_asset_id
                                : (!ctx.name.empty() ? ctx.name : ctx.ref);
    ctx.locs = collect_normalized_locations(comp, options);
    return ctx;
  };

  auto process_violation = [&](const ComponentEvalContext& ctx,
                               PolicyViolation v) -> ViolationOutcome {
    if (out_baseline_keys != nullptr) {
      if (ctx.locs.empty()) {
        out_baseline_keys->insert(
            make_baseline_key(v.rule_id, ctx.asset_type, ctx.baseline_asset_id, ""));
      } else {
        for (const auto& loc : ctx.locs) {
          out_baseline_keys->insert(
              make_baseline_key(v.rule_id, ctx.asset_type, ctx.baseline_asset_id, loc));
        }
      }
      return ViolationOutcome::Active;
    }

    if (ctx.locs.empty()) {
      for (const WaiverRule* w : active_waivers) {
        if (WaiverEngine::matches_occurrence(*w, v.rule_id, ctx.prop_asset_id, ctx.name, ctx.ref,
                                             "", false)) {
          v.waiver_id = w->id;
          report.suppressed_violations.push_back(std::move(v));
          return ViolationOutcome::Waived;
        }
      }
      if (has_baseline &&
          baseline_keys.find(make_baseline_key(
              v.rule_id, ctx.asset_type, ctx.baseline_asset_id, "")) != baseline_keys.end()) {
        report.baseline_suppressed_violations.push_back(std::move(v));
        return ViolationOutcome::BaselineSuppressed;
      }
      report.violations.push_back(std::move(v));
      return ViolationOutcome::Active;
    }

    size_t waived_count = 0;
    size_t baseline_count = 0;
    size_t active_count = 0;
    std::string matched_waiver_id;

    for (const auto& loc : ctx.locs) {
      bool loc_waived = false;
      for (const WaiverRule* w : active_waivers) {
        if (WaiverEngine::matches_occurrence(*w, v.rule_id, ctx.prop_asset_id, ctx.name, ctx.ref,
                                             loc, true)) {
          loc_waived = true;
          if (matched_waiver_id.empty()) {
            matched_waiver_id = w->id;
          }
          break;
        }
      }
      if (loc_waived) {
        ++waived_count;
      } else if (has_baseline &&
                 baseline_keys.find(make_baseline_key(
                     v.rule_id, ctx.asset_type, ctx.baseline_asset_id, loc)) !=
                     baseline_keys.end()) {
        ++baseline_count;
      } else {
        ++active_count;
      }
    }

    if (active_count > 0) {
      report.violations.push_back(std::move(v));
      return ViolationOutcome::Active;
    }
    if (waived_count == ctx.locs.size()) {
      v.waiver_id = std::move(matched_waiver_id);
      report.suppressed_violations.push_back(std::move(v));
      return ViolationOutcome::Waived;
    }
    (void)baseline_count;
    report.baseline_suppressed_violations.push_back(std::move(v));
    return ViolationOutcome::BaselineSuppressed;
  };

  auto is_unlinked_qv_suppressed = [&](const ComponentEvalContext& ctx) -> bool {
    constexpr std::string_view kUnlinkedRule = "__UNLINKED_QV__";
    if (out_baseline_keys != nullptr) {
      if (ctx.locs.empty()) {
        out_baseline_keys->insert(
            make_baseline_key(kUnlinkedRule, ctx.asset_type, ctx.baseline_asset_id, ""));
      } else {
        for (const auto& loc : ctx.locs) {
          out_baseline_keys->insert(
              make_baseline_key(kUnlinkedRule, ctx.asset_type, ctx.baseline_asset_id, loc));
        }
      }
      return false;
    }

    if (ctx.locs.empty()) {
      for (const WaiverRule* w : active_waivers) {
        if (w->rule_id == "*" &&
            WaiverEngine::matches_occurrence(*w, "*", ctx.prop_asset_id, ctx.name, ctx.ref, "",
                                             false)) {
          return true;
        }
      }
      if (has_baseline &&
          baseline_keys.find(make_baseline_key(
              kUnlinkedRule, ctx.asset_type, ctx.baseline_asset_id, "")) != baseline_keys.end()) {
        return true;
      }
      return false;
    }

    for (const auto& loc : ctx.locs) {
      bool loc_waived = false;
      for (const WaiverRule* w : active_waivers) {
        if (w->rule_id == "*" &&
            WaiverEngine::matches_occurrence(*w, "*", ctx.prop_asset_id, ctx.name, ctx.ref, loc,
                                             true)) {
          loc_waived = true;
          break;
        }
      }
      if (loc_waived) continue;
      if (has_baseline &&
          baseline_keys.find(make_baseline_key(
              kUnlinkedRule, ctx.asset_type, ctx.baseline_asset_id, loc)) != baseline_keys.end()) {
        continue;
      }
      return false;
    }
    return true;
  };

  // Distinct active-asset tracking sets (post-waiver & post-baseline-diff)
  std::unordered_set<std::string> active_private_key_assets;
  std::unordered_set<std::string> active_broken_assets;
  std::unordered_set<std::string> active_qv_assets;
  std::unordered_set<std::string> active_qv_algo_refs;

  const auto& components = cbom_json["components"];

  // Pass 1: Evaluate algorithm and related-crypto-material assets
  for (size_t idx = 0; idx < components.size(); ++idx) {
    const auto& comp = components[idx];
    if (!comp.is_object() || comp.value("type", "") != "cryptographic-asset") continue;
    ++report.total_crypto_assets;
    if (!accepts_component(comp, options)) continue;

    if (!comp.contains("cryptoProperties") || !comp["cryptoProperties"].is_object()) continue;

    const auto& cp = comp["cryptoProperties"];
    const std::string asset_type = cp.value("assetType", "");
    const auto ctx = make_ctx(comp, idx, asset_type);

    if (asset_type == "related-crypto-material") {
      const std::string ktype = to_lower_str(
          cp.value("relatedCryptoMaterialProperties", nlohmann::json::object()).value("type", ""));
      if (ktype == "private-key" || ktype == "privatekey") {
        const auto outcome = process_violation(
            ctx,
            PolicyViolation{
                "BIN-KEY-001",
                PolicySeverity::Error,
                ctx.name,
                ctx.ref,
                "Embedded private key material found inside binary/container artifact",
                "Remove hardcoded private keys and provision secrets via HSM/KMS or runtime injection.",
                {},
            });
        if (outcome == ViolationOutcome::Active) {
          active_private_key_assets.insert(ctx.comp_key);
        }
      }
      continue;
    }

    if (asset_type != "algorithm" || !cp.contains("algorithmProperties") ||
        !cp["algorithmProperties"].is_object()) {
      continue;
    }

    const auto& ap = cp["algorithmProperties"];
    const std::string primitive = ap.value("primitive", "");
    const std::string mode = ap.value("mode", "");
    const int classical_bits = ap.value("classicalSecurityLevel", 0);
    const int quantum_lvl = ap.value("nistQuantumSecurityLevel", 0);

    const bool reference_only = is_reference_only(comp);
    const bool pqc = is_pqc_algorithm_name(ctx.name);
    if (pqc && !reference_only && has_defined_or_certificate_evidence(comp)) {
      report.pqc_algorithms_present = true;
    }

    const bool prop_deprecated =
        to_lower_str(get_component_property(comp, "bin-cbom:deprecated")) == "true";
    const bool broken = prop_deprecated || is_broken_algorithm(ctx.name, mode, classical_bits) ||
                        (primitive == "signature" && has_weak_hash_token(ctx.name));

    if (broken) {
      const auto outcome = process_violation(
          ctx,
          PolicyViolation{
              "CRYPTO-DEPRECATED-001",
              PolicySeverity::Error,
              ctx.name,
              ctx.ref,
              "Classically broken or prohibited algorithm/mode detected (" + ctx.name + ")",
              "Replace with SHA-256/SHA-384, AES-256-GCM, ChaCha20-Poly1305, or NIST PQC.",
              {},
          });
      if (outcome == ViolationOutcome::Active) {
        active_broken_assets.insert(ctx.comp_key);
      }
      continue;
    }

    const std::string lprim = to_lower_str(primitive);
    const bool asymmetric =
        (lprim == "pke" || lprim == "signature" || lprim == "key-agree" || lprim == "kem");

    const bool classical_asymmetric =
        asymmetric && (ap.contains("nistQuantumSecurityLevel") || is_classical_asymmetric_name(ctx.name));
    if (quantum_lvl == 0 && classical_asymmetric && !pqc) {
      bool any_qv_active = false;
      if (check_eo) {
        const auto outcome = process_violation(
            ctx,
            PolicyViolation{
                "EO14412-CNSA2-001",
                PolicySeverity::Warning,
                ctx.name,
                ctx.ref,
                "Shor-vulnerable classical asymmetric algorithm (" + ctx.name +
                    ", nistQuantumSecurityLevel=0)",
                "Plan migration to ML-KEM (FIPS 203) / ML-DSA (FIPS 204) / LMS under EO 14412 & CNSA 2.0.",
                {},
            });
        if (outcome == ViolationOutcome::Active) {
          any_qv_active = true;
        }
      }
      if (check_rbi) {
        const auto outcome = process_violation(
            ctx,
            PolicyViolation{
                "RBI-QSAFE-001",
                PolicySeverity::Warning,
                ctx.name,
                ctx.ref,
                "Quantum-vulnerable public-key algorithm (" + ctx.name +
                    ") requires PQC migration inventory under RBI Q-SAFE / DST guidelines",
                "Introduce crypto-agility and hybrid or pure PQC (ML-KEM-768 / ML-DSA-65).",
                {},
            });
        if (outcome == ViolationOutcome::Active) {
          any_qv_active = true;
        }
      }
      if (any_qv_active) {
        active_qv_assets.insert(ctx.comp_key);
        if (!ctx.ref.empty()) {
          active_qv_algo_refs.insert(ctx.ref);
        }
      }
    } else {
      const std::string qsafety =
          to_lower_str(get_component_property(comp, "bin-cbom:quantum-safety"));
      if (!qsafety.empty()) {
        if (qsafety == "quantum-safe") {
          ++report.quantum_safe_assets;
        } else if (qsafety == "transition") {
          ++report.transition_assets;
        } else if (qsafety == "quantum-vulnerable") {
          if (!is_unlinked_qv_suppressed(ctx)) {
            active_qv_assets.insert(ctx.comp_key);
            if (!ctx.ref.empty()) {
              active_qv_algo_refs.insert(ctx.ref);
            }
          }
        }
      } else {
        if (pqc || quantum_lvl >= 3) {
          ++report.quantum_safe_assets;
        } else if (quantum_lvl >= 1) {
          ++report.transition_assets;
        }
      }

      if (check_eo && (lprim == "block-cipher" || lprim == "ae") && classical_bits > 0 &&
          classical_bits < 256) {
        process_violation(
            ctx,
            PolicyViolation{
                "EO14412-CNSA2-SYM-002",
                PolicySeverity::Info,
                ctx.name,
                ctx.ref,
                "Symmetric cipher " + ctx.name + " provides " + std::to_string(classical_bits) +
                    "-bit classical security (< 256-bit CNSA 2.0 target)",
                "Upgrade to AES-256-GCM for CNSA 2.0 long-term confidentiality.",
                {},
            });
      }
    }
  }

  // Pass 2: Evaluate certificate and protocol assets
  for (size_t idx = 0; idx < components.size(); ++idx) {
    const auto& comp = components[idx];
    if (!comp.is_object() || comp.value("type", "") != "cryptographic-asset") continue;
    if (!accepts_component(comp, options)) continue;
    if (!comp.contains("cryptoProperties") || !comp["cryptoProperties"].is_object()) continue;

    const auto& cp = comp["cryptoProperties"];
    const std::string asset_type = cp.value("assetType", "");
    const auto ctx = make_ctx(comp, idx, asset_type);

    if (asset_type == "certificate") {
      const auto certp = cp.value("certificateProperties", nlohmann::json::object());

      std::string sig_alg = get_component_property(comp, "bin-cbom:signature-algorithm");
      if (sig_alg.empty()) sig_alg = certp.value("signatureAlgorithm", "");

      std::string pk_alg = get_component_property(comp, "bin-cbom:public-key-algorithm");
      if (pk_alg.empty()) pk_alg = certp.value("publicKeyAlgorithm", "");

      int pk_bits = parse_int_or_zero(get_component_property(comp, "bin-cbom:public-key-bits"));
      if (pk_bits == 0) {
        pk_bits = parse_int_or_zero(get_component_property(comp, "publicKeyBits"));
      }

      bool linked_to_active_qv_algo = false;

      auto inspect_ref = [&](const std::string& r, std::string_view rtype) {
        if (r.empty()) return;
        if (active_qv_algo_refs.find(r) != active_qv_algo_refs.end()) {
          linked_to_active_qv_algo = true;
        }
        auto it = comp_by_ref.find(r);
        if (it == comp_by_ref.end()) return;
        const auto& target = *it->second;
        const std::string tname = target.value("name", "");
        const auto& tcp = target.value("cryptoProperties", nlohmann::json::object());
        const std::string tasset = tcp.value("assetType", "");
        const std::string lrtype = to_lower_str(rtype);

        if (lrtype == "signature" && sig_alg.empty()) {
          sig_alg = tname;
        } else if (tasset == "related-crypto-material") {
          const auto& rcmp =
              tcp.value("relatedCryptoMaterialProperties", nlohmann::json::object());
          auto check_alg_ref = [&](const std::string& aref) {
            if (aref.empty()) return;
            if (active_qv_algo_refs.find(aref) != active_qv_algo_refs.end()) {
              linked_to_active_qv_algo = true;
            }
            if (pk_alg.empty()) {
              auto ait = comp_by_ref.find(aref);
              if (ait != comp_by_ref.end()) {
                pk_alg = ait->second->value("name", "");
              }
            }
          };

          check_alg_ref(rcmp.value("algorithmRef", ""));
          auto scan_rcm_related = [&](const nlohmann::json& holder) {
            if (holder.contains("relatedCryptographicAssets") &&
                holder["relatedCryptographicAssets"].is_array()) {
              for (const auto& item : holder["relatedCryptographicAssets"]) {
                if (!item.is_object()) continue;
                const std::string itype = to_lower_str(item.value("type", "algorithm"));
                if (itype == "algorithm") {
                  check_alg_ref(item.value("ref", ""));
                }
              }
            }
          };
          scan_rcm_related(rcmp);
          scan_rcm_related(tcp);

          if (pk_alg.empty()) pk_alg = tname;
          if (pk_bits == 0 && rcmp.contains("size") && rcmp["size"].is_number_integer()) {
            pk_bits = rcmp["size"].get<int>();
          }
        } else if (tasset == "algorithm") {
          if ((lrtype == "publickey" || lrtype == "public-key" ||
               lrtype == "privatekey" || lrtype == "private-key" ||
               lrtype == "related-crypto-material") &&
              pk_alg.empty()) {
            pk_alg = tname;
          } else if (lrtype == "algorithm") {
            const std::string prim =
                to_lower_str(tcp.value("algorithmProperties", nlohmann::json::object())
                                 .value("primitive", ""));
            if (prim == "hash" && sig_alg.empty()) {
              sig_alg = tname;
            } else if ((prim == "pke" || prim == "signature" || prim == "key-agree") &&
                       pk_alg.empty()) {
              pk_alg = tname;
            }
          }
        }
      };

      inspect_ref(certp.value("signatureAlgorithmRef", ""), "signature");
      inspect_ref(certp.value("subjectPublicKeyRef", ""), "publicKey");

      auto inspect_related_arr = [&](const nlohmann::json& holder) {
        if (holder.contains("relatedCryptographicAssets") &&
            holder["relatedCryptographicAssets"].is_array()) {
          for (const auto& item : holder["relatedCryptographicAssets"]) {
            if (!item.is_object()) continue;
            inspect_ref(item.value("ref", ""), item.value("type", "algorithm"));
          }
        }
      };
      inspect_related_arr(certp);
      inspect_related_arr(cp);

      const std::string lpk = to_lower_str(pk_alg);
      const bool weak_sig = has_weak_hash_token(sig_alg);
      const bool weak_rsa =
          (lpk.find("rsa") != std::string::npos && pk_bits > 0 && pk_bits < 2048) ||
          lpk.find("rsa-1024") != std::string::npos;

      const bool weak_ec = lpk.find("ecdsa") != std::string::npos && pk_bits > 0 && pk_bits < 224;
      if (weak_sig || weak_rsa || weak_ec) {
        std::string reason = weak_sig ? ("weak signature algorithm (" + sig_alg + ")")
            : ("weak " + std::string(weak_rsa ? "RSA" : "EC") + " key size (" +
               std::to_string(pk_bits) + "-bit)");
        const auto outcome = process_violation(
            ctx,
            PolicyViolation{
                weak_ec && !weak_sig && !weak_rsa ? "CRYPTO-WEAK-CURVE-001"
                                                  : "CRYPTO-DEPRECATED-001",
                PolicySeverity::Error,
                ctx.name,
                ctx.ref,
                "Certificate uses broken/prohibited cryptography: " + reason,
                "Reissue X.509 certificate with SHA-256/SHA-384 and >= 2048-bit RSA, ECDSA, or PQC.",
                {},
            });
        if (outcome == ViolationOutcome::Active) {
          active_broken_assets.insert(ctx.comp_key);
        }
      } else if (is_classical_asymmetric_name(pk_alg)) {
        bool cert_qv_active = false;
        if (check_eo) {
          const auto outcome = process_violation(
              ctx,
              PolicyViolation{
                  "EO14412-CNSA2-001",
                  PolicySeverity::Warning,
                  ctx.name,
                  ctx.ref,
                  "X.509 certificate uses Shor-vulnerable classical public key (" + pk_alg + ")",
                  "Plan migration to ML-DSA / LMS / hybrid certificates under EO 14412 & CNSA 2.0.",
                  {},
              });
          if (outcome == ViolationOutcome::Active) {
            cert_qv_active = true;
          }
        }
        if (check_rbi) {
          const auto outcome = process_violation(
              ctx,
              PolicyViolation{
                  "RBI-QSAFE-001",
                  PolicySeverity::Warning,
                  ctx.name,
                  ctx.ref,
                  "X.509 certificate relies on quantum-vulnerable public key (" + pk_alg +
                      ") requiring PQC inventory under RBI Q-SAFE",
                  "Track certificate lifecycle and prepare PQC/hybrid certificate migration.",
                  {},
              });
          if (outcome == ViolationOutcome::Active) {
            cert_qv_active = true;
          }
        }
        if (cert_qv_active && !linked_to_active_qv_algo) {
          active_qv_assets.insert(ctx.comp_key);
        }
      }
      continue;
    }

    if (asset_type == "protocol") {
      const auto pp = cp.value("protocolProperties", nlohmann::json::object());
      const std::string ptype = to_lower_str(pp.value("type", ""));
      const std::string pver = to_lower_str(pp.value("version", ""));
      const std::string lname = to_lower_str(ctx.name);

      bool broken_proto = false;
      std::string broken_reason;
      if ((ptype == "tls" || lname.find("tls") != std::string::npos ||
           lname.find("ssl") != std::string::npos) &&
          (pver == "1.0" || pver == "1.1" || pver == "ssl 3.0" || pver == "3.0" ||
           lname.find("tls 1.0") != std::string::npos ||
           lname.find("tls 1.1") != std::string::npos ||
           lname.find("ssl 3.0") != std::string::npos ||
           lname.find("sslv3") != std::string::npos)) {
        broken_proto = true;
        broken_reason =
            "deprecated TLS/SSL protocol version (" + (pver.empty() ? ctx.name : pver) + ")";
      } else if ((ptype == "ssh" || lname.find("ssh") != std::string::npos) &&
                 (pver == "1.0" || pver == "1.5" || pver == "1.99" ||
                  lname.find("ssh 1.") != std::string::npos ||
                  lname.find("ssh-1.") != std::string::npos)) {
        broken_proto = true;
        broken_reason = "deprecated SSH-1 protocol";
      }

      bool has_classical_kex = false;
      if (pp.contains("cipherSuites") && pp["cipherSuites"].is_array()) {
        for (const auto& cs_entry : pp["cipherSuites"]) {
          const std::string cs_name =
              cs_entry.is_string() ? cs_entry.get<std::string>()
                                   : (cs_entry.is_object() ? cs_entry.value("name", "") : "");
          if (cs_name.empty()) continue;
          if (!broken_proto && is_weak_cipher_suite(cs_name)) {
            broken_proto = true;
            broken_reason = "prohibited cipher suite (" + cs_name + ")";
          }
          if (is_classical_kex_suite(cs_name)) {
            has_classical_kex = true;
          }
        }
      }

      if (broken_proto) {
        const auto outcome = process_violation(
            ctx,
            PolicyViolation{
                "CRYPTO-DEPRECATED-001",
                PolicySeverity::Error,
                ctx.name,
                ctx.ref,
                "Insecure or deprecated cryptographic protocol detected: " + broken_reason,
                "Disable SSLv3/TLS 1.0/1.1/SSH-1 and weak RC4/3DES/DES/EXPORT/NULL/CBC-SHA1 suites; enforce TLS 1.3 or TLS 1.2 AEAD.",
                {},
            });
        if (outcome == ViolationOutcome::Active) {
          active_broken_assets.insert(ctx.comp_key);
        }
      } else if (has_classical_kex) {
        bool proto_qv_active = false;
        if (check_eo) {
          const auto outcome = process_violation(
              ctx,
              PolicyViolation{
                  "EO14412-CNSA2-001",
                  PolicySeverity::Warning,
                  ctx.name,
                  ctx.ref,
                  "Protocol (" + ctx.name + ") uses classical non-PQC key exchange suites",
                  "Adopt hybrid PQC key exchange (e.g., X25519MLKEM768 / mlkem768x25519-sha256).",
                  {},
              });
          if (outcome == ViolationOutcome::Active) {
            proto_qv_active = true;
          }
        }
        if (check_rbi) {
          const auto outcome = process_violation(
              ctx,
              PolicyViolation{
                  "RBI-QSAFE-001",
                  PolicySeverity::Warning,
                  ctx.name,
                  ctx.ref,
                  "Protocol (" + ctx.name +
                      ") lacks post-quantum key exchange under RBI Q-SAFE guidance",
                  "Enable hybrid PQC TLS 1.3 / SSH 2.0 key exchange.",
                  {},
              });
          if (outcome == ViolationOutcome::Active) {
            proto_qv_active = true;
          }
        }
        if (proto_qv_active) {
          active_qv_assets.insert(ctx.comp_key);
        }
      }
    }
  }

  report.embedded_private_keys = active_private_key_assets.size();
  report.deprecated_broken_assets = active_broken_assets.size();
  report.quantum_vulnerable_assets = active_qv_assets.size();

  return report;
}

}  // namespace

PolicyReport PolicyEngine::evaluate(const CbomDocument& doc, PolicyProfile profile) {
  return evaluate(doc, profile, PolicyEvalOptions{});
}

PolicyReport PolicyEngine::evaluate(const CbomDocument& doc,
                                    PolicyProfile profile,
                                    const PolicyEvalOptions& options) {
  return evaluate_json(CycloneDxWriter::to_json(doc, CycloneDxSpec::V1_7), profile, options);
}

PolicyReport PolicyEngine::evaluate_json(const nlohmann::json& cbom_json, PolicyProfile profile) {
  return evaluate_json(cbom_json, profile, PolicyEvalOptions{});
}

PolicyReport PolicyEngine::evaluate_json(const nlohmann::json& cbom_json,
                                         PolicyProfile profile,
                                         const PolicyEvalOptions& options) {
  return evaluate_internal(cbom_json, profile, options, nullptr);
}

std::string PolicyEngine::format_summary(const CbomDocument& doc, const PolicyReport& policy) {
  std::ostringstream oss;
  oss << "=== cbomx Scan Summary ===\n";
  oss << "Target            : " << doc.target_name << " (" << doc.target_type << ")\n";
  oss << "Scan Coverage     : " << to_string(doc.coverage) << "\n";
  oss << "Artifacts Scanned : " << doc.summary.total_artifacts << " ("
      << doc.summary.total_binaries_parsed << " parsed binaries)\n";
  oss << "Crypto Assets     : " << doc.summary.total_crypto_assets
      << " (quantum-safe: " << doc.summary.quantum_safe_count
      << ", transition: " << doc.summary.quantum_transition_count
      << ", quantum-vulnerable: " << doc.summary.quantum_vulnerable_count
      << ", deprecated/broken: " << doc.summary.deprecated_count << ")\n";
  oss << "Policy Gated      : quantum-vulnerable: " << policy.quantum_vulnerable_assets
      << ", deprecated/broken: " << policy.deprecated_broken_assets
      << ", embedded-private-keys: " << policy.embedded_private_keys << "\n";
  if (!policy.suppressed_violations.empty() || !policy.baseline_suppressed_violations.empty() ||
      policy.expired_waivers > 0) {
    oss << "Suppressions      : waived=" << policy.suppressed_violations.size()
        << ", baseline=" << policy.baseline_suppressed_violations.size()
        << ", expired-waivers=" << policy.expired_waivers << "\n";
  }
  oss << "Certificates      : " << doc.summary.certificates_count
      << " | Key Material: " << doc.summary.key_material_count;
  if (policy.embedded_private_keys > 0) {
    oss << " (embedded private keys: " << policy.embedded_private_keys << ")";
  }
  oss << "\n";
  oss << "PQC Present       : " << (policy.pqc_algorithms_present ? "yes" : "no") << "\n";

  if (!doc.crypto_assets.empty()) {
    oss << "\nDetected Cryptographic Assets:\n";
    for (const auto& cc : doc.crypto_assets) {
      oss << "  - " << cc.name << " [" << to_string(cc.asset_type) << "]";
      if (!cc.oid.empty()) oss << " OID=" << cc.oid;
      if (cc.reference_only()) {
        oss << " (identifier reference)";
      } else if (cc.algorithm_info.has_value()) {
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
  j["transitionAssets"] = policy.transition_assets;
  j["quantumVulnerableAssets"] = policy.quantum_vulnerable_assets;
  j["deprecatedBrokenAssets"] = policy.deprecated_broken_assets;
  j["embeddedPrivateKeys"] = policy.embedded_private_keys;
  j["pqcAlgorithmsPresent"] = policy.pqc_algorithms_present;
  j["suppressedCount"] = policy.suppressed_violations.size();
  j["baselineSuppressedCount"] = policy.baseline_suppressed_violations.size();
  j["expiredWaivers"] = policy.expired_waivers;
  j["violations"] = violations_to_json(policy.violations);
  j["suppressedViolations"] = violations_to_json(policy.suppressed_violations);
  j["baselineSuppressedViolations"] = violations_to_json(policy.baseline_suppressed_violations);
  return j;
}

nlohmann::json PolicyEngine::to_sarif(const CbomDocument& doc, const PolicyReport& policy) {
  std::unordered_map<std::string, std::vector<nlohmann::json>> ref_locations;
  std::unordered_map<std::string, std::vector<nlohmann::json>> name_locations;

  for (const auto& cc : doc.crypto_assets) {
    std::vector<nlohmann::json> locs;
    std::unordered_set<std::string> seen;
    for (const auto& occ : cc.occurrences) {
      if (!accepts_evidence(evidence_kind(occ.method), policy.include_identifier_references,
                            policy.evidence_kinds)) continue;
      const std::string key = occ.location + "|" + std::to_string(occ.offset) + "|" + occ.symbol;
      if (!seen.insert(key).second) continue;

      nlohmann::json phys = {{"artifactLocation", {{"uri", occ.location}}}};
      if (occ.offset > 0) {
        phys["region"] = {{"byteOffset", occ.offset}};
      }
      nlohmann::json loc = {{"physicalLocation", std::move(phys)}};
      if (!occ.symbol.empty()) {
        loc["logicalLocations"] =
            nlohmann::json::array({{{"name", occ.symbol}, {"kind", "function"}}});
      }
      locs.push_back(std::move(loc));
    }
    if (!locs.empty()) {
      ref_locations[cc.bom_ref] = locs;
      if (name_locations.find(cc.name) == name_locations.end()) {
        name_locations[cc.name] = std::move(locs);
      }
    }
  }

  auto sarif = build_sarif_from_lookup(doc.target_name, ref_locations, name_locations, policy);
  sarif["runs"][0]["properties"] = {{"scanCoverage", to_string(doc.coverage)}};
  return sarif;
}

nlohmann::json PolicyEngine::to_sarif(const nlohmann::json& cbom_json, const PolicyReport& policy) {
  std::string target_name = "cbom";
  if (cbom_json.contains("metadata") && cbom_json["metadata"].is_object() &&
      cbom_json["metadata"].contains("component") &&
      cbom_json["metadata"]["component"].is_object()) {
    target_name = cbom_json["metadata"]["component"].value("name", "cbom");
  }

  std::unordered_map<std::string, std::vector<nlohmann::json>> ref_locations;
  std::unordered_map<std::string, std::vector<nlohmann::json>> name_locations;

  if (cbom_json.contains("components") && cbom_json["components"].is_array()) {
    for (const auto& comp : cbom_json["components"]) {
      if (!comp.is_object() || comp.value("type", "") != "cryptographic-asset") continue;
      const std::string ref = comp.value("bom-ref", "");
      const std::string cname = comp.value("name", "");
      std::vector<nlohmann::json> locs;
      if (comp.contains("evidence") && comp["evidence"].is_object() &&
          comp["evidence"].contains("occurrences") && comp["evidence"]["occurrences"].is_array()) {
        for (const auto& occ : comp["evidence"]["occurrences"]) {
          if (!occ.is_object() ||
              !accepts_evidence(occurrence_kind(occ), policy.include_identifier_references,
                                policy.evidence_kinds)) continue;
          if (!occ.is_object()) continue;
          const std::string uri = occ.value("location", "");
          if (uri.empty()) continue;
          nlohmann::json phys = {{"artifactLocation", {{"uri", uri}}}};
          if (occ.contains("offset") && occ["offset"].is_number_unsigned()) {
            const auto off = occ["offset"].get<uint64_t>();
            if (off > 0) {
              phys["region"] = {{"byteOffset", off}};
            }
          }
          nlohmann::json loc = {{"physicalLocation", std::move(phys)}};
          const std::string sym = occ.value("symbol", "");
          if (!sym.empty()) {
            loc["logicalLocations"] =
                nlohmann::json::array({{{"name", sym}, {"kind", "function"}}});
          }
          locs.push_back(std::move(loc));
        }
      }
      if (!locs.empty()) {
        if (!ref.empty()) ref_locations[ref] = locs;
        if (!cname.empty() && name_locations.find(cname) == name_locations.end()) {
          name_locations[cname] = std::move(locs);
        }
      }
    }
  }

  return build_sarif_from_lookup(target_name, ref_locations, name_locations, policy);
}

}  // namespace bin_cbom
