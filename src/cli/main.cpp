#include "bin_cbom/cbom/cbom_builder.hpp"
#include "bin_cbom/cbom/cyclonedx_writer.hpp"
#include "bin_cbom/cbom/policy_engine.hpp"
#include "bin_cbom/cbom/waiver_engine.hpp"
#include "bin_cbom/core/crypto_catalog.hpp"
#include "bin_cbom/scanners/target_scanner.hpp"

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_set>
#include <vector>

namespace {

using namespace bin_cbom;

constexpr std::string_view scan_options_help = R"(Scan Options:
  -h, --help                       Show scan usage and options
  -o, --output <file>              Write primary output (CBOM or SARIF) to file (default: stdout)
  --spec <1.6|1.7|2.0>             CycloneDX specification version (default: 1.7; 2.0 is preview)
  --format <cyclonedx|summary|both|sarif> Output format (default: cyclonedx)
  --sarif <file>                   Additionally write SARIF 2.1.0 report to file
  --policy <none|eo-14412|rbi-qsafe|all> Policy profile (default: all)
  --waiver <file>                  Apply JSON waiver/suppression file (repeatable)
  --baseline <cbom.json>           Suppress pre-existing findings matching a baseline CBOM
  --strict                         Exit 4 on partial or unsupported inspection
  --fail-on-incomplete             Exit 4 on partial inspection
  --fail-on-unsupported            Exit 4 on unsupported targets
  --include-identifier-references Include bare OIDs in policy evaluation
  --policy-evidence <kind>         Restrict policy to an evidence kind (repeatable)
  --min-confidence <low|medium|high> Minimum detection confidence (default: low)
  --raw                            Force raw firmware/blob constant+OID scan fallback
  --platform <os/arch[/variant]>  Scan only the matching Docker/OCI image platform
  --all-platforms                  Scan all Docker/OCI images (default)
  --all-layers                     Scan distributed layers including files removed later
  -j, --threads <N>                Worker threads for directory scans (default: auto)
  --fail-on-broken                 Exit 2 if deprecated/broken crypto or embedded private key found
  --fail-on-quantum-vulnerable     Exit 3 if Shor-vulnerable asymmetric crypto found
  -q, --quiet                      Suppress informational stderr logs
)";

void print_usage() {
  std::cout <<
      R"(cbomx v)" BIN_CBOM_VERSION R"( - Open-Source Binary, Container & Firmware CBOM Generator

Usage:
  cbomx scan <target> [options]                    Scan binary, directory, Docker/OCI tar, or firmware blob
  cbomx check <cbom.json> [options]                Evaluate an existing CycloneDX CBOM against PQC policies
  cbomx diff <baseline.cbom.json> <current.cbom.json> [options]
                                                      Gate newly introduced/unwaived findings against a baseline CBOM
  cbomx catalog [--json]                           List supported cryptographic algorithms, OIDs & PQ levels
  cbomx version                                    Show version information

)" << scan_options_help << R"(
Check Options:
  --policy <none|eo-14412|rbi-qsafe|all> Policy profile (default: all)
  --waiver <file>                  Apply JSON waiver/suppression file (repeatable)
  --baseline <cbom.json>           Suppress pre-existing findings matching a baseline CBOM
  --strict                         Exit 4 on recorded incomplete coverage
  --include-identifier-references Include bare OIDs in policy evaluation
  --policy-evidence <kind>         Restrict policy to an evidence kind (repeatable)
  --json                           Output policy report as JSON
  --sarif <file>                   Write SARIF 2.1.0 policy report to file
  --fail-on-broken                 Exit 2 if broken/deprecated crypto or embedded private key found
  --fail-on-quantum-vulnerable     Exit 3 if Shor-vulnerable asymmetric crypto found

Diff Options:
  --policy <none|eo-14412|rbi-qsafe|all> Policy profile (default: all)
  --waiver <file>                  Apply JSON waiver/suppression file (repeatable)
  --strict                         Exit 4 on recorded incomplete coverage
  --include-identifier-references Include bare OIDs in policy evaluation
  --policy-evidence <kind>         Restrict policy to an evidence kind (repeatable)
  --json                           Output policy diff report as JSON
  --sarif <file>                   Write SARIF 2.1.0 diff report to file
  --fail-on-broken                 Exit 2 if new/unwaived broken/deprecated crypto or embedded key found
  --fail-on-quantum-vulnerable     Exit 3 if new/unwaived Shor-vulnerable asymmetric crypto found
)";
}

PolicyProfile parse_policy(std::string_view s) {
  if (s == "none") return PolicyProfile::None;
  if (s == "eo-14412" || s == "cnsa2") return PolicyProfile::Eo14412;
  if (s == "rbi-qsafe" || s == "rbi") return PolicyProfile::RbiQSafe;
  if (s == "all") return PolicyProfile::All;
  throw std::invalid_argument("Unknown policy profile: " + std::string(s));
}

Confidence parse_confidence(std::string_view s) {
  if (s == "low") return Confidence::Low;
  if (s == "medium") return Confidence::Medium;
  if (s == "high") return Confidence::High;
  throw std::invalid_argument("Unknown confidence level: " + std::string(s));
}

std::string parse_evidence_kind(std::string_view value) {
  for (const auto method : {DetectionMethod::Symbol, DetectionMethod::ImportedSymbol,
                            DetectionMethod::DataSymbol,
                            DetectionMethod::Asn1OidDer, DetectionMethod::Asn1OidAscii,
                            DetectionMethod::CryptoConstant, DetectionMethod::EmbeddedCertificate,
                            DetectionMethod::EmbeddedKeyMaterial, DetectionMethod::ProtocolMarker}) {
    if (value == evidence_kind(method)) return std::string(value);
  }
  throw std::invalid_argument("Unknown policy evidence kind: " + std::string(value));
}

std::string spec_version_label(CycloneDxSpec spec) {
  switch (spec) {
    case CycloneDxSpec::V1_6: return "1.6";
    case CycloneDxSpec::V2_0: return "2.0";
    case CycloneDxSpec::V1_7:
    default: return "1.7";
  }
}

bool write_text_file(const std::string& path, const std::string& content) {
  std::ofstream ofs(path);
  if (!ofs) return false;
  ofs << content << "\n";
  return static_cast<bool>(ofs);
}

class CbomInputError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

nlohmann::json load_cbom_file(const std::filesystem::path& path, const char* label) {
  std::ifstream ifs(path);
  if (!ifs) {
    throw std::invalid_argument(std::string("Cannot open ") + label + " JSON file: " + path.string());
  }

  try {
    auto doc = nlohmann::json::parse(ifs);
    const auto version = doc.value("specVersion", "");
    if (doc.value("bomFormat", "") != "CycloneDX" ||
        (version != "1.6" && version != "1.7" && version != "2.0") ||
        !doc.contains("components") || !doc["components"].is_array()) {
      throw CbomInputError(std::string(label) + " must be a CycloneDX 1.6, 1.7 or 2.0 preview inventory with a components array: " +
                           path.string());
    }

    auto components = std::move(doc["components"]);
    std::unordered_set<std::string> refs;
    for (size_t i = 0; i < components.size(); ++i) {
      auto& component = components[i];
      const auto type = component.value("type", "");
      const auto ref = component.value("bom-ref", "");
      if (type.empty() || component.value("name", "").empty() ||
          (!ref.empty() && !refs.insert(ref).second)) {
        throw CbomInputError("Invalid component or duplicate bom-ref in " + path.string());
      }
      if (type == "cryptographic-asset") {
        const auto& crypto = component.at("cryptoProperties");
        const auto asset_type = crypto.value("assetType", "");
        const char* field = nullptr;
        if (asset_type == "algorithm") field = "algorithmProperties";
        else if (asset_type == "certificate") field = "certificateProperties";
        else if (asset_type == "protocol") field = "protocolProperties";
        else if (asset_type == "related-crypto-material") field = "relatedCryptoMaterialProperties";
        if (field == nullptr || !crypto.contains(field) || !crypto[field].is_object()) {
          throw CbomInputError("Invalid cryptographic asset in " + path.string());
        }
      }
      if (component.contains("components")) {
        auto children = std::move(component["components"]);
        if (!children.is_array()) {
          throw CbomInputError("Nested components must be an array in " + path.string());
        }
        component.erase("components");
        for (auto& child : children) components.push_back(std::move(child));
      }
    }
    doc["components"] = std::move(components);
    return doc;
  } catch (const nlohmann::json::exception& ex) {
    throw CbomInputError(std::string("Invalid ") + label + " in " + path.string() + ": " + ex.what());
  }
}

bool has_incomplete_coverage(const nlohmann::json& doc) {
  const auto metadata = doc.value("metadata", nlohmann::json::object());
  const auto props = metadata.value("properties", nlohmann::json::array());
  for (const auto& prop : props) {
    if (prop.value("name", "") == "bin-cbom:scan-coverage" &&
        prop.value("value", "") != "complete") {
      return true;
    }
  }
  return false;
}

PolicyEvalOptions build_eval_options(const std::vector<std::filesystem::path>& waiver_files,
                                     const std::optional<std::filesystem::path>& baseline_file,
                                     bool include_references,
                                     const std::vector<std::string>& evidence_kinds) {
  PolicyEvalOptions opts;
  opts.include_identifier_references = include_references;
  opts.evidence_kinds = evidence_kinds;
  for (const auto& wf : waiver_files) {
    opts.waivers.merge(WaiverEngine::load_file(wf));
  }
  if (baseline_file.has_value()) {
    opts.baseline_cbom = load_cbom_file(*baseline_file, "baseline CBOM");
  }
  return opts;
}

void print_policy_text(const char* header, const PolicyReport& rep) {
  std::cout << header << "\n";
  std::cout << "Crypto Assets     : " << rep.total_crypto_assets << "\n";
  std::cout << "Quantum Safe      : " << rep.quantum_safe_assets << "\n";
  std::cout << "Transition        : " << rep.transition_assets << "\n";
  std::cout << "Quantum Vulnerable: " << rep.quantum_vulnerable_assets << "\n";
  std::cout << "Deprecated/Broken : " << rep.deprecated_broken_assets << "\n";
  std::cout << "Embedded PrivKeys : " << rep.embedded_private_keys << "\n";
  std::cout << "Waived Violations : " << rep.suppressed_violations.size() << "\n";
  std::cout << "Baseline Suppr.   : " << rep.baseline_suppressed_violations.size() << "\n";
  std::cout << "Expired Waivers   : " << rep.expired_waivers << "\n";
  std::cout << "PQC Present       : " << (rep.pqc_algorithms_present ? "yes" : "no") << "\n";
  for (const auto& v : rep.violations) {
    std::cout << "  - " << v.rule_id << " [" << v.asset_name << "]: " << v.message << "\n";
  }
}

int cmd_scan(const std::vector<std::string_view>& args) {
  if (args.empty()) {
    std::cerr << "Error: 'scan' requires a <target> path.\n";
    return 1;
  }

  std::filesystem::path target;
  std::string output_file;
  std::string sarif_file;
  CycloneDxSpec spec = CycloneDxSpec::V1_7;
  std::string format = "cyclonedx";
  PolicyProfile policy = PolicyProfile::All;
  std::vector<std::filesystem::path> waiver_files;
  std::optional<std::filesystem::path> baseline_file;
  ScanOptions scan_opts;
  scan_opts.threads = std::max<size_t>(1, std::thread::hardware_concurrency());
  bool fail_broken = false;
  bool fail_qv = false;
  bool strict = false;
  bool include_references = false;
  std::vector<std::string> evidence_kinds;
  bool quiet = false;
  bool fail_incomplete = false;
  bool fail_unsupported = false;
  bool all_platforms = false;

  for (size_t i = 0; i < args.size(); ++i) {
    const std::string_view a = args[i];
    if (a == "--help" || a == "-h") {
      std::cout << "Usage: cbomx scan <target> [options]\n\n" << scan_options_help;
      return 0;
    }

    auto need_val = [&](std::string_view flag) -> std::string_view {
      if (i + 1 >= args.size()) {
        throw std::invalid_argument("Missing value for " + std::string(flag));
      }
      return args[++i];
    };

    if (a == "-o" || a == "--output") {
      output_file = std::string(need_val(a));
    } else if (a == "--spec") {
      const auto v = need_val(a);
      if (v == "1.6") spec = CycloneDxSpec::V1_6;
      else if (v == "1.7") spec = CycloneDxSpec::V1_7;
      else if (v == "2.0") spec = CycloneDxSpec::V2_0;
      else throw std::invalid_argument("Unsupported CycloneDX spec version: " + std::string(v));
    } else if (a == "--format") {
      format = std::string(need_val(a));
      if (format != "cyclonedx" && format != "summary" && format != "both" && format != "sarif") {
        throw std::invalid_argument("Unknown --format: " + format);
      }
    } else if (a == "--sarif") {
      sarif_file = std::string(need_val(a));
    } else if (a == "--policy") {
      policy = parse_policy(need_val(a));
    } else if (a == "--waiver") {
      waiver_files.emplace_back(need_val(a));
    } else if (a == "--baseline") {
      baseline_file = std::filesystem::path(need_val(a));
    } else if (a == "--min-confidence") {
      scan_opts.min_confidence = parse_confidence(need_val(a));
    } else if (a == "--raw") {
      scan_opts.scan_raw_firmware = true;
    } else if (a == "--platform") {
      scan_opts.container.platform = need_val(a);
      const auto& platform = scan_opts.container.platform;
      const auto slash = platform.find('/');
      if (slash == std::string::npos || slash == 0 || platform.ends_with('/') ||
          platform.find("//") != std::string::npos ||
          std::count(platform.begin(), platform.end(), '/') > 2) {
        throw std::invalid_argument("Platform must use os/arch[/variant]");
      }
    } else if (a == "--all-platforms") {
      all_platforms = true;
    } else if (a == "--all-layers") {
      scan_opts.container.all_layers = true;
    } else if (a == "-j" || a == "--threads") {
      scan_opts.threads = std::max<size_t>(1, std::stoull(std::string(need_val(a))));
    } else if (a == "--strict") {
      strict = true;
    } else if (a == "--policy-evidence") {
      evidence_kinds.push_back(parse_evidence_kind(need_val(a)));
    } else if (a == "--include-identifier-references") {
      include_references = true;
    } else if (a == "--fail-on-broken") {
      fail_broken = true;
    } else if (a == "--fail-on-quantum-vulnerable") {
      fail_qv = true;
    } else if (a == "--fail-on-incomplete") {
      fail_incomplete = true;
    } else if (a == "--fail-on-unsupported") {
      fail_unsupported = true;
    } else if (a == "-q" || a == "--quiet") {
      quiet = true;
    } else if (!a.empty() && a[0] == '-') {
      throw std::invalid_argument("Unknown option: " + std::string(a));
    } else if (target.empty()) {
      target = std::filesystem::path(a);
    } else {
      throw std::invalid_argument("Unexpected positional argument: " + std::string(a));
    }
  }

  if (all_platforms && !scan_opts.container.platform.empty()) {
    throw std::invalid_argument("--platform and --all-platforms are mutually exclusive");
  }
  if (target.empty() || !std::filesystem::exists(target)) {
    std::cerr << "Error: target path does not exist: " << target << "\n";
    return 1;
  }

  const auto eval_opts = build_eval_options(waiver_files, baseline_file, include_references, evidence_kinds);

  TargetScanner scanner;
  const auto report = scanner.scan_path(target, scan_opts);
  if (!quiet) {
    std::unordered_set<std::string> printed_warnings;
    for (const auto& w : report.warnings) {
      if (printed_warnings.insert(w).second) {
        std::cerr << "[warn] " << w << "\n";
      }
    }
    for (const auto& art : report.artifacts) {
      for (const auto& w : art.warnings) {
        if (printed_warnings.insert(w).second) {
          std::cerr << "[warn] " << w << "\n";
        }
      }
    }
  }

  const auto doc = CbomBuilder::build(report);
  const auto pol_report = PolicyEngine::evaluate(doc, policy, eval_opts);

  if (format == "cyclonedx" || format == "both") {
    const std::string json_out = CycloneDxWriter::serialize(doc, spec, 2);
    if (!output_file.empty() && output_file != "-") {
      if (!write_text_file(output_file, json_out)) {
        std::cerr << "Error: failed to write output file: " << output_file << "\n";
        return 1;
      }
      if (!quiet) {
        std::cerr << "Wrote CycloneDX " << spec_version_label(spec) << " CBOM to " << output_file
                  << "\n";
      }
    } else {
      std::cout << json_out << "\n";
    }
  } else if (format == "sarif") {
    const std::string sarif_out = PolicyEngine::to_sarif(doc, pol_report).dump(2);
    if (!output_file.empty() && output_file != "-") {
      if (!write_text_file(output_file, sarif_out)) {
        std::cerr << "Error: failed to write SARIF output file: " << output_file << "\n";
        return 1;
      }
      if (!quiet) {
        std::cerr << "Wrote SARIF 2.1.0 report to " << output_file << "\n";
      }
    } else {
      std::cout << sarif_out << "\n";
    }
  }

  if (!sarif_file.empty()) {
    const std::string sarif_out = PolicyEngine::to_sarif(doc, pol_report).dump(2);
    if (!write_text_file(sarif_file, sarif_out)) {
      std::cerr << "Error: failed to write SARIF file: " << sarif_file << "\n";
      return 1;
    }
    if (!quiet) {
      std::cerr << "Wrote SARIF 2.1.0 report to " << sarif_file << "\n";
    }
  }

  if (format == "summary") {
    std::cout << PolicyEngine::format_summary(doc, pol_report);
  } else if (format == "both") {
    std::cerr << "\n" << PolicyEngine::format_summary(doc, pol_report);
  }

  const bool gate_coverage = strict || fail_broken || fail_qv;
  if (((gate_coverage || fail_incomplete) && doc.coverage == ScanCoverage::Partial) ||
      ((gate_coverage || fail_unsupported) && doc.coverage == ScanCoverage::Unsupported) ||
      (gate_coverage && eval_opts.baseline_cbom && has_incomplete_coverage(*eval_opts.baseline_cbom))) {
    std::cerr << "Scan or baseline coverage is incomplete.\n";
    return 4;
  }
  if (fail_broken && pol_report.has_broken()) return 2;
  if (fail_qv && pol_report.has_quantum_vulnerable()) return 3;
  return 0;
}

int cmd_check(const std::vector<std::string_view>& args) {
  if (args.empty()) {
    std::cerr << "Error: 'check' requires a <cbom.json> path.\n";
    return 1;
  }
  std::filesystem::path file;
  std::string sarif_file;
  PolicyProfile policy = PolicyProfile::All;
  std::vector<std::filesystem::path> waiver_files;
  std::optional<std::filesystem::path> baseline_file;
  bool as_json = false;
  bool fail_broken = false;
  bool fail_qv = false;
  bool strict = false;
  bool include_references = false;
  std::vector<std::string> evidence_kinds;

  for (size_t i = 0; i < args.size(); ++i) {
    const std::string_view a = args[i];
    auto need_val = [&](std::string_view flag) -> std::string_view {
      if (i + 1 >= args.size()) {
        throw std::invalid_argument("Missing value for " + std::string(flag));
      }
      return args[++i];
    };

    if (a == "--policy") {
      policy = parse_policy(need_val(a));
    } else if (a == "--waiver") {
      waiver_files.emplace_back(need_val(a));
    } else if (a == "--baseline") {
      baseline_file = std::filesystem::path(need_val(a));
    } else if (a == "--sarif") {
      sarif_file = std::string(need_val(a));
    } else if (a == "--json") {
      as_json = true;
    } else if (a == "--strict") {
      strict = true;
    } else if (a == "--policy-evidence") {
      evidence_kinds.push_back(parse_evidence_kind(need_val(a)));
    } else if (a == "--include-identifier-references") {
      include_references = true;
    } else if (a == "--fail-on-broken") {
      fail_broken = true;
    } else if (a == "--fail-on-quantum-vulnerable") {
      fail_qv = true;
    } else if (!a.empty() && a[0] == '-') {
      throw std::invalid_argument("Unknown option: " + std::string(a));
    } else if (file.empty()) {
      file = std::filesystem::path(a);
    } else {
      throw std::invalid_argument("Unexpected positional argument: " + std::string(a));
    }
  }

  if (file.empty()) {
    std::cerr << "Error: 'check' requires a <cbom.json> path.\n";
    return 1;
  }

  const auto j = load_cbom_file(file, "CBOM");
  const auto eval_opts = build_eval_options(waiver_files, baseline_file, include_references, evidence_kinds);
  const auto rep = PolicyEngine::evaluate_json(j, policy, eval_opts);

  if (!sarif_file.empty()) {
    const std::string sarif_out = PolicyEngine::to_sarif(j, rep).dump(2);
    if (!write_text_file(sarif_file, sarif_out)) {
      std::cerr << "Error: failed to write SARIF file: " << sarif_file << "\n";
      return 1;
    }
  }

  if (as_json) {
    std::cout << PolicyEngine::to_json(rep).dump(2) << "\n";
  } else {
    print_policy_text("=== cbomx Policy Evaluation ===", rep);
  }

  if ((strict || fail_broken || fail_qv) &&
      (has_incomplete_coverage(j) ||
       (eval_opts.baseline_cbom && has_incomplete_coverage(*eval_opts.baseline_cbom)))) {
    std::cerr << "CBOM or baseline coverage is incomplete.\n";
    return 4;
  }
  if (fail_broken && rep.has_broken()) return 2;
  if (fail_qv && rep.has_quantum_vulnerable()) return 3;
  return 0;
}

int cmd_diff(const std::vector<std::string_view>& args) {
  std::filesystem::path baseline_file;
  std::filesystem::path current_file;
  std::string sarif_file;
  PolicyProfile policy = PolicyProfile::All;
  std::vector<std::filesystem::path> waiver_files;
  bool as_json = false;
  bool fail_broken = false;
  bool fail_qv = false;
  bool strict = false;
  bool include_references = false;
  std::vector<std::string> evidence_kinds;

  for (size_t i = 0; i < args.size(); ++i) {
    const std::string_view a = args[i];
    auto need_val = [&](std::string_view flag) -> std::string_view {
      if (i + 1 >= args.size()) {
        throw std::invalid_argument("Missing value for " + std::string(flag));
      }
      return args[++i];
    };

    if (a == "--policy") {
      policy = parse_policy(need_val(a));
    } else if (a == "--waiver") {
      waiver_files.emplace_back(need_val(a));
    } else if (a == "--sarif") {
      sarif_file = std::string(need_val(a));
    } else if (a == "--json") {
      as_json = true;
    } else if (a == "--strict") {
      strict = true;
    } else if (a == "--policy-evidence") {
      evidence_kinds.push_back(parse_evidence_kind(need_val(a)));
    } else if (a == "--include-identifier-references") {
      include_references = true;
    } else if (a == "--fail-on-broken") {
      fail_broken = true;
    } else if (a == "--fail-on-quantum-vulnerable") {
      fail_qv = true;
    } else if (!a.empty() && a[0] == '-') {
      throw std::invalid_argument("Unknown option: " + std::string(a));
    } else if (baseline_file.empty()) {
      baseline_file = std::filesystem::path(a);
    } else if (current_file.empty()) {
      current_file = std::filesystem::path(a);
    } else {
      throw std::invalid_argument("Unexpected positional argument: " + std::string(a));
    }
  }

  if (baseline_file.empty() || current_file.empty()) {
    std::cerr << "Error: 'diff' requires <baseline.cbom.json> <current.cbom.json> paths.\n";
    return 1;
  }

  const auto current_json = load_cbom_file(current_file, "current CBOM");
  const auto eval_opts = build_eval_options(waiver_files, baseline_file, include_references, evidence_kinds);
  const auto rep = PolicyEngine::evaluate_json(current_json, policy, eval_opts);

  if (!sarif_file.empty()) {
    const std::string sarif_out = PolicyEngine::to_sarif(current_json, rep).dump(2);
    if (!write_text_file(sarif_file, sarif_out)) {
      std::cerr << "Error: failed to write SARIF file: " << sarif_file << "\n";
      return 1;
    }
  }

  if (as_json) {
    std::cout << PolicyEngine::to_json(rep).dump(2) << "\n";
  } else {
    print_policy_text("=== cbomx Baseline Diff Evaluation ===", rep);
  }

  if ((strict || fail_broken || fail_qv) &&
      (has_incomplete_coverage(current_json) ||
       (eval_opts.baseline_cbom && has_incomplete_coverage(*eval_opts.baseline_cbom)))) {
    std::cerr << "CBOM or baseline coverage is incomplete.\n";
    return 4;
  }
  if (fail_broken && rep.has_broken()) return 2;
  if (fail_qv && rep.has_quantum_vulnerable()) return 3;
  return 0;
}

int cmd_catalog(const std::vector<std::string_view>& args) {
  const bool as_json =
      std::find(args.begin(), args.end(), std::string_view("--json")) != args.end();
  const auto& all = CryptoCatalog::instance().all();

  if (as_json) {
    nlohmann::json arr = nlohmann::json::array();
    for (const auto& a : all) {
      arr.push_back({
          {"id", a.id},
          {"name", a.name},
          {"primitive", a.primitive},
          {"oid", a.primary_oid},
          {"classicalSecurityLevel", a.classical_security_bits},
          {"nistQuantumSecurityLevel", a.nist_quantum_level},
          {"quantumSafety", to_string(a.quantum_safety)},
          {"deprecated", a.deprecated},
      });
    }
    std::cout << arr.dump(2) << "\n";
  } else {
    std::cout << "Supported Algorithms (" << all.size() << "):\n";
    for (const auto& a : all) {
      std::cout << "  " << a.id << " [" << a.primitive << "] "
                << (a.primary_oid.empty() ? "" : ("OID=" + a.primary_oid + " "))
                << "PQ=" << a.nist_quantum_level << " (" << to_string(a.quantum_safety) << ")\n";
    }
  }
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  try {
    if (argc < 2) {
      print_usage();
      return 1;
    }

    const std::string_view cmd = argv[1];
    std::vector<std::string_view> rest;
    for (int i = 2; i < argc; ++i) rest.emplace_back(argv[i]);

    if (cmd == "help" || cmd == "--help" || cmd == "-h") {
      print_usage();
      return 0;
    }
    if (cmd == "version" || cmd == "--version" || cmd == "-v") {
      std::cout << "cbomx " << BIN_CBOM_VERSION << "\n";
      return 0;
    }
    if (cmd == "scan") return cmd_scan(rest);
    if (cmd == "check") return cmd_check(rest);
    if (cmd == "diff") return cmd_diff(rest);
    if (cmd == "catalog") return cmd_catalog(rest);

    std::cerr << "Unknown command: " << cmd << "\n";
    print_usage();
    return 1;
  } catch (const CbomInputError& ex) {
    std::cerr << "Error: " << ex.what() << "\n";
    return 5;
  } catch (const nlohmann::json::exception& ex) {
    std::cerr << "Error: Invalid input JSON: " << ex.what() << "\n";
    return 5;
  } catch (const std::exception& ex) {
    std::cerr << "Error: " << ex.what() << "\n";
    return 1;
  }
}
