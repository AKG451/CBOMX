#include "bin_cbom/cbom/cbom_builder.hpp"
#include "bin_cbom/cbom/cyclonedx_writer.hpp"
#include "bin_cbom/cbom/policy_engine.hpp"
#include "bin_cbom/core/crypto_catalog.hpp"
#include "bin_cbom/scanners/target_scanner.hpp"

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <nlohmann/json.hpp>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_set>
#include <vector>

namespace {

using namespace bin_cbom;

void print_usage() {
  std::cout <<
      R"(bin-cbom v)" BIN_CBOM_VERSION R"( - Open-Source Binary, Container & Firmware CBOM Generator

Usage:
  bin-cbom scan <target> [options]     Scan binary, directory, Docker/OCI tar, or firmware blob
  bin-cbom check <cbom.json> [options] Evaluate an existing CycloneDX CBOM against PQC policies
  bin-cbom catalog [--json]            List supported cryptographic algorithms, OIDs & PQ levels
  bin-cbom version                     Show version information

Scan Options:
  -o, --output <file>              Write primary output (CBOM or SARIF) to file (default: stdout)
  --spec <1.6|1.7|2.0>             CycloneDX specification version (default: 1.7; 2.0 is preview)
  --format <cyclonedx|summary|both|sarif> Output format (default: cyclonedx)
  --sarif <file>                   Additionally write SARIF 2.1.0 report to file
  --policy <none|eo-14412|rbi-qsafe|all> Policy profile (default: all)
  --min-confidence <low|medium|high> Minimum detection confidence (default: low)
  --raw                            Force raw firmware/blob constant+OID scan fallback
  -j, --threads <N>                Worker threads for directory scans (default: auto)
  --fail-on-broken                 Exit 2 if deprecated/broken crypto or embedded private key found
  --fail-on-quantum-vulnerable     Exit 3 if Shor-vulnerable asymmetric crypto found
  -q, --quiet                      Suppress informational stderr logs

Check Options:
  --policy <none|eo-14412|rbi-qsafe|all> Policy profile (default: all)
  --json                           Output policy report as JSON
  --sarif <file>                   Write SARIF 2.1.0 policy report to file
  --fail-on-broken                 Exit 2 if broken/deprecated crypto or embedded private key found
  --fail-on-quantum-vulnerable     Exit 3 if Shor-vulnerable asymmetric crypto found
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
  ScanOptions scan_opts;
  scan_opts.threads = std::max<size_t>(1, std::thread::hardware_concurrency());
  bool fail_broken = false;
  bool fail_qv = false;
  bool quiet = false;

  for (size_t i = 0; i < args.size(); ++i) {
    const std::string_view a = args[i];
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
    } else if (a == "--min-confidence") {
      scan_opts.min_confidence = parse_confidence(need_val(a));
    } else if (a == "--raw") {
      scan_opts.scan_raw_firmware = true;
    } else if (a == "-j" || a == "--threads") {
      scan_opts.threads = std::max<size_t>(1, std::stoull(std::string(need_val(a))));
    } else if (a == "--fail-on-broken") {
      fail_broken = true;
    } else if (a == "--fail-on-quantum-vulnerable") {
      fail_qv = true;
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

  if (target.empty() || !std::filesystem::exists(target)) {
    std::cerr << "Error: target path does not exist: " << target << "\n";
    return 1;
  }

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
  const auto pol_report = PolicyEngine::evaluate(doc, policy);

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

  if (fail_broken && pol_report.has_broken()) return 2;
  if (fail_qv && pol_report.quantum_vulnerable_assets > 0) return 3;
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
  bool as_json = false;
  bool fail_broken = false;
  bool fail_qv = false;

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
    } else if (a == "--sarif") {
      sarif_file = std::string(need_val(a));
    } else if (a == "--json") {
      as_json = true;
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

  std::ifstream ifs(file);
  if (!ifs) {
    std::cerr << "Error: cannot open CBOM JSON file: " << file << "\n";
    return 1;
  }
  const auto j = nlohmann::json::parse(ifs);
  const auto rep = PolicyEngine::evaluate_json(j, policy);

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
    std::cout << "=== bin-cbom Policy Evaluation ===\n";
    std::cout << "Crypto Assets     : " << rep.total_crypto_assets << "\n";
    std::cout << "Quantum Safe      : " << rep.quantum_safe_assets << "\n";
    std::cout << "Transition        : " << rep.transition_assets << "\n";
    std::cout << "Quantum Vulnerable: " << rep.quantum_vulnerable_assets << "\n";
    std::cout << "Deprecated/Broken : " << rep.deprecated_broken_assets << "\n";
    std::cout << "Embedded PrivKeys : " << rep.embedded_private_keys << "\n";
    std::cout << "PQC Present       : " << (rep.pqc_algorithms_present ? "yes" : "no") << "\n";
    for (const auto& v : rep.violations) {
      std::cout << "  - " << v.rule_id << " [" << v.asset_name << "]: " << v.message << "\n";
    }
  }

  if (fail_broken && rep.has_broken()) return 2;
  if (fail_qv && rep.quantum_vulnerable_assets > 0) return 3;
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
      std::cout << "bin-cbom " << BIN_CBOM_VERSION << "\n";
      return 0;
    }
    if (cmd == "scan") return cmd_scan(rest);
    if (cmd == "check") return cmd_check(rest);
    if (cmd == "catalog") return cmd_catalog(rest);

    std::cerr << "Unknown command: " << cmd << "\n";
    print_usage();
    return 1;
  } catch (const std::exception& ex) {
    std::cerr << "Error: " << ex.what() << "\n";
    return 1;
  }
}
