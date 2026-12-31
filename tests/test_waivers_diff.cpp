#include <catch2/catch.hpp>

#include "bin_cbom/cbom/cbom_builder.hpp"
#include "bin_cbom/cbom/cyclonedx_writer.hpp"
#include "bin_cbom/cbom/policy_engine.hpp"
#include "bin_cbom/cbom/waiver_engine.hpp"
#include "bin_cbom/scanners/oid_scanner.hpp"

#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <nlohmann/json.hpp>
#include <string>
#include <vector>

using namespace bin_cbom;

namespace {

int extract_exit_code(int rc) {
#ifdef _WIN32
  return rc;
#else
  if (rc == -1) return -1;
  if ((rc & 0x7f) == 0) {
    return (rc >> 8) & 0xff;
  }
  return -1;
#endif
}

std::string dev_null_redirect() {
#ifdef _WIN32
  return " >NUL 2>&1";
#else
  return " >/dev/null 2>&1";
#endif
}

std::string quote_arg(const std::string& s) {
  return "\"" + s + "\"";
}

nlohmann::json make_algo_component(std::string ref,
                                   std::string asset_id,
                                   std::string name,
                                   std::string primitive,
                                   int classical_bits,
                                   int quantum_lvl,
                                   bool is_deprecated,
                                   std::string qsafety,
                                   const std::vector<std::string>& locations) {
  nlohmann::json occs = nlohmann::json::array();
  for (const auto& loc : locations) {
    occs.push_back({{"location", loc}, {"offset", 16}});
  }
  return {
      {"type", "cryptographic-asset"},
      {"bom-ref", std::move(ref)},
      {"name", std::move(name)},
      {"evidence", {{"occurrences", std::move(occs)}}},
      {"cryptoProperties",
       {{"assetType", "algorithm"},
        {"algorithmProperties",
         {{"primitive", std::move(primitive)},
          {"classicalSecurityLevel", classical_bits},
          {"nistQuantumSecurityLevel", quantum_lvl}}}}},
      {"properties",
       {{{"name", "bin-cbom:asset-id"}, {"value", std::move(asset_id)}},
        {{"name", "bin-cbom:deprecated"}, {"value", is_deprecated ? "true" : "false"}},
        {{"name", "bin-cbom:quantum-safety"}, {"value", std::move(qsafety)}}}},
  };
}

}  // namespace

TEST_CASE("WaiverEngine validates schema, calendar dates, and path globs", "[waiver][validation]") {
  // Valid waiver with expires and expiration alias
  const nlohmann::json valid_j = {
      {"version", "1"},
      {"waivers",
       {{{"id", "W-1"},
         {"rule_id", "CRYPTO-DEPRECATED-001"},
         {"asset_id", "MD5"},
         {"artifact_path", R"(C:\vendor\sdk\*.dll)"},
         {"expires", "2024-02-29"},
         {"justification", "Legacy checksum for vendor metadata"}},
        {{"id", "W-2"},
         {"asset_name", "RSA*"},
         {"expiration", "2027-06-30T12:00:00Z"},
         {"justification", "Scheduled for PQC migration Q3"}}}},
  };
  const auto ws = WaiverEngine::parse_json(valid_j);
  REQUIRE(ws.waivers.size() == 2);
  REQUIRE(ws.waivers[0].artifact_path == "C:/vendor/sdk/*.dll");
  REQUIRE(ws.waivers[1].expires == "2027-06-30T12:00:00Z");

  // Glob semantics: ?, *, **, **/ and backslash normalization
  REQUIRE(WaiverEngine::glob_match("/usr/lib/vendor/*", "/usr/lib/vendor/libfoo.so"));
  REQUIRE_FALSE(WaiverEngine::glob_match("/usr/lib/vendor/*", "/usr/lib/vendor/sub/libfoo.so"));
  REQUIRE(WaiverEngine::glob_match("/usr/lib/vendor/**", "/usr/lib/vendor/sub/libfoo.so"));
  REQUIRE(WaiverEngine::glob_match("**/vendor/*.so", "/opt/app/vendor/a.so"));
  REQUIRE(WaiverEngine::glob_match("**/vendor/*.so", "vendor/a.so"));
  REQUIRE_FALSE(WaiverEngine::glob_match("vendor/**/a.so", "vendor/xa.so"));
  REQUIRE(WaiverEngine::glob_match("vendor/lib?.so", "vendor/lib1.so"));
  REQUIRE_FALSE(WaiverEngine::glob_match("vendor/lib?.so", "vendor/lib/.so"));
  REQUIRE(WaiverEngine::glob_match("C:/vendor/sdk/*.dll",
                                   WaiverEngine::normalize_path(R"(C:\vendor\sdk\foo.dll)")));

  // Invalid root / missing waivers
  REQUIRE_THROWS_AS(WaiverEngine::parse_json(nlohmann::json::array()), std::invalid_argument);
  REQUIRE_THROWS_AS(WaiverEngine::parse_json({{"version", "1"}}), std::invalid_argument);
  REQUIRE_THROWS_AS(WaiverEngine::parse_json({{"version", "2"}, {"waivers", nlohmann::json::array()}}),
                    std::invalid_argument);

  // Missing justification or whitespace-only justification
  REQUIRE_THROWS_AS(
      WaiverEngine::parse_json({{"waivers", {{{"asset_id", "MD5"}}}}}), std::invalid_argument);
  REQUIRE_THROWS_AS(
      WaiverEngine::parse_json({{"waivers", {{{"asset_id", "MD5"}, {"justification", "   "}}}}}),
      std::invalid_argument);

  // Missing all selectors
  REQUIRE_THROWS_AS(
      WaiverEngine::parse_json({{"waivers", {{{"justification", "Blank waiver"}}}}}),
      std::invalid_argument);

  // Strict Gregorian calendar validation
  for (const char* bad_date : {"2026-02-30", "2026-13-01", "2025-02-29", "2026-04-31",
                               "2026-00-10", "2026-01-00", "2026/01/01", "2026-01-01T25:00:00Z",
                               "2026-01-01T12:60:00Z", "not-a-date"}) {
    REQUIRE_THROWS_AS(WaiverEngine::parse_json({{"waivers",
                                                 {{{"asset_id", "MD5"},
                                                   {"expires", bad_date},
                                                   {"justification", "Invalid date"}}}}}),
                      std::invalid_argument);
  }
}

TEST_CASE("PolicyEngine applies active, expired, non-matching, and multi-artifact waivers accurately",
          "[waiver][policy]") {
  const nlohmann::json cbom = {
      {"bomFormat", "CycloneDX"},
      {"specVersion", "1.7"},
      {"components",
       {make_algo_component("ref-md5", "MD5", "MD5", "hash", 0, 0, true, "broken",
                            {"/vendor/legacy.so", "/app/main"}),
        make_algo_component("ref-rsa", "RSA", "RSA", "pke", 112, 0, false, "quantum-vulnerable",
                            {"/app/main"})}},
  };

  SECTION("Active waivers suppress both broken and QV findings without counter underflow") {
    PolicyEvalOptions opts;
    opts.as_of_date = "2026-06-01";
    opts.waivers = WaiverEngine::parse_json({
        {"version", "1"},
        {"waivers",
         {{{"id", "W-MD5"},
           {"rule_id", "CRYPTO-DEPRECATED-001"},
           {"asset_id", "MD5"},
           {"expires", "2026-06-01"},
           {"justification", "Allowed on expiration day"}},
          {{"id", "W-RSA"},
           {"rule_id", "*"},
           {"asset_id", "RSA"},
           {"expires", "2027-01-01"},
           {"justification", "RSA migration queued"}}}},
    });

    const auto rep = PolicyEngine::evaluate_json(cbom, PolicyProfile::All, opts);
    REQUIRE_FALSE(rep.has_broken());
    REQUIRE_FALSE(rep.has_quantum_vulnerable());
    REQUIRE(rep.deprecated_broken_assets == 0);
    REQUIRE(rep.quantum_vulnerable_assets == 0);
    REQUIRE(rep.violations.empty());
    // 1 broken violation for MD5 + 2 QV violations (EO14412 + RBI-QSAFE) for RSA
    REQUIRE(rep.suppressed_violations.size() == 3);
    REQUIRE(rep.expired_waivers == 0);
  }

  SECTION("Partial rule waiver under PolicyProfile::All keeps asset quantum-vulnerable") {
    PolicyEvalOptions opts;
    opts.as_of_date = "2026-06-01";
    opts.waivers = WaiverEngine::parse_json({
        {"version", "1"},
        {"waivers",
         {{{"id", "W-MD5"}, {"asset_id", "MD5"}, {"justification", "Waive MD5"}},
          {{"id", "W-EO-ONLY"},
           {"rule_id", "EO14412-CNSA2-001"},
           {"asset_id", "RSA"},
           {"justification", "Only waive EO14412"}}}},
    });

    const auto rep = PolicyEngine::evaluate_json(cbom, PolicyProfile::All, opts);
    REQUIRE_FALSE(rep.has_broken());
    REQUIRE(rep.has_quantum_vulnerable());
    REQUIRE(rep.quantum_vulnerable_assets == 1);
    REQUIRE(rep.violations.size() == 1);
    REQUIRE(rep.violations[0].rule_id == "RBI-QSAFE-001");
  }

  SECTION("Expired waivers do NOT suppress findings and increment expired_waivers") {
    PolicyEvalOptions opts;
    opts.as_of_date = "2026-06-02";
    opts.waivers = WaiverEngine::parse_json({
        {"version", "1"},
        {"waivers",
         {{{"id", "W-EXP-1"},
           {"asset_id", "MD5"},
           {"expires", "2026-06-01"},
           {"justification", "Expired yesterday"}},
          {{"id", "W-EXP-2"},
           {"asset_id", "RSA"},
           {"expires", "2026-06-01T23:59:59Z"},
           {"justification", "Expired timestamp"}}}},
    });

    const auto rep = PolicyEngine::evaluate_json(cbom, PolicyProfile::All, opts);
    REQUIRE(rep.expired_waivers == 2);
    REQUIRE(rep.has_broken());
    REQUIRE(rep.has_quantum_vulnerable());
    REQUIRE(rep.deprecated_broken_assets == 1);
    REQUIRE(rep.quantum_vulnerable_assets == 1);
    REQUIRE(rep.suppressed_violations.empty());
  }

  SECTION("Date-only expires remains active throughout that UTC calendar day") {
    PolicyEvalOptions opts;
    opts.as_of_date = "2026-06-01T23:59:59Z";
    opts.waivers = WaiverEngine::parse_json({
        {"version", "1"},
        {"waivers",
         {{{"id", "W-TODAY"},
           {"asset_id", "MD5"},
           {"expires", "2026-06-01"},
           {"justification", "Valid through end of 2026-06-01"}}}},
    });

    const auto rep = PolicyEngine::evaluate_json(cbom, PolicyProfile::All, opts);
    REQUIRE(rep.expired_waivers == 0);
    REQUIRE_FALSE(rep.has_broken());
  }

  SECTION("Multi-artifact soundness: partial path match leaves violation active") {
    PolicyEvalOptions opts;
    opts.as_of_date = "2026-06-01";
    opts.waivers = WaiverEngine::parse_json({
        {"version", "1"},
        {"waivers",
         {{{"id", "W-VENDOR-ONLY"},
           {"asset_id", "MD5"},
           {"artifact_path", "/vendor/*"},
           {"justification", "Only waive vendor binary"}}}},
    });

    // MD5 is also in /app/main, so MD5 remains active!
    const auto rep_partial = PolicyEngine::evaluate_json(cbom, PolicyProfile::All, opts);
    REQUIRE(rep_partial.has_broken());
    REQUIRE(rep_partial.deprecated_broken_assets == 1);
    REQUIRE(rep_partial.suppressed_violations.empty());

    // Add second waiver covering /app/main -> now all occurrences are waived
    opts.waivers.merge(WaiverEngine::parse_json({
        {"version", "1"},
        {"waivers",
         {{{"id", "W-APP"},
           {"asset_id", "MD5"},
           {"artifact_path", "/app/*"},
           {"justification", "Waive app usage too"}}}},
    }));
    const auto rep_full = PolicyEngine::evaluate_json(cbom, PolicyProfile::All, opts);
    REQUIRE_FALSE(rep_full.has_broken());
    REQUIRE(rep_full.deprecated_broken_assets == 0);
    REQUIRE(rep_full.suppressed_violations.size() == 1);
  }

  SECTION("Zero-occurrence component does NOT match waiver specifying artifact_path, and external asset_id falls back to name/bom-ref") {
    const nlohmann::json ext_cbom = {
        {"bomFormat", "CycloneDX"},
        {"specVersion", "1.7"},
        {"components",
         {{{"type", "cryptographic-asset"},
           {"bom-ref", "ext-md5-ref"},
           {"name", "MD5"},
           {"cryptoProperties",
            {{"assetType", "algorithm"},
             {"algorithmProperties", {{"primitive", "hash"}}}}}}}},
    };

    PolicyEvalOptions opts_path;
    opts_path.waivers = WaiverEngine::parse_json({
        {"version", "1"},
        {"waivers",
         {{{"asset_id", "MD5"},
           {"artifact_path", "**"},
           {"justification", "Requires artifact occurrence"}}}},
    });
    const auto rep_no_match = PolicyEngine::evaluate_json(ext_cbom, PolicyProfile::All, opts_path);
    REQUIRE(rep_no_match.has_broken());

    PolicyEvalOptions opts_ext_ref;
    opts_ext_ref.waivers = WaiverEngine::parse_json({
        {"version", "1"},
        {"waivers",
         {{{"asset_id", "ext-md5-ref"}, {"justification", "Match external bom-ref"}}}},
    });
    const auto rep_match = PolicyEngine::evaluate_json(ext_cbom, PolicyProfile::All, opts_ext_ref);
    REQUIRE_FALSE(rep_match.has_broken());
  }
}

TEST_CASE("PolicyEngine handles CycloneDX 1.6 and 1.7 relatedCryptographicAssets cross-spec links",
          "[policy][cross-spec]") {
  // 1.7 CBOM using relatedCryptographicAssets on certificateProperties and relatedCryptoMaterialProperties
  const nlohmann::json cbom_17 = {
      {"bomFormat", "CycloneDX"},
      {"specVersion", "1.7"},
      {"components",
       {make_algo_component("alg-sha256", "SHA-256", "SHA-256", "hash", 256, 2, false,
                            "transition", {"/app/svc"}),
        make_algo_component("alg-rsa", "RSA", "RSA", "pke", 112, 0, false, "quantum-vulnerable",
                            {"/app/svc"}),
        {{"type", "cryptographic-asset"},
         {"bom-ref", "pk-mat-1"},
         {"name", "RSA Public Key"},
         {"evidence", {{"occurrences", {{{"location", "/app/svc"}}}}}},
         {"cryptoProperties",
          {{"assetType", "related-crypto-material"},
           {"relatedCryptoMaterialProperties",
            {{"type", "public-key"},
             {"size", 2048},
             {"relatedCryptographicAssets", {{{"type", "algorithm"}, {"ref", "alg-rsa"}}}}}}}}},
        {{"type", "cryptographic-asset"},
         {"bom-ref", "cert-17"},
         {"name", "CN=svc.internal"},
         {"evidence", {{"occurrences", {{{"location", "/app/svc"}}}}}},
         {"cryptoProperties",
          {{"assetType", "certificate"},
           {"certificateProperties",
            {{"certificateFormat", "X.509"},
             {"relatedCryptographicAssets",
              {{{"type", "algorithm"}, {"ref", "alg-sha256"}},
               {{"type", "public-key"}, {"ref", "pk-mat-1"}}}}}}}}}}},
  };

  // Without waivers: alg-rsa is counted once (cert linked to active QV algo doesn't double-count)
  const auto rep_unwaived = PolicyEngine::evaluate_json(cbom_17, PolicyProfile::All);
  REQUIRE(rep_unwaived.quantum_vulnerable_assets == 1);
  REQUIRE(rep_unwaived.has_quantum_vulnerable());

  // If alg-rsa is waived, cert-17 still retains active QV violations -> still 1 QV asset!
  PolicyEvalOptions opts;
  opts.waivers = WaiverEngine::parse_json({
      {"version", "1"},
      {"waivers", {{{"asset_id", "RSA"}, {"justification", "Waive alg only"}}}},
  });
  const auto rep_alg_waived = PolicyEngine::evaluate_json(cbom_17, PolicyProfile::All, opts);
  REQUIRE(rep_alg_waived.quantum_vulnerable_assets == 1);
  REQUIRE(rep_alg_waived.has_quantum_vulnerable());

  // Also test 1.7 weak signature detection via cryptoProperties.relatedCryptographicAssets
  const nlohmann::json cbom_17_weak_cert = {
      {"bomFormat", "CycloneDX"},
      {"specVersion", "1.7"},
      {"components",
       {make_algo_component("alg-sha1", "SHA-1", "SHA-1", "hash", 80, 0, true, "broken",
                            {"/app/svc"}),
        {{"type", "cryptographic-asset"},
         {"bom-ref", "cert-weak-17"},
         {"name", "CN=legacy.internal"},
         {"cryptoProperties",
          {{"assetType", "certificate"},
           {"certificateProperties", {{"certificateFormat", "X.509"}}},
           {"relatedCryptographicAssets", {{{"type", "algorithm"}, {"ref", "alg-sha1"}}}}}}}}},
  };
  const auto rep_weak_17 = PolicyEngine::evaluate_json(cbom_17_weak_cert, PolicyProfile::All);
  REQUIRE(rep_weak_17.deprecated_broken_assets == 2);
  REQUIRE(rep_weak_17.has_broken());
}

TEST_CASE("PolicyEngine baseline diff suppresses pre-existing findings and detects new artifacts",
          "[diff][baseline][policy]") {
  const nlohmann::json baseline = {
      {"bomFormat", "CycloneDX"},
      {"specVersion", "1.7"},
      {"components",
       {make_algo_component("b-md5", "MD5", "MD5", "hash", 0, 0, true, "broken",
                            {"/usr/lib/legacy.so"}),
        make_algo_component("b-rsa", "RSA", "RSA", "pke", 112, 0, false, "quantum-vulnerable",
                            {"/usr/lib/legacy.so"})}},
  };

  SECTION("Identical current CBOM has zero active violations") {
    PolicyEvalOptions opts;
    opts.baseline_cbom = baseline;
    const auto rep = PolicyEngine::evaluate_json(baseline, PolicyProfile::All, opts);
    REQUIRE_FALSE(rep.has_broken());
    REQUIRE_FALSE(rep.has_quantum_vulnerable());
    REQUIRE(rep.deprecated_broken_assets == 0);
    REQUIRE(rep.quantum_vulnerable_assets == 0);
    REQUIRE(rep.violations.empty());
    REQUIRE(rep.baseline_suppressed_violations.size() == 3);
  }

  SECTION("Baseline-known algorithm appearing in a NEW artifact path fails gating") {
    const nlohmann::json current = {
        {"bomFormat", "CycloneDX"},
        {"specVersion", "1.7"},
        {"components",
         {make_algo_component("c-md5", "MD5", "MD5", "hash", 0, 0, true, "broken",
                              {"/usr/lib/legacy.so"}),
          make_algo_component("c-rsa", "RSA", "RSA", "pke", 112, 0, false, "quantum-vulnerable",
                              {"/usr/lib/legacy.so", "/usr/bin/new_feature"})}},
    };

    PolicyEvalOptions opts;
    opts.baseline_cbom = baseline;
    const auto rep = PolicyEngine::evaluate_json(current, PolicyProfile::All, opts);
    REQUIRE_FALSE(rep.has_broken());
    REQUIRE(rep.has_quantum_vulnerable());
    REQUIRE(rep.quantum_vulnerable_assets == 1);
    REQUIRE(rep.violations.size() == 2);
    REQUIRE(rep.baseline_suppressed_violations.size() == 1);  // MD5
  }
}

TEST_CASE("CLI scan, check, and diff enforce waivers, baseline gating, and exit codes",
          "[cli][waiver][diff][e2e]") {
  const auto tmp = std::filesystem::temp_directory_path() / "bin_cbom_waivers_diff_e2e";
  std::filesystem::remove_all(tmp);
  std::filesystem::create_directories(tmp);

  const auto base_bin = tmp / "baseline_fw.bin";
  const auto new_bin = tmp / "new_fw.bin";
  const auto base_cbom = tmp / "baseline.cbom.json";
  const auto new_cbom = tmp / "current.cbom.json";
  const auto active_waiver = tmp / "active_waiver.json";
  const auto broken_only_waiver = tmp / "broken_waiver.json";
  const auto expired_waiver = tmp / "expired_waiver.json";
  const auto bad_waiver = tmp / "bad_waiver.json";
  const auto bad_date_waiver = tmp / "bad_date_waiver.json";
  const auto diff_sarif = tmp / "diff.sarif";

  // Build baseline_fw.bin with MD5 (broken) + RSA (QV) + ML-KEM-768
  {
    std::vector<uint8_t> fw(256, 0);
    const auto md5_oid = OidScanner::encode_der_oid("1.2.840.113549.2.5");
    const auto rsa_oid = OidScanner::encode_der_oid("1.2.840.113549.1.1.1");
    const auto mlkem_oid = OidScanner::encode_der_oid("2.16.840.1.101.3.4.4.2");
    std::memcpy(fw.data() + 16, md5_oid.data(), md5_oid.size());
    std::memcpy(fw.data() + 48, rsa_oid.data(), rsa_oid.size());
    std::memcpy(fw.data() + 80, mlkem_oid.data(), mlkem_oid.size());
    std::ofstream ofs(base_bin, std::ios::binary);
    ofs.write(reinterpret_cast<const char*>(fw.data()), static_cast<std::streamsize>(fw.size()));
  }

  // Build new_fw.bin with MD5 + RSA + SHA-1 (newly introduced broken in a new file)
  {
    std::vector<uint8_t> fw(256, 0);
    const auto md5_oid = OidScanner::encode_der_oid("1.2.840.113549.2.5");
    const auto rsa_oid = OidScanner::encode_der_oid("1.2.840.113549.1.1.1");
    const auto sha1_oid = OidScanner::encode_der_oid("1.3.14.3.2.26");
    std::memcpy(fw.data() + 16, md5_oid.data(), md5_oid.size());
    std::memcpy(fw.data() + 48, rsa_oid.data(), rsa_oid.size());
    std::memcpy(fw.data() + 80, sha1_oid.data(), sha1_oid.size());
    std::ofstream ofs(new_bin, std::ios::binary);
    ofs.write(reinterpret_cast<const char*>(fw.data()), static_cast<std::streamsize>(fw.size()));
  }

  const std::string exe = quote_arg(BIN_CBOM_EXE_PATH);
  const std::string redir = " --include-identifier-references" + dev_null_redirect();

  // Generate baseline & current CBOMs
  REQUIRE(extract_exit_code(std::system(
              (exe + " scan " + quote_arg(base_bin.string()) + " --raw -o " +
               quote_arg(base_cbom.string()) + " --quiet")
                  .c_str())) == 0);
  REQUIRE(extract_exit_code(std::system(
              (exe + " scan " + quote_arg(new_bin.string()) + " --raw -o " +
               quote_arg(new_cbom.string()) + " --quiet")
                  .c_str())) == 0);

  // Write waiver files
  {
    std::ofstream ofs(active_waiver);
    ofs << nlohmann::json({
        {"version", "1"},
        {"waivers",
         {{{"id", "W-MD5"},
           {"rule_id", "CRYPTO-DEPRECATED-001"},
           {"asset_id", "MD5"},
           {"expires", "2099-12-31"},
           {"justification", "Legacy checksum"}},
          {{"id", "W-RSA"},
           {"rule_id", "*"},
           {"asset_id", "RSA"},
           {"expires", "2099-12-31"},
           {"justification", "PQC migration scheduled"}}}},
    }).dump(2);
  }
  {
    std::ofstream ofs(broken_only_waiver);
    ofs << nlohmann::json({
        {"version", "1"},
        {"waivers",
         {{{"id", "W-ALL-BROKEN"},
           {"rule_id", "CRYPTO-DEPRECATED-001"},
           {"expires", "2099-12-31"},
           {"justification", "Temporarily waive broken crypto during migration"}}}},
    }).dump(2);
  }
  {
    std::ofstream ofs(expired_waiver);
    ofs << nlohmann::json({
        {"version", "1"},
        {"waivers",
         {{{"id", "W-OLD"},
           {"rule_id", "*"},
           {"asset_id", "MD5"},
           {"expires", "2020-01-01"},
           {"justification", "Expired long ago"}},
          {{"id", "W-OLD-RSA"},
           {"rule_id", "*"},
           {"asset_id", "RSA"},
           {"expires", "2020-01-01"},
           {"justification", "Expired long ago"}}}},
    }).dump(2);
  }
  {
    std::ofstream ofs(bad_waiver);
    ofs << R"({"version": "1", "waivers": [{"asset_id": "MD5"}]})";  // missing justification
  }
  {
    std::ofstream ofs(bad_date_waiver);
    ofs << nlohmann::json({
        {"version", "1"},
        {"waivers",
         {{{"asset_id", "MD5"},
           {"expires", "2026-02-30"},
           {"justification", "Invalid calendar date"}}}},
    }).dump(2);
  }

  // 1. Active waiver suppresses broken (exit 0) and QV (exit 0) in `check` and `scan`
  REQUIRE(extract_exit_code(std::system(
              (exe + " check " + quote_arg(base_cbom.string()) + " --waiver " +
               quote_arg(active_waiver.string()) +
               " --fail-on-broken --fail-on-quantum-vulnerable" + redir)
                  .c_str())) == 0);
  REQUIRE(extract_exit_code(std::system(
              (exe + " scan " + quote_arg(base_bin.string()) + " --raw --waiver " +
               quote_arg(active_waiver.string()) +
               " --fail-on-broken --fail-on-quantum-vulnerable --format summary --quiet" + redir)
                  .c_str())) == 0);

  // 2. Expired waiver does NOT suppress broken (exit 2) or QV (exit 3)
  REQUIRE(extract_exit_code(std::system(
              (exe + " check " + quote_arg(base_cbom.string()) + " --waiver " +
               quote_arg(expired_waiver.string()) + " --fail-on-broken" + redir)
                  .c_str())) == 2);
  REQUIRE(extract_exit_code(std::system(
              (exe + " check " + quote_arg(base_cbom.string()) + " --waiver " +
               quote_arg(expired_waiver.string()) + " --fail-on-quantum-vulnerable" + redir)
                  .c_str())) == 3);

  // 3. Malformed / invalid-date waiver exits 1
  REQUIRE(extract_exit_code(std::system(
              (exe + " check " + quote_arg(base_cbom.string()) + " --waiver " +
               quote_arg(bad_waiver.string()) + redir)
                  .c_str())) == 1);
  REQUIRE(extract_exit_code(std::system(
              (exe + " check " + quote_arg(base_cbom.string()) + " --waiver " +
               quote_arg(bad_date_waiver.string()) + redir)
                  .c_str())) == 1);

  // 4. `diff` identical baseline vs baseline exits 0 even with --fail-on-broken & --fail-on-quantum-vulnerable
  REQUIRE(extract_exit_code(std::system(
              (exe + " diff " + quote_arg(base_cbom.string()) + " " +
               quote_arg(base_cbom.string()) + " --fail-on-broken --fail-on-quantum-vulnerable" +
               redir)
                  .c_str())) == 0);

  // 5. `diff` baseline vs new_cbom (different artifact path & newly introduced SHA-1):
  //    --fail-on-broken -> exit 2; --fail-on-quantum-vulnerable -> exit 3
  REQUIRE(extract_exit_code(std::system(
              (exe + " diff " + quote_arg(base_cbom.string()) + " " +
               quote_arg(new_cbom.string()) + " --fail-on-broken --sarif " +
               quote_arg(diff_sarif.string()) + redir)
                  .c_str())) == 2);
  REQUIRE(std::filesystem::exists(diff_sarif));
  REQUIRE(extract_exit_code(std::system(
              (exe + " diff " + quote_arg(base_cbom.string()) + " " +
               quote_arg(new_cbom.string()) + " --fail-on-quantum-vulnerable" + redir)
                  .c_str())) == 3);

  // 6. Repeatable `--waiver` on `diff` + `--baseline` on `scan`:
  //    Combine broken_only_waiver + active_waiver -> all findings waived -> exit 0
  REQUIRE(extract_exit_code(std::system(
              (exe + " diff " + quote_arg(base_cbom.string()) + " " +
               quote_arg(new_cbom.string()) + " --waiver " +
               quote_arg(active_waiver.string()) + " --waiver " +
               quote_arg(broken_only_waiver.string()) +
               " --fail-on-broken --fail-on-quantum-vulnerable" + redir)
                  .c_str())) == 0);

  REQUIRE(extract_exit_code(std::system(
              (exe + " scan " + quote_arg(base_bin.string()) + " --raw --baseline " +
               quote_arg(base_cbom.string()) +
               " --fail-on-broken --fail-on-quantum-vulnerable --format summary --quiet" + redir)
                  .c_str())) == 0);

  std::filesystem::remove_all(tmp);
}
