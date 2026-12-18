#include <catch2/catch.hpp>

#include "bin_cbom/cbom/cbom_builder.hpp"
#include "bin_cbom/cbom/cyclonedx_writer.hpp"
#include "bin_cbom/cbom/policy_engine.hpp"
#include "bin_cbom/scanners/oid_scanner.hpp"

#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <nlohmann/json.hpp>
#include <sys/wait.h>

using namespace bin_cbom;

TEST_CASE("CbomBuilder and CycloneDxWriter emit valid 1.6 and 1.7 CBOM JSON", "[cbom][cyclonedx]") {
  TargetScanReport rep;
  rep.target_name = "gateway-service";
  rep.target_type = "application";

  ArtifactScanResult art;
  art.target_id = "/usr/bin/gateway";
  art.display_name = "gateway";
  art.component_type = "application";
  art.sha256 = "0123456789abcdef";
  art.size_bytes = 4096;
  art.format = BinaryFormat::Elf;
  art.arch = Architecture::X86_64;
  art.library_dependencies = {"libcrypto.so.3"};

  CryptoFinding f1;
  f1.asset_id = "AES-256-GCM";
  f1.asset_type = CryptoAssetType::Algorithm;
  f1.name = "AES-256-GCM";
  f1.oid = "2.16.840.1.101.3.4.1.46";
  f1.confidence = Confidence::High;
  f1.occurrence = {"/usr/bin/gateway", ".dynsym", 0x120, "EVP_aes_256_gcm", "matched symbol",
                   DetectionMethod::Symbol, Confidence::High};

  CryptoFinding f2;
  f2.asset_id = "AES-256-GCM";
  f2.asset_type = CryptoAssetType::Algorithm;
  f2.name = "AES-256-GCM";
  f2.oid = "2.16.840.1.101.3.4.1.46";
  f2.confidence = Confidence::High;
  f2.occurrence = {"/usr/bin/gateway", ".rodata", 0x800, "", "DER OID",
                   DetectionMethod::Asn1OidDer, Confidence::High};

  CryptoFinding f3;
  f3.asset_id = "RSA";
  f3.asset_type = CryptoAssetType::Algorithm;
  f3.name = "RSA";
  f3.oid = "1.2.840.113549.1.1.1";
  f3.confidence = Confidence::High;
  f3.occurrence = {"/usr/bin/gateway", ".dynsym", 0x150, "RSA_sign", "matched symbol",
                   DetectionMethod::Symbol, Confidence::High};

  CryptoFinding f4;
  f4.asset_id = "ML-KEM-768";
  f4.asset_type = CryptoAssetType::Algorithm;
  f4.name = "ML-KEM-768";
  f4.oid = "2.16.840.1.101.3.4.4.2";
  f4.confidence = Confidence::High;
  f4.occurrence = {"/usr/bin/gateway", ".rodata", 0x900, "", "DER OID",
                   DetectionMethod::Asn1OidDer, Confidence::High};

  CryptoFinding f5;
  f5.asset_id = "AES-256-WRAP";
  f5.asset_type = CryptoAssetType::Algorithm;
  f5.name = "AES-256 Key Wrap";
  f5.oid = "2.16.840.1.101.3.4.1.45";
  f5.confidence = Confidence::High;
  f5.occurrence = {"/usr/bin/gateway", ".rodata", 0x980, "", "DER OID",
                   DetectionMethod::Asn1OidDer, Confidence::High};

  art.findings = {f1, f2, f3, f4, f5};
  rep.artifacts.push_back(art);

  const auto doc = CbomBuilder::build(rep);
  REQUIRE(doc.artifacts.size() == 1);
  REQUIRE(doc.crypto_assets.size() == 4);  // AES-256-GCM deduplicated across 2 occurrences!

  const auto j16 = CycloneDxWriter::to_json(doc, CycloneDxSpec::V1_6);
  REQUIRE(j16["bomFormat"] == "CycloneDX");
  REQUIRE(j16["specVersion"] == "1.6");
  REQUIRE(j16["components"].size() == 5);
  REQUIRE(j16["dependencies"].size() == 2);

  // Verify key-wrap maps to "other" in 1.6 and "key-wrap" in 1.7
  const auto j17 = CycloneDxWriter::to_json(doc, CycloneDxSpec::V1_7);
  REQUIRE(j17["specVersion"] == "1.7");

  auto find_comp = [](const nlohmann::json& j, std::string_view name) -> nlohmann::json {
    for (const auto& c : j["components"]) {
      if (c["name"] == name) return c;
    }
    return {};
  };

  const auto kw16 = find_comp(j16, "AES-256 Key Wrap");
  const auto kw17 = find_comp(j17, "AES-256 Key Wrap");
  REQUIRE(kw16["cryptoProperties"]["algorithmProperties"]["primitive"] == "other");
  REQUIRE(kw17["cryptoProperties"]["algorithmProperties"]["primitive"] == "key-wrap");
  REQUIRE(kw17["cryptoProperties"]["algorithmProperties"]["algorithmFamily"] == "AES");

  const auto aes_gcm = find_comp(j16, "AES-256-GCM");
  REQUIRE(aes_gcm["evidence"]["occurrences"].size() == 2);
  REQUIRE(aes_gcm["cryptoProperties"]["oid"] == "2.16.840.1.101.3.4.1.46");
  REQUIRE(aes_gcm["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 5);

  const auto policy = PolicyEngine::evaluate(doc, PolicyProfile::All);
  REQUIRE(policy.pqc_algorithms_present);
  REQUIRE(policy.quantum_vulnerable_assets == 1);  // RSA
  REQUIRE(policy.violations.size() == 2);          // EO14412 + RBI-QSAFE for RSA
}

TEST_CASE("bin-cbom CLI scans firmware/binary and enforces policy exit codes", "[cli][e2e]") {
  const auto tmp = std::filesystem::temp_directory_path() / "bin_cbom_cli_e2e";
  std::filesystem::remove_all(tmp);
  std::filesystem::create_directories(tmp);

  const auto blob_path = tmp / "iot_fw.bin";
  const auto cbom_path = tmp / "cbom.json";

  // Build firmware blob with MD5 (broken) + RSA OID (quantum-vulnerable) + ML-KEM-768 OID
  std::vector<uint8_t> fw(256, 0);
  const auto md5_oid = OidScanner::encode_der_oid("1.2.840.113549.2.5");
  const auto rsa_oid = OidScanner::encode_der_oid("1.2.840.113549.1.1.1");
  const auto mlkem_oid = OidScanner::encode_der_oid("2.16.840.1.101.3.4.4.2");
  std::memcpy(fw.data() + 16, md5_oid.data(), md5_oid.size());
  std::memcpy(fw.data() + 48, rsa_oid.data(), rsa_oid.size());
  std::memcpy(fw.data() + 80, mlkem_oid.data(), mlkem_oid.size());
  {
    std::ofstream ofs(blob_path, std::ios::binary);
    ofs.write(reinterpret_cast<const char*>(fw.data()), static_cast<std::streamsize>(fw.size()));
  }

  const std::string exe = BIN_CBOM_EXE_PATH;
  const std::string scan_cmd = exe + " scan " + blob_path.string() + " --spec 1.7 -o " +
                               cbom_path.string() + " --quiet";
  REQUIRE(std::system(scan_cmd.c_str()) == 0);
  REQUIRE(std::filesystem::exists(cbom_path));

  std::ifstream cf(cbom_path);
  const auto j = nlohmann::json::parse(cf);
  REQUIRE(j["specVersion"] == "1.7");
  REQUIRE(j["components"].size() == 4);  // 1 firmware artifact + 3 crypto assets

  // Check exit code 2 for --fail-on-broken
  const std::string check_broken = exe + " check " + cbom_path.string() + " --fail-on-broken >/dev/null";
  const int rc_broken = std::system(check_broken.c_str());
  REQUIRE(WIFEXITED(rc_broken));
  REQUIRE(WEXITSTATUS(rc_broken) == 2);

  // Check exit code 3 for --fail-on-quantum-vulnerable
  const std::string check_qv =
      exe + " check " + cbom_path.string() + " --fail-on-quantum-vulnerable >/dev/null";
  const int rc_qv = std::system(check_qv.c_str());
  REQUIRE(WIFEXITED(rc_qv));
  REQUIRE(WEXITSTATUS(rc_qv) == 3);

  std::filesystem::remove_all(tmp);
}
