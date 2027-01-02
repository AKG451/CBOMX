#include <catch2/catch.hpp>

#include "cli_test_utils.hpp"

#include "bin_cbom/cbom/cbom_builder.hpp"
#include "bin_cbom/cbom/cyclonedx_writer.hpp"
#include "bin_cbom/cbom/policy_engine.hpp"
#include "bin_cbom/core/crypto_catalog.hpp"
#include "bin_cbom/scanners/oid_scanner.hpp"

#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <nlohmann/json.hpp>
#include <unordered_set>
#include <vector>

using namespace bin_cbom;

using cli_test::null_redirect;
using cli_test::quote_arg;
using cli_test::run_command;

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
      if (c.value("name", "") == name) return c;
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
  REQUIRE_FALSE(policy.pqc_algorithms_present);
  const auto kem = find_comp(j17, "ML-KEM-768").at("cryptoProperties").at("algorithmProperties");
  REQUIRE_FALSE(kem.contains("nistQuantumSecurityLevel"));
  REQUIRE_FALSE(kem.contains("cryptoFunctions"));
  REQUIRE(policy.quantum_vulnerable_assets == 1);  // RSA
  REQUIRE(policy.violations.size() == 2);          // EO14412 + RBI-QSAFE for RSA
}

TEST_CASE("Scan help succeeds without opening a target", "[cli][help]") {
  const auto dir = std::filesystem::temp_directory_path() / "cbomx scan help";
  std::filesystem::remove_all(dir);
  std::filesystem::create_directories(dir);

  const auto help_path = dir / "help.txt";
  const auto cbom_path = dir / "inventory.cbom.json";
  const auto missing_target = quote_arg((dir / "missing-target").string());
  const auto scan_cmd = quote_arg(BIN_CBOM_EXE_PATH) + " scan ";
  const std::vector<std::string> help_args = {
      "--help",
      missing_target + " --help",
      "--strict --help",
      "--output " + quote_arg(cbom_path.string()) + " -h",
  };

  for (const auto& args : help_args) {
    CAPTURE(args);
    REQUIRE(run_command(scan_cmd + args + " > " + quote_arg(help_path.string())) == 0);
    std::ifstream help_file(help_path);
    REQUIRE(help_file);
    const std::string output{std::istreambuf_iterator<char>{help_file},
                             std::istreambuf_iterator<char>{}};
    REQUIRE(output.find("Usage: cbomx scan <target> [options]") != std::string::npos);
    REQUIRE(output.find("Scan Options:") != std::string::npos);
    REQUIRE(output.find("--strict") != std::string::npos);
    REQUIRE_FALSE(std::filesystem::exists(cbom_path));
  }

  std::filesystem::remove_all(dir);
}

TEST_CASE("CBOMx CLI scans firmware/binary and enforces policy exit codes", "[cli][e2e]") {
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
  const std::string scan_cmd = quote_arg(exe) + " scan " + quote_arg(blob_path.string()) +
                               " --spec 1.7 -o " + quote_arg(cbom_path.string()) + " --quiet";
  REQUIRE(run_command(scan_cmd) == 0);
  REQUIRE(std::filesystem::exists(cbom_path));

  {
    std::ifstream cf(cbom_path);
    const auto j = nlohmann::json::parse(cf);
    REQUIRE(j["specVersion"] == "1.7");
    REQUIRE(j["components"].size() == 4);  // 1 firmware artifact + 3 crypto assets
  }

  // Check exit code 2 for --fail-on-broken
  const std::string check_broken =
      quote_arg(exe) + " check " + quote_arg(cbom_path.string()) + " --fail-on-broken" +
      null_redirect();
  REQUIRE(run_command(check_broken) == 0);
  REQUIRE(run_command(quote_arg(exe) + " check " + quote_arg(cbom_path.string()) +
                      " --include-identifier-references --fail-on-broken" + null_redirect()) == 2);
  REQUIRE(run_command(quote_arg(exe) + " check " + quote_arg(cbom_path.string()) +
                      " --policy-evidence encoded-identifier --fail-on-broken" +
                      null_redirect()) == 2);
  REQUIRE(run_command(quote_arg(exe) + " check " + quote_arg(cbom_path.string()) +
                      " --policy-evidence defined-symbol --fail-on-broken" + null_redirect()) == 0);

  // An identifier-only RSA hit gates only when explicitly enabled.
  const std::string check_qv =
      quote_arg(exe) + " check " + quote_arg(cbom_path.string()) +
      " --fail-on-quantum-vulnerable" + null_redirect();
  REQUIRE(run_command(check_qv) == 0);
  REQUIRE(run_command(quote_arg(exe) + " check " + quote_arg(cbom_path.string()) +
                      " --include-identifier-references --fail-on-quantum-vulnerable" +
                      null_redirect()) == 3);

  std::filesystem::remove_all(tmp);
}

TEST_CASE("CbomBuilder avoids Broken/QV double-counting, ensures unique bom-refs, and links cert refs cleanly",
          "[cbom][builder][cyclonedx]") {
  TargetScanReport rep;
  rep.target_name = "multi-service";
  rep.target_type = "application";

  auto make_finding = [](std::string id, std::string name, std::string oid) {
    CryptoFinding f;
    f.asset_id = std::move(id);
    f.asset_type = CryptoAssetType::Algorithm;
    f.name = std::move(name);
    f.oid = std::move(oid);
    f.confidence = Confidence::High;
    f.occurrence = {"/usr/bin/dup", ".text", 0x100, "", "test", DetectionMethod::Symbol,
                    Confidence::High};
    return f;
  };

  ArtifactScanResult a1;
  a1.target_id = "/usr/bin/dup";
  a1.display_name = "dup";
  a1.sha256 = "deadbeef";
  a1.format = BinaryFormat::Elf;
  a1.arch = Architecture::Arm64;
  a1.findings = {
      make_finding("ML-KEM-768", "ML-KEM-768", "2.16.840.1.101.3.4.4.2"),
      make_finding("AES-128-GCM", "AES-128-GCM", "2.16.840.1.101.3.4.1.6"),
      make_finding("RSA", "RSA", "1.2.840.113549.1.1.1"),
      make_finding("MD5", "MD5", "1.2.840.113549.2.5"),
  };

  // Duplicate target_id + sha256 artifact with certificate + KDF + XTS + ECDSA
  ArtifactScanResult a2;
  a2.target_id = "/usr/bin/dup";
  a2.display_name = "dup-2";
  a2.sha256 = "deadbeef";
  a2.format = BinaryFormat::Elf;
  a2.arch = Architecture::X86_64;

  CryptoFinding cert_f;
  cert_f.asset_id = "X509-test01";
  cert_f.asset_type = CryptoAssetType::Certificate;
  cert_f.name = "CN=test.example";
  cert_f.confidence = Confidence::High;
  cert_f.occurrence = {"/usr/bin/dup", ".rodata", 0x200, "", "DER X.509",
                       DetectionMethod::EmbeddedCertificate, Confidence::High};
  CertificateInfo ci;
  ci.subject = "CN=test.example";
  ci.issuer = "CN=ca.example";
  ci.serial_hex = "01ab";
  ci.not_before = "2025-01-01T00:00:00Z";
  ci.not_after = "2026-01-01T00:00:00Z";
  ci.signature_algorithm = "sha256WithRSAEncryption";
  ci.signature_algorithm_oid = "1.2.840.113549.1.1.11";
  ci.public_key_algorithm = "RSA";
  ci.public_key_oid = "1.2.840.113549.1.1.1";
  ci.public_key_bits = 2048;
  ci.sha256_fingerprint = "abcd1234";
  cert_f.certificate = ci;

  a2.findings = {
      cert_f,
      make_finding("HKDF", "HKDF", "1.2.840.113549.1.9.16.3.28"),
      make_finding("AES-256-XTS", "AES-256-XTS", ""),
      make_finding("AES-256-WRAP", "AES-256 Key Wrap", "2.16.840.1.101.3.4.1.45"),
      make_finding("ECDSA-P256", "ECDSA P-256 (secp256r1)", "1.2.840.10045.3.1.7"),
      make_finding("Ed25519", "Ed25519", "1.3.101.112"),
  };

  rep.artifacts = {a1, a2};
  const auto doc = CbomBuilder::build(rep);

  // Unique bom-ref even for duplicate target_id + sha256
  REQUIRE(doc.artifacts.size() == 2);
  REQUIRE(doc.artifacts[0].bom_ref != doc.artifacts[1].bom_ref);

  // Zero double-counting: MD5 is Broken (deprecated), NOT counted as quantum_vulnerable
  // Safe: ML-KEM-768, HKDF, AES-256-XTS, AES-256-WRAP
  // Transition: AES-128-GCM => 1
  // Vulnerable: RSA, ECDSA-P256, Ed25519, sha256WithRSAEncryption => 4
  // Deprecated: MD5 => 1
  REQUIRE(doc.summary.quantum_vulnerable_count == 4);
  REQUIRE(doc.summary.deprecated_count == 1);
  REQUIRE(doc.summary.quantum_safe_count + doc.summary.quantum_transition_count +
              doc.summary.quantum_vulnerable_count + doc.summary.deprecated_count ==
          doc.crypto_assets.size() - 2);  // minus 1 cert + 1 synthesized public-key material

  // Default CycloneDxWriter spec is 1.7
  const auto j_default = CycloneDxWriter::to_json(doc);
  REQUIRE(j_default["specVersion"] == "1.7");

  for (const auto spec : {CycloneDxSpec::V1_6, CycloneDxSpec::V1_7, CycloneDxSpec::V2_0}) {
    const auto j = CycloneDxWriter::to_json(doc, spec);
    std::unordered_set<std::string> refs;
    for (const auto& c : j["components"]) {
      const std::string r = c.at("bom-ref").get<std::string>();
      REQUIRE(refs.insert(r).second);  // Every bom-ref must be unique
    }
    for (const auto& dep : j["dependencies"]) {
      const std::string r = dep.at("ref").get<std::string>();
      if (r != doc.target_bom_ref) {
        REQUIRE(refs.count(r) == 1);
      }
      for (const auto& d : dep.at("dependsOn")) {
        REQUIRE(refs.count(d.get<std::string>()) == 1);
      }
    }

    auto find_by_name = [&](std::string_view name) -> nlohmann::json {
      for (const auto& c : j["components"]) {
        if (c.value("name", "") == name) return c;
      }
      return {};
    };

    // HKDF uses "keyderive", never "derive"
    const auto hkdf = find_by_name("HKDF");
    REQUIRE_FALSE(hkdf.is_null());
    const auto fns = hkdf["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"];
    REQUIRE(std::find(fns.begin(), fns.end(), "derive") == fns.end());
    REQUIRE(std::find(fns.begin(), fns.end(), "keyderive") != fns.end());
    REQUIRE(hkdf["cryptoProperties"]["algorithmProperties"]["implementationPlatform"] == "x86_64");

    // AES-256-XTS and AES-256 Key Wrap map mode to "other"
    const auto xts = find_by_name("AES-256-XTS");
    REQUIRE(xts["cryptoProperties"]["algorithmProperties"]["mode"] == "other");
    const auto kw = find_by_name("AES-256 Key Wrap");
    REQUIRE(kw["cryptoProperties"]["algorithmProperties"]["mode"] == "other");

    // implementationPlatform for Arm64 artifact (AES-128-GCM came from a1 Arm64)
    const auto aes128 = find_by_name("AES-128-GCM");
    REQUIRE(aes128["cryptoProperties"]["algorithmProperties"]["implementationPlatform"] == "armv8-a");

    // Curve vs ellipticCurve + algorithmFamily
    const auto p256 = find_by_name("ECDSA P-256 (secp256r1)");
    const auto ed = find_by_name("Ed25519");
    if (spec == CycloneDxSpec::V1_6) {
      REQUIRE(p256["cryptoProperties"]["algorithmProperties"]["curve"] == "secp256r1");
      REQUIRE(ed["cryptoProperties"]["algorithmProperties"]["curve"] == "edwards25519");
    } else {
      REQUIRE(p256["cryptoProperties"]["algorithmProperties"]["ellipticCurve"] == "nist/P-256");
      REQUIRE(p256["cryptoProperties"]["algorithmProperties"]["algorithmFamily"] == "ECDSA");
      REQUIRE(ed["cryptoProperties"]["algorithmProperties"]["ellipticCurve"] == "other/Ed25519");
      REQUIRE(ed["cryptoProperties"]["algorithmProperties"]["algorithmFamily"] == "EdDSA");
    }

    // Top-level serialNumber & metadata.timestamp format
    REQUIRE(j["serialNumber"].get<std::string>().rfind("urn:uuid:", 0) == 0);
    REQUIRE(j["metadata"]["timestamp"].get<std::string>().size() == 20);
    REQUIRE(j["metadata"]["timestamp"].get<std::string>().back() == 'Z');

    // Certificate serialNumber & zero dangling refs
    const auto cert_comp = find_by_name("CN=test.example");
    const auto& cp = cert_comp["cryptoProperties"]["certificateProperties"];
    if (spec == CycloneDxSpec::V1_6) {
      REQUIRE_FALSE(cp.contains("serialNumber"));
      const auto& properties = cert_comp["properties"];
      REQUIRE(std::any_of(properties.begin(), properties.end(), [](const auto& property) {
        return property.value("name", "") == "bin-cbom:certificate-serial-number" &&
               property.value("value", "") == "01ab";
      }));
    } else {
      REQUIRE(cp["serialNumber"] == "01ab");
    }
    REQUIRE(cp["certificateFormat"] == "X.509");
    REQUIRE(cp["notValidBefore"] == "2025-01-01T00:00:00Z");
    REQUIRE(cp["notValidAfter"] == "2026-01-01T00:00:00Z");

    const auto pubkey_comp = find_by_name("RSA Public Key (2048-bit)");
    REQUIRE_FALSE(pubkey_comp.is_null());
    const auto& rcmp = pubkey_comp["cryptoProperties"]["relatedCryptoMaterialProperties"];
    if (spec == CycloneDxSpec::V1_6) {
      REQUIRE(refs.count(cp["signatureAlgorithmRef"].get<std::string>()) == 1);
      REQUIRE(refs.count(cp["subjectPublicKeyRef"].get<std::string>()) == 1);
      REQUIRE(refs.count(rcmp["algorithmRef"].get<std::string>()) == 1);
      REQUIRE_FALSE(rcmp.contains("relatedCryptographicAssets"));
    } else {
      REQUIRE(cp["relatedCryptographicAssets"].is_array());
      REQUIRE(cp["relatedCryptographicAssets"].size() >= 2);
      for (const auto& rel : cp["relatedCryptographicAssets"]) {
        REQUIRE(refs.count(rel.at("ref").get<std::string>()) == 1);
      }
      REQUIRE_FALSE(rcmp.contains("algorithmRef"));
      REQUIRE(rcmp["relatedCryptographicAssets"].is_array());
      REQUIRE(rcmp["relatedCryptographicAssets"].size() == 1);
      REQUIRE(rcmp["relatedCryptographicAssets"][0]["type"] == "algorithm");
      REQUIRE(refs.count(rcmp["relatedCryptographicAssets"][0]["ref"].get<std::string>()) == 1);
    }
  }

  // Malformed certificate dates and non-64-char SHA-256 stubs are omitted for schema conformance
  CbomDocument invalid_date_doc = doc;
  for (auto& cc : invalid_date_doc.crypto_assets) {
    if (cc.asset_type == CryptoAssetType::Certificate && cc.certificate.has_value()) {
      cc.certificate->not_before = "XXYYZZ120000Z";
      cc.certificate->not_after = "2026-02-30T00:00:00Z";
    }
  }
  const auto invalid_date_json = CycloneDxWriter::to_json(invalid_date_doc, CycloneDxSpec::V1_7);
  for (const auto& c : invalid_date_json["components"]) {
    if (c.value("name", "") == "CN=test.example") {
      const auto& cp = c["cryptoProperties"]["certificateProperties"];
      REQUIRE_FALSE(cp.contains("notValidBefore"));
      REQUIRE_FALSE(cp.contains("notValidAfter"));
      REQUIRE_FALSE(c.contains("hashes"));
    }
  }
}

TEST_CASE("PolicyEngine gates private keys, weak/RSA-2048 certs, weak protocols, external ML-KEM-512/AES-128, and emits SARIF",
          "[cbom][policy][sarif]") {
  // 1. Embedded private key (BIN-KEY-001) triggers has_broken()
  const nlohmann::json key_cbom = {
      {"bomFormat", "CycloneDX"},
      {"specVersion", "1.7"},
      {"components",
       {{{"type", "cryptographic-asset"},
         {"bom-ref", "key-1"},
         {"name", "Embedded RSA PRIVATE KEY"},
         {"cryptoProperties",
          {{"assetType", "related-crypto-material"},
           {"relatedCryptoMaterialProperties", {{"type", "private-key"}, {"format", "PEM"}}}}}}}},
  };
  const auto key_rep = PolicyEngine::evaluate_json(key_cbom, PolicyProfile::All);
  REQUIRE(key_rep.embedded_private_keys == 1);
  REQUIRE(key_rep.has_broken());
  REQUIRE(key_rep.violations.size() == 1);
  REQUIRE(key_rep.violations[0].rule_id == "BIN-KEY-001");

  // 2. Weak-sig / RSA-1024 cert triggers broken (exit 2)
  const nlohmann::json weak_cert_cbom = {
      {"bomFormat", "CycloneDX"},
      {"specVersion", "1.7"},
      {"components",
       {{{"type", "cryptographic-asset"},
         {"bom-ref", "cert-weak"},
         {"name", "CN=legacy"},
         {"cryptoProperties",
          {{"assetType", "certificate"},
           {"certificateProperties", {{"certificateFormat", "X.509"}}}}},
         {"properties",
          {{{"name", "bin-cbom:signature-algorithm"}, {"value", "sha1WithRSAEncryption"}},
           {{"name", "bin-cbom:public-key-algorithm"}, {"value", "RSA"}},
           {{"name", "bin-cbom:public-key-bits"}, {"value", "1024"}}}}}}},
  };
  const auto weak_cert_rep = PolicyEngine::evaluate_json(weak_cert_cbom, PolicyProfile::All);
  REQUIRE(weak_cert_rep.deprecated_broken_assets == 1);
  REQUIRE(weak_cert_rep.has_broken());

  // 3. RSA-2048 cert triggers quantum_vulnerable (exit 3)
  const nlohmann::json rsa2048_cert_cbom = {
      {"bomFormat", "CycloneDX"},
      {"specVersion", "1.7"},
      {"components",
       {{{"type", "cryptographic-asset"},
         {"bom-ref", "cert-2048"},
         {"name", "CN=modern-rsa"},
         {"cryptoProperties",
          {{"assetType", "certificate"},
           {"certificateProperties", {{"certificateFormat", "X.509"}}}}},
         {"properties",
          {{{"name", "bin-cbom:signature-algorithm"}, {"value", "sha256WithRSAEncryption"}},
           {{"name", "bin-cbom:public-key-algorithm"}, {"value", "RSA"}},
           {{"name", "bin-cbom:public-key-bits"}, {"value", "2048"}}}}}}},
  };
  const auto rsa2048_rep = PolicyEngine::evaluate_json(rsa2048_cert_cbom, PolicyProfile::All);
  REQUIRE_FALSE(rsa2048_rep.has_broken());
  REQUIRE(rsa2048_rep.quantum_vulnerable_assets == 1);
  REQUIRE(rsa2048_rep.has_quantum_vulnerable());

  // 4. Weak protocol (TLS_RSA_WITH_RC4_128_SHA / TLSv1.0) triggers broken (exit 2)
  const nlohmann::json proto_cbom = {
      {"bomFormat", "CycloneDX"},
      {"specVersion", "1.7"},
      {"components",
       {{{"type", "cryptographic-asset"},
         {"bom-ref", "proto-1"},
         {"name", "TLS 1.0"},
         {"cryptoProperties",
          {{"assetType", "protocol"},
           {"protocolProperties",
            {{"type", "tls"},
             {"version", "1.0"},
             {"cipherSuites", {{{"name", "TLS_RSA_WITH_RC4_128_SHA"}}}}}}}}}}},
  };
  const auto proto_rep = PolicyEngine::evaluate_json(proto_cbom, PolicyProfile::All);
  REQUIRE(proto_rep.deprecated_broken_assets == 1);
  REQUIRE(proto_rep.has_broken());

  // 5. External CBOM: ML-KEM-512 (PQ=1) => quantumSafeAssets; AES-128 (PQ=1) => transitionAssets
  const nlohmann::json ext_cbom = {
      {"bomFormat", "CycloneDX"},
      {"specVersion", "1.7"},
      {"components",
       {{{"type", "cryptographic-asset"},
         {"bom-ref", "mlkem-512"},
         {"name", "ML-KEM-512"},
         {"cryptoProperties",
          {{"assetType", "algorithm"},
           {"algorithmProperties",
            {{"primitive", "kem"}, {"classicalSecurityLevel", 128}, {"nistQuantumSecurityLevel", 1}}}}}},
        {{"type", "cryptographic-asset"},
         {"bom-ref", "aes-128"},
         {"name", "AES-128-CBC"},
         {"cryptoProperties",
          {{"assetType", "algorithm"},
           {"algorithmProperties",
            {{"primitive", "block-cipher"},
             {"mode", "cbc"},
             {"classicalSecurityLevel", 128},
             {"nistQuantumSecurityLevel", 1}}}}}}}},
  };
  const auto ext_rep = PolicyEngine::evaluate_json(ext_cbom, PolicyProfile::All);
  REQUIRE(ext_rep.quantum_safe_assets == 1);
  REQUIRE(ext_rep.transition_assets == 1);
  REQUIRE(ext_rep.pqc_algorithms_present);

  const auto pj = PolicyEngine::to_json(ext_rep);
  REQUIRE(pj["quantumSafeAssets"] == 1);
  REQUIRE(pj["transitionAssets"] == 1);
  REQUIRE(pj.contains("embeddedPrivateKeys"));

  // 6. SARIF 2.1.0 output
  const auto sarif = PolicyEngine::to_sarif(rsa2048_cert_cbom, rsa2048_rep);
  REQUIRE(sarif["version"] == "2.1.0");
  REQUIRE(sarif["$schema"] ==
          "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json");
  REQUIRE(sarif["runs"].is_array());
  REQUIRE(sarif["runs"].size() == 1);
  REQUIRE(sarif["runs"][0]["tool"]["driver"]["name"] == "cbomx");
  REQUIRE(sarif["runs"][0]["tool"]["driver"]["informationUri"] == "https://github.com/node451/CBOMX");
  REQUIRE(sarif["runs"][0]["results"].size() == rsa2048_rep.violations.size());
}

TEST_CASE("CBOMx CLI defaults to 1.7, supports 2.0, SARIF, cert/key gating, and validates --policy",
          "[cli][e2e][sarif]") {
  const auto tmp = std::filesystem::temp_directory_path() / "bin_cbom_cli_v2_sarif";
  std::filesystem::remove_all(tmp);
  std::filesystem::create_directories(tmp);

  const auto pem_path = tmp / "embedded_key.pem";
  const auto default_cbom = tmp / "default.json";
  const auto v20_cbom = tmp / "v20.json";
  const auto sarif_path = tmp / "report.sarif";
  const auto sarif_fmt_path = tmp / "report_fmt.sarif";
  const auto rsa_cert_cbom = tmp / "rsa_cert.json";

  // Dummy RSA private key PEM (valid base64 body) triggers BIN-KEY-001
  {
    std::ofstream ofs(pem_path);
    ofs << "-----BEGIN RSA PRIVATE KEY-----\n"
        << "MIIBOgIBAAJBALeB\n"
        << "-----END RSA PRIVATE KEY-----\n";
  }

  const std::string exe = BIN_CBOM_EXE_PATH;

  // Default scan (no --spec) must emit 1.7 + support --sarif + exit 2 on embedded key
  const std::string cmd_default = quote_arg(exe) + " scan " + quote_arg(pem_path.string()) +
                                  " --raw -o " + quote_arg(default_cbom.string()) + " --sarif " +
                                  quote_arg(sarif_path.string()) + " --fail-on-broken --quiet";
  REQUIRE(run_command(cmd_default) == 2);

  {
    std::ifstream cf(default_cbom);
    const auto j = nlohmann::json::parse(cf);
    REQUIRE(j["specVersion"] == "1.7");
    std::ifstream sf(sarif_path);
    const auto s = nlohmann::json::parse(sf);
    REQUIRE(s["version"] == "2.1.0");
    REQUIRE(s["runs"][0]["results"].size() >= 1);
  }

  // --spec 2.0 and --format sarif
  const std::string cmd_20 = quote_arg(exe) + " scan " + quote_arg(pem_path.string()) +
                             " --raw --spec 2.0 -o " + quote_arg(v20_cbom.string()) + " --quiet";
  REQUIRE(run_command(cmd_20) == 0);
  {
    std::ifstream cf(v20_cbom);
    const auto j = nlohmann::json::parse(cf);
    REQUIRE(j["specVersion"] == "2.0");
  }

  const std::string cmd_sarif_fmt = quote_arg(exe) + " scan " + quote_arg(pem_path.string()) +
                                    " --raw --format sarif -o " +
                                    quote_arg(sarif_fmt_path.string()) + " --quiet";
  REQUIRE(run_command(cmd_sarif_fmt) == 0);
  {
    std::ifstream sf(sarif_fmt_path);
    const auto s = nlohmann::json::parse(sf);
    REQUIRE(s["version"] == "2.1.0");
    REQUIRE(s["runs"][0]["tool"]["driver"]["name"] == "cbomx");
  }

  // Missing value for --policy in `check` must return exit 1
  const std::string cmd_missing_pol =
      quote_arg(exe) + " check " + quote_arg(default_cbom.string()) + " --policy" + null_redirect();
  REQUIRE(run_command(cmd_missing_pol) == 1);

  // External RSA-2048 cert CBOM triggers exit 3 on --fail-on-quantum-vulnerable
  {
    const nlohmann::json c = {
        {"bomFormat", "CycloneDX"},
        {"specVersion", "1.7"},
        {"components",
         {{{"type", "cryptographic-asset"},
           {"bom-ref", "cert-2048"},
           {"name", "CN=rsa2048"},
           {"cryptoProperties",
            {{"assetType", "certificate"},
             {"certificateProperties", {{"certificateFormat", "X.509"}}}}},
           {"properties",
            {{{"name", "bin-cbom:signature-algorithm"}, {"value", "sha256WithRSAEncryption"}},
             {{"name", "bin-cbom:public-key-algorithm"}, {"value", "RSA"}},
             {{"name", "bin-cbom:public-key-bits"}, {"value", "2048"}}}}}}},
    };
    std::ofstream ofs(rsa_cert_cbom);
    ofs << c.dump(2);
  }
  const std::string cmd_cert_qv = quote_arg(exe) + " check " + quote_arg(rsa_cert_cbom.string()) +
                                  " --fail-on-quantum-vulnerable" + null_redirect();
  REQUIRE(run_command(cmd_cert_qv) == 3);

  std::filesystem::remove_all(tmp);
}

TEST_CASE("CbomBuilder deprecated&&!Broken algorithms match PolicyEngine counts with zero double-counting",
          "[cbom][builder][policy][regression]") {
  TargetScanReport rep;
  rep.target_name = "deprecated-accounting";
  rep.target_type = "application";

  auto make_alg = [](std::string id, std::string name, std::string oid) {
    CryptoFinding f;
    f.asset_id = std::move(id);
    f.asset_type = CryptoAssetType::Algorithm;
    f.name = std::move(name);
    f.oid = std::move(oid);
    f.confidence = Confidence::High;
    f.occurrence = {"/usr/bin/app", ".text", 0x100, "", "regression", DetectionMethod::Symbol,
                    Confidence::High};
    return f;
  };

  ArtifactScanResult art;
  art.target_id = "/usr/bin/app";
  art.display_name = "app";
  art.sha256 = "0011223344556677";
  art.format = BinaryFormat::Elf;
  art.arch = Architecture::X86_64;
  art.findings = {
      // Safe (2)
      make_alg("ML-KEM-768", "ML-KEM-768", "2.16.840.1.101.3.4.4.2"),
      make_alg("AES-256-GCM", "AES-256-GCM", "2.16.840.1.101.3.4.1.46"),
      // Transition (2)
      make_alg("AES-128-GCM", "AES-128-GCM", "2.16.840.1.101.3.4.1.6"),
      make_alg("SHA-256", "SHA-256", "2.16.840.1.101.3.4.2.1"),
      // Vulnerable (2)
      make_alg("RSA", "RSA", "1.2.840.113549.1.1.1"),
      make_alg("ECDSA-P256", "ECDSA P-256 (secp256r1)", "1.2.840.10045.3.1.7"),
      // Deprecated && !Broken (3): AES-256-ECB (Safe), AES-128-ECB (Transition), DSA (Vulnerable)
      make_alg("AES-256-ECB", "AES-256-ECB", "2.16.840.1.101.3.4.1.41"),
      make_alg("AES-128-ECB", "AES-128-ECB", "2.16.840.1.101.3.4.1.1"),
      make_alg("DSA", "DSA", "1.2.840.10040.4.1"),
      // Broken (2)
      make_alg("MD5", "MD5", "1.2.840.113549.2.5"),
      make_alg("SHA-1", "SHA-1", "1.3.14.3.2.26"),
  };
  rep.artifacts.push_back(std::move(art));

  const auto doc = CbomBuilder::build(rep);
  const size_t algorithm_asset_count = doc.crypto_assets.size();
  REQUIRE(algorithm_asset_count == 11);

  REQUIRE(doc.summary.quantum_safe_count == 2);
  REQUIRE(doc.summary.quantum_transition_count == 2);
  REQUIRE(doc.summary.quantum_vulnerable_count == 2);
  REQUIRE(doc.summary.deprecated_count == 5);
  REQUIRE(doc.summary.quantum_safe_count + doc.summary.quantum_transition_count +
              doc.summary.quantum_vulnerable_count + doc.summary.deprecated_count ==
          algorithm_asset_count);

  const auto cbom_json = CycloneDxWriter::to_json(doc, CycloneDxSpec::V1_7);
  const auto policy = PolicyEngine::evaluate_json(cbom_json, PolicyProfile::All);

  REQUIRE(policy.total_crypto_assets == doc.summary.total_crypto_assets);
  REQUIRE(policy.quantum_safe_assets == doc.summary.quantum_safe_count);
  REQUIRE(policy.transition_assets == doc.summary.quantum_transition_count);
  REQUIRE(policy.quantum_vulnerable_assets == doc.summary.quantum_vulnerable_count);
  REQUIRE(policy.deprecated_broken_assets == doc.summary.deprecated_count);
}

TEST_CASE("Every catalog entry serializes to both stable CycloneDX versions", "[cbom][all-catalog]") {
  TargetScanReport report;
  report.target_name = "catalog-fixture";
  ArtifactScanResult artifact;
  artifact.target_id = "/catalog-fixture";
  artifact.arch = Architecture::X86_64;
  for (const auto& algorithm : CryptoCatalog::instance().all()) {
    CryptoFinding finding;
    finding.asset_id = algorithm.id;
    finding.name = algorithm.name;
    finding.oid = algorithm.primary_oid;
    finding.occurrence.location = artifact.target_id;
    artifact.findings.push_back(std::move(finding));
  }
  report.artifacts.push_back(std::move(artifact));
  const auto doc = CbomBuilder::build(report);
  const auto* output_dir = std::getenv("CBOMX_SCHEMA_FIXTURES");
  for (const auto spec : {CycloneDxSpec::V1_6, CycloneDxSpec::V1_7}) {
    const auto json = CycloneDxWriter::to_json(doc, spec);
    REQUIRE(json["components"].size() == doc.crypto_assets.size() + 1);
    if (output_dir != nullptr) {
      const auto path = std::filesystem::path(output_dir) /
                        ("catalog-" + json["specVersion"].get<std::string>() + ".json");
      std::ofstream output(path);
      output << json.dump(2);
      REQUIRE(output.good());
    }
  }
}

TEST_CASE("CLI fails closed for unsupported targets and invalid CBOM inputs", "[cli][coverage]") {
  const auto dir = std::filesystem::temp_directory_path() / "cbomx coverage";
  std::filesystem::remove_all(dir);
  std::filesystem::create_directories(dir);
  const auto unrecognized = dir / "notes.txt";
  const auto bad_archive = dir / "broken.tar";
  const auto invalid = dir / "invalid.json";
  const auto output = dir / "coverage.json";
  std::ofstream(unrecognized) << "text";
  std::ofstream(bad_archive) << "not a tar";
  std::ofstream(invalid) << "{}";
  const std::string exe = quote_arg(BIN_CBOM_EXE_PATH);
  const auto run = [&](const std::string& args) {
    return run_command(exe + " " + args + null_redirect());
  };
  REQUIRE(run("check " + quote_arg(invalid.string()) + " --policy none") == 5);
  REQUIRE(run("scan " + quote_arg(unrecognized.string()) + " --fail-on-unsupported") == 4);
  const std::string coverage_gate = " --strict --fail-on-broken --fail-on-quantum-vulnerable -o " +
                                    quote_arg(output.string());
  const auto empty = dir / "empty";
  std::filesystem::create_directory(empty);
  REQUIRE(run("scan " + quote_arg(empty.string()) + coverage_gate) == 4);
  {
    std::ifstream file(output);
    const auto doc = nlohmann::json::parse(file);
    REQUIRE(doc["metadata"]["properties"][0]["value"] == "unsupported");
  }
  const auto links = dir / "symlink-only";
  std::filesystem::create_directory(links);
  std::error_code link_error;
  std::filesystem::create_symlink(BIN_CBOM_EXE_PATH, links / "linked-cbomx", link_error);
#ifndef _WIN32
  REQUIRE_FALSE(link_error);
#endif
  if (!link_error) {
    REQUIRE(run("scan " + quote_arg(links.string()) + coverage_gate) == 4);
  }
  REQUIRE(run("scan " + quote_arg(bad_archive.string()) + " --fail-on-broken -o " +
              quote_arg(output.string())) == 4);
  {
    std::ifstream file(output);
    const auto doc = nlohmann::json::parse(file);
    REQUIRE(doc["metadata"]["properties"][0]["value"] == "partial");
  }
  REQUIRE(run("check " + quote_arg(output.string()) + " --strict") == 4);
  REQUIRE(run("diff " + quote_arg(invalid.string()) + " " + quote_arg(output.string())) == 5);
  std::filesystem::remove_all(dir);
}
