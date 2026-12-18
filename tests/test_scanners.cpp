#include <catch2/catch.hpp>

#include "bin_cbom/scanners/binary_scanner.hpp"
#include "bin_cbom/scanners/cert_scanner.hpp"
#include "bin_cbom/scanners/constant_scanner.hpp"
#include "bin_cbom/scanners/oid_scanner.hpp"
#include "bin_cbom/scanners/protocol_scanner.hpp"
#include "bin_cbom/scanners/symbol_scanner.hpp"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <random>
#include <vector>

using namespace bin_cbom;

namespace {

bool has_asset(const std::vector<CryptoFinding>& findings, std::string_view asset_id) {
  return std::any_of(findings.begin(), findings.end(),
                     [&](const CryptoFinding& f) { return f.asset_id == asset_id; });
}

}  // namespace

TEST_CASE("SymbolScanner detects classical and PQC symbols across ecosystems", "[scanners][symbol]") {
  ParsedBinary bin;
  bin.path = "test_app";
  bin.symbols = {
      {"EVP_aes_256_gcm@@OPENSSL_3.0.0", "", "libcrypto.so.3", 0x100, 0, true, false},
      {"_OQS_KEM_ml_kem_768_encaps", "", "liboqs.so", 0x200, 0, true, false},
      {"PQCLEAN_MLDSA65_CLEAN_crypto_sign_signature", "", "", 0x300, 0, false, true},
      {"_CCCrypt", "", "/usr/lib/libSystem.B.dylib", 0x400, 0, true, false},
      {"BCryptHashData", "", "bcrypt.dll", 0x500, 0, true, false},
      {"printf", "", "libc.so.6", 0x600, 0, true, false},
  };

  SymbolScanner scanner;
  const auto findings = scanner.scan(bin);

  REQUIRE(has_asset(findings, "AES-256-GCM"));
  REQUIRE(has_asset(findings, "ML-KEM-768"));
  REQUIRE(has_asset(findings, "ML-DSA-65"));
  REQUIRE(has_asset(findings, "AES"));
  REQUIRE(has_asset(findings, "SHA-256"));
  REQUIRE(findings.size() == 5);  // printf must not match
}

TEST_CASE("OidScanner detects DER and ASCII OIDs including PQC FIPS 203/204", "[scanners][oid]") {
  const auto der_rsa = OidScanner::encode_der_oid("1.2.840.113549.1.1.1");
  const auto der_mlkem = OidScanner::encode_der_oid("2.16.840.1.101.3.4.4.2");
  const auto der_mldsa = OidScanner::encode_der_oid("2.16.840.1.101.3.4.3.18");

  REQUIRE(der_rsa == std::vector<uint8_t>{0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01});

  std::vector<uint8_t> blob(64, 0xAA);
  std::memcpy(blob.data() + 4, der_rsa.data(), der_rsa.size());
  std::memcpy(blob.data() + 20, der_mlkem.data(), der_mlkem.size());
  std::memcpy(blob.data() + 36, der_mldsa.data(), der_mldsa.size());

  const std::string ascii_oid = " oid=2.16.840.1.101.3.4.1.46 ";
  blob.insert(blob.end(), ascii_oid.begin(), ascii_oid.end());

  OidScanner scanner;
  const auto findings = scanner.scan(blob, nullptr, "blob.bin");
  REQUIRE(has_asset(findings, "RSA"));
  REQUIRE(has_asset(findings, "ML-KEM-768"));
  REQUIRE(has_asset(findings, "ML-DSA-65"));
  REQUIRE(has_asset(findings, "AES-256-GCM"));
}

TEST_CASE("ConstantScanner detects AES, SHA-256, ChaCha20, ML-KEM & ML-DSA zetas with zero FP on random data",
          "[scanners][constant]") {
  ConstantScanner scanner;

  // 1. Random 64 KB buffer should have 0 false positives
  std::mt19937 rng(42);
  std::vector<uint8_t> noise(65536);
  for (auto& b : noise) b = static_cast<uint8_t>(rng() & 0xffU);
  REQUIRE(scanner.scan(noise, nullptr, "noise.bin").empty());

  // 2. Embed AES S-box + ChaCha20 sigma + ML-KEM zetas (LE) + ML-DSA zetas (LE)
  std::vector<uint8_t> crypto_blob(256, 0);
  const uint8_t aes_sbox[32] = {0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67,
                                0x2b, 0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59,
                                0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0};
  std::memcpy(crypto_blob.data() + 0, aes_sbox, 32);

  const std::string sigma = "expand 32-byte k";
  std::memcpy(crypto_blob.data() + 40, sigma.data(), 16);

  const int16_t kyber_zetas[16] = {-1044, -758, -359, -1517, 1493, 1422, 287, 202,
                                   -171,  622,  1577, 182,   962,  -1202, -1474, 1468};
  std::memcpy(crypto_blob.data() + 64, kyber_zetas, sizeof(kyber_zetas));

  const int32_t dilithium_zetas[8] = {25847,   -2608894, -518909, 237124,
                                      -777960, -876248,  466468,  1826347};
  std::memcpy(crypto_blob.data() + 128, dilithium_zetas, sizeof(dilithium_zetas));

  const auto findings = scanner.scan(crypto_blob, nullptr, "firmware.bin");
  REQUIRE(has_asset(findings, "AES"));
  REQUIRE(has_asset(findings, "ChaCha20"));
  REQUIRE(has_asset(findings, "ML-KEM"));
  REQUIRE(has_asset(findings, "ML-DSA"));
}

TEST_CASE("CertScanner parses real PEM/DER X.509 certificate and detects PEM private keys",
          "[scanners][cert]") {
  const auto tmp_dir = std::filesystem::temp_directory_path() / "bin_cbom_cert_test";
  std::filesystem::create_directories(tmp_dir);
  const auto cert_path = tmp_dir / "test_cert.pem";
  const auto key_path = tmp_dir / "test_key.pem";

  const std::string cmd =
      "openssl req -x509 -newkey rsa:2048 -keyout " + key_path.string() + " -out " +
      cert_path.string() + " -days 30 -nodes -subj '/CN=bin-cbom-test/O=OpenSource' >/dev/null 2>&1";
  if (std::system(cmd.c_str()) != 0) {
    SUCCEED("openssl CLI not available; skipping live X.509 test");
    return;
  }

  std::ifstream cf(cert_path, std::ios::binary);
  std::string cert_pem((std::istreambuf_iterator<char>(cf)), std::istreambuf_iterator<char>());
  std::ifstream kf(key_path, std::ios::binary);
  std::string key_pem((std::istreambuf_iterator<char>(kf)), std::istreambuf_iterator<char>());

  const std::string combined = cert_pem + "\n" + key_pem;
  std::span<const uint8_t> span(reinterpret_cast<const uint8_t*>(combined.data()), combined.size());

  CertScanner scanner;
  const auto findings = scanner.scan(span, nullptr, "embedded.bin");
  std::filesystem::remove_all(tmp_dir);

  auto cert_it = std::find_if(findings.begin(), findings.end(), [](const CryptoFinding& f) {
    return f.asset_type == CryptoAssetType::Certificate;
  });
  REQUIRE(cert_it != findings.end());
  REQUIRE(cert_it->certificate.has_value());
  REQUIRE(cert_it->certificate->subject.find("CN=bin-cbom-test") != std::string::npos);
  REQUIRE(cert_it->certificate->public_key_algorithm == "RSA");
  REQUIRE(cert_it->certificate->public_key_bits == 2048);

  auto key_it = std::find_if(findings.begin(), findings.end(), [](const CryptoFinding& f) {
    return f.asset_type == CryptoAssetType::RelatedCryptoMaterial;
  });
  REQUIRE(key_it != findings.end());
  REQUIRE(key_it->key_material.has_value());
  REQUIRE(key_it->key_material->type == "private-key");
}

TEST_CASE("BinaryScanner detects AES and ML-KEM in a compiled and stripped ELF binary",
          "[scanners][e2e]") {
  const auto tmp_dir = std::filesystem::temp_directory_path() / "bin_cbom_stripped_test";
  std::filesystem::create_directories(tmp_dir);
  const auto src_path = tmp_dir / "sample.c";
  const auto bin_path = tmp_dir / "sample.elf";

  {
    std::ofstream ofs(src_path);
    ofs << R"(
#include <stdint.h>
#include <stdio.h>
static const uint8_t aes_sbox[32] = {
  0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
  0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0
};
static const int16_t ml_kem_zetas[16] = {
  -1044,-758,-359,-1517,1493,1422,287,202,-171,622,1577,182,962,-1202,-1474,1468
};
static const char* suite = "TLS_AES_256_GCM_SHA384";
int main(int argc, char** argv) {
  (void)argv;
  printf("%u %d %s\n", aes_sbox[argc & 31], ml_kem_zetas[argc & 15], suite);
  return 0;
}
)";
  }

  const std::string compile_cmd =
      "gcc -O2 " + src_path.string() + " -o " + bin_path.string() + " && strip -s " + bin_path.string();
  if (std::system(compile_cmd.c_str()) != 0) {
    std::filesystem::remove_all(tmp_dir);
    SUCCEED("gcc/strip not available; skipping compiled stripped ELF test");
    return;
  }

  std::ifstream bf(bin_path, std::ios::binary);
  std::vector<uint8_t> data((std::istreambuf_iterator<char>(bf)), std::istreambuf_iterator<char>());
  std::filesystem::remove_all(tmp_dir);

  BinaryScanner scanner;
  const auto results = scanner.scan_buffer(data, "sample.elf", false);
  REQUIRE(results.size() == 1);
  REQUIRE(results[0].format == BinaryFormat::Elf);
  REQUIRE(has_asset(results[0].findings, "AES"));
  REQUIRE(has_asset(results[0].findings, "ML-KEM"));
  REQUIRE(has_asset(results[0].findings, "TLS-1.3"));
}
