#include <catch2/catch.hpp>

#include "bin_cbom/scanners/binary_scanner.hpp"
#include "bin_cbom/scanners/cert_scanner.hpp"
#include "bin_cbom/scanners/constant_scanner.hpp"
#include "bin_cbom/scanners/oid_scanner.hpp"
#include "bin_cbom/scanners/protocol_scanner.hpp"
#include "bin_cbom/scanners/symbol_scanner.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <random>
#include <string_view>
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
  REQUIRE_FALSE(has_asset(findings, "AES"));
  REQUIRE_FALSE(has_asset(findings, "SHA-256"));
  REQUIRE(findings.size() == 3);
  REQUIRE(findings[0].occurrence.method == DetectionMethod::ImportedSymbol);
  REQUIRE(findings[1].occurrence.method == DetectionMethod::ImportedSymbol);
  REQUIRE(findings[2].occurrence.method == DetectionMethod::Symbol);
}

#ifdef CBOMX_PE_FIXTURE_PATH
TEST_CASE("BinaryScanner reports a compiled PE CNG import as external evidence",
          "[scanners][pe][fixture]") {
  const std::filesystem::path fixture(CBOMX_PE_FIXTURE_PATH);
  std::ifstream input(fixture, std::ios::binary);
  REQUIRE(input.is_open());
  const std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(input)),
                                   std::istreambuf_iterator<char>());

  const auto artifacts = BinaryScanner{}.scan_buffer(bytes, fixture.filename().string());
  REQUIRE(artifacts.size() == 1);
  REQUIRE(artifacts[0].format == BinaryFormat::Pe);
  const auto& findings = artifacts[0].findings;
  const auto finding = std::find_if(findings.begin(), findings.end(), [](const CryptoFinding& f) {
    return f.asset_id == "PBKDF2" && f.occurrence.symbol == "BCryptDeriveKeyPBKDF2";
  });
  REQUIRE(finding != findings.end());
  REQUIRE(finding->occurrence.method == DetectionMethod::ImportedSymbol);
  REQUIRE(evidence_kind(finding->occurrence.method) == "external-dependency");
}
#endif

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

  const std::string null_redir =
#ifdef _WIN32
      " >NUL 2>&1";
#else
      " >/dev/null 2>&1";
#endif
  const std::string cmd =
      "openssl req -x509 -newkey rsa:2048 -keyout \"" + key_path.string() + "\" -out \"" +
      cert_path.string() + "\" -days 30 -nodes -subj \"/CN=bin-cbom-test/O=OpenSource\"" +
      null_redir;
  if (std::system(cmd.c_str()) != 0) {
    std::filesystem::remove_all(tmp_dir);
    SUCCEED("openssl CLI not available; skipping live X.509 test");
    return;
  }

  const auto read_pem = [](const std::filesystem::path& path) {
    std::ifstream file(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());
  };
  const std::string combined = read_pem(cert_path) + "\n" + read_pem(key_path);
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

  const std::string null_redir =
#ifdef _WIN32
      " >NUL 2>&1";
#else
      " >/dev/null 2>&1";
#endif
  const std::string compile_cmd =
      "gcc -O2 \"" + src_path.string() + "\" -o \"" + bin_path.string() + "\"" + null_redir +
      " && strip -s \"" + bin_path.string() + "\"" + null_redir;
  if (std::system(compile_cmd.c_str()) != 0) {
    std::filesystem::remove_all(tmp_dir);
    SUCCEED("gcc/strip not available; skipping compiled stripped ELF test");
    return;
  }

  std::ifstream bf(bin_path, std::ios::binary);
  std::vector<uint8_t> data((std::istreambuf_iterator<char>(bf)), std::istreambuf_iterator<char>());
  bf.close();
  std::filesystem::remove_all(tmp_dir);

  BinaryScanner scanner;
  const auto results = scanner.scan_buffer(data, "sample.elf", false);
  REQUIRE(results.size() == 1);
#ifndef __linux__
  if (results[0].format != BinaryFormat::Elf) {
    SUCCEED("Host gcc did not emit an ELF binary; skipping ELF-specific assertion");
    return;
  }
#endif
  REQUIRE(results[0].format == BinaryFormat::Elf);
  REQUIRE(has_asset(results[0].findings, "AES"));
  REQUIRE(has_asset(results[0].findings, "ML-KEM"));
  REQUIRE(has_asset(results[0].findings, "TLS-1.3"));
}

namespace {

std::vector<uint8_t> der_tlv(uint8_t tag, std::span<const uint8_t> content) {
  std::vector<uint8_t> out;
  out.push_back(tag);
  if (content.size() < 128) {
    out.push_back(static_cast<uint8_t>(content.size()));
  } else if (content.size() <= 255) {
    out.push_back(0x81);
    out.push_back(static_cast<uint8_t>(content.size()));
  } else {
    out.push_back(0x82);
    out.push_back(static_cast<uint8_t>((content.size() >> 8) & 0xffU));
    out.push_back(static_cast<uint8_t>(content.size() & 0xffU));
  }
  out.insert(out.end(), content.begin(), content.end());
  return out;
}

std::vector<uint8_t> concat_bytes(std::initializer_list<std::vector<uint8_t>> parts) {
  std::vector<uint8_t> out;
  for (const auto& p : parts) {
    out.insert(out.end(), p.begin(), p.end());
  }
  return out;
}

std::vector<uint8_t> make_synthetic_x509_der(std::string_view sig_oid,
                                           std::string_view pk_oid,
                                           std::string_view utc_not_before) {
  const auto ver_int = der_tlv(0x02, std::vector<uint8_t>{0x02});
  const auto version = der_tlv(0xA0, ver_int);
  const auto serial = der_tlv(0x02, std::vector<uint8_t>{0x01, 0xAB});

  const auto sig_oid_tlv = OidScanner::encode_der_oid(sig_oid);
  const auto sig_alg_seq = der_tlv(0x30, sig_oid_tlv);

  const auto cn_oid = OidScanner::encode_der_oid("2.5.4.3");
  const std::string cn_str = "test.local";
  const auto cn_val = der_tlv(
      0x0C, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(cn_str.data()), cn_str.size()));
  const auto atv = der_tlv(0x30, concat_bytes({cn_oid, cn_val}));
  const auto rdn = der_tlv(0x31, atv);
  const auto name_seq = der_tlv(0x30, rdn);

  const auto nb = der_tlv(
      0x17, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(utc_not_before.data()),
                                     utc_not_before.size()));
  const std::string na_str = "300101000000Z";
  const auto na = der_tlv(
      0x17, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(na_str.data()), na_str.size()));
  const auto validity = der_tlv(0x30, concat_bytes({nb, na}));

  const auto pk_oid_tlv = OidScanner::encode_der_oid(pk_oid);
  const auto pk_alg_seq = der_tlv(0x30, pk_oid_tlv);
  const auto spk_bits = der_tlv(0x03, std::vector<uint8_t>{0x00, 0x01, 0x02, 0x03});
  const auto spki = der_tlv(0x30, concat_bytes({pk_alg_seq, spk_bits}));

  const auto tbs =
      der_tlv(0x30, concat_bytes({version, serial, sig_alg_seq, name_seq, validity, name_seq, spki}));
  const auto sig_val = der_tlv(0x03, std::vector<uint8_t>{0x00, 0xDE, 0xAD, 0xBE, 0xEF});
  return der_tlv(0x30, concat_bytes({tbs, sig_alg_seq, sig_val}));
}

void append_ar_entry(std::vector<uint8_t>& ar, std::string_view name,
                     std::span<const uint8_t> payload) {
  char hdr[60];
  std::memset(hdr, ' ', sizeof(hdr));
  const size_t nlen = std::min<size_t>(name.size(), 16);
  std::memcpy(hdr, name.data(), nlen);
  char field[32];
  std::snprintf(field, sizeof(field), "%-12d", 0);
  std::memcpy(hdr + 16, field, 12);
  std::snprintf(field, sizeof(field), "%-6d", 0);
  std::memcpy(hdr + 28, field, 6);
  std::memcpy(hdr + 34, field, 6);
  std::snprintf(field, sizeof(field), "%-8o", 0100644);
  std::memcpy(hdr + 40, field, 8);
  std::snprintf(field, sizeof(field), "%-10zu", payload.size());
  std::memcpy(hdr + 48, field, 10);
  hdr[58] = 0x60;
  hdr[59] = '\n';
  ar.insert(ar.end(), reinterpret_cast<const uint8_t*>(hdr),
            reinterpret_cast<const uint8_t*>(hdr) + 60);
  ar.insert(ar.end(), payload.begin(), payload.end());
  if ((payload.size() & 1U) != 0) ar.push_back('\n');
}

void write_u32_be(std::vector<uint8_t>& buf, size_t off, uint32_t v) {
  buf[off] = static_cast<uint8_t>((v >> 24) & 0xffU);
  buf[off + 1] = static_cast<uint8_t>((v >> 16) & 0xffU);
  buf[off + 2] = static_cast<uint8_t>((v >> 8) & 0xffU);
  buf[off + 3] = static_cast<uint8_t>(v & 0xffU);
}

void write_u32_le(std::vector<uint8_t>& buf, size_t off, uint32_t v) {
  buf[off] = static_cast<uint8_t>(v & 0xffU);
  buf[off + 1] = static_cast<uint8_t>((v >> 8) & 0xffU);
  buf[off + 2] = static_cast<uint8_t>((v >> 16) & 0xffU);
  buf[off + 3] = static_cast<uint8_t>((v >> 24) & 0xffU);
}

}  // namespace

TEST_CASE("BinaryScanner scans .a archives, isolates Fat Mach-O slices, and infers types accurately",
          "[scanners][archive][macho]") {
  // 1. Static archive (.a) with ELF .o member (AES S-box) + non-ELF COFF-like member (ML-KEM-768 OID)
  std::vector<uint8_t> elf_obj(128, 0);
  elf_obj[0] = 0x7f;
  elf_obj[1] = 'E';
  elf_obj[2] = 'L';
  elf_obj[3] = 'F';
  elf_obj[4] = 2;
  elf_obj[5] = 1;
  elf_obj[6] = 1;
  elf_obj[16] = 1;   // ET_REL
  elf_obj[18] = 62;  // EM_X86_64
  const uint8_t aes_sbox[32] = {0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67,
                                0x2b, 0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59,
                                0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0};
  std::memcpy(elf_obj.data() + 64, aes_sbox, 32);

  std::vector<uint8_t> coff_obj(64, 0);
  coff_obj[0] = 0x64;
  coff_obj[1] = 0x86;  // AMD64 COFF magic (non-ELF/PE/Mach-O raw fallback)
  const auto mlkem_oid = OidScanner::encode_der_oid("2.16.840.1.101.3.4.4.2");
  std::memcpy(coff_obj.data() + 24, mlkem_oid.data(), mlkem_oid.size());

  std::vector<uint8_t> ar;
  const char magic[] = "!<arch>\n";
  ar.insert(ar.end(), magic, magic + 8);
  append_ar_entry(ar, "aes.o/", elf_obj);
  append_ar_entry(ar, "kem.obj/", coff_obj);

  BinaryScanner scanner;
  const auto ar_res = scanner.scan_buffer(ar, "libcrypto_test.a", false);
  REQUIRE(ar_res.size() == 1);
  REQUIRE(ar_res[0].format == BinaryFormat::Archive);
  REQUIRE(ar_res[0].component_type == "library");
  REQUIRE(has_asset(ar_res[0].findings, "AES"));
  REQUIRE(has_asset(ar_res[0].findings, "ML-KEM-768"));
  const bool has_aes_loc = std::any_of(
      ar_res[0].findings.begin(), ar_res[0].findings.end(), [](const CryptoFinding& f) {
        return f.asset_id == "AES" && f.occurrence.location == "libcrypto_test.a(aes.o)";
      });
  const bool has_kem_loc = std::any_of(
      ar_res[0].findings.begin(), ar_res[0].findings.end(), [](const CryptoFinding& f) {
        return f.asset_id == "ML-KEM-768" && f.occurrence.location == "libcrypto_test.a(kem.obj)";
      });
  REQUIRE(has_aes_loc);
  REQUIRE(has_kem_loc);

  // 2. Fat Mach-O slice isolation: slice 0 has NO crypto, slice 1 has AES + ML-KEM-768
  std::vector<uint8_t> slice0(64, 0);
  write_u32_le(slice0, 0, 0xFEEDFACF);
  write_u32_le(slice0, 4, 0x01000007);  // X86_64
  write_u32_le(slice0, 12, 2);

  std::vector<uint8_t> slice1(128, 0);
  write_u32_le(slice1, 0, 0xFEEDFACF);
  write_u32_le(slice1, 4, 0x0100000C);  // ARM64
  write_u32_le(slice1, 12, 2);
  std::memcpy(slice1.data() + 40, aes_sbox, 32);
  std::memcpy(slice1.data() + 80, mlkem_oid.data(), mlkem_oid.size());

  const uint32_t off0 = 48;
  const uint32_t off1 = off0 + static_cast<uint32_t>(slice0.size());
  std::vector<uint8_t> fat(off1 + slice1.size(), 0);
  write_u32_be(fat, 0, 0xCAFEBABEU);
  write_u32_be(fat, 4, 2);
  write_u32_be(fat, 8, 0x01000007U);
  write_u32_be(fat, 16, off0);
  write_u32_be(fat, 20, static_cast<uint32_t>(slice0.size()));
  write_u32_be(fat, 28, 0x0100000CU);
  write_u32_be(fat, 36, off1);
  write_u32_be(fat, 40, static_cast<uint32_t>(slice1.size()));
  std::memcpy(fat.data() + off0, slice0.data(), slice0.size());
  std::memcpy(fat.data() + off1, slice1.data(), slice1.size());

  const auto fat_res = scanner.scan_buffer(fat, "universal_bin", false);
  REQUIRE(fat_res.size() == 2);
  REQUIRE(fat_res[0].findings.empty());  // Slice 1 must NOT leak into slice 0!
  REQUIRE(has_asset(fat_res[1].findings, "AES"));
  REQUIRE(has_asset(fat_res[1].findings, "ML-KEM-768"));

  // 3. infer_component_type must not misclassify .apk/.arm/.app as "library"
  REQUIRE(scanner.scan_buffer(elf_obj, "mobile.apk", false)[0].component_type == "application");
  REQUIRE(scanner.scan_buffer(elf_obj, "firmware.arm", false)[0].component_type == "application");
  REQUIRE(scanner.scan_buffer(elf_obj, "bundle.app", false)[0].component_type == "application");
  REQUIRE(scanner.scan_buffer(elf_obj, "libfoo.a", false)[0].component_type == "library");
  REQUIRE(scanner.scan_buffer(elf_obj, "libfoo.so.3", false)[0].component_type == "library");
}

TEST_CASE("OidScanner detects 5-byte DER OIDs and VLQ-encoded arcs", "[scanners][oid]") {
  const auto ed25519 = OidScanner::encode_der_oid("1.3.101.112");
  const auto ed448 = OidScanner::encode_der_oid("1.3.101.113");
  const auto x25519 = OidScanner::encode_der_oid("1.3.101.110");
  const auto x448 = OidScanner::encode_der_oid("1.3.101.111");

  REQUIRE(ed25519 == std::vector<uint8_t>{0x06, 0x03, 0x2b, 0x65, 0x70});
  REQUIRE(ed448.size() == 5);
  REQUIRE(x25519.size() == 5);
  REQUIRE(x448.size() == 5);

  // VLQ multi-byte arc check
  const auto vlq_large = OidScanner::encode_der_oid("1.2.16384");
  REQUIRE(vlq_large == std::vector<uint8_t>{0x06, 0x04, 0x2a, 0x81, 0x80, 0x00});
  REQUIRE(OidScanner::encode_der_oid("3.1.2").empty());  // Invalid root arc > 2

  std::vector<uint8_t> buf(64, 0xCC);
  std::memcpy(buf.data() + 2, ed25519.data(), ed25519.size());
  std::memcpy(buf.data() + 12, ed448.data(), ed448.size());
  std::memcpy(buf.data() + 22, x25519.data(), x25519.size());
  std::memcpy(buf.data() + 32, x448.data(), x448.size());

  OidScanner scanner;
  const auto findings = scanner.scan(buf, nullptr, "ed_x.bin");
  REQUIRE(has_asset(findings, "Ed25519"));
  REQUIRE(has_asset(findings, "Ed448"));
  REQUIRE(has_asset(findings, "X25519"));
  REQUIRE(has_asset(findings, "X448"));
}

TEST_CASE("SymbolScanner detects OpenSSL 3.x, libgcrypt, Nettle, Go, Rust and maps section by format",
          "[scanners][symbol][ecosystems]") {
  ParsedBinary bin;
  bin.path = "polyglot";
  bin.format = BinaryFormat::Pe;
  bin.symbols = {
      {"PEM_write_bio_RSA_PUBKEY", "", "", 0x10, 0, true, false},
      {"EVP_DigestSign", "", "", 0x20, 0, true, false},
      {"EVP_KDF_CTX_new", "", "", 0x30, 0, true, false},
      {"SSL_CTX_new", "", "", 0x40, 0, true, false},
      {"gcry_cipher_open", "", "libgcrypt.so", 0x50, 0, true, false},
      {"nettle_aes128_set_encrypt_key", "", "libnettle.so", 0x60, 0, true, false},
      {"crypto/mlkem.GenerateKey768", "", "", 0x70, 0, false, true},
      {"ring::aead", "", "", 0x80, 0, false, false},
      {"rustls::ClientConfig", "", "", 0x90, 0, false, false},
      {"pqcrypto_mlkem", "", "", 0xA0, 0, false, false},
      {"helper_0x4480_init", "", "", 0xB0, 0, false, false},  // Must NOT false-match X448
      {"X448_derive", "", "", 0xC0, 0, false, false},
  };

  SymbolScanner scanner;
  const auto pe_findings = scanner.scan(bin);
  REQUIRE(has_asset(pe_findings, "RSA"));
  REQUIRE_FALSE(has_asset(pe_findings, "HKDF"));
  REQUIRE(has_asset(pe_findings, "TLS"));
  REQUIRE(has_asset(pe_findings, "TLS-1.3"));
  REQUIRE(has_asset(pe_findings, "AES"));
  REQUIRE(has_asset(pe_findings, "ML-KEM-768"));
  REQUIRE_FALSE(has_asset(pe_findings, "AES-256-GCM"));
  REQUIRE(has_asset(pe_findings, "ML-KEM"));
  REQUIRE(has_asset(pe_findings, "X448"));

  // SSL_CTX_new -> asset_id == "TLS", name == "TLS" (never "TLS 1.2")
  auto ssl_ctx_it = std::find_if(pe_findings.begin(), pe_findings.end(), [](const CryptoFinding& f) {
    return f.occurrence.symbol == "SSL_CTX_new";
  });
  REQUIRE(ssl_ctx_it != pe_findings.end());
  REQUIRE(ssl_ctx_it->asset_type == CryptoAssetType::Protocol);
  REQUIRE(ssl_ctx_it->asset_id == "TLS");
  REQUIRE(ssl_ctx_it->name == "TLS");

  // rustls::ClientConfig -> asset_id == "TLS-1.3", name == "TLS 1.3"
  auto rustls_it = std::find_if(pe_findings.begin(), pe_findings.end(), [](const CryptoFinding& f) {
    return f.occurrence.symbol == "rustls::ClientConfig";
  });
  REQUIRE(rustls_it != pe_findings.end());
  REQUIRE(rustls_it->asset_type == CryptoAssetType::Protocol);
  REQUIRE(rustls_it->asset_id == "TLS-1.3");
  REQUIRE(rustls_it->name == "TLS 1.3");

  // Ensure helper_0x4480_init did NOT trigger X448 and no SymbolScanner finding claims "TLS 1.2"
  for (const auto& f : pe_findings) {
    REQUIRE(f.occurrence.symbol != "helper_0x4480_init");
    REQUIRE(f.name != "TLS 1.2");
    REQUIRE(f.occurrence.section == "IAT/EAT");
  }

  bin.format = BinaryFormat::MachO;
  const auto macho_findings = scanner.scan(bin);
  REQUIRE(!macho_findings.empty());
  REQUIRE(macho_findings[0].occurrence.section == "LC_SYMTAB");
}

TEST_CASE("ConstantScanner detects P-384, P-521, SHA-384/512 IVs, and ML-DSA std zetas with zero FP",
          "[scanners][constant][pqc]") {
  ConstantScanner scanner;

  const std::vector<uint8_t> zeros(65536, 0x00);
  const std::vector<uint8_t> ones(65536, 0xFF);
  REQUIRE(scanner.scan(zeros, nullptr, "zero.bin").empty());
  REQUIRE(scanner.scan(ones, nullptr, "ones.bin").empty());

  std::vector<uint8_t> blob(512, 0);
  // P-384 prime BE (48 bytes) @ 0
  const uint8_t p384_be[48] = {
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff, 0xff,
      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff};
  std::memcpy(blob.data() + 0, p384_be, 48);

  // P-521 prime BE (66 bytes) @ 64
  std::vector<uint8_t> p521_be(66, 0xff);
  p521_be[0] = 0x01;
  std::memcpy(blob.data() + 64, p521_be.data(), 66);

  // SHA-384 IV (first 4 64-bit words LE) @ 144 -> wait, requires full 8 words!
  const uint64_t sha384_iv[8] = {0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL,
                                 0x9159015a3070dd17ULL, 0x152fecd8f70e5939ULL,
                                 0x67332667ffc00b31ULL, 0x8eb44a8768581511ULL,
                                 0xdb0c2e0d64f98fa7ULL, 0x47b5481dbefa4fa4ULL};
  std::memcpy(blob.data() + 144, sha384_iv, sizeof(sha384_iv));

  // SHA-512 IV (8 words LE) @ 224
  const uint64_t sha512_iv[8] = {0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
                                 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
                                 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
                                 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL};
  std::memcpy(blob.data() + 224, sha512_iv, sizeof(sha512_iv));

  // ML-DSA standard-domain zetas (q=8380417) @ 320
  const uint32_t mldsa_std[7] = {4808194U, 3765607U, 3761513U, 5178923U,
                                 5496691U, 5234739U, 5178987U};
  std::memcpy(blob.data() + 320, mldsa_std, sizeof(mldsa_std));

  const auto findings = scanner.scan(blob, nullptr, "constants.bin");
  REQUIRE(has_asset(findings, "ECDSA-P384"));
  REQUIRE(has_asset(findings, "ECDSA-P521"));
  REQUIRE(has_asset(findings, "SHA-384"));
  REQUIRE(has_asset(findings, "SHA-512"));
  REQUIRE(has_asset(findings, "ML-DSA"));
}

TEST_CASE("CertScanner handles malformed UTCTime safely, populates OIDs & Ed25519/Ed448 bits, and rejects invalid PEM base64",
          "[scanners][cert]") {
  // 1. Malformed non-digit UTCTime must NOT throw, plus Ed25519 OID + 256 bits
  const auto ed25519_der = make_synthetic_x509_der("1.3.101.112", "1.3.101.112", "XXYYZZ120000Z");
  std::optional<CertificateInfo> cert1;
  REQUIRE_NOTHROW(cert1 = CertScanner::parse_x509_der(ed25519_der));
  REQUIRE(cert1.has_value());
  REQUIRE(cert1->signature_algorithm_oid == "1.3.101.112");
  REQUIRE(cert1->public_key_oid == "1.3.101.112");
  REQUIRE(cert1->public_key_algorithm == "Ed25519");
  REQUIRE(cert1->public_key_bits == 256);
  REQUIRE(cert1->not_before == "XXYYZZ120000Z");

  // 2. Ed448 certificate -> public_key_bits == 448
  const auto ed448_der = make_synthetic_x509_der("1.3.101.113", "1.3.101.113", "250101000000Z");
  const auto cert2 = CertScanner::parse_x509_der(ed448_der);
  REQUIRE(cert2.has_value());
  REQUIRE(cert2->signature_algorithm_oid == "1.3.101.113");
  REQUIRE(cert2->public_key_oid == "1.3.101.113");
  REQUIRE(cert2->public_key_algorithm == "Ed448");
  REQUIRE(cert2->public_key_bits == 448);

  // 3. Invalid PEM base64 body rejection
  REQUIRE_FALSE(CertScanner::base64_decode("@@@@invalid!").has_value());
  REQUIRE_FALSE(CertScanner::base64_decode("QUJD=RA==").has_value());
  const std::string bad_pem =
      "-----BEGIN RSA PRIVATE KEY-----\n@@@@invalid_base64!\n-----END RSA PRIVATE KEY-----\n";
  CertScanner scanner;
  const auto pem_res = scanner.scan(
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(bad_pem.data()), bad_pem.size()),
      nullptr, "bad.pem");
  REQUIRE(pem_res.empty());
}

TEST_CASE("ProtocolScanner detects weak TLS suites and PQC hybrid suites in a single pass",
          "[scanners][protocol]") {
  const std::string text =
      "client supports TLSv1.0 and TLS_RSA_WITH_RC4_128_SHA plus SecP256r1MLKEM768 and "
      "X25519Kyber768Draft00";
  ProtocolScanner scanner;
  const auto findings = scanner.scan(
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(text.data()), text.size()),
      nullptr, "proto.bin");

  REQUIRE(has_asset(findings, "TLS-1.0"));
  REQUIRE(has_asset(findings, "TLS-1.2"));
  REQUIRE(has_asset(findings, "TLS-1.3-PQC"));

  const bool has_rc4_suite = std::any_of(findings.begin(), findings.end(), [](const CryptoFinding& f) {
    return std::find(f.cipher_suites.begin(), f.cipher_suites.end(),
                     "TLS_RSA_WITH_RC4_128_SHA") != f.cipher_suites.end();
  });
  const bool has_secp_pqc = std::any_of(findings.begin(), findings.end(), [](const CryptoFinding& f) {
    return std::find(f.cipher_suites.begin(), f.cipher_suites.end(),
                     "SecP256r1MLKEM768") != f.cipher_suites.end();
  });
  const bool has_kyber_draft = std::any_of(findings.begin(), findings.end(), [](const CryptoFinding& f) {
    return std::find(f.cipher_suites.begin(), f.cipher_suites.end(),
                     "X25519Kyber768Draft00") != f.cipher_suites.end();
  });
  REQUIRE(has_rc4_suite);
  REQUIRE(has_secp_pqc);
  REQUIRE(has_kyber_draft);
}

TEST_CASE("Generic crypto API symbols do not identify algorithms", "[scanners][symbol][regression]") {
  ParsedBinary binary;
  binary.path = "generic-api";
  for (const auto* name : {"EVP_KEM_fetch", "OQS_KEM_alg_identifier", "OQS_SIG_alg_count",
                          "EVP_DigestSign", "gcry_cipher_setkey", "gcry_pk_genkey",
                          "SecKeyCreateSignature", "ring::signature", "ring::agreement",
                          "pqcrystals_generic"}) {
    SymbolInfo symbol;
    symbol.name = name;
    symbol.is_import = true;
    binary.symbols.push_back(std::move(symbol));
  }
  REQUIRE(SymbolScanner{}.scan(binary).empty());
}

TEST_CASE("Split SHA-1 IV signature requires executable x86-64 bytes", "[scanners][constant][regression]") {
  const std::vector<uint8_t> code = {
      0x48, 0xb8, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
      0x48, 0x89, 0x07,
      0x48, 0xb8, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
      0x48, 0x89, 0x47, 0x08,
      0xc7, 0x47, 0x10, 0xf0, 0xe1, 0xd2, 0xc3, 0xc3,
  };
  ParsedBinary binary;
  binary.path = "stripped";
  binary.arch = Architecture::X86_64;
  binary.sections.push_back({".text", 0, 0, code.size(), true});
  ConstantScanner scanner;
  REQUIRE(has_asset(scanner.scan(code, &binary), "SHA-1"));
  binary.sections.front().executable = false;
  REQUIRE_FALSE(has_asset(scanner.scan(code, &binary), "SHA-1"));
  binary.sections.front().executable = true;
  binary.sections.front().size = 24;
  REQUIRE_FALSE(has_asset(scanner.scan(code, &binary), "SHA-1"));
}
