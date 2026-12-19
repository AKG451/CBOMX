#include <catch2/catch.hpp>

#include "bin_cbom/core/byte_reader.hpp"
#include "bin_cbom/core/crypto_catalog.hpp"
#include "bin_cbom/core/sha256.hpp"
#include "bin_cbom/core/types.hpp"
#include "bin_cbom/core/uuid.hpp"

#include <algorithm>
#include <string>
#include <vector>

using namespace bin_cbom;

TEST_CASE("ByteReader reads LE and BE safely with bounds checking", "[core][byte_reader]") {
  const std::vector<uint8_t> buf = {0x01, 0x02, 0x03, 0x04, 0x7f, 'h', 'i', 0x00};
  ByteReader le(buf, Endianness::Little);

  REQUIRE(le.size() == 8);
  REQUIRE(le.read_u8(0) == 0x01);
  REQUIRE(le.read_u16(0) == 0x0201);
  REQUIRE(le.read_u32(0) == 0x04030201U);
  REQUIRE(le.read_u64(0).has_value());
  REQUIRE_FALSE(le.read_u16(7).has_value());
  REQUIRE_FALSE(le.read_u32(5).has_value());
  REQUIRE_FALSE(le.read_u64(1).has_value());

  ByteReader be(buf, Endianness::Big);
  REQUIRE(be.read_u16(0) == 0x0102);
  REQUIRE(be.read_u32(0) == 0x01020304U);
  REQUIRE(be.read_cstr(5) == "hi");
  REQUIRE(be.read_cstr(100).empty());
}

TEST_CASE("Sha256 matches standard NIST FIPS 180-4 test vectors", "[core][sha256]") {
  const std::vector<uint8_t> empty;
  REQUIRE(Sha256::hex_digest(empty) ==
          "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

  const std::string abc = "abc";
  REQUIRE(Sha256::hex_digest(
              std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(abc.data()), abc.size())) ==
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

TEST_CASE("UUID generators produce valid RFC 4122 strings", "[core][uuid]") {
  const auto u1 = generate_deterministic_uuid("crypto", "AES-256-GCM");
  const auto u2 = generate_deterministic_uuid("crypto", "AES-256-GCM");
  const auto u3 = generate_deterministic_uuid("crypto", "ML-KEM-768");

  REQUIRE(u1 == u2);
  REQUIRE(u1 != u3);
  REQUIRE(u1.size() == 36);
  REQUIRE(u1[14] == '5');

  const auto rand_u = generate_uuid_v4();
  REQUIRE(rand_u.size() == 36);
  REQUIRE(rand_u[14] == '4');
}

TEST_CASE("CryptoCatalog resolves classical and PQC OIDs accurately", "[core][catalog]") {
  const auto& cat = CryptoCatalog::instance();

  const auto rsa = cat.find_by_oid("1.2.840.113549.1.1.1");
  REQUIRE(rsa.has_value());
  REQUIRE(rsa->id == "RSA");
  REQUIRE(rsa->nist_quantum_level == 0);
  REQUIRE(rsa->quantum_safety == QuantumSafety::Vulnerable);

  const auto ml_kem = cat.find_by_oid("2.16.840.1.101.3.4.4.2");
  REQUIRE(ml_kem.has_value());
  REQUIRE(ml_kem->id == "ML-KEM-768");
  REQUIRE(ml_kem->primitive == "kem");
  REQUIRE(ml_kem->nist_quantum_level == 3);
  REQUIRE(ml_kem->quantum_safety == QuantumSafety::Safe);

  const auto ml_dsa = cat.find_by_oid("2.16.840.1.101.3.4.3.18");
  REQUIRE(ml_dsa.has_value());
  REQUIRE(ml_dsa->id == "ML-DSA-65");
  REQUIRE(ml_dsa->primitive == "signature");
  REQUIRE(ml_dsa->nist_quantum_level == 3);

  const auto aes = cat.find_by_oid("2.16.840.1.101.3.4.1.46");
  REQUIRE(aes.has_value());
  REQUIRE(aes->id == "AES-256-GCM");
  REQUIRE(aes->primitive == "ae");
  REQUIRE(aes->mode == "gcm");
  REQUIRE(aes->nist_quantum_level == 5);
}

TEST_CASE("CryptoCatalog uses keyderive and registers all 12 FIPS 205 SLH-DSA OIDs",
          "[core][catalog][pqc]") {
  const auto& cat = CryptoCatalog::instance();

  for (const auto& alg : cat.all()) {
    for (const auto& fn : alg.functions) {
      REQUIRE(fn != "derive");
    }
  }

  for (const char* kdf_id : {"HKDF", "PBKDF2", "Argon2", "scrypt", "ECDH", "X25519", "X448"}) {
    const auto kdf = cat.find_by_id(kdf_id);
    REQUIRE(kdf.has_value());
    REQUIRE(std::find(kdf->functions.begin(), kdf->functions.end(), "keyderive") !=
            kdf->functions.end());
  }

  struct SlhExpect {
    const char* oid;
    const char* id;
    int pq_level;
  };
  const SlhExpect expected[] = {
      {"2.16.840.1.101.3.4.3.20", "SLH-DSA-SHA2-128s", 1},
      {"2.16.840.1.101.3.4.3.21", "SLH-DSA-SHA2-128f", 1},
      {"2.16.840.1.101.3.4.3.22", "SLH-DSA-SHA2-192s", 3},
      {"2.16.840.1.101.3.4.3.23", "SLH-DSA-SHA2-192f", 3},
      {"2.16.840.1.101.3.4.3.24", "SLH-DSA-SHA2-256s", 5},
      {"2.16.840.1.101.3.4.3.25", "SLH-DSA-SHA2-256f", 5},
      {"2.16.840.1.101.3.4.3.26", "SLH-DSA-SHAKE-128s", 1},
      {"2.16.840.1.101.3.4.3.27", "SLH-DSA-SHAKE-128f", 1},
      {"2.16.840.1.101.3.4.3.28", "SLH-DSA-SHAKE-192s", 3},
      {"2.16.840.1.101.3.4.3.29", "SLH-DSA-SHAKE-192f", 3},
      {"2.16.840.1.101.3.4.3.30", "SLH-DSA-SHAKE-256s", 5},
      {"2.16.840.1.101.3.4.3.31", "SLH-DSA-SHAKE-256f", 5},
  };
  for (const auto& exp : expected) {
    const auto alg = cat.find_by_oid(exp.oid);
    REQUIRE(alg.has_value());
    REQUIRE(alg->id == exp.id);
    REQUIRE(alg->family == "SLH-DSA");
    REQUIRE(alg->nist_quantum_level == exp.pq_level);
    REQUIRE(alg->quantum_safety == QuantumSafety::Safe);
  }
}

TEST_CASE("CryptoCatalog resolves newly added classical and SHA-3/SHA-2 OIDs", "[core][catalog]") {
  const auto& cat = CryptoCatalog::instance();
  struct OidExpect {
    const char* oid;
    const char* id;
  };
  const OidExpect items[] = {
      {"1.3.132.0.33", "ECDSA-P224"},
      {"2.16.840.1.101.3.4.1.21", "AES-192-ECB"},
      {"2.16.840.1.101.3.4.1.27", "AES-192-CCM"},
      {"2.16.840.1.101.3.4.1.25", "AES-192-WRAP"},
      {"2.16.840.1.101.3.4.2.7", "SHA3-224"},
      {"2.16.840.1.101.3.4.2.5", "SHA-512/224"},
      {"2.16.840.1.101.3.4.2.6", "SHA-512/256"},
      {"1.2.840.113549.2.7", "HMAC-SHA1"},
  };
  for (const auto& it : items) {
    const auto alg = cat.find_by_oid(it.oid);
    REQUIRE(alg.has_value());
    REQUIRE(alg->id == it.id);
  }
}
