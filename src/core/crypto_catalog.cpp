#include "bin_cbom/core/crypto_catalog.hpp"

namespace bin_cbom {

const CryptoCatalog& CryptoCatalog::instance() {
  static const CryptoCatalog catalog;
  return catalog;
}

void CryptoCatalog::register_algo(CryptoAlgorithmInfo info) {
  const size_t idx = algorithms_.size();
  id_to_index_[info.id] = idx;
  if (!info.primary_oid.empty()) {
    oid_to_id_.emplace(info.primary_oid, info.id);
  }
  for (const auto& oid : info.oids) {
    oid_to_id_.emplace(oid, info.id);
  }
  algorithms_.push_back(std::move(info));
}

std::optional<CryptoAlgorithmInfo> CryptoCatalog::find_by_id(std::string_view id) const {
  auto it = id_to_index_.find(std::string(id));
  if (it == id_to_index_.end()) return std::nullopt;
  return algorithms_[it->second];
}

std::optional<CryptoAlgorithmInfo> CryptoCatalog::find_by_oid(std::string_view oid) const {
  auto it = oid_to_id_.find(std::string(oid));
  if (it == oid_to_id_.end()) return std::nullopt;
  return find_by_id(it->second);
}

CryptoCatalog::CryptoCatalog() {
  // =========================================================================
  // Symmetric Ciphers (AES, ChaCha20, Camellia, SM4, Legacy DES/3DES/RC4)
  // =========================================================================
  register_algo({
      "AES", "AES", "AES", "block-cipher", "", "", "", "",
      {"encrypt", "decrypt"}, 128, 1,
      "2.16.840.1.101.3.4.1", {}, QuantumSafety::Transition, false,
      "Generic AES; verify key size >= 256-bit for CNSA 2.0 / EO 14412 long-term confidentiality"
  });
  register_algo({
      "AES-128-ECB", "AES-128-ECB", "AES", "block-cipher", "128", "ecb", "", "",
      {"encrypt", "decrypt"}, 128, 1,
      "2.16.840.1.101.3.4.1.1", {}, QuantumSafety::Transition, true,
      "ECB mode leaks plaintext patterns; avoid in production"
  });
  register_algo({
      "AES-128-CBC", "AES-128-CBC", "AES", "block-cipher", "128", "cbc", "pkcs7", "",
      {"encrypt", "decrypt"}, 128, 1,
      "2.16.840.1.101.3.4.1.2", {}, QuantumSafety::Transition, false,
      "NIST Cat 1; prefer AES-256-GCM for CNSA 2.0"
  });
  register_algo({
      "AES-128-GCM", "AES-128-GCM", "AES", "ae", "128", "gcm", "", "",
      {"encrypt", "decrypt", "tag"}, 128, 1,
      "2.16.840.1.101.3.4.1.6", {}, QuantumSafety::Transition, false,
      "NIST Cat 1 AEAD; CNSA 2.0 requires AES-256"
  });
  register_algo({
      "AES-128-CCM", "AES-128-CCM", "AES", "ae", "128", "ccm", "", "",
      {"encrypt", "decrypt", "tag"}, 128, 1,
      "2.16.840.1.101.3.4.1.7", {}, QuantumSafety::Transition, false,
      "NIST Cat 1 AEAD"
  });
  register_algo({
      "AES-128-WRAP", "AES-128 Key Wrap", "AES", "key-wrap", "128", "kw", "", "",
      {"encrypt", "decrypt"}, 128, 1,
      "2.16.840.1.101.3.4.1.5", {}, QuantumSafety::Transition, false, ""
  });
  register_algo({
      "AES-192-ECB", "AES-192-ECB", "AES", "block-cipher", "192", "ecb", "", "",
      {"encrypt", "decrypt"}, 192, 3,
      "2.16.840.1.101.3.4.1.21", {}, QuantumSafety::Safe, true,
      "ECB mode leaks plaintext patterns"
  });
  register_algo({
      "AES-192-CBC", "AES-192-CBC", "AES", "block-cipher", "192", "cbc", "pkcs7", "",
      {"encrypt", "decrypt"}, 192, 3,
      "2.16.840.1.101.3.4.1.22", {}, QuantumSafety::Safe, false, ""
  });
  register_algo({
      "AES-192-GCM", "AES-192-GCM", "AES", "ae", "192", "gcm", "", "",
      {"encrypt", "decrypt", "tag"}, 192, 3,
      "2.16.840.1.101.3.4.1.26", {}, QuantumSafety::Safe, false, ""
  });
  register_algo({
      "AES-192-CCM", "AES-192-CCM", "AES", "ae", "192", "ccm", "", "",
      {"encrypt", "decrypt", "tag"}, 192, 3,
      "2.16.840.1.101.3.4.1.27", {}, QuantumSafety::Safe, false, ""
  });
  register_algo({
      "AES-192-WRAP", "AES-192 Key Wrap", "AES", "key-wrap", "192", "kw", "", "",
      {"encrypt", "decrypt"}, 192, 3,
      "2.16.840.1.101.3.4.1.25", {}, QuantumSafety::Safe, false, ""
  });
  register_algo({
      "AES-256-ECB", "AES-256-ECB", "AES", "block-cipher", "256", "ecb", "", "",
      {"encrypt", "decrypt"}, 256, 5,
      "2.16.840.1.101.3.4.1.41", {}, QuantumSafety::Safe, true,
      "ECB mode leaks plaintext patterns"
  });
  register_algo({
      "AES-256-CBC", "AES-256-CBC", "AES", "block-cipher", "256", "cbc", "pkcs7", "",
      {"encrypt", "decrypt"}, 256, 5,
      "2.16.840.1.101.3.4.1.42", {}, QuantumSafety::Safe, false,
      "Quantum-resistant symmetric strength (Grover effective 128-bit)"
  });
  register_algo({
      "AES-256-CTR", "AES-256-CTR", "AES", "block-cipher", "256", "ctr", "", "",
      {"encrypt", "decrypt"}, 256, 5,
      "", {}, QuantumSafety::Safe, false, ""
  });
  register_algo({
      "AES-256-GCM", "AES-256-GCM", "AES", "ae", "256", "gcm", "", "",
      {"encrypt", "decrypt", "tag"}, 256, 5,
      "2.16.840.1.101.3.4.1.46", {}, QuantumSafety::Safe, false,
      "CNSA 2.0 / EO 14412 / RBI Q-SAFE approved symmetric AEAD"
  });
  register_algo({
      "AES-256-CCM", "AES-256-CCM", "AES", "ae", "256", "ccm", "", "",
      {"encrypt", "decrypt", "tag"}, 256, 5,
      "2.16.840.1.101.3.4.1.47", {}, QuantumSafety::Safe, false, ""
  });
  register_algo({
      "AES-256-XTS", "AES-256-XTS", "AES", "block-cipher", "256", "xts", "", "",
      {"encrypt", "decrypt"}, 256, 5,
      "", {}, QuantumSafety::Safe, false, "Storage encryption mode"
  });
  register_algo({
      "AES-256-WRAP", "AES-256 Key Wrap", "AES", "key-wrap", "256", "kw", "", "",
      {"encrypt", "decrypt"}, 256, 5,
      "2.16.840.1.101.3.4.1.45", {}, QuantumSafety::Safe, false, ""
  });

  register_algo({
      "ChaCha20-Poly1305", "ChaCha20-Poly1305", "ChaCha20", "ae", "256", "", "", "",
      {"encrypt", "decrypt", "tag"}, 256, 5,
      "1.2.840.113549.1.9.16.3.18", {}, QuantumSafety::Safe, false,
      "RFC 8439 AEAD; 256-bit key"
  });
  register_algo({
      "ChaCha20", "ChaCha20", "ChaCha20", "stream-cipher", "256", "", "", "",
      {"encrypt", "decrypt"}, 256, 5,
      "", {}, QuantumSafety::Safe, false, ""
  });
  register_algo({
      "Salsa20", "Salsa20", "Salsa20", "stream-cipher", "256", "", "", "",
      {"encrypt", "decrypt"}, 256, 5,
      "", {}, QuantumSafety::Safe, false, ""
  });
  register_algo({
      "Camellia-128", "Camellia-128", "Camellia", "block-cipher", "128", "cbc", "", "",
      {"encrypt", "decrypt"}, 128, 1,
      "1.2.392.200011.61.1.1.1.2", {}, QuantumSafety::Transition, false, ""
  });
  register_algo({
      "Camellia-256", "Camellia-256", "Camellia", "block-cipher", "256", "cbc", "", "",
      {"encrypt", "decrypt"}, 256, 5,
      "1.2.392.200011.61.1.1.1.4", {}, QuantumSafety::Safe, false, ""
  });
  register_algo({
      "SM4", "SM4", "SM4", "block-cipher", "128", "cbc", "", "",
      {"encrypt", "decrypt"}, 128, 1,
      "1.2.156.10197.1.104", {"1.2.156.10197.1.104.2"}, QuantumSafety::Transition, false, ""
  });
  register_algo({
      "DES", "DES", "DES", "block-cipher", "56", "cbc", "", "",
      {"encrypt", "decrypt"}, 56, 0,
      "1.3.14.3.2.7", {"1.3.14.3.2.6"}, QuantumSafety::Broken, true,
      "Deprecated/broken 56-bit cipher; prohibited by NIST/EO 14412/RBI Q-SAFE"
  });
  register_algo({
      "3DES", "Triple-DES (3DES)", "3DES", "block-cipher", "168", "cbc", "", "",
      {"encrypt", "decrypt"}, 112, 0,
      "1.2.840.113549.3.7", {}, QuantumSafety::Broken, true,
      "Disallowed by NIST SP 800-131A after 2023"
  });
  register_algo({
      "RC4", "RC4", "RC4", "stream-cipher", "128", "", "", "",
      {"encrypt", "decrypt"}, 0, 0,
      "1.2.840.113549.3.4", {}, QuantumSafety::Broken, true,
      "Broken stream cipher (RFC 7465); prohibited"
  });
  register_algo({
      "Blowfish", "Blowfish", "Blowfish", "block-cipher", "128", "cbc", "", "",
      {"encrypt", "decrypt"}, 64, 0,
      "1.3.6.1.4.1.3029.1.2", {}, QuantumSafety::Broken, true,
      "64-bit block size vulnerable to Sweet32"
  });

  // =========================================================================
  // Hash Functions, XOFs, MACs, and KDFs
  // =========================================================================
  register_algo({
      "MD5", "MD5", "MD5", "hash", "128", "", "", "",
      {"digest"}, 0, 0,
      "1.2.840.113549.2.5", {}, QuantumSafety::Broken, true,
      "Collision-broken hash; prohibited for security uses"
  });
  register_algo({
      "SHA-1", "SHA-1", "SHA-1", "hash", "160", "", "", "",
      {"digest"}, 0, 0,
      "1.3.14.3.2.26", {}, QuantumSafety::Broken, true,
      "Collision-broken hash; disallowed by NIST/RBI"
  });
  register_algo({
      "SHA-224", "SHA-224", "SHA-2", "hash", "224", "", "", "",
      {"digest"}, 112, 1,
      "2.16.840.1.101.3.4.2.4", {"2.16.840.1.101.3.4.3.1"}, QuantumSafety::Transition, false, ""
  });
  register_algo({
      "SHA-256", "SHA-256", "SHA-2", "hash", "256", "", "", "",
      {"digest"}, 128, 2,
      "2.16.840.1.101.3.4.2.1", {}, QuantumSafety::Transition, false,
      "Acceptable for general use; CNSA 2.0 prefers SHA-384/SHA-512"
  });
  register_algo({
      "SHA-384", "SHA-384", "SHA-2", "hash", "384", "", "", "",
      {"digest"}, 192, 3,
      "2.16.840.1.101.3.4.2.2", {}, QuantumSafety::Safe, false,
      "CNSA 2.0 approved hash function"
  });
  register_algo({
      "SHA-512", "SHA-512", "SHA-2", "hash", "512", "", "", "",
      {"digest"}, 256, 5,
      "2.16.840.1.101.3.4.2.3", {}, QuantumSafety::Safe, false,
      "CNSA 2.0 approved hash function"
  });
  register_algo({
      "SHA-512/224", "SHA-512/224", "SHA-2", "hash", "224", "", "", "",
      {"digest"}, 112, 1,
      "2.16.840.1.101.3.4.2.5", {}, QuantumSafety::Transition, false, ""
  });
  register_algo({
      "SHA-512/256", "SHA-512/256", "SHA-2", "hash", "256", "", "", "",
      {"digest"}, 128, 2,
      "2.16.840.1.101.3.4.2.6", {}, QuantumSafety::Transition, false, ""
  });
  register_algo({
      "SHA3-224", "SHA3-224", "SHA-3", "hash", "224", "", "", "",
      {"digest"}, 112, 1,
      "2.16.840.1.101.3.4.2.7", {}, QuantumSafety::Transition, false, ""
  });
  register_algo({
      "SHA3-256", "SHA3-256", "SHA-3", "hash", "256", "", "", "",
      {"digest"}, 128, 2,
      "2.16.840.1.101.3.4.2.8", {}, QuantumSafety::Transition, false, ""
  });
  register_algo({
      "SHA3-384", "SHA3-384", "SHA-3", "hash", "384", "", "", "",
      {"digest"}, 192, 3,
      "2.16.840.1.101.3.4.2.9", {}, QuantumSafety::Safe, false, ""
  });
  register_algo({
      "SHA3-512", "SHA3-512", "SHA-3", "hash", "512", "", "", "",
      {"digest"}, 256, 5,
      "2.16.840.1.101.3.4.2.10", {}, QuantumSafety::Safe, false, ""
  });
  register_algo({
      "SHAKE128", "SHAKE128", "SHA-3", "xof", "128", "", "", "",
      {"digest"}, 128, 1,
      "2.16.840.1.101.3.4.2.11", {}, QuantumSafety::Transition, false, ""
  });
  register_algo({
      "SHAKE256", "SHAKE256", "SHA-3", "xof", "256", "", "", "",
      {"digest"}, 256, 5,
      "2.16.840.1.101.3.4.2.12", {}, QuantumSafety::Safe, false, ""
  });
  register_algo({
      "BLAKE2b", "BLAKE2b", "BLAKE2", "hash", "512", "", "", "",
      {"digest"}, 256, 5,
      "1.3.6.1.4.1.1722.12.2.1", {}, QuantumSafety::Safe, false, ""
  });
  register_algo({
      "BLAKE2s", "BLAKE2s", "BLAKE2", "hash", "256", "", "", "",
      {"digest"}, 128, 2,
      "1.3.6.1.4.1.1722.12.2.2", {}, QuantumSafety::Transition, false, ""
  });
  register_algo({
      "SM3", "SM3", "SM3", "hash", "256", "", "", "",
      {"digest"}, 128, 2,
      "1.2.156.10197.1.401", {}, QuantumSafety::Transition, false, ""
  });
  register_algo({
      "HMAC-SHA1", "HMAC-SHA1", "HMAC", "mac", "160", "", "", "",
      {"tag", "verify"}, 0, 0,
      "1.2.840.113549.2.7", {}, QuantumSafety::Broken, true,
      "Legacy SHA-1 MAC; migrate to HMAC-SHA256 or HMAC-SHA384"
  });
  register_algo({
      "HMAC-SHA256", "HMAC-SHA256", "HMAC", "mac", "256", "", "", "",
      {"tag", "verify"}, 256, 5,
      "1.2.840.113549.2.9", {}, QuantumSafety::Safe, false, ""
  });
  register_algo({
      "HMAC-SHA384", "HMAC-SHA384", "HMAC", "mac", "384", "", "", "",
      {"tag", "verify"}, 384, 5,
      "1.2.840.113549.2.10", {}, QuantumSafety::Safe, false, ""
  });
  register_algo({
      "HMAC-SHA512", "HMAC-SHA512", "HMAC", "mac", "512", "", "", "",
      {"tag", "verify"}, 512, 5,
      "1.2.840.113549.2.11", {}, QuantumSafety::Safe, false, ""
  });
  register_algo({
      "Poly1305", "Poly1305", "Poly1305", "mac", "128", "", "", "",
      {"tag", "verify"}, 128, 1,
      "", {}, QuantumSafety::Transition, false, ""
  });
  register_algo({
      "HKDF", "HKDF", "HKDF", "kdf", "", "", "", "",
      {"keyderive"}, 256, 5,
      "1.2.840.113549.1.9.16.3.28", {}, QuantumSafety::Safe, false, ""
  });
  register_algo({
      "PBKDF2", "PBKDF2", "PBKDF2", "kdf", "", "", "", "",
      {"keyderive"}, 128, 1,
      "1.2.840.113549.1.5.12", {}, QuantumSafety::Transition, false, ""
  });
  register_algo({
      "Argon2", "Argon2", "Argon2", "kdf", "", "", "", "",
      {"keyderive"}, 256, 5,
      "1.3.6.1.4.1.11591.4.11", {}, QuantumSafety::Safe, false, ""
  });
  register_algo({
      "scrypt", "scrypt", "scrypt", "kdf", "", "", "", "",
      {"keyderive"}, 128, 1,
      "1.3.6.1.4.1.11591.4.10", {}, QuantumSafety::Transition, false, ""
  });

  // =========================================================================
  // Classical Asymmetric & ECC (Shor-vulnerable: nistQuantumSecurityLevel = 0)
  // =========================================================================
  register_algo({
      "RSA", "RSA", "RSA", "pke", "", "", "pkcs1v15", "",
      {"keygen", "encrypt", "decrypt", "sign", "verify"}, 112, 0,
      "1.2.840.113549.1.1.1", {},
      QuantumSafety::Vulnerable, false,
      "Vulnerable to Shor's algorithm; inventory for PQC migration under EO 14412 & RBI Q-SAFE"
  });
  struct SignatureScheme {
    const char* name;
    const char* family;
    const char* oid;
    bool deprecated;
  };
  for (const auto& scheme : {
           SignatureScheme{"md5WithRSAEncryption", "RSASSA-PKCS1", "1.2.840.113549.1.1.4", true},
           {"sha1WithRSAEncryption", "RSASSA-PKCS1", "1.2.840.113549.1.1.5", true},
           {"RSASSA-PSS", "RSASSA-PSS", "1.2.840.113549.1.1.10", false},
           {"sha256WithRSAEncryption", "RSASSA-PKCS1", "1.2.840.113549.1.1.11", false},
           {"sha384WithRSAEncryption", "RSASSA-PKCS1", "1.2.840.113549.1.1.12", false},
           {"sha512WithRSAEncryption", "RSASSA-PKCS1", "1.2.840.113549.1.1.13", false},
           {"ecdsa-with-SHA1", "ECDSA", "1.2.840.10045.4.1", true},
           {"ecdsa-with-SHA256", "ECDSA", "1.2.840.10045.4.3.2", false},
           {"ecdsa-with-SHA384", "ECDSA", "1.2.840.10045.4.3.3", false},
           {"ecdsa-with-SHA512", "ECDSA", "1.2.840.10045.4.3.4", false},
       }) {
    register_algo({scheme.name, scheme.name, scheme.family, "signature", "", "", "", "",
                   {"sign", "verify"}, 0, 0, scheme.oid, {},
                   scheme.deprecated ? QuantumSafety::Broken : QuantumSafety::Vulnerable,
                   scheme.deprecated, ""});
  }
  register_algo({"RSAES-OAEP", "RSAES-OAEP", "RSAES-OAEP", "pke", "", "", "oaep", "",
                 {"encrypt", "decrypt"}, 0, 0, "1.2.840.113549.1.1.7", {},
                 QuantumSafety::Vulnerable, false, ""});
  register_algo({
      "RSA-1024", "RSA-1024", "RSA", "pke", "1024", "", "pkcs1v15", "",
      {"encrypt", "decrypt", "sign", "verify"}, 80, 0,
      "", {}, QuantumSafety::Broken, true,
      "Weak key size (< 2048 bits) and quantum-vulnerable"
  });
  register_algo({
      "RSA-2048", "RSA-2048", "RSA", "pke", "2048", "", "pkcs1v15", "",
      {"keygen", "encrypt", "decrypt", "sign", "verify"}, 112, 0,
      "", {}, QuantumSafety::Vulnerable, false,
      "Quantum-vulnerable under Shor's algorithm"
  });
  register_algo({
      "RSA-3072", "RSA-3072", "RSA", "pke", "3072", "", "pkcs1v15", "",
      {"keygen", "encrypt", "decrypt", "sign", "verify"}, 128, 0,
      "", {}, QuantumSafety::Vulnerable, false,
      "Quantum-vulnerable under Shor's algorithm"
  });
  register_algo({
      "RSA-4096", "RSA-4096", "RSA", "pke", "4096", "", "pkcs1v15", "",
      {"keygen", "encrypt", "decrypt", "sign", "verify"}, 152, 0,
      "", {}, QuantumSafety::Vulnerable, false,
      "Quantum-vulnerable under Shor's algorithm"
  });
  register_algo({
      "DSA", "DSA", "DSA", "signature", "", "", "", "",
      {"keygen", "sign", "verify"}, 112, 0,
      "1.2.840.10040.4.1", {"1.2.840.10040.4.3", "2.16.840.1.101.3.4.3.2"},
      QuantumSafety::Vulnerable, true,
      "Legacy signature algorithm; quantum-vulnerable"
  });
  register_algo({
      "DH", "Diffie-Hellman (DH)", "DH", "key-agree", "", "", "", "",
      {"keygen", "keyderive"}, 112, 0,
      "1.2.840.113549.1.3.1", {"1.2.840.10046.2.1"},
      QuantumSafety::Vulnerable, false,
      "Finite-field DH; quantum-vulnerable"
  });
  register_algo({
      "ECDSA", "ECDSA", "ECDSA", "signature", "", "", "", "",
      {"keygen", "sign", "verify"}, 128, 0,
      "1.2.840.10045.2.1", {}, QuantumSafety::Vulnerable, false,
      "Elliptic curve cryptography is broken by Shor's algorithm"
  });
  register_algo({
      "ECDSA-P192", "ECDSA P-192 (secp192r1)", "ECDSA", "signature", "192", "", "", "secp192r1",
      {"sign", "verify"}, 96, 0, "1.2.840.10045.3.1.1", {}, QuantumSafety::Broken, true,
      "Curve strength below 112 bits"
  });
  register_algo({
      "ECDSA-P224", "ECDSA P-224 (secp224r1)", "ECDSA", "signature", "224", "", "", "secp224r1",
      {"keygen", "sign", "verify"}, 112, 0,
      "1.3.132.0.33", {}, QuantumSafety::Vulnerable, false,
      "Quantum-vulnerable ECC; migrate to ML-DSA"
  });
  register_algo({
      "ECDSA-P256", "ECDSA P-256 (secp256r1)", "ECDSA", "signature", "256", "", "", "secp256r1",
      {"keygen", "sign", "verify"}, 128, 0,
      "1.2.840.10045.3.1.7", {}, QuantumSafety::Vulnerable, false,
      "Quantum-vulnerable ECC; migrate to ML-DSA"
  });
  register_algo({
      "ECDSA-P384", "ECDSA P-384 (secp384r1)", "ECDSA", "signature", "384", "", "", "secp384r1",
      {"keygen", "sign", "verify"}, 192, 0,
      "1.3.132.0.34", {}, QuantumSafety::Vulnerable, false,
      "Quantum-vulnerable ECC; migrate to ML-DSA"
  });
  register_algo({
      "ECDSA-P521", "ECDSA P-521 (secp521r1)", "ECDSA", "signature", "521", "", "", "secp521r1",
      {"keygen", "sign", "verify"}, 256, 0,
      "1.3.132.0.35", {}, QuantumSafety::Vulnerable, false,
      "Quantum-vulnerable ECC; migrate to ML-DSA"
  });
  register_algo({
      "ECDSA-secp256k1", "ECDSA secp256k1", "ECDSA", "signature", "256", "", "", "secp256k1",
      {"keygen", "sign", "verify"}, 128, 0,
      "1.3.132.0.10", {}, QuantumSafety::Vulnerable, false,
      "Quantum-vulnerable ECC"
  });
  register_algo({
      "ECDH", "ECDH", "ECDH", "key-agree", "", "", "", "",
      {"keygen", "keyderive"}, 128, 0,
      "1.3.132.1.12", {}, QuantumSafety::Vulnerable, false,
      "Quantum-vulnerable key exchange; migrate to ML-KEM / hybrid"
  });
  register_algo({
      "Ed25519", "Ed25519", "EdDSA", "signature", "256", "", "", "edwards25519",
      {"keygen", "sign", "verify"}, 128, 0,
      "1.3.101.112", {}, QuantumSafety::Vulnerable, false,
      "Quantum-vulnerable EdDSA; migrate to ML-DSA"
  });
  register_algo({
      "Ed448", "Ed448", "EdDSA", "signature", "448", "", "", "edwards448",
      {"keygen", "sign", "verify"}, 224, 0,
      "1.3.101.113", {}, QuantumSafety::Vulnerable, false,
      "Quantum-vulnerable EdDSA"
  });
  register_algo({
      "X25519", "X25519", "X25519", "key-agree", "256", "", "", "curve25519",
      {"keygen", "keyderive"}, 128, 0,
      "1.3.101.110", {}, QuantumSafety::Vulnerable, false,
      "Quantum-vulnerable ECDH; migrate to X25519+ML-KEM-768 hybrid or ML-KEM"
  });
  register_algo({
      "X448", "X448", "X448", "key-agree", "448", "", "", "curve448",
      {"keygen", "keyderive"}, 224, 0,
      "1.3.101.111", {}, QuantumSafety::Vulnerable, false,
      "Quantum-vulnerable ECDH"
  });
  register_algo({
      "SM2", "SM2", "SM2", "signature", "256", "", "", "sm2p256v1",
      {"keygen", "sign", "verify", "encrypt", "decrypt"}, 128, 0,
      "1.2.156.10197.1.301", {}, QuantumSafety::Vulnerable, false,
      "Quantum-vulnerable ECC"
  });

  // =========================================================================
  // Post-Quantum Cryptography (NIST FIPS 203, FIPS 204, FIPS 205, CNSA 2.0)
  // =========================================================================
  register_algo({
      "ML-KEM", "ML-KEM", "ML-KEM", "kem", "", "", "", "",
      {"keygen", "encapsulate", "decapsulate"}, 192, 3,
      "", {}, QuantumSafety::Safe, false,
      "NIST FIPS 203 PQC Key Encapsulation Mechanism"
  });
  register_algo({
      "ML-KEM-512", "ML-KEM-512", "ML-KEM", "kem", "512", "", "", "",
      {"keygen", "encapsulate", "decapsulate"}, 128, 1,
      "2.16.840.1.101.3.4.4.1", {}, QuantumSafety::Safe, false,
      "NIST FIPS 203 Level 1 KEM"
  });
  register_algo({
      "ML-KEM-768", "ML-KEM-768", "ML-KEM", "kem", "768", "", "", "",
      {"keygen", "encapsulate", "decapsulate"}, 192, 3,
      "2.16.840.1.101.3.4.4.2", {}, QuantumSafety::Safe, false,
      "NIST FIPS 203 Level 3 KEM (CNSA 2.0 / RBI Q-SAFE recommended)"
  });
  register_algo({
      "ML-KEM-1024", "ML-KEM-1024", "ML-KEM", "kem", "1024", "", "", "",
      {"keygen", "encapsulate", "decapsulate"}, 256, 5,
      "2.16.840.1.101.3.4.4.3", {}, QuantumSafety::Safe, false,
      "NIST FIPS 203 Level 5 KEM (CNSA 2.0 approved)"
  });

  register_algo({
      "ML-DSA", "ML-DSA", "ML-DSA", "signature", "", "", "", "",
      {"keygen", "sign", "verify"}, 192, 3,
      "", {}, QuantumSafety::Safe, false,
      "NIST FIPS 204 PQC Digital Signature"
  });
  register_algo({
      "ML-DSA-44", "ML-DSA-44", "ML-DSA", "signature", "44", "", "", "",
      {"keygen", "sign", "verify"}, 128, 2,
      "2.16.840.1.101.3.4.3.17", {}, QuantumSafety::Safe, false,
      "NIST FIPS 204 Level 2 Signature"
  });
  register_algo({
      "ML-DSA-65", "ML-DSA-65", "ML-DSA", "signature", "65", "", "", "",
      {"keygen", "sign", "verify"}, 192, 3,
      "2.16.840.1.101.3.4.3.18", {}, QuantumSafety::Safe, false,
      "NIST FIPS 204 Level 3 Signature (CNSA 2.0 / RBI Q-SAFE recommended)"
  });
  register_algo({
      "ML-DSA-87", "ML-DSA-87", "ML-DSA", "signature", "87", "", "", "",
      {"keygen", "sign", "verify"}, 256, 5,
      "2.16.840.1.101.3.4.3.19", {}, QuantumSafety::Safe, false,
      "NIST FIPS 204 Level 5 Signature (CNSA 2.0 approved)"
  });

  register_algo({
      "SLH-DSA", "SLH-DSA", "SLH-DSA", "signature", "", "", "", "",
      {"keygen", "sign", "verify"}, 128, 1,
      "", {}, QuantumSafety::Safe, false,
      "NIST FIPS 205 Stateless Hash-Based PQC Signature"
  });
  register_algo({
      "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128s", "SLH-DSA", "signature", "SHA2-128s", "", "", "",
      {"keygen", "sign", "verify"}, 128, 1,
      "2.16.840.1.101.3.4.3.20", {}, QuantumSafety::Safe, false,
      "NIST FIPS 205 Level 1 Stateless Hash-Based Signature"
  });
  register_algo({
      "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-128f", "SLH-DSA", "signature", "SHA2-128f", "", "", "",
      {"keygen", "sign", "verify"}, 128, 1,
      "2.16.840.1.101.3.4.3.21", {}, QuantumSafety::Safe, false,
      "NIST FIPS 205 Level 1 Stateless Hash-Based Signature"
  });
  register_algo({
      "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-192s", "SLH-DSA", "signature", "SHA2-192s", "", "", "",
      {"keygen", "sign", "verify"}, 192, 3,
      "2.16.840.1.101.3.4.3.22", {}, QuantumSafety::Safe, false,
      "NIST FIPS 205 Level 3 Stateless Hash-Based Signature"
  });
  register_algo({
      "SLH-DSA-SHA2-192f", "SLH-DSA-SHA2-192f", "SLH-DSA", "signature", "SHA2-192f", "", "", "",
      {"keygen", "sign", "verify"}, 192, 3,
      "2.16.840.1.101.3.4.3.23", {}, QuantumSafety::Safe, false,
      "NIST FIPS 205 Level 3 Stateless Hash-Based Signature"
  });
  register_algo({
      "SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256s", "SLH-DSA", "signature", "SHA2-256s", "", "", "",
      {"keygen", "sign", "verify"}, 256, 5,
      "2.16.840.1.101.3.4.3.24", {}, QuantumSafety::Safe, false,
      "NIST FIPS 205 Level 5 Stateless Hash-Based Signature"
  });
  register_algo({
      "SLH-DSA-SHA2-256f", "SLH-DSA-SHA2-256f", "SLH-DSA", "signature", "SHA2-256f", "", "", "",
      {"keygen", "sign", "verify"}, 256, 5,
      "2.16.840.1.101.3.4.3.25", {}, QuantumSafety::Safe, false,
      "NIST FIPS 205 Level 5 Stateless Hash-Based Signature"
  });
  register_algo({
      "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128s", "SLH-DSA", "signature", "SHAKE-128s", "", "", "",
      {"keygen", "sign", "verify"}, 128, 1,
      "2.16.840.1.101.3.4.3.26", {}, QuantumSafety::Safe, false,
      "NIST FIPS 205 Level 1 Stateless Hash-Based Signature"
  });
  register_algo({
      "SLH-DSA-SHAKE-128f", "SLH-DSA-SHAKE-128f", "SLH-DSA", "signature", "SHAKE-128f", "", "", "",
      {"keygen", "sign", "verify"}, 128, 1,
      "2.16.840.1.101.3.4.3.27", {}, QuantumSafety::Safe, false,
      "NIST FIPS 205 Level 1 Stateless Hash-Based Signature"
  });
  register_algo({
      "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-192s", "SLH-DSA", "signature", "SHAKE-192s", "", "", "",
      {"keygen", "sign", "verify"}, 192, 3,
      "2.16.840.1.101.3.4.3.28", {}, QuantumSafety::Safe, false,
      "NIST FIPS 205 Level 3 Stateless Hash-Based Signature"
  });
  register_algo({
      "SLH-DSA-SHAKE-192f", "SLH-DSA-SHAKE-192f", "SLH-DSA", "signature", "SHAKE-192f", "", "", "",
      {"keygen", "sign", "verify"}, 192, 3,
      "2.16.840.1.101.3.4.3.29", {}, QuantumSafety::Safe, false,
      "NIST FIPS 205 Level 3 Stateless Hash-Based Signature"
  });
  register_algo({
      "SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256s", "SLH-DSA", "signature", "SHAKE-256s", "", "", "",
      {"keygen", "sign", "verify"}, 256, 5,
      "2.16.840.1.101.3.4.3.30", {}, QuantumSafety::Safe, false,
      "NIST FIPS 205 Level 5 Stateless Hash-Based Signature"
  });
  register_algo({
      "SLH-DSA-SHAKE-256f", "SLH-DSA-SHAKE-256f", "SLH-DSA", "signature", "SHAKE-256f", "", "", "",
      {"keygen", "sign", "verify"}, 256, 5,
      "2.16.840.1.101.3.4.3.31", {}, QuantumSafety::Safe, false,
      "NIST FIPS 205 Level 5 Stateless Hash-Based Signature"
  });
  register_algo({
      "FN-DSA", "FN-DSA (Falcon)", "FN-DSA", "signature", "", "", "", "",
      {"keygen", "sign", "verify"}, 128, 1,
      "", {}, QuantumSafety::Safe, false,
      "NIST FIPS 206 Lattice-Based Compact Signature"
  });
  register_algo({
      "LMS", "LMS / HSS", "LMS", "signature", "", "", "", "",
      {"sign", "verify"}, 256, 5,
      "1.2.840.113549.1.9.16.3.17", {}, QuantumSafety::Safe, false,
      "RFC 8554 / CNSA 2.0 Stateful Hash-Based Signature for Firmware/Code Signing"
  });
  register_algo({
      "XMSS", "XMSS", "XMSS", "signature", "", "", "", "",
      {"sign", "verify"}, 256, 5,
      "0.4.0.127.0.15.1.1.13.0", {}, QuantumSafety::Safe, false,
      "RFC 8391 / CNSA 2.0 Stateful Hash-Based Signature"
  });
}

}  // namespace bin_cbom
