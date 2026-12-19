#include "bin_cbom/scanners/symbol_scanner.hpp"
#include "bin_cbom/core/crypto_catalog.hpp"

#include <algorithm>
#include <cctype>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace bin_cbom {

namespace {

struct SymbolRule {
  std::string_view pattern;
  std::string_view algo_id;
  Confidence confidence;
  bool case_sensitive = true;
  bool require_boundary = false;
  CryptoAssetType asset_type = CryptoAssetType::Algorithm;
  std::string_view protocol_version = "";
};

bool icontains(std::string_view haystack, std::string_view needle) {
  if (needle.empty() || haystack.size() < needle.size()) return false;
  auto it = std::search(haystack.begin(), haystack.end(), needle.begin(), needle.end(),
                        [](char a, char b) {
                          return std::tolower(static_cast<unsigned char>(a)) ==
                                 std::tolower(static_cast<unsigned char>(b));
                        });
  return it != haystack.end();
}

bool contains_with_boundary(std::string_view haystack, std::string_view needle, bool case_sensitive) {
  if (needle.empty() || haystack.size() < needle.size()) return false;
  size_t pos = 0;
  while (pos + needle.size() <= haystack.size()) {
    size_t match_pos = std::string_view::npos;
    if (case_sensitive) {
      match_pos = haystack.find(needle, pos);
    } else {
      auto sub = haystack.substr(pos);
      auto it = std::search(sub.begin(), sub.end(), needle.begin(), needle.end(),
                            [](char a, char b) {
                              return std::tolower(static_cast<unsigned char>(a)) ==
                                     std::tolower(static_cast<unsigned char>(b));
                            });
      if (it != sub.end()) {
        match_pos = pos + static_cast<size_t>(it - sub.begin());
      }
    }
    if (match_pos == std::string_view::npos) return false;

    const bool left_ok =
        (match_pos == 0) || !std::isalnum(static_cast<unsigned char>(haystack[match_pos - 1]));
    const size_t end_pos = match_pos + needle.size();
    const bool right_ok =
        (end_pos == haystack.size()) || !std::isalnum(static_cast<unsigned char>(haystack[end_pos]));
    if (left_ok && right_ok) return true;
    pos = match_pos + 1;
  }
  return false;
}

bool matches_rule(std::string_view haystack, const SymbolRule& rule) {
  if (rule.require_boundary) {
    return contains_with_boundary(haystack, rule.pattern, rule.case_sensitive);
  }
  if (rule.case_sensitive) {
    return haystack.find(rule.pattern) != std::string_view::npos;
  }
  return icontains(haystack, rule.pattern);
}

std::string section_for_symbol(const ParsedBinary& binary, const SymbolInfo& sym) {
  switch (binary.format) {
    case BinaryFormat::Pe:
      return "IAT/EAT";
    case BinaryFormat::MachO:
    case BinaryFormat::MachOFat:
      return "LC_SYMTAB";
    case BinaryFormat::Elf:
    default:
      return sym.is_import ? ".dynsym" : ".symtab";
  }
}

const std::vector<SymbolRule>& get_symbol_rules() {
  static const std::vector<SymbolRule> rules = {
      // =====================================================================
      // Post-Quantum Cryptography (liboqs, PQClean, OpenSSL 3.5+, BoringSSL, Go, Rust)
      // Specific parameter sets MUST precede generic family prefixes
      // =====================================================================
      {"ml_kem_512", "ML-KEM-512", Confidence::High, false},
      {"mlkem512", "ML-KEM-512", Confidence::High, false},
      {"kyber512", "ML-KEM-512", Confidence::High, false},
      {"ml_kem_768", "ML-KEM-768", Confidence::High, false},
      {"mlkem768", "ML-KEM-768", Confidence::High, false},
      {"kyber768", "ML-KEM-768", Confidence::High, false},
      {"DecapsulationKey768", "ML-KEM-768", Confidence::High, true},
      {"EncapsulationKey768", "ML-KEM-768", Confidence::High, true},
      {"GenerateKey768", "ML-KEM-768", Confidence::High, true},
      {"ml_kem_1024", "ML-KEM-1024", Confidence::High, false},
      {"mlkem1024", "ML-KEM-1024", Confidence::High, false},
      {"kyber1024", "ML-KEM-1024", Confidence::High, false},
      {"DecapsulationKey1024", "ML-KEM-1024", Confidence::High, true},
      {"EncapsulationKey1024", "ML-KEM-1024", Confidence::High, true},
      {"GenerateKey1024", "ML-KEM-1024", Confidence::High, true},
      {"OQS_KEM_ml_kem", "ML-KEM", Confidence::High, false},
      {"OQS_KEM_alg_", "ML-KEM", Confidence::High, true},
      {"MLKEM_", "ML-KEM", Confidence::High, true},
      {"crypto/mlkem.", "ML-KEM", Confidence::High, true},
      {"pqcrypto_mlkem", "ML-KEM", Confidence::High, false},
      {"pqcrypto_kyber", "ML-KEM", Confidence::High, false},
      {"pqcrystals_mlkem", "ML-KEM", Confidence::High, false},
      {"pqcrystals_kyber", "ML-KEM", Confidence::High, false},

      {"ml_dsa_44", "ML-DSA-44", Confidence::High, false},
      {"mldsa44", "ML-DSA-44", Confidence::High, false},
      {"dilithium2", "ML-DSA-44", Confidence::High, false},
      {"ml_dsa_65", "ML-DSA-65", Confidence::High, false},
      {"mldsa65", "ML-DSA-65", Confidence::High, false},
      {"dilithium3", "ML-DSA-65", Confidence::High, false},
      {"ml_dsa_87", "ML-DSA-87", Confidence::High, false},
      {"mldsa87", "ML-DSA-87", Confidence::High, false},
      {"dilithium5", "ML-DSA-87", Confidence::High, false},
      {"OQS_SIG_ml_dsa", "ML-DSA", Confidence::High, false},
      {"OQS_SIG_alg_", "ML-DSA", Confidence::High, true},
      {"pqcrypto_mldsa", "ML-DSA", Confidence::High, false},
      {"pqcrypto_dilithium", "ML-DSA", Confidence::High, false},
      {"pqcrystals_mldsa", "ML-DSA", Confidence::High, false},
      {"pqcrystals_dilithium", "ML-DSA", Confidence::High, false},
      {"pqcrystals_", "ML-KEM", Confidence::Medium, false},

      {"slh_dsa", "SLH-DSA", Confidence::High, false},
      {"sphincs", "SLH-DSA", Confidence::High, false},
      {"falcon", "FN-DSA", Confidence::High, false},
      {"fn_dsa", "FN-DSA", Confidence::High, false},
      {"OQS_SIG_falcon", "FN-DSA", Confidence::High, false},
      {"pqcrypto_", "ML-KEM", Confidence::Medium, false},

      // =====================================================================
      // AES Variants (OpenSSL, mbedTLS, wolfSSL, CommonCrypto, CNG, Nettle, Go, Rust)
      // =====================================================================
      {"aes_256_gcm", "AES-256-GCM", Confidence::High, false},
      {"aes256_gcm", "AES-256-GCM", Confidence::High, false},
      {"gcm_aes256", "AES-256-GCM", Confidence::High, false},
      {"aes_256_cbc", "AES-256-CBC", Confidence::High, false},
      {"aes_256_ctr", "AES-256-CTR", Confidence::High, false},
      {"aes_256_ecb", "AES-256-ECB", Confidence::High, false},
      {"aes_256_ccm", "AES-256-CCM", Confidence::High, false},
      {"aes_256_xts", "AES-256-XTS", Confidence::High, false},
      {"aes_192_gcm", "AES-192-GCM", Confidence::High, false},
      {"aes_192_cbc", "AES-192-CBC", Confidence::High, false},
      {"aes_128_gcm", "AES-128-GCM", Confidence::High, false},
      {"aes128_gcm", "AES-128-GCM", Confidence::High, false},
      {"gcm_aes128", "AES-128-GCM", Confidence::High, false},
      {"aes_128_cbc", "AES-128-CBC", Confidence::High, false},
      {"aes_128_ccm", "AES-128-CCM", Confidence::High, false},
      {"aes_128_ecb", "AES-128-ECB", Confidence::High, false},
      {"AES_encrypt", "AES", Confidence::High, true},
      {"AES_decrypt", "AES", Confidence::High, true},
      {"AES_set_encrypt_key", "AES", Confidence::High, true},
      {"mbedtls_aes_", "AES", Confidence::High, true},
      {"wc_Aes", "AES", Confidence::High, true},
      {"nettle_aes", "AES", Confidence::High, true},
      {"crypto/aes.", "AES", Confidence::High, true},
      {"ring::aead", "AES-256-GCM", Confidence::Medium, true},
      {"4ring4aead", "AES-256-GCM", Confidence::Medium, true},
      {"kCCAlgorithmAES", "AES", Confidence::High, true},
      {"BCRYPT_AES_ALGORITHM", "AES", Confidence::High, true},

      // ChaCha20 / Poly1305 / Salsa20
      {"chacha20_poly1305", "ChaCha20-Poly1305", Confidence::High, false},
      {"chacha_poly1305", "ChaCha20-Poly1305", Confidence::High, false},
      {"x/crypto/chacha20poly1305", "ChaCha20-Poly1305", Confidence::High, true},
      {"crypto_aead_chacha20poly1305", "ChaCha20-Poly1305", Confidence::High, true},
      {"ChaCha20", "ChaCha20", Confidence::High, false},
      {"mbedtls_chacha20", "ChaCha20", Confidence::High, true},
      {"wc_Chacha", "ChaCha20", Confidence::High, true},
      {"nettle_chacha_", "ChaCha20", Confidence::High, true},
      {"x/crypto/chacha20", "ChaCha20", Confidence::High, true},
      {"Poly1305_", "Poly1305", Confidence::High, false},
      {"nettle_poly1305_", "Poly1305", Confidence::High, true},
      {"crypto_onetimeauth_poly1305", "Poly1305", Confidence::High, true},
      {"salsa20", "Salsa20", Confidence::High, false},

      // Camellia / SM4 / Legacy Block & Stream Ciphers
      {"EVP_camellia_256", "Camellia-256", Confidence::High, false},
      {"nettle_camellia256_", "Camellia-256", Confidence::High, true},
      {"EVP_camellia_128", "Camellia-128", Confidence::High, false},
      {"nettle_camellia128_", "Camellia-128", Confidence::High, true},
      {"EVP_sm4", "SM4", Confidence::High, false},
      {"EVP_des_ede3", "3DES", Confidence::High, false},
      {"DES_ede3", "3DES", Confidence::High, true},
      {"mbedtls_des3_", "3DES", Confidence::High, true},
      {"nettle_des3_", "3DES", Confidence::High, true},
      {"crypto/des.NewTripleDESCipher", "3DES", Confidence::High, true},
      {"kCCAlgorithm3DES", "3DES", Confidence::High, true},
      {"BCRYPT_3DES_ALGORITHM", "3DES", Confidence::High, true},
      {"EVP_des_cbc", "DES", Confidence::High, false},
      {"EVP_des_ecb", "DES", Confidence::High, false},
      {"DES_set_key", "DES", Confidence::High, true},
      {"nettle_des_", "DES", Confidence::High, true},
      {"crypto/des.", "DES", Confidence::High, true},
      {"kCCAlgorithmDES", "DES", Confidence::High, true},
      {"BCRYPT_DES_ALGORITHM", "DES", Confidence::High, true},
      {"EVP_rc4", "RC4", Confidence::High, false},
      {"RC4_set_key", "RC4", Confidence::High, true},
      {"mbedtls_arc4_", "RC4", Confidence::High, true},
      {"nettle_arcfour_", "RC4", Confidence::High, true},
      {"crypto/rc4.", "RC4", Confidence::High, true},
      {"kCCAlgorithmRC4", "RC4", Confidence::High, true},
      {"BCRYPT_RC4_ALGORITHM", "RC4", Confidence::High, true},
      {"EVP_bf_cbc", "Blowfish", Confidence::High, false},
      {"BF_set_key", "Blowfish", Confidence::High, true},
      {"kCCAlgorithmBlowfish", "Blowfish", Confidence::High, true},

      // =====================================================================
      // Hashes, XOFs, MACs, KDFs
      // =====================================================================
      {"EVP_md5", "MD5", Confidence::High, true},
      {"MD5_Init", "MD5", Confidence::High, true},
      {"MD5_Update", "MD5", Confidence::High, true},
      {"mbedtls_md5_", "MD5", Confidence::High, true},
      {"nettle_md5", "MD5", Confidence::High, true},
      {"crypto/md5.", "MD5", Confidence::High, true},
      {"CC_MD5", "MD5", Confidence::High, true},
      {"BCRYPT_MD5_ALGORITHM", "MD5", Confidence::High, true},

      {"EVP_sha1", "SHA-1", Confidence::High, true},
      {"SHA1_Init", "SHA-1", Confidence::High, true},
      {"SHA1_Update", "SHA-1", Confidence::High, true},
      {"mbedtls_sha1_", "SHA-1", Confidence::High, true},
      {"nettle_sha1", "SHA-1", Confidence::High, true},
      {"crypto/sha1.", "SHA-1", Confidence::High, true},
      {"CC_SHA1", "SHA-1", Confidence::High, true},
      {"BCRYPT_SHA1_ALGORITHM", "SHA-1", Confidence::High, true},

      {"EVP_sha224", "SHA-224", Confidence::High, true},
      {"SHA224_Init", "SHA-224", Confidence::High, true},
      {"CC_SHA224", "SHA-224", Confidence::High, true},

      {"EVP_sha256", "SHA-256", Confidence::High, true},
      {"SHA256_Init", "SHA-256", Confidence::High, true},
      {"SHA256_Update", "SHA-256", Confidence::High, true},
      {"mbedtls_sha256_", "SHA-256", Confidence::High, true},
      {"wc_Sha256", "SHA-256", Confidence::High, true},
      {"nettle_sha256", "SHA-256", Confidence::High, true},
      {"crypto/sha256.", "SHA-256", Confidence::High, true},
      {"ring::digest", "SHA-256", Confidence::Medium, true},
      {"4ring6digest", "SHA-256", Confidence::Medium, true},
      {"CC_SHA256", "SHA-256", Confidence::High, true},
      {"BCRYPT_SHA256_ALGORITHM", "SHA-256", Confidence::High, true},
      {"crypto_hash_sha256", "SHA-256", Confidence::High, true},

      {"EVP_sha384", "SHA-384", Confidence::High, true},
      {"SHA384_Init", "SHA-384", Confidence::High, true},
      {"nettle_sha384", "SHA-384", Confidence::High, true},
      {"CC_SHA384", "SHA-384", Confidence::High, true},
      {"BCRYPT_SHA384_ALGORITHM", "SHA-384", Confidence::High, true},

      {"EVP_sha512", "SHA-512", Confidence::High, true},
      {"SHA512_Init", "SHA-512", Confidence::High, true},
      {"mbedtls_sha512_", "SHA-512", Confidence::High, true},
      {"nettle_sha512", "SHA-512", Confidence::High, true},
      {"crypto/sha512.", "SHA-512", Confidence::High, true},
      {"CC_SHA512", "SHA-512", Confidence::High, true},
      {"BCRYPT_SHA512_ALGORITHM", "SHA-512", Confidence::High, true},
      {"crypto_hash_sha512", "SHA-512", Confidence::High, true},

      {"EVP_sha3_256", "SHA3-256", Confidence::High, true},
      {"nettle_sha3_256", "SHA3-256", Confidence::High, true},
      {"crypto/sha3.", "SHA3-256", Confidence::High, true},
      {"EVP_sha3_384", "SHA3-384", Confidence::High, true},
      {"EVP_sha3_512", "SHA3-512", Confidence::High, true},
      {"nettle_sha3_512", "SHA3-512", Confidence::High, true},
      {"EVP_shake128", "SHAKE128", Confidence::High, true},
      {"EVP_shake256", "SHAKE256", Confidence::High, true},
      {"EVP_blake2b", "BLAKE2b", Confidence::High, true},
      {"x/crypto/blake2b", "BLAKE2b", Confidence::High, true},
      {"crypto_generichash_blake2b", "BLAKE2b", Confidence::High, true},
      {"EVP_blake2s", "BLAKE2s", Confidence::High, true},
      {"x/crypto/blake2s", "BLAKE2s", Confidence::High, true},
      {"EVP_sm3", "SM3", Confidence::High, true},

      {"HMAC_Init", "HMAC-SHA256", Confidence::Medium, true},
      {"EVP_MAC_", "HMAC-SHA256", Confidence::Medium, true},
      {"nettle_hmac_", "HMAC-SHA256", Confidence::Medium, true},
      {"crypto/hmac.", "HMAC-SHA256", Confidence::Medium, true},
      {"ring::hmac", "HMAC-SHA256", Confidence::Medium, true},
      {"4ring4hmac", "HMAC-SHA256", Confidence::Medium, true},
      {"CCHmac", "HMAC-SHA256", Confidence::Medium, true},
      {"EVP_PKEY_HKDF", "HKDF", Confidence::High, true},
      {"EVP_KDF_", "HKDF", Confidence::Medium, true},
      {"nettle_hkdf_", "HKDF", Confidence::High, true},
      {"x/crypto/hkdf", "HKDF", Confidence::High, true},
      {"ring::hkdf", "HKDF", Confidence::High, true},
      {"4ring4hkdf", "HKDF", Confidence::High, true},
      {"BCryptKeyDerivation", "HKDF", Confidence::Medium, true},
      {"PKCS5_PBKDF2_HMAC", "PBKDF2", Confidence::High, true},
      {"mbedtls_pkcs5_pbkdf2", "PBKDF2", Confidence::High, true},
      {"nettle_pbkdf2", "PBKDF2", Confidence::High, true},
      {"x/crypto/pbkdf2", "PBKDF2", Confidence::High, true},
      {"ring::pbkdf2", "PBKDF2", Confidence::High, true},
      {"4ring6pbkdf2", "PBKDF2", Confidence::High, true},
      {"BCryptDeriveKeyPBKDF2", "PBKDF2", Confidence::High, true},
      {"EVP_PBE_scrypt", "scrypt", Confidence::High, true},
      {"x/crypto/scrypt", "scrypt", Confidence::High, true},
      {"argon2", "Argon2", Confidence::High, false},

      // =====================================================================
      // Classical Asymmetric & ECC
      // =====================================================================
      {"RSA_sign", "RSA", Confidence::High, true},
      {"RSA_verify", "RSA", Confidence::High, true},
      {"RSA_public_encrypt", "RSA", Confidence::High, true},
      {"RSA_private_decrypt", "RSA", Confidence::High, true},
      {"RSA_generate_key", "RSA", Confidence::High, true},
      {"RSA_new", "RSA", Confidence::High, true},
      {"PEM_write_bio_RSA_PUBKEY", "RSA", Confidence::High, true},
      {"PEM_read_bio_RSA_PUBKEY", "RSA", Confidence::High, true},
      {"PEM_write_RSA_PUBKEY", "RSA", Confidence::High, true},
      {"PEM_read_RSA_PUBKEY", "RSA", Confidence::High, true},
      {"PEM_write_bio_RSAPrivateKey", "RSA", Confidence::High, true},
      {"PEM_read_bio_RSAPrivateKey", "RSA", Confidence::High, true},
      {"EVP_PKEY_RSA", "RSA", Confidence::High, true},
      {"mbedtls_rsa_", "RSA", Confidence::High, true},
      {"wc_Rsa", "RSA", Confidence::High, true},
      {"nettle_rsa_", "RSA", Confidence::High, true},
      {"crypto/rsa.", "RSA", Confidence::High, true},
      {"BCRYPT_RSA_ALGORITHM", "RSA", Confidence::High, true},

      {"DSA_sign", "DSA", Confidence::High, true},
      {"DSA_verify", "DSA", Confidence::High, true},
      {"crypto/dsa.", "DSA", Confidence::High, true},
      {"DH_generate_key", "DH", Confidence::High, true},
      {"DH_compute_key", "DH", Confidence::High, true},
      {"mbedtls_dhm_", "DH", Confidence::High, true},

      {"ECDSA_sign", "ECDSA", Confidence::High, true},
      {"ECDSA_verify", "ECDSA", Confidence::High, true},
      {"EC_KEY_generate_key", "ECDSA", Confidence::High, true},
      {"EC_KEY_new", "ECDSA", Confidence::High, true},
      {"PEM_write_bio_EC_PUBKEY", "ECDSA", Confidence::High, true},
      {"PEM_read_bio_EC_PUBKEY", "ECDSA", Confidence::High, true},
      {"PEM_write_bio_ECPrivateKey", "ECDSA", Confidence::High, true},
      {"PEM_read_bio_ECPrivateKey", "ECDSA", Confidence::High, true},
      {"mbedtls_ecdsa_", "ECDSA", Confidence::High, true},
      {"wc_ecc_", "ECDSA", Confidence::High, true},
      {"nettle_ecdsa_", "ECDSA", Confidence::High, true},
      {"crypto/ecdsa.", "ECDSA", Confidence::High, true},
      {"ring::signature", "ECDSA", Confidence::Medium, true},
      {"4ring9signature", "ECDSA", Confidence::Medium, true},
      {"BCRYPT_ECDSA_", "ECDSA", Confidence::High, true},
      {"secp256r1", "ECDSA-P256", Confidence::High, false},
      {"prime256v1", "ECDSA-P256", Confidence::High, false},
      {"secp384r1", "ECDSA-P384", Confidence::High, false},
      {"secp521r1", "ECDSA-P521", Confidence::High, false},
      {"secp256k1", "ECDSA-secp256k1", Confidence::High, false},
      {"ECDH_compute_key", "ECDH", Confidence::High, true},
      {"mbedtls_ecdh_", "ECDH", Confidence::High, true},
      {"crypto/ecdh.", "ECDH", Confidence::High, true},
      {"ring::agreement", "ECDH", Confidence::Medium, true},
      {"4ring9agreement", "ECDH", Confidence::Medium, true},
      {"BCRYPT_ECDH_", "ECDH", Confidence::High, true},
      {"ed25519", "Ed25519", Confidence::High, false},
      {"crypto_sign_ed25519", "Ed25519", Confidence::High, true},
      {"ed448", "Ed448", Confidence::High, false},
      {"x25519", "X25519", Confidence::High, false},
      {"crypto_scalarmult_curve25519", "X25519", Confidence::High, true},
      {"x448", "X448", Confidence::High, false, true},
      {"EVP_PKEY_SM2", "SM2", Confidence::High, true},

      // Generic OpenSSL 3.x / libgcrypt / CNG / CommonCrypto / Rust / TLS symbols
      {"EVP_DigestSign", "RSA", Confidence::Medium, true},
      {"EVP_DigestVerify", "RSA", Confidence::Medium, true},
      {"EVP_KEM_", "ML-KEM", Confidence::Medium, true},

      {"gcry_cipher_open", "AES", Confidence::Medium, true},
      {"gcry_cipher_encrypt", "AES", Confidence::Medium, true},
      {"gcry_cipher_decrypt", "AES", Confidence::Medium, true},
      {"gcry_cipher_setkey", "AES", Confidence::Medium, true},
      {"gcry_md_open", "SHA-256", Confidence::Medium, true},
      {"gcry_md_hash_buffer", "SHA-256", Confidence::Medium, true},
      {"gcry_md_write", "SHA-256", Confidence::Medium, true},
      {"gcry_pk_sign", "RSA", Confidence::Medium, true},
      {"gcry_pk_verify", "RSA", Confidence::Medium, true},
      {"gcry_pk_encrypt", "RSA", Confidence::Medium, true},
      {"gcry_pk_decrypt", "RSA", Confidence::Medium, true},
      {"gcry_pk_genkey", "RSA", Confidence::Medium, true},
      {"gcry_mac_open", "HMAC-SHA256", Confidence::Medium, true},
      {"gcry_kdf_derive", "PBKDF2", Confidence::Medium, true},

      {"BCryptEncrypt", "AES", Confidence::Medium, true},
      {"BCryptDecrypt", "AES", Confidence::Medium, true},
      {"BCryptHashData", "SHA-256", Confidence::Medium, true},
      {"BCryptSignHash", "RSA", Confidence::Medium, true},
      {"BCryptVerifySignature", "RSA", Confidence::Medium, true},
      {"NCryptSignHash", "RSA", Confidence::Medium, true},
      {"NCryptVerifySignature", "RSA", Confidence::Medium, true},
      {"NCryptEncrypt", "RSA", Confidence::Medium, true},
      {"NCryptDecrypt", "RSA", Confidence::Medium, true},
      {"CCKeyDerivationPBKDF", "PBKDF2", Confidence::High, true},
      {"CCCrypt", "AES", Confidence::Medium, true},
      {"SecKeyCreateSignature", "RSA", Confidence::Medium, true},
      {"SecKeyVerifySignature", "RSA", Confidence::Medium, true},
      {"SecKeyCreateEncryptedData", "RSA", Confidence::Medium, true},
      {"SecKeyCreateDecryptedData", "RSA", Confidence::Medium, true},
      {"aws_lc_rs", "AES", Confidence::Medium, true},

      // TLS Protocol Symbols
      {"SSLv3_method", "SSL-3.0", Confidence::Medium, true, false, CryptoAssetType::Protocol, "SSL 3.0"},
      {"SSLv3_client_method", "SSL-3.0", Confidence::Medium, true, false, CryptoAssetType::Protocol, "SSL 3.0"},
      {"SSLv3_server_method", "SSL-3.0", Confidence::Medium, true, false, CryptoAssetType::Protocol, "SSL 3.0"},
      {"TLSv1_method", "TLS-1.0", Confidence::Medium, true, false, CryptoAssetType::Protocol, "1.0"},
      {"TLSv1_client_method", "TLS-1.0", Confidence::Medium, true, false, CryptoAssetType::Protocol, "1.0"},
      {"TLSv1_server_method", "TLS-1.0", Confidence::Medium, true, false, CryptoAssetType::Protocol, "1.0"},
      {"TLSv1_1_method", "TLS-1.1", Confidence::Medium, true, false, CryptoAssetType::Protocol, "1.1"},
      {"TLSv1_1_client_method", "TLS-1.1", Confidence::Medium, true, false, CryptoAssetType::Protocol, "1.1"},
      {"TLSv1_1_server_method", "TLS-1.1", Confidence::Medium, true, false, CryptoAssetType::Protocol, "1.1"},
      {"TLSv1_2_method", "TLS-1.2", Confidence::Medium, true, false, CryptoAssetType::Protocol, "1.2"},
      {"TLSv1_2_client_method", "TLS-1.2", Confidence::Medium, true, false, CryptoAssetType::Protocol, "1.2"},
      {"TLSv1_2_server_method", "TLS-1.2", Confidence::Medium, true, false, CryptoAssetType::Protocol, "1.2"},
      {"TLSv1_3_", "TLS-1.3", Confidence::Medium, true, false, CryptoAssetType::Protocol, "1.3"},
      {"SSL_CTX_new", "TLS", Confidence::Medium, true, false, CryptoAssetType::Protocol, ""},
      {"TLS_method", "TLS", Confidence::Medium, true, false, CryptoAssetType::Protocol, ""},
      {"TLS_client_method", "TLS", Confidence::Medium, true, false, CryptoAssetType::Protocol, ""},
      {"TLS_server_method", "TLS", Confidence::Medium, true, false, CryptoAssetType::Protocol, ""},
      {"crypto/tls.", "TLS", Confidence::Medium, true, false, CryptoAssetType::Protocol, ""},
      {"rustls::", "TLS-1.3", Confidence::Medium, true, false, CryptoAssetType::Protocol, "1.3"},
      {"6rustls", "TLS-1.3", Confidence::Medium, true, false, CryptoAssetType::Protocol, "1.3"},
  };
  return rules;
}

}  // namespace

std::string SymbolScanner::normalize_symbol(std::string_view name) {
  std::string out(name);
  // Strip Mach-O leading underscore when not an Itanium mangled name
  if (out.size() > 1 && out[0] == '_' && out[1] != '_') {
    out.erase(out.begin());
  }
  // Strip ELF version suffix like "EVP_aes_256_gcm@@OPENSSL_3.0.0"
  const auto at_pos = out.find('@');
  if (at_pos != std::string::npos) {
    out.resize(at_pos);
  }
  return out;
}

std::vector<CryptoFinding> SymbolScanner::scan(const ParsedBinary& binary) const {
  std::vector<CryptoFinding> findings;
  const auto& rules = get_symbol_rules();
  const auto& catalog = CryptoCatalog::instance();

  // Track unique (algo_id, normalized_symbol) to avoid noisy duplicates
  std::unordered_set<std::string> seen;

  for (const auto& sym : binary.symbols) {
    const std::string norm = normalize_symbol(sym.name);
    if (norm.empty()) continue;

    for (const auto& rule : rules) {
      if (matches_rule(norm, rule)) {
        const std::string key = std::string(rule.algo_id) + "|" + norm;
        if (!seen.insert(key).second) continue;

        CryptoFinding f;
        f.asset_id = std::string(rule.algo_id);
        f.asset_type = rule.asset_type;
        if (rule.asset_type == CryptoAssetType::Protocol) {
          f.name = rule.protocol_version.empty() ? std::string(rule.algo_id)
                                                 : ("TLS " + std::string(rule.protocol_version));
          if (rule.algo_id == "SSL-3.0") f.name = "SSL 3.0";
          f.protocol_version = std::string(rule.protocol_version);
        } else {
          auto algo = catalog.find_by_id(rule.algo_id);
          f.name = algo.has_value() ? algo->name : std::string(rule.algo_id);
          f.oid = algo.has_value() ? algo->primary_oid : "";
        }
        f.confidence = rule.confidence;
        f.occurrence.location = binary.path;
        f.occurrence.section = section_for_symbol(binary, sym);
        f.occurrence.offset = sym.address;
        f.occurrence.symbol = norm;
        f.occurrence.method = DetectionMethod::Symbol;
        f.occurrence.confidence = rule.confidence;
        f.occurrence.context =
            sym.library.empty()
                ? ("matched symbol '" + norm + "'")
                : ("imported from '" + sym.library + "' as '" + norm + "'");
        findings.push_back(std::move(f));
        break;  // First specific rule match wins per symbol
      }
    }
  }

  return findings;
}

}  // namespace bin_cbom
