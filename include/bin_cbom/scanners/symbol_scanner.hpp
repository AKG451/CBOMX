#pragma once

#include "bin_cbom/core/types.hpp"

#include <vector>

namespace bin_cbom {

class SymbolScanner {
 public:
  /**
   * Scans ParsedBinary symbols and dynamic library dependencies for cryptographic APIs
   * (OpenSSL/BoringSSL, mbedTLS, wolfSSL, libsodium, libgcrypt, Nettle, CNG/BCrypt,
   * CommonCrypto, liboqs/PQClean, Go crypto, Rust ring/rustls).
   */
  std::vector<CryptoFinding> scan(const ParsedBinary& binary) const;

  /**
   * Lightweight demangler/normalizer for Itanium C++ (_Z...) and Mach-O leading underscore.
   */
  static std::string normalize_symbol(std::string_view name);
};

}  // namespace bin_cbom
