#pragma once

#include "bin_cbom/core/types.hpp"

#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace bin_cbom {

class CertScanner {
 public:
  /**
   * Scans raw bytes (and optionally ParsedBinary embedded_blobs such as Authenticode PKCS#7)
   * for PEM/DER X.509 certificates and PEM key headers.
   */
  std::vector<CryptoFinding> scan(std::span<const uint8_t> data,
                                  const ParsedBinary* binary = nullptr,
                                  std::string_view location = "") const;

  /**
   * Parses a single DER-encoded X.509 certificate.
   */
  static std::optional<CertificateInfo> parse_x509_der(std::span<const uint8_t> der);

  /**
   * Base64 decoder used for PEM blocks.
   */
  static std::optional<std::vector<uint8_t>> base64_decode(std::string_view input);
};

}  // namespace bin_cbom
