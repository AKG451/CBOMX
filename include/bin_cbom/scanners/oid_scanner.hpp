#pragma once

#include "bin_cbom/core/types.hpp"

#include <span>
#include <string>
#include <vector>

namespace bin_cbom {

class OidScanner {
 public:
  OidScanner();

  /**
   * Scans raw binary bytes (and maps file offsets to ParsedBinary sections if provided)
   * for both DER-encoded ASN.1 OIDs (0x06 <len> <subids>) and ASCII dotted OID strings.
   */
  std::vector<CryptoFinding> scan(std::span<const uint8_t> data,
                                  const ParsedBinary* binary = nullptr,
                                  std::string_view location = "") const;

  /**
   * Encodes a dotted OID string (e.g. "2.16.840.1.101.3.4.4.2") to full DER TLV bytes
   * including the 0x06 tag and length byte.
   */
  static std::vector<uint8_t> encode_der_oid(std::string_view dotted_oid);

 private:
  struct DerPattern {
    std::string algo_id;
    std::string oid;
    std::vector<uint8_t> der_bytes;
  };
  struct AsciiPattern {
    std::string algo_id;
    std::string oid;
  };

  std::vector<DerPattern> der_patterns_;
  std::vector<AsciiPattern> ascii_patterns_;
  std::vector<std::vector<size_t>> der_buckets_;  // indexed by der_bytes[2] (first content byte)
};

}  // namespace bin_cbom
