#pragma once

#include "bin_cbom/core/types.hpp"

#include <span>
#include <string_view>
#include <vector>

namespace bin_cbom {

class ProtocolScanner {
 public:
  /**
   * Scans binary strings/rodata for TLS/SSH/QUIC/IPsec cipher suites and protocol markers.
   */
  std::vector<CryptoFinding> scan(std::span<const uint8_t> data,
                                  const ParsedBinary* binary = nullptr,
                                  std::string_view location = "") const;
};

}  // namespace bin_cbom
