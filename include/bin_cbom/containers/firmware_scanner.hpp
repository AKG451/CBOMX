#pragma once

#include "bin_cbom/core/types.hpp"
#include "bin_cbom/scanners/binary_scanner.hpp"

#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace bin_cbom {

struct FirmwareScanOutput {
  std::vector<ArtifactScanResult> artifacts;
  std::vector<std::string> carved_regions;
  std::vector<std::string> warnings;
};

class FirmwareScanner {
 public:
  static bool looks_like_firmware_container(std::span<const uint8_t> data);

  static FirmwareScanOutput scan_blob(std::span<const uint8_t> blob,
                                      std::string_view source_name,
                                      const BinaryScanner& scanner,
                                      int max_depth = 3);
};

}  // namespace bin_cbom
