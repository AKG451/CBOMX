#pragma once

#include "bin_cbom/core/types.hpp"
#include "bin_cbom/scanners/binary_scanner.hpp"

#include <filesystem>
#include <string>
#include <vector>

namespace bin_cbom {

struct ScanOptions {
  size_t threads = 4;
  bool scan_raw_firmware = false;
  Confidence min_confidence = Confidence::Low;
  size_t max_file_size_bytes = 2ULL * 1024ULL * 1024ULL * 1024ULL;
};

struct TargetScanReport {
  std::string target_name;
  std::string target_type = "application";
  std::vector<ArtifactScanResult> artifacts;
  std::vector<std::string> warnings;
};

class TargetScanner {
 public:
  TargetScanner() = default;

  TargetScanReport scan_path(const std::filesystem::path& path, const ScanOptions& opts = {}) const;

 private:
  TargetScanReport scan_single_file(const std::filesystem::path& path,
                                    const ScanOptions& opts) const;

  BinaryScanner binary_scanner_;
};

}  // namespace bin_cbom
