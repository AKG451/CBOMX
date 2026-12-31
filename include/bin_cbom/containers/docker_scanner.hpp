#pragma once

#include "bin_cbom/containers/archive_reader.hpp"
#include "bin_cbom/core/types.hpp"
#include "bin_cbom/scanners/binary_scanner.hpp"

#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace bin_cbom {

struct ContainerScanOutput {
  std::string image_name;
  std::vector<std::string> layer_ids;
  std::vector<ArtifactScanResult> artifacts;
  std::vector<std::string> warnings;
};

struct ContainerScanOptions {
  std::string platform;
  bool all_layers = false;
};

class DockerScanner {
 public:
  /**
   * Returns true if parsed archive entries represent a `docker save` or OCI image tarball.
   */
  static bool is_container_image(const std::vector<ArchiveEntry>& entries);

  /**
   * Scans a `docker save` or OCI layout tarball (compressed or uncompressed).
   */
  static ContainerScanOutput scan_tarball(std::span<const uint8_t> tarball_data,
                                          std::string_view source_name,
                                          const BinaryScanner& scanner,
                                          size_t threads = 1,
                                          const ContainerScanOptions& options = {});
};

}  // namespace bin_cbom
