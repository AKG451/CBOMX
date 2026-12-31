#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace bin_cbom {

enum class CompressionType {
  None = 0,
  Gzip,
  Zlib,
  Zstd,
  Xz
};

struct ArchiveEntry {
  std::string path;
  char typeflag = '0';  // '0' regular file, '5' directory, '2' symlink
  std::vector<uint8_t> data;
};

struct TarEntryView {
  std::string path;
  char typeflag = '0';
  std::span<const uint8_t> data;
};

class ArchiveReader {
 public:
  static constexpr size_t kDefaultMaxOutputBytes = 512ULL * 1024ULL * 1024ULL;
  static constexpr size_t kDefaultMaxContainerBytes = 2048ULL * 1024ULL * 1024ULL;

  static CompressionType sniff_compression(std::span<const uint8_t> data);

  static std::optional<std::vector<uint8_t>> decompress(
      std::span<const uint8_t> data, CompressionType type,
      size_t max_output_bytes = kDefaultMaxOutputBytes);

  /**
   * Streams TAR entries via zero-copy TarEntryView spans without copying payloads.
   * Returns false if input is not a valid TAR (or decompression fails); returns true
   * when TAR parsing completes or stops early via callback. Sets *truncated = true
   * when max_output_bytes or archive bounds are exceeded.
   */
  static bool walk_tar(std::span<const uint8_t> data,
                       const std::function<bool(const TarEntryView&)>& cb,
                       size_t max_output_bytes = kDefaultMaxContainerBytes,
                       bool* truncated = nullptr);

  /**
   * Automatically decompresses (if compressed) and parses a TAR archive.
   */
  static std::optional<std::vector<ArchiveEntry>> read_tar(
      std::span<const uint8_t> data, size_t max_output_bytes = kDefaultMaxOutputBytes);

  /**
   * Parses a CPIO newc ("070701" / "070702") archive (automatically decompressing if needed).
   */
  static std::optional<std::vector<ArchiveEntry>> read_cpio(
      std::span<const uint8_t> data, size_t max_output_bytes = kDefaultMaxOutputBytes,
      bool stop_at_trailer = false);

  static bool is_tar(std::span<const uint8_t> data);
  static bool is_cpio(std::span<const uint8_t> data);

  /**
   * Normalizes an archive member path and rejects path traversal.
   */
  static std::string sanitize_archive_path(std::string_view raw_path);
};

}  // namespace bin_cbom
