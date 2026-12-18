#include "bin_cbom/containers/firmware_scanner.hpp"
#include "bin_cbom/containers/archive_reader.hpp"
#include "bin_cbom/core/byte_reader.hpp"
#include "bin_cbom/core/sha256.hpp"
#include "bin_cbom/parsers/binary_parser.hpp"
#include "bin_cbom/scanners/cert_scanner.hpp"
#include "bin_cbom/scanners/constant_scanner.hpp"
#include "bin_cbom/scanners/oid_scanner.hpp"
#include "bin_cbom/scanners/protocol_scanner.hpp"

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace bin_cbom {

namespace {

constexpr uint32_t UIMAGE_MAGIC = 0x27051956U;
constexpr uint32_t SQUASHFS_LE_MAGIC = 0x73717368U;  // "hsqs"
constexpr uint32_t SQUASHFS_BE_MAGIC = 0x68737173U;  // "sqsh"
constexpr uint32_t FDT_MAGIC = 0xD00DFEEDU;

struct TempDirGuard {
  std::filesystem::path path;
  explicit TempDirGuard(std::string_view prefix) {
    std::string tmpl = (std::filesystem::temp_directory_path() / (std::string(prefix) + "XXXXXX")).string();
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');
    if (char* res = ::mkdtemp(buf.data())) {
      path = res;
    }
  }
  ~TempDirGuard() {
    if (!path.empty()) {
      std::error_code ec;
      std::filesystem::remove_all(path, ec);
    }
  }
  TempDirGuard(const TempDirGuard&) = delete;
  TempDirGuard& operator=(const TempDirGuard&) = delete;
};

bool run_unsquashfs(const std::filesystem::path& sqfs_file, const std::filesystem::path& out_dir) {
  const pid_t pid = ::fork();
  if (pid < 0) return false;
  if (pid == 0) {
    // Redirect stdout/stderr to /dev/null
    if (FILE* devnull = std::fopen("/dev/null", "w")) {
      ::dup2(fileno(devnull), STDOUT_FILENO);
      ::dup2(fileno(devnull), STDERR_FILENO);
      std::fclose(devnull);
    }
    const std::string out_arg = out_dir.string();
    const std::string in_arg = sqfs_file.string();
    char* const argv[] = {
        const_cast<char*>("unsquashfs"),
        const_cast<char*>("-f"),
        const_cast<char*>("-no-xattrs"),
        const_cast<char*>("-d"),
        const_cast<char*>(out_arg.c_str()),
        const_cast<char*>(in_arg.c_str()),
        nullptr};
    ::execvp("unsquashfs", argv);
    ::_exit(127);
  }
  int status = 0;
  if (::waitpid(pid, &status, 0) < 0) return false;
  return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

void scan_extracted_directory(const std::filesystem::path& root, std::string_view vprefix,
                              const BinaryScanner& scanner, FirmwareScanOutput& out) {
  std::error_code ec;
  std::vector<std::filesystem::path> files;
  for (auto it = std::filesystem::recursive_directory_iterator(
           root, std::filesystem::directory_options::skip_permission_denied, ec);
       it != std::filesystem::recursive_directory_iterator(); it.increment(ec)) {
    if (ec) continue;
    if (it->is_symlink(ec)) continue;
    if (it->is_regular_file(ec)) {
      files.push_back(it->path());
    }
  }
  std::sort(files.begin(), files.end());

  CertScanner cert_scanner;
  for (const auto& p : files) {
    std::ifstream ifs(p, std::ios::binary);
    if (!ifs) continue;
    std::vector<uint8_t> data((std::istreambuf_iterator<char>(ifs)),
                              std::istreambuf_iterator<char>());
    if (data.empty()) continue;

    const std::string rel = std::filesystem::relative(p, root, ec).generic_string();
    const std::string vpath = std::string(vprefix) + "/" + rel;

    if (BinaryParser::sniff_format(data) != BinaryFormat::Unknown) {
      auto res = scanner.scan_buffer(data, vpath, false);
      for (auto& r : res) {
        if (!r.findings.empty() || !r.library_dependencies.empty()) {
          out.artifacts.push_back(std::move(r));
        }
      }
    } else if (rel.find(".pem") != std::string::npos || rel.find(".crt") != std::string::npos ||
               rel.find(".cer") != std::string::npos || rel.find(".key") != std::string::npos) {
      auto certs = cert_scanner.scan(data, nullptr, vpath);
      if (!certs.empty()) {
        ArtifactScanResult r;
        r.target_id = vpath;
        r.display_name = p.filename().string();
        r.component_type = "data";
        r.sha256 = Sha256::hex_digest(data);
        r.size_bytes = data.size();
        r.findings = std::move(certs);
        out.artifacts.push_back(std::move(r));
      }
    }
  }
}

void scan_blob_recursive(std::span<const uint8_t> blob, std::string_view source_name,
                         const BinaryScanner& scanner, int depth, int max_depth,
                         FirmwareScanOutput& out) {
  if (blob.empty() || depth > max_depth) return;

  // 1. Check if the buffer itself is a TAR or CPIO archive
  if (ArchiveReader::is_tar(blob)) {
    if (auto entries = ArchiveReader::read_tar(blob)) {
      out.carved_regions.push_back(std::string(source_name) + " (tar)");
      for (const auto& e : *entries) {
        if (e.typeflag == '0' && !e.data.empty()) {
          scan_blob_recursive(e.data, std::string(source_name) + ":" + e.path, scanner, depth + 1,
                              max_depth, out);
        }
      }
      return;
    }
  }
  if (ArchiveReader::is_cpio(blob)) {
    if (auto entries = ArchiveReader::read_cpio(blob)) {
      out.carved_regions.push_back(std::string(source_name) + " (cpio)");
      for (const auto& e : *entries) {
        if (e.typeflag == '0' && !e.data.empty()) {
          scan_blob_recursive(e.data, std::string(source_name) + ":" + e.path, scanner, depth + 1,
                              max_depth, out);
        }
      }
      return;
    }
  }

  // 2. If it's a directly recognized ELF/PE/Mach-O, scan as executable
  if (BinaryParser::sniff_format(blob) != BinaryFormat::Unknown) {
    auto res = scanner.scan_buffer(blob, source_name, false);
    for (auto& r : res) {
      if (!r.findings.empty() || !r.library_dependencies.empty()) {
        out.artifacts.push_back(std::move(r));
      }
    }
    return;
  }

  // 3. Carve embedded structures across the firmware blob
  ByteReader reader(blob, Endianness::Big);
  size_t pos = 0;
  while (pos + 16 <= blob.size()) {
    const uint32_t magic_be = reader.read_u32_be(pos).value_or(0);
    const uint32_t magic_le = reader.read_u32_le(pos).value_or(0);

    // U-Boot uImage header (64 bytes)
    if (magic_be == UIMAGE_MAGIC && pos + 64 <= blob.size()) {
      const uint32_t img_size = reader.read_u32_be(pos + 12).value_or(0);
      const std::string img_name = reader.read_fixed_str(pos + 32, 32);
      if (img_size > 0 && pos + 64 + img_size <= blob.size()) {
        const std::string label =
            std::string(source_name) + "@0x" + [&] {
              char b[32];
              std::snprintf(b, sizeof(b), "%zx", pos);
              return std::string(b);
            }() +
            ":uImage(" + img_name + ")";
        out.carved_regions.push_back(label);
        scan_blob_recursive(blob.subspan(pos + 64, img_size), label, scanner, depth + 1, max_depth,
                            out);
        pos += 64 + img_size;
        continue;
      }
    }

    // SquashFS superblock ("hsqs" or "sqsh")
    if ((magic_le == SQUASHFS_LE_MAGIC || magic_be == SQUASHFS_BE_MAGIC) &&
        pos + 96 <= blob.size()) {
      const bool sq_le = (magic_le == SQUASHFS_LE_MAGIC);
      ByteReader sqr(blob.subspan(pos), sq_le ? Endianness::Little : Endianness::Big);
      const uint16_t s_major = sqr.read_u16(28).value_or(0);
      const uint64_t bytes_used = sqr.read_u64(40).value_or(0);
      if (s_major == 4 && bytes_used >= 96 && pos + bytes_used <= blob.size()) {
        const std::string region = std::string(source_name) + ":squashfs";
        out.carved_regions.push_back(region);

        TempDirGuard tmp("bin_cbom_sqfs_");
        if (!tmp.path.empty()) {
          const auto sqfs_file = tmp.path / "image.sqfs";
          const auto extract_dir = tmp.path / "root";
          {
            std::ofstream ofs(sqfs_file, std::ios::binary);
            ofs.write(reinterpret_cast<const char*>(blob.data() + pos),
                      static_cast<std::streamsize>(bytes_used));
          }
          if (run_unsquashfs(sqfs_file, extract_dir)) {
            scan_extracted_directory(extract_dir, region, scanner, out);
            pos += static_cast<size_t>(bytes_used);
            continue;
          } else {
            out.warnings.push_back("unsquashfs failed or not available; falling back to raw scan for " +
                                   region);
          }
        }
      }
    }

    // Compressed stream carving (gzip / xz / zstd)
    if ((blob[pos] == 0x1f && blob[pos + 1] == 0x8b && blob[pos + 2] == 0x08 &&
         blob[pos + 3] < 0x20) ||
        (pos + 6 <= blob.size() && blob[pos] == 0xfd && blob[pos + 1] == 0x37 &&
         blob[pos + 2] == 0x7a && blob[pos + 3] == 0x58 && blob[pos + 4] == 0x5a &&
         blob[pos + 5] == 0x00) ||
        (magic_be == 0x28b52ffdU)) {
      const auto comp = ArchiveReader::sniff_compression(blob.subspan(pos));
      if (comp != CompressionType::None) {
        if (auto dec = ArchiveReader::decompress(blob.subspan(pos), comp,
                                                 64ULL * 1024ULL * 1024ULL)) {
          if (dec->size() >= 64) {
            char hex_off[32];
            std::snprintf(hex_off, sizeof(hex_off), "0x%zx", pos);
            const std::string sub_name = std::string(source_name) + "@" + hex_off;
            out.carved_regions.push_back(sub_name);
            scan_blob_recursive(*dec, sub_name, scanner, depth + 1, max_depth, out);
            pos += 16;
            continue;
          }
        }
      }
    }

    // Embedded ELF header at offset > 0 inside raw firmware
    if (pos > 0 && blob[pos] == 0x7f && blob[pos + 1] == 'E' && blob[pos + 2] == 'L' &&
        blob[pos + 3] == 'F') {
      auto parsed = BinaryParser::parse(blob.subspan(pos), std::string(source_name) + ":elf");
      if (!parsed.empty()) {
        char hex_off[32];
        std::snprintf(hex_off, sizeof(hex_off), "0x%zx", pos);
        const std::string elf_name = std::string(source_name) + "@" + hex_off + ".elf";
        auto res = scanner.scan_buffer(blob.subspan(pos), elf_name, false);
        for (auto& r : res) {
          if (!r.findings.empty() || !r.library_dependencies.empty()) {
            out.artifacts.push_back(std::move(r));
          }
        }
        pos += 64;
        continue;
      }
    }

    // Embedded FDT / FIT header check (just note region, raw scan below inspects contents)
    if (magic_be == FDT_MAGIC && pos + 40 <= blob.size()) {
      const uint32_t totalsize = reader.read_u32_be(pos + 4).value_or(0);
      if (totalsize >= 40 && pos + totalsize <= blob.size()) {
        out.carved_regions.push_back(std::string(source_name) + ":fdt");
      }
    }

    ++pos;
  }

  // 4. Always perform raw bare-metal crypto scan on the blob itself
  auto raw_res = scanner.scan_buffer(blob, source_name, true);
  for (auto& r : raw_res) {
    out.artifacts.push_back(std::move(r));
  }
}

}  // namespace

bool FirmwareScanner::looks_like_firmware_container(std::span<const uint8_t> data) {
  if (data.size() < 16) return false;
  ByteReader r(data, Endianness::Big);
  const uint32_t be = r.read_u32_be(0).value_or(0);
  const uint32_t le = r.read_u32_le(0).value_or(0);
  return be == UIMAGE_MAGIC || be == FDT_MAGIC || le == SQUASHFS_LE_MAGIC ||
         be == SQUASHFS_BE_MAGIC || ArchiveReader::is_cpio(data);
}

FirmwareScanOutput FirmwareScanner::scan_blob(std::span<const uint8_t> blob,
                                              std::string_view source_name,
                                              const BinaryScanner& scanner, int max_depth) {
  FirmwareScanOutput output;
  scan_blob_recursive(blob, source_name, scanner, 0, max_depth, output);
  return output;
}

}  // namespace bin_cbom
