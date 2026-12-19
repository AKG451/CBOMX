#include "bin_cbom/scanners/target_scanner.hpp"
#include "bin_cbom/containers/archive_reader.hpp"
#include "bin_cbom/containers/docker_scanner.hpp"
#include "bin_cbom/containers/firmware_scanner.hpp"
#include "bin_cbom/core/sha256.hpp"
#include "bin_cbom/parsers/binary_parser.hpp"
#include "bin_cbom/scanners/cert_scanner.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstring>
#include <fstream>
#include <limits>
#include <thread>

namespace bin_cbom {

namespace {

std::string to_lower(std::string_view s) {
  std::string out(s);
  for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return out;
}

bool has_extension(const std::filesystem::path& p, std::initializer_list<const char*> exts) {
  const std::string low = to_lower(p.filename().string());
  for (const char* ext : exts) {
    const size_t elen = std::strlen(ext);
    if (low.size() >= elen && low.compare(low.size() - elen, elen, ext) == 0) {
      return true;
    }
  }
  return false;
}

void filter_findings(std::vector<ArtifactScanResult>& artifacts, Confidence min_conf) {
  if (min_conf == Confidence::Low) return;
  const int min_val = static_cast<int>(min_conf);
  for (auto& art : artifacts) {
    art.findings.erase(
        std::remove_if(art.findings.begin(), art.findings.end(),
                       [min_val](const CryptoFinding& f) {
                         return static_cast<int>(f.confidence) < min_val;
                       }),
        art.findings.end());
  }
}

}  // namespace

TargetScanReport TargetScanner::scan_single_file(const std::filesystem::path& path,
                                                 const ScanOptions& opts) const {
  TargetScanReport report;
  report.target_name = path.filename().string();

  std::error_code ec;
  const auto file_size = std::filesystem::file_size(path, ec);
  if (ec || file_size == 0) return report;
  if (file_size > opts.max_file_size_bytes ||
      file_size > static_cast<uintmax_t>(std::numeric_limits<std::streamsize>::max())) {
    report.warnings.push_back("Skipping oversized file: " + path.string());
    return report;
  }

  std::ifstream ifs(path, std::ios::binary);
  if (!ifs) {
    report.warnings.push_back("Unable to open file: " + path.string());
    return report;
  }
  std::vector<uint8_t> data(static_cast<size_t>(file_size));
  if (!ifs.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(file_size))) {
    const auto bytes_read = static_cast<size_t>(ifs.gcount());
    if (bytes_read == 0) {
      report.warnings.push_back("Failed to read file: " + path.string());
      return report;
    }
    data.resize(bytes_read);
    report.warnings.push_back("File truncated during read: " + path.string());
  }

  // 1. Check executable binary formats & static libraries (ELF / PE / Mach-O / Fat / .a Archive)
  if (BinaryParser::sniff_format(data) != BinaryFormat::Unknown) {
    report.artifacts = binary_scanner_.scan_buffer(data, path.string(), false);
    if (!report.artifacts.empty()) {
      report.target_type = report.artifacts[0].component_type;
    }
    filter_findings(report.artifacts, opts.min_confidence);
    return report;
  }

  // 2. Check container / archive tarballs (docker save, OCI layout, .tar.gz, .tar.zst, .tar.xz)
  const bool archive_ext =
      has_extension(path, {".tar", ".tgz", ".tar.gz", ".tar.zst", ".tar.xz", ".oci"});
  const auto comp = ArchiveReader::sniff_compression(data);
  if (archive_ext || ArchiveReader::is_tar(data) || comp != CompressionType::None) {
    std::vector<uint8_t> decompressed_buf;
    std::span<const uint8_t> tar_span = data;
    if (comp != CompressionType::None) {
      auto dec = ArchiveReader::decompress(data, comp, ArchiveReader::kDefaultMaxContainerBytes);
      if (dec) {
        decompressed_buf = std::move(*dec);
        tar_span = decompressed_buf;
      } else if (archive_ext) {
        report.warnings.push_back(
            "Failed to decompress archive (or exceeded 2 GiB limit): " + path.string());
        return report;
      }
    }

    if (ArchiveReader::is_tar(tar_span)) {
      if (!decompressed_buf.empty()) {
        std::vector<uint8_t>().swap(data);
      }

      bool has_manifest = false;
      bool has_oci_layout = false;
      bool has_index = false;
      const bool sniff_ok = ArchiveReader::walk_tar(
          tar_span,
          [&](const TarEntryView& view) {
            if (view.path == "manifest.json") has_manifest = true;
            else if (view.path == "oci-layout") has_oci_layout = true;
            else if (view.path == "index.json") has_index = true;
            if (has_manifest || (has_oci_layout && has_index)) {
              return false;
            }
            return true;
          },
          ArchiveReader::kDefaultMaxContainerBytes, nullptr);

      if (sniff_ok && (has_manifest || (has_oci_layout && has_index))) {
        auto cout =
            DockerScanner::scan_tarball(tar_span, path.string(), binary_scanner_, opts.threads);
        report.target_name = cout.image_name;
        report.target_type = "container";
        report.artifacts = std::move(cout.artifacts);
        report.warnings = std::move(cout.warnings);
        filter_findings(report.artifacts, opts.min_confidence);
        return report;
      }

      if (sniff_ok) {
        report.target_type = "file";
        CertScanner cert_scanner;
        bool tar_truncated = false;
        ArchiveReader::walk_tar(
            tar_span,
            [&](const TarEntryView& entry) {
              if (entry.typeflag != '0' || entry.data.empty()) return true;
              const std::string vpath = path.string() + ":" + entry.path;
              if (BinaryParser::sniff_format(entry.data) != BinaryFormat::Unknown) {
                auto res = binary_scanner_.scan_buffer(entry.data, vpath, false);
                for (auto& r : res) {
                  if (!r.findings.empty() || !r.library_dependencies.empty()) {
                    report.artifacts.push_back(std::move(r));
                  }
                }
              } else if (has_extension(entry.path,
                                       {".pem", ".crt", ".cer", ".der", ".key", ".pub"})) {
                auto certs = cert_scanner.scan(entry.data, nullptr, vpath);
                if (!certs.empty()) {
                  ArtifactScanResult r;
                  r.target_id = vpath;
                  r.display_name = entry.path;
                  r.component_type = "data";
                  r.sha256 = Sha256::hex_digest(entry.data);
                  r.size_bytes = entry.data.size();
                  r.findings = std::move(certs);
                  report.artifacts.push_back(std::move(r));
                }
              }
              return true;
            },
            ArchiveReader::kDefaultMaxContainerBytes, &tar_truncated);
        if (tar_truncated) {
          report.warnings.push_back("Archive exceeded size limit and was truncated: " +
                                    path.string());
        }
        filter_findings(report.artifacts, opts.min_confidence);
        return report;
      }
    }
  }

  // 3. Certificate / Key files directly
  if (has_extension(path, {".pem", ".crt", ".cer", ".der", ".key", ".pub"})) {
    CertScanner cert_scanner;
    auto certs = cert_scanner.scan(data, nullptr, path.string());
    if (!certs.empty()) {
      ArtifactScanResult r;
      r.target_id = path.string();
      r.display_name = path.filename().string();
      r.component_type = "data";
      r.sha256 = Sha256::hex_digest(data);
      r.size_bytes = data.size();
      r.findings = std::move(certs);
      report.target_type = "data";
      report.artifacts.push_back(std::move(r));
    }
    filter_findings(report.artifacts, opts.min_confidence);
    return report;
  }

  // 4. Firmware image / raw blob
  const bool firmware_ext =
      has_extension(path, {".bin", ".img", ".fw", ".rom", ".sqfs", ".squashfs", ".uimage", ".cpio"});
  if (opts.scan_raw_firmware || firmware_ext ||
      FirmwareScanner::looks_like_firmware_container(data)) {
    auto fout = FirmwareScanner::scan_blob(data, path.string(), binary_scanner_);
    report.target_type = "firmware";
    report.artifacts = std::move(fout.artifacts);
    report.warnings = std::move(fout.warnings);
    filter_findings(report.artifacts, opts.min_confidence);
    return report;
  }

  return report;
}

TargetScanReport TargetScanner::scan_path(const std::filesystem::path& path,
                                          const ScanOptions& opts) const {
  std::error_code ec;
  if (!std::filesystem::exists(path, ec)) {
    TargetScanReport report;
    report.target_name = path.string();
    report.warnings.push_back("Target path does not exist: " + path.string());
    return report;
  }

  if (std::filesystem::is_regular_file(path, ec)) {
    return scan_single_file(path, opts);
  }

  TargetScanReport combined;
  combined.target_name = path.filename().empty() ? path.string() : path.filename().string();
  combined.target_type = "application";

  std::vector<std::filesystem::path> files;
  for (auto it = std::filesystem::recursive_directory_iterator(
           path, std::filesystem::directory_options::skip_permission_denied, ec);
       it != std::filesystem::recursive_directory_iterator(); it.increment(ec)) {
    if (ec) continue;
    if (it->is_symlink(ec)) continue;
    if (it->is_regular_file(ec)) {
      files.push_back(it->path());
    }
  }
  std::sort(files.begin(), files.end());

  if (files.empty()) return combined;

  const size_t num_threads =
      std::max<size_t>(1, std::min<size_t>(opts.threads, files.size()));
  std::vector<TargetScanReport> per_file(files.size());
  std::atomic<size_t> next_idx{0};

  auto worker = [&] {
    while (true) {
      const size_t idx = next_idx.fetch_add(1);
      if (idx >= files.size()) break;
      per_file[idx] = scan_single_file(files[idx], opts);
    }
  };

  if (num_threads == 1) {
    worker();
  } else {
    std::vector<std::thread> pool;
    pool.reserve(num_threads);
    for (size_t t = 0; t < num_threads; ++t) {
      pool.emplace_back(worker);
    }
    for (auto& th : pool) th.join();
  }

  for (auto& rep : per_file) {
    for (auto& art : rep.artifacts) {
      if (!art.findings.empty() || !art.library_dependencies.empty()) {
        combined.artifacts.push_back(std::move(art));
      }
    }
    combined.warnings.insert(combined.warnings.end(), rep.warnings.begin(), rep.warnings.end());
  }

  return combined;
}

}  // namespace bin_cbom
