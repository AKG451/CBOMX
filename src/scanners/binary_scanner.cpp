#include "bin_cbom/scanners/binary_scanner.hpp"
#include "bin_cbom/core/sha256.hpp"
#include "bin_cbom/parsers/ar_parser.hpp"
#include "bin_cbom/parsers/binary_parser.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <unordered_set>

namespace bin_cbom {

namespace {

std::string to_lower(std::string_view s) {
  std::string out(s);
  for (char& c : out) {
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  }
  return out;
}

std::string infer_component_type(const ParsedBinary& bin) {
  if (bin.format == BinaryFormat::Archive) {
    return "library";
  }
  std::string path_str = bin.path;
  // Strip Fat Mach-O "#<arch>" suffix if present before extracting filename
  if (const auto hash_pos = path_str.rfind('#'); hash_pos != std::string::npos) {
    path_str.resize(hash_pos);
  }
  const std::string filename = to_lower(std::filesystem::path(path_str).filename().string());
  if (filename.ends_with(".so") || filename.find(".so.") != std::string::npos ||
      filename.ends_with(".dll") || filename.ends_with(".dylib") ||
      filename.ends_with(".a") || filename.ends_with(".lib")) {
    return "library";
  }
  return "application";
}

void append_all(std::vector<CryptoFinding>& dst, std::vector<CryptoFinding>&& src) {
  dst.insert(dst.end(), std::make_move_iterator(src.begin()), std::make_move_iterator(src.end()));
}

void append_dedup_findings(std::vector<CryptoFinding>& dst,
                           std::vector<CryptoFinding>&& src,
                           std::unordered_set<std::string>& seen_keys) {
  for (auto& f : src) {
    const std::string key = to_string(f.asset_type) + "|" + f.asset_id + "|" +
                            std::to_string(static_cast<int>(f.occurrence.method)) + "|" +
                            f.occurrence.symbol + "|" + f.oid + "|" + f.occurrence.context;
    if (seen_keys.insert(key).second) {
      dst.push_back(std::move(f));
    }
  }
}

std::span<const uint8_t> get_slice_span(std::span<const uint8_t> data, const ParsedBinary& bin) {
  if (bin.slice_size > 0 && bin.slice_offset <= data.size() &&
      bin.slice_size <= data.size() - bin.slice_offset) {
    return data.subspan(static_cast<size_t>(bin.slice_offset),
                        static_cast<size_t>(bin.slice_size));
  }
  return data;
}

}  // namespace

std::vector<ArtifactScanResult> BinaryScanner::scan_buffer(std::span<const uint8_t> data,
                                                           std::string_view virtual_path,
                                                           bool scan_raw_fallback) const {
  std::vector<ArtifactScanResult> results;

  if (ArParser::is_ar(data)) {
    bool complete = false;
    const auto members = ArParser::parse(data, &complete);
    ArtifactScanResult res;
    res.target_id = std::string(virtual_path);
    res.display_name = std::filesystem::path(virtual_path).filename().string();
    res.component_type = "library";
    res.sha256 = Sha256::hex_digest(data);
    res.size_bytes = data.size();
    res.format = BinaryFormat::Archive;

    if (!complete) res.warnings.push_back("Incomplete static archive: " + std::string(virtual_path));
    std::unordered_set<std::string> seen_deps;
    std::unordered_set<std::string> seen_warnings;
    std::unordered_set<std::string> seen_findings;

    for (const auto& member : members) {
      if (member.data.empty()) continue;

      const std::string member_loc = std::string(virtual_path) + "(" + member.name + ")";
      auto sub_bins = BinaryParser::parse(member.data, member_loc);

      if (!sub_bins.empty()) {
        for (const auto& bin : sub_bins) {
          if (bin.arch != Architecture::Unknown) {
            if (res.arch == Architecture::Unknown) {
              res.arch = bin.arch;
            } else if (res.arch != bin.arch) {
              res.arch = Architecture::Universal;
            }
          }
          for (const auto& dep : bin.dependencies) {
            if (seen_deps.insert(dep).second) {
              res.library_dependencies.push_back(dep);
            }
          }
          for (const auto& warn : bin.warnings) {
            if (seen_warnings.insert(warn).second) {
              res.warnings.push_back(warn);
            }
          }

          const auto slice_data = get_slice_span(member.data, bin);
          append_dedup_findings(res.findings, symbol_scanner_.scan(bin), seen_findings);
          append_dedup_findings(res.findings, oid_scanner_.scan(slice_data, &bin, bin.path),
                                seen_findings);
          append_dedup_findings(res.findings, constant_scanner_.scan(slice_data, &bin, bin.path),
                                seen_findings);
          append_dedup_findings(res.findings, cert_scanner_.scan(slice_data, &bin, bin.path),
                                seen_findings);
          append_dedup_findings(res.findings, protocol_scanner_.scan(slice_data, &bin, bin.path),
                                seen_findings);
        }
      } else {
        // Non-ELF/Mach-O/PE archive member (e.g., COFF .obj): run raw scanners
        if (BinaryParser::sniff_format(member.data) != BinaryFormat::Unknown) {
          res.warnings.push_back("Unable to parse archive member: " + member_loc);
        }
        append_dedup_findings(res.findings, oid_scanner_.scan(member.data, nullptr, member_loc),
                              seen_findings);
        append_dedup_findings(res.findings, constant_scanner_.scan(member.data, nullptr, member_loc),
                              seen_findings);
        append_dedup_findings(res.findings, cert_scanner_.scan(member.data, nullptr, member_loc),
                              seen_findings);
        append_dedup_findings(res.findings, protocol_scanner_.scan(member.data, nullptr, member_loc),
                              seen_findings);
      }
    }

    results.push_back(std::move(res));
    return results;
  }

  auto binaries = BinaryParser::parse(data, virtual_path);

  if (!binaries.empty()) {
    for (const auto& bin : binaries) {
      ArtifactScanResult res;
      res.target_id = bin.path;
      res.display_name = std::filesystem::path(bin.path).filename().string();
      res.component_type = infer_component_type(bin);
      res.sha256 = bin.sha256;
      res.size_bytes = bin.file_size;
      res.format = bin.format;
      res.arch = bin.arch;
      res.library_dependencies = bin.dependencies;
      res.warnings = bin.warnings;

      const auto slice_data = get_slice_span(data, bin);
      append_all(res.findings, symbol_scanner_.scan(bin));
      append_all(res.findings, oid_scanner_.scan(slice_data, &bin, bin.path));
      append_all(res.findings, constant_scanner_.scan(slice_data, &bin, bin.path));
      append_all(res.findings, cert_scanner_.scan(slice_data, &bin, bin.path));
      append_all(res.findings, protocol_scanner_.scan(slice_data, &bin, bin.path));

      results.push_back(std::move(res));
    }
    return results;
  }

  if (scan_raw_fallback && !data.empty()) {
    ArtifactScanResult res;
    res.target_id = std::string(virtual_path);
    res.display_name = std::filesystem::path(virtual_path).filename().string();
    res.component_type = "firmware";
    res.sha256 = Sha256::hex_digest(data);
    res.size_bytes = data.size();
    res.format = BinaryFormat::RawFirmware;

    append_all(res.findings, oid_scanner_.scan(data, nullptr, virtual_path));
    append_all(res.findings, constant_scanner_.scan(data, nullptr, virtual_path));
    append_all(res.findings, cert_scanner_.scan(data, nullptr, virtual_path));
    append_all(res.findings, protocol_scanner_.scan(data, nullptr, virtual_path));

    if (!res.findings.empty()) {
      results.push_back(std::move(res));
    }
  }

  return results;
}

}  // namespace bin_cbom
