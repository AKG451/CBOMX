#include "bin_cbom/scanners/binary_scanner.hpp"
#include "bin_cbom/core/sha256.hpp"
#include "bin_cbom/parsers/binary_parser.hpp"

#include <filesystem>

namespace bin_cbom {

namespace {

std::string infer_component_type(const ParsedBinary& bin) {
  const std::string filename = std::filesystem::path(bin.path).filename().string();
  if (filename.find(".so") != std::string::npos || filename.find(".dll") != std::string::npos ||
      filename.find(".dylib") != std::string::npos || filename.find(".a") != std::string::npos) {
    return "library";
  }
  return "application";
}

void append_all(std::vector<CryptoFinding>& dst, std::vector<CryptoFinding>&& src) {
  dst.insert(dst.end(), std::make_move_iterator(src.begin()), std::make_move_iterator(src.end()));
}

}  // namespace

std::vector<ArtifactScanResult> BinaryScanner::scan_buffer(std::span<const uint8_t> data,
                                                           std::string_view virtual_path,
                                                           bool scan_raw_fallback) const {
  std::vector<ArtifactScanResult> results;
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

      append_all(res.findings, symbol_scanner_.scan(bin));
      append_all(res.findings, oid_scanner_.scan(data, &bin, bin.path));
      append_all(res.findings, constant_scanner_.scan(data, &bin, bin.path));
      append_all(res.findings, cert_scanner_.scan(data, &bin, bin.path));
      append_all(res.findings, protocol_scanner_.scan(data, &bin, bin.path));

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
