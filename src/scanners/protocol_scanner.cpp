#include "bin_cbom/scanners/protocol_scanner.hpp"
#include "scanner_utils.hpp"

#include <string_view>
#include <unordered_set>
#include <vector>

namespace bin_cbom {

namespace {

struct ProtocolRule {
  std::string_view marker;
  std::string_view proto_id;
  std::string_view proto_name;
  std::string_view version;
  std::string_view cipher_suite;
};

const std::vector<ProtocolRule>& get_protocol_rules() {
  static const std::vector<ProtocolRule> rules = {
      {"TLS_AES_256_GCM_SHA384", "TLS-1.3", "TLS 1.3", "1.3", "TLS_AES_256_GCM_SHA384"},
      {"TLS_AES_128_GCM_SHA256", "TLS-1.3", "TLS 1.3", "1.3", "TLS_AES_128_GCM_SHA256"},
      {"TLS_CHACHA20_POLY1305_SHA256", "TLS-1.3", "TLS 1.3", "1.3", "TLS_CHACHA20_POLY1305_SHA256"},
      {"ECDHE-RSA-AES256-GCM-SHA384", "TLS-1.2", "TLS 1.2", "1.2", "ECDHE-RSA-AES256-GCM-SHA384"},
      {"ECDHE-ECDSA-AES256-GCM-SHA384", "TLS-1.2", "TLS 1.2", "1.2", "ECDHE-ECDSA-AES256-GCM-SHA384"},
      {"X25519MLKEM768", "TLS-1.3-PQC", "TLS 1.3 Hybrid PQC", "1.3", "X25519MLKEM768"},
      {"SSH-2.0-", "SSH-2.0", "SSH 2.0", "2.0", ""},
      {"chacha20-poly1305@openssh.com", "SSH-2.0", "SSH 2.0", "2.0", "chacha20-poly1305@openssh.com"},
      {"sntrup761x25519-sha512@openssh.com", "SSH-2.0-PQC", "SSH 2.0 Hybrid PQC", "2.0", "sntrup761x25519-sha512@openssh.com"},
      {"mlkem768x25519-sha256", "SSH-2.0-PQC", "SSH 2.0 Hybrid PQC", "2.0", "mlkem768x25519-sha256"},
  };
  return rules;
}

}  // namespace

std::vector<CryptoFinding> ProtocolScanner::scan(std::span<const uint8_t> data,
                                                 const ParsedBinary* binary,
                                                 std::string_view location) const {
  std::vector<CryptoFinding> findings;
  const std::string_view sv(reinterpret_cast<const char*>(data.data()), data.size());
  const std::string loc = !location.empty() ? std::string(location)
                                            : (binary != nullptr ? binary->path : "");

  std::unordered_set<std::string> seen;
  for (const auto& rule : get_protocol_rules()) {
    const size_t pos = sv.find(rule.marker);
    if (pos == std::string_view::npos) continue;
    if (!seen.insert(std::string(rule.proto_id) + "|" + std::string(rule.marker)).second) continue;

    CryptoFinding f;
    f.asset_id = std::string(rule.proto_id);
    f.asset_type = CryptoAssetType::Protocol;
    f.name = std::string(rule.proto_name);
    f.confidence = Confidence::Medium;
    f.protocol_version = std::string(rule.version);
    if (!rule.cipher_suite.empty()) {
      f.cipher_suites.push_back(std::string(rule.cipher_suite));
    }
    f.occurrence.location = loc;
    f.occurrence.section = detail::find_section_for_offset(binary, pos);
    f.occurrence.offset = pos;
    f.occurrence.method = DetectionMethod::ProtocolMarker;
    f.occurrence.confidence = Confidence::Medium;
    f.occurrence.context = "protocol marker \"" + std::string(rule.marker) + "\"";
    findings.push_back(std::move(f));
  }
  return findings;
}

}  // namespace bin_cbom
