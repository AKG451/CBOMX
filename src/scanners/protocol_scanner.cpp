#include "bin_cbom/scanners/protocol_scanner.hpp"
#include "scanner_utils.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <string_view>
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
      // TLS 1.3
      {"TLS_AES_256_GCM_SHA384", "TLS-1.3", "TLS 1.3", "1.3", "TLS_AES_256_GCM_SHA384"},
      {"TLS_AES_128_GCM_SHA256", "TLS-1.3", "TLS 1.3", "1.3", "TLS_AES_128_GCM_SHA256"},
      {"TLS_CHACHA20_POLY1305_SHA256", "TLS-1.3", "TLS 1.3", "1.3", "TLS_CHACHA20_POLY1305_SHA256"},
      {"TLSv1.3", "TLS-1.3", "TLS 1.3", "1.3", ""},

      // TLS 1.3 Hybrid PQC
      {"X25519MLKEM768", "TLS-1.3-PQC", "TLS 1.3 Hybrid PQC", "1.3", "X25519MLKEM768"},
      {"SecP256r1MLKEM768", "TLS-1.3-PQC", "TLS 1.3 Hybrid PQC", "1.3", "SecP256r1MLKEM768"},
      {"SecP384r1MLKEM1024", "TLS-1.3-PQC", "TLS 1.3 Hybrid PQC", "1.3", "SecP384r1MLKEM1024"},
      {"X25519Kyber768Draft00", "TLS-1.3-PQC", "TLS 1.3 Hybrid PQC", "1.3", "X25519Kyber768Draft00"},

      // TLS 1.2 Strong
      {"ECDHE-RSA-AES256-GCM-SHA384", "TLS-1.2", "TLS 1.2", "1.2", "ECDHE-RSA-AES256-GCM-SHA384"},
      {"ECDHE-ECDSA-AES256-GCM-SHA384", "TLS-1.2", "TLS 1.2", "1.2", "ECDHE-ECDSA-AES256-GCM-SHA384"},
      {"ECDHE-RSA-AES128-GCM-SHA256", "TLS-1.2", "TLS 1.2", "1.2", "ECDHE-RSA-AES128-GCM-SHA256"},
      {"ECDHE-ECDSA-AES128-GCM-SHA256", "TLS-1.2", "TLS 1.2", "1.2", "ECDHE-ECDSA-AES128-GCM-SHA256"},
      {"ECDHE-RSA-CHACHA20-POLY1305", "TLS-1.2", "TLS 1.2", "1.2", "ECDHE-RSA-CHACHA20-POLY1305"},
      {"ECDHE-ECDSA-CHACHA20-POLY1305", "TLS-1.2", "TLS 1.2", "1.2", "ECDHE-ECDSA-CHACHA20-POLY1305"},
      {"TLSv1.2", "TLS-1.2", "TLS 1.2", "1.2", ""},

      // Weak / Deprecated TLS & SSL versions / suites
      {"TLSv1.1", "TLS-1.1", "TLS 1.1", "1.1", ""},
      {"TLSv1.0", "TLS-1.0", "TLS 1.0", "1.0", ""},
      {"SSLv3", "SSL-3.0", "SSL 3.0", "SSL 3.0", ""},
      {"TLS_RSA_WITH_RC4_128_SHA", "TLS-1.2", "TLS 1.2", "1.2", "TLS_RSA_WITH_RC4_128_SHA"},
      {"TLS_RSA_WITH_RC4_128_MD5", "TLS-1.2", "TLS 1.2", "1.2", "TLS_RSA_WITH_RC4_128_MD5"},
      {"RC4-SHA", "TLS-1.2", "TLS 1.2", "1.2", "RC4-SHA"},
      {"RC4-MD5", "TLS-1.2", "TLS 1.2", "1.2", "RC4-MD5"},
      {"TLS_RSA_WITH_3DES_EDE_CBC_SHA", "TLS-1.2", "TLS 1.2", "1.2", "TLS_RSA_WITH_3DES_EDE_CBC_SHA"},
      {"DES-CBC3-SHA", "TLS-1.2", "TLS 1.2", "1.2", "DES-CBC3-SHA"},
      {"TLS_RSA_WITH_AES_128_CBC_SHA", "TLS-1.2", "TLS 1.2", "1.2", "TLS_RSA_WITH_AES_128_CBC_SHA"},
      {"TLS_RSA_WITH_AES_256_CBC_SHA", "TLS-1.2", "TLS 1.2", "1.2", "TLS_RSA_WITH_AES_256_CBC_SHA"},
      {"TLS_RSA_WITH_NULL_SHA", "TLS-1.0", "TLS 1.0", "1.0", "TLS_RSA_WITH_NULL_SHA"},
      {"TLS_RSA_WITH_EXPORT_RC4_40_MD5", "TLS-1.0", "TLS 1.0", "1.0", "TLS_RSA_WITH_EXPORT_RC4_40_MD5"},

      // SSH 2.0 / 1.x / PQC Hybrid
      {"SSH-2.0-", "SSH-2.0", "SSH 2.0", "2.0", ""},
      {"SSH-1.5-", "SSH-1.0", "SSH 1.0", "1.0", ""},
      {"SSH-1.99-", "SSH-1.0", "SSH 1.0", "1.0", ""},
      {"chacha20-poly1305@openssh.com", "SSH-2.0", "SSH 2.0", "2.0", "chacha20-poly1305@openssh.com"},
      {"sntrup761x25519-sha512@openssh.com", "SSH-2.0-PQC", "SSH 2.0 Hybrid PQC", "2.0", "sntrup761x25519-sha512@openssh.com"},
      {"mlkem768x25519-sha256", "SSH-2.0-PQC", "SSH 2.0 Hybrid PQC", "2.0", "mlkem768x25519-sha256"},
      {"mlkem768nistp256-sha256", "SSH-2.0-PQC", "SSH 2.0 Hybrid PQC", "2.0", "mlkem768nistp256-sha256"},
      {"mlkem1024nistp384-sha384", "SSH-2.0-PQC", "SSH 2.0 Hybrid PQC", "2.0", "mlkem1024nistp384-sha384"},
  };
  return rules;
}

struct ProtocolWuManberIndex {
  size_t min_len = 0;
  std::array<uint8_t, 65536> shift{};
  std::array<std::vector<size_t>, 65536> buckets;
};

const ProtocolWuManberIndex& get_protocol_index() {
  static const ProtocolWuManberIndex index = [] {
    ProtocolWuManberIndex idx;
    const auto& rules = get_protocol_rules();
    idx.min_len = rules.front().marker.size();
    for (const auto& r : rules) {
      idx.min_len = std::min(idx.min_len, r.marker.size());
    }
    const uint8_t max_shift = static_cast<uint8_t>(std::min<size_t>(idx.min_len - 1, 255));
    idx.shift.fill(max_shift);

    for (size_t ridx = 0; ridx < rules.size(); ++ridx) {
      const std::string_view m = rules[ridx].marker;
      for (size_t j = 0; j + 1 < idx.min_len; ++j) {
        const uint16_t k = static_cast<uint16_t>(static_cast<uint8_t>(m[j]) |
                                                 (static_cast<uint8_t>(m[j + 1]) << 8U));
        const uint8_t s = static_cast<uint8_t>((idx.min_len - 2) - j);
        if (s < idx.shift[k]) {
          idx.shift[k] = s;
        }
        if (j == idx.min_len - 2) {
          idx.buckets[k].push_back(ridx);
        }
      }
    }
    return idx;
  }();
  return index;
}

}  // namespace

std::vector<CryptoFinding> ProtocolScanner::scan(std::span<const uint8_t> data,
                                                 const ParsedBinary* binary,
                                                 std::string_view location) const {
  std::vector<CryptoFinding> findings;
  const auto& rules = get_protocol_rules();
  const auto& idx = get_protocol_index();
  if (data.size() < idx.min_len) return findings;

  const std::string loc = !location.empty() ? std::string(location)
                                            : (binary != nullptr ? binary->path : "");
  std::vector<uint8_t> matched(rules.size(), 0);

  const uint8_t* ptr = data.data();
  const size_t n = data.size();
  const size_t anchor_off = idx.min_len - 2;
  size_t pos = anchor_off;

  while (pos + 1 < n) {
    const uint16_t k = static_cast<uint16_t>(static_cast<unsigned>(ptr[pos]) |
                                             (static_cast<unsigned>(ptr[pos + 1]) << 8U));
    const uint8_t s = idx.shift[k];
    if (s > 0) {
      pos += s;
      continue;
    }

    const size_t start = pos - anchor_off;
    for (size_t ridx : idx.buckets[k]) {
      if (matched[ridx]) continue;
      const auto& rule = rules[ridx];
      if (start + rule.marker.size() > n) continue;
      if (std::memcmp(ptr + start, rule.marker.data(), rule.marker.size()) == 0) {
        matched[ridx] = 1;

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
        f.occurrence.section = detail::find_section_for_offset(binary, start);
        f.occurrence.offset = start;
        f.occurrence.method = DetectionMethod::ProtocolMarker;
        f.occurrence.confidence = Confidence::Medium;
        f.occurrence.context = "protocol marker \"" + std::string(rule.marker) + "\"";
        findings.push_back(std::move(f));
      }
    }
    ++pos;
  }

  return findings;
}

}  // namespace bin_cbom
