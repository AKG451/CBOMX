#include "bin_cbom/scanners/oid_scanner.hpp"
#include "bin_cbom/core/crypto_catalog.hpp"
#include "scanner_utils.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <limits>
#include <string_view>

namespace bin_cbom {

namespace {

void encode_vlq(uint64_t val, std::vector<uint8_t>& out) {
  uint8_t stack[10];
  size_t count = 0;
  stack[count++] = static_cast<uint8_t>(val & 0x7fU);
  val >>= 7;
  while (val > 0) {
    stack[count++] = static_cast<uint8_t>((val & 0x7fU) | 0x80U);
    val >>= 7;
  }
  while (count > 0) {
    out.push_back(stack[--count]);
  }
}

bool is_oid_boundary(uint8_t ch) {
  return !(std::isdigit(ch) || ch == '.');
}

}  // namespace

std::vector<uint8_t> OidScanner::encode_der_oid(std::string_view dotted_oid) {
  if (dotted_oid.empty()) return {};

  std::vector<uint64_t> arcs;
  arcs.reserve(16);
  size_t seg_start = 0;
  for (size_t i = 0; i <= dotted_oid.size(); ++i) {
    if (i == dotted_oid.size() || dotted_oid[i] == '.') {
      if (i == seg_start) return {};
      uint64_t val = 0;
      for (size_t j = seg_start; j < i; ++j) {
        const unsigned char c = static_cast<unsigned char>(dotted_oid[j]);
        if (!std::isdigit(c)) return {};
        const uint64_t digit = static_cast<uint64_t>(c - '0');
        if (val > (std::numeric_limits<uint64_t>::max() - digit) / 10ULL) {
          return {};
        }
        val = val * 10ULL + digit;
      }
      arcs.push_back(val);
      seg_start = i + 1;
    }
  }

  if (arcs.size() < 2 || arcs[0] > 2ULL || (arcs[0] < 2ULL && arcs[1] >= 40ULL)) {
    return {};
  }
  const uint64_t first_base = arcs[0] * 40ULL;
  if (arcs[1] > std::numeric_limits<uint64_t>::max() - first_base) {
    return {};
  }

  std::vector<uint8_t> body;
  body.reserve(arcs.size() * 2);
  encode_vlq(first_base + arcs[1], body);
  for (size_t i = 2; i < arcs.size(); ++i) {
    encode_vlq(arcs[i], body);
  }
  if (body.size() >= 128) return {};

  std::vector<uint8_t> der;
  der.reserve(2 + body.size());
  der.push_back(0x06);
  der.push_back(static_cast<uint8_t>(body.size()));
  der.insert(der.end(), body.begin(), body.end());
  return der;
}

OidScanner::OidScanner() : der_buckets_(256) {
  const auto& catalog = CryptoCatalog::instance();
  for (const auto& [oid, algo_id] : catalog.oid_index()) {
    ascii_patterns_.push_back({algo_id, oid});
    auto der = encode_der_oid(oid);
    // Require at least 3 content bytes (total >= 5 bytes) to support Ed25519/Ed448/X25519/X448
    if (der.size() >= 5) {
      const size_t idx = der_patterns_.size();
      der_buckets_[der[2]].push_back(idx);
      der_patterns_.push_back({algo_id, oid, std::move(der)});
    }
  }
  std::sort(ascii_patterns_.begin(), ascii_patterns_.end(),
            [](const AsciiPattern& a, const AsciiPattern& b) { return a.oid < b.oid; });
}

std::vector<CryptoFinding> OidScanner::scan(std::span<const uint8_t> data,
                                            const ParsedBinary* binary,
                                            std::string_view location) const {
  std::vector<CryptoFinding> findings;
  if (data.size() < 5) return findings;

  const auto& catalog = CryptoCatalog::instance();
  const std::string loc = !location.empty() ? std::string(location)
                                            : (binary != nullptr ? binary->path : "");
  std::vector<uint8_t> seen_der(der_patterns_.size(), 0);
  std::vector<uint8_t> seen_ascii(ascii_patterns_.size(), 0);

  const uint8_t* ptr = data.data();
  const size_t n = data.size();

  // 1. Scan for DER-encoded OID TLVs: 0x06 <len> <content...> using memchr on 0x06
  size_t pos = 0;
  while (pos + 4 < n) {
    const void* found = std::memchr(ptr + pos, 0x06, n - 4 - pos);
    if (found == nullptr) break;
    const size_t i = static_cast<size_t>(static_cast<const uint8_t*>(found) - ptr);
    const uint8_t len = ptr[i + 1];
    if (len >= 3 && len <= 32 && i + 2 + static_cast<size_t>(len) <= n) {
      const auto& bucket = der_buckets_[ptr[i + 2]];
      for (size_t pidx : bucket) {
        const auto& pat = der_patterns_[pidx];
        if (pat.der_bytes.size() != static_cast<size_t>(2 + len)) continue;
        if (std::memcmp(ptr + i + 2, pat.der_bytes.data() + 2, len) == 0) {
          if (!seen_der[pidx]) {
            seen_der[pidx] = 1;
            const auto algo = catalog.find_by_id(pat.algo_id);
            CryptoFinding f;
            f.asset_id = pat.algo_id;
            f.asset_type = CryptoAssetType::Algorithm;
            f.name = algo.has_value() ? algo->name : pat.algo_id;
            f.oid = pat.oid;
            f.confidence = Confidence::High;
            f.occurrence.location = loc;
            f.occurrence.section = detail::find_section_for_offset(binary, i);
            f.occurrence.offset = i;
            f.occurrence.method = DetectionMethod::Asn1OidDer;
            f.occurrence.confidence = Confidence::High;
            f.occurrence.context = "DER ASN.1 OID " + pat.oid;
            findings.push_back(std::move(f));
          }
          break;
        }
      }
    }
    pos = i + 1;
  }

  // 2. Scan for ASCII dotted OIDs (e.g., "2.16.840.1.101.3.4.4.2") using memchr on '.'
  pos = 1;
  while (pos + 4 < n) {
    const void* found = std::memchr(ptr + pos, '.', n - 4 - pos);
    if (found == nullptr) break;
    const size_t dot_pos = static_cast<size_t>(static_cast<const uint8_t*>(found) - ptr);
    const uint8_t first_ch = ptr[dot_pos - 1];
    if ((first_ch != '0' && first_ch != '1' && first_ch != '2') ||
        (dot_pos >= 2 && !is_oid_boundary(ptr[dot_pos - 2]))) {
      pos = dot_pos + 1;
      continue;
    }

    const size_t i = dot_pos - 1;
    size_t end = i;
    int dots = 0;
    while (end < n && (end - i) < 64 && (std::isdigit(ptr[end]) || ptr[end] == '.')) {
      if (ptr[end] == '.') ++dots;
      ++end;
    }
    if (dots < 3) {
      pos = std::max(dot_pos + 1, end);
      continue;
    }
    while (end > i && ptr[end - 1] == '.') --end;
    if (end < n && !is_oid_boundary(ptr[end])) {
      pos = std::max(dot_pos + 1, end);
      continue;
    }

    const std::string_view candidate(reinterpret_cast<const char*>(ptr + i), end - i);
    const auto it = std::lower_bound(
        ascii_patterns_.begin(), ascii_patterns_.end(), candidate,
        [](const AsciiPattern& p, std::string_view key) { return p.oid < key; });
    if (it != ascii_patterns_.end() && it->oid == candidate) {
      const size_t pidx = static_cast<size_t>(it - ascii_patterns_.begin());
      if (!seen_ascii[pidx]) {
        seen_ascii[pidx] = 1;
        const auto algo = catalog.find_by_id(it->algo_id);
        CryptoFinding f;
        f.asset_id = it->algo_id;
        f.asset_type = CryptoAssetType::Algorithm;
        f.name = algo.has_value() ? algo->name : it->algo_id;
        f.oid = std::string(candidate);
        f.confidence = Confidence::High;
        f.occurrence.location = loc;
        f.occurrence.section = detail::find_section_for_offset(binary, i);
        f.occurrence.offset = i;
        f.occurrence.method = DetectionMethod::Asn1OidAscii;
        f.occurrence.confidence = Confidence::High;
        f.occurrence.context = "ASCII OID string \"" + f.oid + "\"";
        findings.push_back(std::move(f));
      }
    }
    pos = std::max(dot_pos + 1, end);
  }

  return findings;
}

}  // namespace bin_cbom
