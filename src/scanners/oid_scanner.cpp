#include "bin_cbom/scanners/oid_scanner.hpp"
#include "bin_cbom/core/crypto_catalog.hpp"
#include "scanner_utils.hpp"

#include <cctype>
#include <cstring>
#include <sstream>
#include <unordered_set>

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
  std::vector<uint64_t> arcs;
  std::string token;
  for (size_t i = 0; i <= dotted_oid.size(); ++i) {
    if (i == dotted_oid.size() || dotted_oid[i] == '.') {
      if (token.empty()) return {};
      uint64_t val = 0;
      for (char c : token) {
        if (!std::isdigit(static_cast<unsigned char>(c))) return {};
        val = val * 10 + static_cast<uint64_t>(c - '0');
      }
      arcs.push_back(val);
      token.clear();
    } else {
      token.push_back(dotted_oid[i]);
    }
  }
  if (arcs.size() < 2) return {};

  std::vector<uint8_t> body;
  body.push_back(static_cast<uint8_t>(arcs[0] * 40 + arcs[1]));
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
    // Require at least 4 content bytes (total >= 6 bytes) to eliminate random 2-3 byte hits
    if (der.size() >= 6) {
      const size_t idx = der_patterns_.size();
      der_buckets_[der[2]].push_back(idx);
      der_patterns_.push_back({algo_id, oid, std::move(der)});
    }
  }
}

std::vector<CryptoFinding> OidScanner::scan(std::span<const uint8_t> data,
                                            const ParsedBinary* binary,
                                            std::string_view location) const {
  std::vector<CryptoFinding> findings;
  if (data.size() < 6) return findings;

  const auto& catalog = CryptoCatalog::instance();
  const std::string loc = !location.empty() ? std::string(location)
                                            : (binary != nullptr ? binary->path : "");
  std::unordered_set<std::string> seen;

  // 1. Scan for DER-encoded OID TLVs: 0x06 <len> <content...>
  for (size_t i = 0; i + 5 < data.size(); ++i) {
    if (data[i] != 0x06) continue;
    const uint8_t len = data[i + 1];
    if (len < 4 || len > 32 || i + 2 + len > data.size()) continue;

    const auto& bucket = der_buckets_[data[i + 2]];
    for (size_t pidx : bucket) {
      const auto& pat = der_patterns_[pidx];
      if (pat.der_bytes.size() != static_cast<size_t>(2 + len)) continue;
      if (std::memcmp(data.data() + i + 2, pat.der_bytes.data() + 2, len) == 0) {
        const std::string dedup = "der|" + pat.algo_id + "|" + pat.oid;
        if (!seen.insert(dedup).second) break;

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
        break;
      }
    }
  }

  // 2. Scan for ASCII dotted OIDs (e.g., "2.16.840.1.101.3.4.4.2")
  // Fast anchor scan on '.' characters
  for (size_t i = 0; i < data.size(); ++i) {
    if (!std::isdigit(data[i])) continue;
    // Only consider potential OID starts ("0.", "1.", "2.") preceded by a non-digit/non-dot
    if ((data[i] != '0' && data[i] != '1' && data[i] != '2') || i + 5 >= data.size() ||
        data[i + 1] != '.') {
      continue;
    }
    if (i > 0 && !is_oid_boundary(data[i - 1])) continue;

    // Extract candidate dotted OID string up to 64 chars
    size_t end = i;
    int dots = 0;
    while (end < data.size() && (end - i) < 64 &&
           (std::isdigit(data[end]) || data[end] == '.')) {
      if (data[end] == '.') ++dots;
      ++end;
    }
    if (dots < 3) {
      i = end;
      continue;
    }
    // Trim trailing dot if sentence punctuation
    while (end > i && data[end - 1] == '.') --end;
    if (end < data.size() && !is_oid_boundary(data[end])) {
      i = end;
      continue;
    }

    const std::string candidate(reinterpret_cast<const char*>(data.data() + i), end - i);
    if (auto algo = catalog.find_by_oid(candidate)) {
      const std::string dedup = "ascii|" + algo->id + "|" + candidate;
      if (seen.insert(dedup).second) {
        CryptoFinding f;
        f.asset_id = algo->id;
        f.asset_type = CryptoAssetType::Algorithm;
        f.name = algo->name;
        f.oid = candidate;
        f.confidence = Confidence::High;
        f.occurrence.location = loc;
        f.occurrence.section = detail::find_section_for_offset(binary, i);
        f.occurrence.offset = i;
        f.occurrence.method = DetectionMethod::Asn1OidAscii;
        f.occurrence.confidence = Confidence::High;
        f.occurrence.context = "ASCII OID string \"" + candidate + "\"";
        findings.push_back(std::move(f));
      }
    }
    i = end;
  }

  return findings;
}

}  // namespace bin_cbom
