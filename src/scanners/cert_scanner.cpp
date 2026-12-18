#include "bin_cbom/scanners/cert_scanner.hpp"
#include "bin_cbom/core/crypto_catalog.hpp"
#include "bin_cbom/core/sha256.hpp"
#include "scanner_utils.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <iomanip>
#include <sstream>
#include <unordered_set>

namespace bin_cbom {

namespace {

struct DerTlv {
  uint8_t tag = 0;
  size_t header_len = 0;
  std::span<const uint8_t> content;
  std::span<const uint8_t> full;
};

std::optional<DerTlv> read_der_tlv(std::span<const uint8_t> data, size_t offset) {
  if (offset + 2 > data.size()) return std::nullopt;
  const uint8_t tag = data[offset];
  const uint8_t len_b = data[offset + 1];
  size_t content_len = 0;
  size_t hdr_len = 2;

  if ((len_b & 0x80U) == 0) {
    content_len = len_b;
  } else {
    const uint8_t num_octets = static_cast<uint8_t>(len_b & 0x7fU);
    if (num_octets == 0 || num_octets > 4 || offset + 2 + num_octets > data.size()) {
      return std::nullopt;
    }
    for (uint8_t i = 0; i < num_octets; ++i) {
      content_len = (content_len << 8) | data[offset + 2 + i];
    }
    hdr_len = 2 + num_octets;
  }

  if (content_len > data.size() - (offset + hdr_len)) return std::nullopt;
  DerTlv tlv;
  tlv.tag = tag;
  tlv.header_len = hdr_len;
  tlv.content = data.subspan(offset + hdr_len, content_len);
  tlv.full = data.subspan(offset, hdr_len + content_len);
  return tlv;
}

std::string decode_oid_bytes(std::span<const uint8_t> bytes) {
  if (bytes.empty()) return "";
  std::ostringstream oss;
  const uint8_t first = bytes[0];
  oss << static_cast<unsigned>(first / 40) << '.' << static_cast<unsigned>(first % 40);
  uint64_t val = 0;
  bool in_vlq = false;
  for (size_t i = 1; i < bytes.size(); ++i) {
    const uint8_t b = bytes[i];
    val = (val << 7) | (b & 0x7fU);
    in_vlq = true;
    if ((b & 0x80U) == 0) {
      oss << '.' << val;
      val = 0;
      in_vlq = false;
    }
  }
  if (in_vlq) return "";
  return oss.str();
}

std::string hex_str(std::span<const uint8_t> bytes) {
  std::ostringstream oss;
  oss << std::hex << std::setfill('0');
  for (uint8_t b : bytes) oss << std::setw(2) << static_cast<unsigned>(b);
  return oss.str();
}

std::string parse_dn(std::span<const uint8_t> name_seq) {
  std::vector<std::string> parts;
  size_t pos = 0;
  while (pos < name_seq.size()) {
    auto rdn_set = read_der_tlv(name_seq, pos);
    if (!rdn_set || rdn_set->tag != 0x31) break;
    pos += rdn_set->full.size();

    size_t rpos = 0;
    while (rpos < rdn_set->content.size()) {
      auto atv = read_der_tlv(rdn_set->content, rpos);
      if (!atv || atv->tag != 0x30) break;
      rpos += atv->full.size();

      auto oid_tlv = read_der_tlv(atv->content, 0);
      if (!oid_tlv || oid_tlv->tag != 0x06) continue;
      auto val_tlv = read_der_tlv(atv->content, oid_tlv->full.size());
      if (!val_tlv) continue;

      const std::string oid = decode_oid_bytes(oid_tlv->content);
      std::string attr = oid;
      if (oid == "2.5.4.3") attr = "CN";
      else if (oid == "2.5.4.10") attr = "O";
      else if (oid == "2.5.4.11") attr = "OU";
      else if (oid == "2.5.4.6") attr = "C";
      else if (oid == "2.5.4.7") attr = "L";
      else if (oid == "2.5.4.8") attr = "ST";

      const std::string val(reinterpret_cast<const char*>(val_tlv->content.data()),
                            val_tlv->content.size());
      parts.push_back(attr + "=" + val);
    }
  }
  std::string out;
  for (size_t i = 0; i < parts.size(); ++i) {
    if (i > 0) out += ", ";
    out += parts[i];
  }
  return out;
}

std::string format_asn1_time(const DerTlv& tlv) {
  const std::string s(reinterpret_cast<const char*>(tlv.content.data()), tlv.content.size());
  if (tlv.tag == 0x17 && s.size() >= 12) {  // UTCTime: YYMMDDHHMMSSZ
    const int yy = std::stoi(s.substr(0, 2));
    const std::string yyyy = (yy >= 50 ? "19" : "20") + s.substr(0, 2);
    return yyyy + "-" + s.substr(2, 2) + "-" + s.substr(4, 2) + "T" + s.substr(6, 2) + ":" +
           s.substr(8, 2) + ":" + s.substr(10, 2) + "Z";
  }
  if (tlv.tag == 0x18 && s.size() >= 14) {  // GeneralizedTime: YYYYMMDDHHMMSSZ
    return s.substr(0, 4) + "-" + s.substr(4, 2) + "-" + s.substr(6, 2) + "T" + s.substr(8, 2) +
           ":" + s.substr(10, 2) + ":" + s.substr(12, 2) + "Z";
  }
  return s;
}

std::string map_sig_oid_name(const std::string& oid) {
  if (oid == "1.2.840.113549.1.1.11") return "sha256WithRSAEncryption";
  if (oid == "1.2.840.113549.1.1.12") return "sha384WithRSAEncryption";
  if (oid == "1.2.840.113549.1.1.13") return "sha512WithRSAEncryption";
  if (oid == "1.2.840.113549.1.1.5") return "sha1WithRSAEncryption";
  if (oid == "1.2.840.113549.1.1.4") return "md5WithRSAEncryption";
  if (oid == "1.2.840.10045.4.3.2") return "ecdsa-with-SHA256";
  if (oid == "1.2.840.10045.4.3.3") return "ecdsa-with-SHA384";
  if (oid == "1.2.840.10045.4.3.4") return "ecdsa-with-SHA512";
  if (oid == "1.3.101.112") return "Ed25519";
  if (auto algo = CryptoCatalog::instance().find_by_oid(oid)) return algo->name;
  return oid;
}

int infer_rsa_bits_from_spki_bitstring(std::span<const uint8_t> bitstr) {
  if (bitstr.size() < 4) return 0;
  // First byte is unused bits (0), followed by RSAPublicKey SEQUENCE { modulus INTEGER, ... }
  auto rsa_seq = read_der_tlv(bitstr, 1);
  if (!rsa_seq || rsa_seq->tag != 0x30) return 0;
  auto mod_int = read_der_tlv(rsa_seq->content, 0);
  if (!mod_int || mod_int->tag != 0x02 || mod_int->content.empty()) return 0;
  size_t mod_bytes = mod_int->content.size();
  if (mod_int->content[0] == 0x00 && mod_bytes > 1) --mod_bytes;
  return static_cast<int>(mod_bytes * 8);
}

void scan_der_certs_in_buffer(std::span<const uint8_t> buf, std::string_view loc,
                              const ParsedBinary* binary, uint64_t base_offset,
                              std::unordered_set<std::string>& seen_fp,
                              std::vector<CryptoFinding>& out) {
  for (size_t i = 0; i + 16 < buf.size(); ++i) {
    if (buf[i] != 0x30 || (buf[i + 1] != 0x82 && buf[i + 1] != 0x81)) continue;
    auto outer = read_der_tlv(buf, i);
    if (!outer || outer->full.size() < 64 || outer->full.size() > 16384) continue;
    if (auto cert = CertScanner::parse_x509_der(outer->full)) {
      if (!seen_fp.insert(cert->sha256_fingerprint).second) {
        i += outer->full.size() - 1;
        continue;
      }
      CryptoFinding f;
      f.asset_id = "X509-" + cert->sha256_fingerprint.substr(0, 12);
      f.asset_type = CryptoAssetType::Certificate;
      f.name = cert->subject.empty() ? "X.509 Certificate" : cert->subject;
      f.confidence = Confidence::High;
      f.occurrence.location = std::string(loc);
      f.occurrence.section = detail::find_section_for_offset(binary, base_offset + i);
      f.occurrence.offset = base_offset + i;
      f.occurrence.method = DetectionMethod::EmbeddedCertificate;
      f.occurrence.confidence = Confidence::High;
      f.occurrence.context = "DER X.509 certificate (issuer=" + cert->issuer + ")";
      f.certificate = std::move(*cert);
      out.push_back(std::move(f));
      i += outer->full.size() - 1;
    }
  }
}

}  // namespace

std::optional<std::vector<uint8_t>> CertScanner::base64_decode(std::string_view input) {
  static constexpr std::array<int8_t, 256> kDec = [] {
    std::array<int8_t, 256> t{};
    t.fill(-1);
    for (size_t i = 0; i < 26; ++i) {
      t[static_cast<size_t>('A') + i] = static_cast<int8_t>(i);
      t[static_cast<size_t>('a') + i] = static_cast<int8_t>(26 + i);
    }
    for (size_t i = 0; i < 10; ++i) {
      t[static_cast<size_t>('0') + i] = static_cast<int8_t>(52 + i);
    }
    t[static_cast<size_t>('+')] = 62;
    t[static_cast<size_t>('/')] = 63;
    return t;
  }();

  std::vector<uint8_t> out;
  uint32_t val = 0;
  int valb = -8;
  for (char raw_c : input) {
    const unsigned char c = static_cast<unsigned char>(raw_c);
    if (std::isspace(c)) continue;
    if (c == '=') break;
    const int8_t d = kDec[c];
    if (d == -1) return std::nullopt;
    val = (val << 6) + static_cast<uint32_t>(d);
    valb += 6;
    if (valb >= 0) {
      out.push_back(static_cast<uint8_t>((val >> valb) & 0xffU));
      valb -= 8;
    }
  }
  return out;
}

std::optional<CertificateInfo> CertScanner::parse_x509_der(std::span<const uint8_t> der) {
  auto cert_seq = read_der_tlv(der, 0);
  if (!cert_seq || cert_seq->tag != 0x30 || cert_seq->full.size() != der.size()) {
    return std::nullopt;
  }

  size_t pos = 0;
  auto tbs = read_der_tlv(cert_seq->content, pos);
  if (!tbs || tbs->tag != 0x30) return std::nullopt;
  pos += tbs->full.size();

  auto sig_alg = read_der_tlv(cert_seq->content, pos);
  if (!sig_alg || sig_alg->tag != 0x30) return std::nullopt;
  pos += sig_alg->full.size();

  auto sig_val = read_der_tlv(cert_seq->content, pos);
  if (!sig_val || sig_val->tag != 0x03) return std::nullopt;

  // Walk TBSCertificate
  size_t tpos = 0;
  auto first = read_der_tlv(tbs->content, tpos);
  if (!first) return std::nullopt;
  if (first->tag == 0xA0) {  // [0] EXPLICIT version
    tpos += first->full.size();
  }

  auto serial = read_der_tlv(tbs->content, tpos);
  if (!serial || serial->tag != 0x02) return std::nullopt;
  tpos += serial->full.size();

  auto tbs_sig_alg = read_der_tlv(tbs->content, tpos);
  if (!tbs_sig_alg || tbs_sig_alg->tag != 0x30) return std::nullopt;
  tpos += tbs_sig_alg->full.size();

  auto issuer = read_der_tlv(tbs->content, tpos);
  if (!issuer || issuer->tag != 0x30) return std::nullopt;
  tpos += issuer->full.size();

  auto validity = read_der_tlv(tbs->content, tpos);
  if (!validity || validity->tag != 0x30) return std::nullopt;
  tpos += validity->full.size();

  auto subject = read_der_tlv(tbs->content, tpos);
  if (!subject || subject->tag != 0x30) return std::nullopt;
  tpos += subject->full.size();

  auto spki = read_der_tlv(tbs->content, tpos);
  if (!spki || spki->tag != 0x30) return std::nullopt;

  CertificateInfo info;
  info.serial_hex = hex_str(serial->content);
  info.sha256_fingerprint = Sha256::hex_digest(der);
  info.issuer = parse_dn(issuer->content);
  info.subject = parse_dn(subject->content);

  // Signature algorithm OID
  if (auto sig_oid = read_der_tlv(sig_alg->content, 0); sig_oid && sig_oid->tag == 0x06) {
    info.signature_algorithm = map_sig_oid_name(decode_oid_bytes(sig_oid->content));
  }

  // Validity dates
  if (auto nb = read_der_tlv(validity->content, 0)) {
    info.not_before = format_asn1_time(*nb);
    if (auto na = read_der_tlv(validity->content, nb->full.size())) {
      info.not_after = format_asn1_time(*na);
    }
  }

  // SubjectPublicKeyInfo
  if (auto alg_id = read_der_tlv(spki->content, 0); alg_id && alg_id->tag == 0x30) {
    if (auto pk_oid = read_der_tlv(alg_id->content, 0); pk_oid && pk_oid->tag == 0x06) {
      const std::string oid_str = decode_oid_bytes(pk_oid->content);
      if (auto algo = CryptoCatalog::instance().find_by_oid(oid_str)) {
        info.public_key_algorithm = algo->id;
      } else {
        info.public_key_algorithm = oid_str;
      }
      // Check curve parameter OID if EC
      if (oid_str == "1.2.840.10045.2.1") {
        if (auto param = read_der_tlv(alg_id->content, pk_oid->full.size());
            param && param->tag == 0x06) {
          const std::string curve_oid = decode_oid_bytes(param->content);
          if (auto calgo = CryptoCatalog::instance().find_by_oid(curve_oid)) {
            info.public_key_algorithm = calgo->id;
            if (!calgo->parameter_set.empty()) {
              info.public_key_bits = std::stoi(calgo->parameter_set);
            }
          }
        }
      }
    }
    if (auto spk_bits = read_der_tlv(spki->content, alg_id->full.size());
        spk_bits && spk_bits->tag == 0x03 && info.public_key_algorithm == "RSA") {
      info.public_key_bits = infer_rsa_bits_from_spki_bitstring(spk_bits->content);
    }
  }

  return info;
}

std::vector<CryptoFinding> CertScanner::scan(std::span<const uint8_t> data,
                                             const ParsedBinary* binary,
                                             std::string_view location) const {
  std::vector<CryptoFinding> findings;
  const std::string loc = !location.empty() ? std::string(location)
                                            : (binary != nullptr ? binary->path : "");
  std::unordered_set<std::string> seen_fp;

  // 1. Scan PEM blocks
  const std::string_view text(reinterpret_cast<const char*>(data.data()), data.size());
  size_t pos = 0;
  while ((pos = text.find("-----BEGIN ", pos)) != std::string_view::npos) {
    const size_t hdr_end = text.find("-----", pos + 11);
    if (hdr_end == std::string_view::npos || (hdr_end - (pos + 11)) > 64) {
      pos += 11;
      continue;
    }
    const std::string label(text.substr(pos + 11, hdr_end - (pos + 11)));
    const std::string end_marker = "-----END " + label + "-----";
    const size_t end_pos = text.find(end_marker, hdr_end + 5);
    if (end_pos == std::string_view::npos) {
      pos = hdr_end + 5;
      continue;
    }

    if (label == "CERTIFICATE") {
      const std::string_view b64 = text.substr(hdr_end + 5, end_pos - (hdr_end + 5));
      if (auto der = base64_decode(b64)) {
        if (auto cert = parse_x509_der(*der)) {
          if (seen_fp.insert(cert->sha256_fingerprint).second) {
            CryptoFinding f;
            f.asset_id = "X509-" + cert->sha256_fingerprint.substr(0, 12);
            f.asset_type = CryptoAssetType::Certificate;
            f.name = cert->subject.empty() ? "X.509 Certificate" : cert->subject;
            f.confidence = Confidence::High;
            f.occurrence.location = loc;
            f.occurrence.section = detail::find_section_for_offset(binary, pos);
            f.occurrence.offset = pos;
            f.occurrence.method = DetectionMethod::EmbeddedCertificate;
            f.occurrence.confidence = Confidence::High;
            f.occurrence.context = "PEM X.509 certificate (issuer=" + cert->issuer + ")";
            f.certificate = std::move(*cert);
            findings.push_back(std::move(f));
          }
        }
      }
    } else if (label.find("KEY") != std::string::npos) {
      CryptoFinding f;
      f.asset_id = "PEM-" + label;
      f.asset_type = CryptoAssetType::RelatedCryptoMaterial;
      f.name = "Embedded " + label;
      f.confidence = Confidence::High;
      f.occurrence.location = loc;
      f.occurrence.section = detail::find_section_for_offset(binary, pos);
      f.occurrence.offset = pos;
      f.occurrence.method = DetectionMethod::EmbeddedKeyMaterial;
      f.occurrence.confidence = Confidence::High;
      f.occurrence.context = "Embedded PEM block: " + label;
      KeyMaterialInfo km;
      km.format = "PEM";
      km.label = label;
      km.type = (label.find("PUBLIC") != std::string::npos) ? "public-key" : "private-key";
      f.key_material = std::move(km);
      findings.push_back(std::move(f));
    }

    pos = end_pos + end_marker.size();
  }

  // 2. Scan raw binary for DER X.509 certificates
  scan_der_certs_in_buffer(data, loc, binary, 0, seen_fp, findings);

  // 3. Scan Authenticode PKCS#7 / embedded blobs if ParsedBinary provided
  if (binary != nullptr) {
    for (const auto& blob : binary->embedded_blobs) {
      scan_der_certs_in_buffer(blob.data, loc, binary, blob.file_offset, seen_fp, findings);
    }
  }

  return findings;
}

}  // namespace bin_cbom
