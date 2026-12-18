#include "bin_cbom/containers/archive_reader.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <sstream>
#include <zlib.h>

#ifdef BIN_CBOM_HAS_ZSTD
#include <zstd.h>
#endif

#ifdef BIN_CBOM_HAS_LZMA
#include <lzma.h>
#endif

namespace bin_cbom {

namespace {

uint64_t parse_tar_number(const uint8_t* ptr, size_t len) {
  if (len == 0) return 0;
  // GNU base-256 encoding if high bit is set
  if ((ptr[0] & 0x80U) != 0) {
    uint64_t val = ptr[0] & 0x7fU;
    for (size_t i = 1; i < len; ++i) {
      val = (val << 8) | ptr[i];
    }
    return val;
  }
  uint64_t val = 0;
  for (size_t i = 0; i < len; ++i) {
    const char c = static_cast<char>(ptr[i]);
    if (c == '\0' || c == ' ') {
      if (val > 0) break;
      continue;
    }
    if (c >= '0' && c <= '7') {
      val = (val << 3) | static_cast<uint64_t>(c - '0');
    } else {
      break;
    }
  }
  return val;
}

bool is_zero_block(const uint8_t* blk) {
  for (size_t i = 0; i < 512; ++i) {
    if (blk[i] != 0) return false;
  }
  return true;
}

std::optional<std::string> extract_pax_path(std::span<const uint8_t> pax_data) {
  std::string_view sv(reinterpret_cast<const char*>(pax_data.data()), pax_data.size());
  size_t pos = 0;
  while (pos < sv.size()) {
    const size_t sp = sv.find(' ', pos);
    if (sp == std::string_view::npos) break;
    size_t rec_len = 0;
    try {
      rec_len = static_cast<size_t>(std::stoul(std::string(sv.substr(pos, sp - pos))));
    } catch (...) {
      break;
    }
    if (rec_len == 0 || pos + rec_len > sv.size()) break;
    const std::string_view rec = sv.substr(sp + 1, pos + rec_len - (sp + 1));
    if (rec.rfind("path=", 0) == 0) {
      std::string p(rec.substr(5));
      if (!p.empty() && p.back() == '\n') p.pop_back();
      return p;
    }
    pos += rec_len;
  }
  return std::nullopt;
}

std::optional<std::vector<uint8_t>> decompress_zlib_internal(std::span<const uint8_t> data,
                                                             int window_bits,
                                                             size_t max_output_bytes) {
  z_stream zs{};
  if (inflateInit2(&zs, window_bits) != Z_OK) return std::nullopt;

  std::vector<uint8_t> out;
  uint8_t chunk[65536];
  zs.next_in = const_cast<Bytef*>(data.data());
  zs.avail_in = static_cast<uInt>(data.size());

  int ret = Z_OK;
  do {
    zs.next_out = chunk;
    zs.avail_out = sizeof(chunk);
    ret = inflate(&zs, Z_NO_FLUSH);
    if (ret != Z_OK && ret != Z_STREAM_END) {
      inflateEnd(&zs);
      return std::nullopt;
    }
    const size_t produced = sizeof(chunk) - zs.avail_out;
    if (out.size() + produced > max_output_bytes) {
      inflateEnd(&zs);
      return std::nullopt;
    }
    out.insert(out.end(), chunk, chunk + produced);
  } while (ret != Z_STREAM_END && zs.avail_in > 0);

  inflateEnd(&zs);
  if (out.empty() && !data.empty() && ret != Z_STREAM_END) return std::nullopt;
  return out;
}

}  // namespace

CompressionType ArchiveReader::sniff_compression(std::span<const uint8_t> data) {
  if (data.size() >= 2 && data[0] == 0x1f && data[1] == 0x8b) {
    return CompressionType::Gzip;
  }
  if (data.size() >= 4 && data[0] == 0x28 && data[1] == 0xb5 && data[2] == 0x2f &&
      data[3] == 0xfd) {
    return CompressionType::Zstd;
  }
  if (data.size() >= 6 && data[0] == 0xfd && data[1] == 0x37 && data[2] == 0x7a &&
      data[3] == 0x58 && data[4] == 0x5a && data[5] == 0x00) {
    return CompressionType::Xz;
  }
  if (data.size() >= 2 && data[0] == 0x78 &&
      (data[1] == 0x01 || data[1] == 0x5e || data[1] == 0x9c || data[1] == 0xda)) {
    return CompressionType::Zlib;
  }
  return CompressionType::None;
}

std::optional<std::vector<uint8_t>> ArchiveReader::decompress(std::span<const uint8_t> data,
                                                              CompressionType type,
                                                              size_t max_output_bytes) {
  if (type == CompressionType::None) {
    return std::vector<uint8_t>(data.begin(), data.end());
  }
  if (type == CompressionType::Gzip) {
    return decompress_zlib_internal(data, 16 + MAX_WBITS, max_output_bytes);
  }
  if (type == CompressionType::Zlib) {
    return decompress_zlib_internal(data, MAX_WBITS, max_output_bytes);
  }
#ifdef BIN_CBOM_HAS_ZSTD
  if (type == CompressionType::Zstd) {
    ZSTD_DStream* dstream = ZSTD_createDStream();
    if (!dstream) return std::nullopt;
    ZSTD_initDStream(dstream);

    std::vector<uint8_t> out;
    std::vector<uint8_t> chunk(ZSTD_DStreamOutSize());
    ZSTD_inBuffer in_buf{data.data(), data.size(), 0};
    while (in_buf.pos < in_buf.size) {
      ZSTD_outBuffer out_buf{chunk.data(), chunk.size(), 0};
      const size_t res = ZSTD_decompressStream(dstream, &out_buf, &in_buf);
      if (ZSTD_isError(res)) {
        ZSTD_freeDStream(dstream);
        return std::nullopt;
      }
      if (out.size() + out_buf.pos > max_output_bytes) {
        ZSTD_freeDStream(dstream);
        return std::nullopt;
      }
      out.insert(out.end(), chunk.data(), chunk.data() + out_buf.pos);
    }
    ZSTD_freeDStream(dstream);
    return out;
  }
#endif
#ifdef BIN_CBOM_HAS_LZMA
  if (type == CompressionType::Xz) {
    lzma_stream strm = LZMA_STREAM_INIT;
    if (lzma_stream_decoder(&strm, UINT64_MAX, 0) != LZMA_OK) return std::nullopt;

    std::vector<uint8_t> out;
    uint8_t chunk[65536];
    strm.next_in = data.data();
    strm.avail_in = data.size();
    lzma_action action = LZMA_FINISH;
    lzma_ret ret = LZMA_OK;

    do {
      strm.next_out = chunk;
      strm.avail_out = sizeof(chunk);
      ret = lzma_code(&strm, action);
      if (ret != LZMA_OK && ret != LZMA_STREAM_END) {
        lzma_end(&strm);
        return std::nullopt;
      }
      const size_t produced = sizeof(chunk) - strm.avail_out;
      if (out.size() + produced > max_output_bytes) {
        lzma_end(&strm);
        return std::nullopt;
      }
      out.insert(out.end(), chunk, chunk + produced);
    } while (ret != LZMA_STREAM_END);

    lzma_end(&strm);
    return out;
  }
#endif
  return std::nullopt;
}

std::string ArchiveReader::sanitize_archive_path(std::string_view raw_path) {
  std::vector<std::string> parts;
  std::string current;
  for (size_t i = 0; i <= raw_path.size(); ++i) {
    if (i == raw_path.size() || raw_path[i] == '/') {
      if (current == "..") {
        if (!parts.empty()) parts.pop_back();
      } else if (!current.empty() && current != ".") {
        parts.push_back(current);
      }
      current.clear();
    } else {
      current.push_back(raw_path[i]);
    }
  }
  std::string res;
  for (size_t i = 0; i < parts.size(); ++i) {
    if (i > 0) res += '/';
    res += parts[i];
  }
  return res;
}

bool ArchiveReader::is_tar(std::span<const uint8_t> data) {
  if (data.size() < 512) return false;
  if (std::memcmp(data.data() + 257, "ustar", 5) == 0) return true;
  // Also allow older V7 tar if checksum validates
  const uint64_t expected = parse_tar_number(data.data() + 148, 8);
  uint64_t sum = 0;
  for (size_t i = 0; i < 512; ++i) {
    sum += (i >= 148 && i < 156) ? static_cast<uint64_t>(' ') : static_cast<uint64_t>(data[i]);
  }
  return expected != 0 && sum == expected;
}

bool ArchiveReader::is_cpio(std::span<const uint8_t> data) {
  return data.size() >= 110 &&
         (std::memcmp(data.data(), "070701", 6) == 0 ||
          std::memcmp(data.data(), "070702", 6) == 0);
}

std::optional<std::vector<ArchiveEntry>> ArchiveReader::read_tar(std::span<const uint8_t> data,
                                                                 size_t max_output_bytes) {
  std::vector<uint8_t> decompressed_storage;
  std::span<const uint8_t> tar_span = data;

  const auto comp = sniff_compression(data);
  if (comp != CompressionType::None) {
    auto dec = decompress(data, comp, max_output_bytes);
    if (!dec) return std::nullopt;
    decompressed_storage = std::move(*dec);
    tar_span = decompressed_storage;
  }

  if (!is_tar(tar_span)) return std::nullopt;

  std::vector<ArchiveEntry> entries;
  std::optional<std::string> next_long_name;
  size_t total_bytes = 0;
  size_t pos = 0;

  while (pos + 512 <= tar_span.size()) {
    const uint8_t* hdr = tar_span.data() + pos;
    pos += 512;
    if (is_zero_block(hdr)) break;

    const uint64_t file_size = parse_tar_number(hdr + 124, 12);
    const char typeflag = hdr[156] == '\0' ? '0' : static_cast<char>(hdr[156]);

    // Extract name + ustar prefix
    auto read_fixed = [](const uint8_t* p, size_t n) {
      size_t l = 0;
      while (l < n && p[l] != '\0') ++l;
      return std::string(reinterpret_cast<const char*>(p), l);
    };
    std::string name = read_fixed(hdr, 100);
    const std::string prefix = read_fixed(hdr + 345, 155);
    if (!prefix.empty()) {
      name = prefix + "/" + name;
    }

    const size_t padded = static_cast<size_t>(((file_size + 511ULL) / 512ULL) * 512ULL);
    if (file_size > tar_span.size() - pos || padded > tar_span.size() - pos) {
      break;
    }
    const auto payload = tar_span.subspan(pos, static_cast<size_t>(file_size));
    pos += padded;

    if (typeflag == 'L') {
      next_long_name = std::string(reinterpret_cast<const char*>(payload.data()), payload.size());
      while (!next_long_name->empty() && next_long_name->back() == '\0') {
        next_long_name->pop_back();
      }
      continue;
    }
    if (typeflag == 'x') {
      if (auto pax_p = extract_pax_path(payload)) {
        next_long_name = std::move(*pax_p);
      }
      continue;
    }
    if (typeflag == 'g') {
      continue;
    }

    if (next_long_name.has_value()) {
      name = std::move(*next_long_name);
      next_long_name.reset();
    }

    const std::string clean_path = sanitize_archive_path(name);
    if (clean_path.empty()) continue;

    if (total_bytes + payload.size() > max_output_bytes) {
      break;
    }
    total_bytes += payload.size();

    ArchiveEntry entry;
    entry.path = clean_path;
    entry.typeflag = typeflag;
    if (typeflag == '0') {
      entry.data.assign(payload.begin(), payload.end());
    }
    entries.push_back(std::move(entry));
  }

  return entries;
}

std::optional<std::vector<ArchiveEntry>> ArchiveReader::read_cpio(std::span<const uint8_t> data,
                                                                  size_t max_output_bytes) {
  std::vector<uint8_t> decompressed_storage;
  std::span<const uint8_t> span = data;
  const auto comp = sniff_compression(data);
  if (comp != CompressionType::None) {
    auto dec = decompress(data, comp, max_output_bytes);
    if (!dec) return std::nullopt;
    decompressed_storage = std::move(*dec);
    span = decompressed_storage;
  }

  if (!is_cpio(span)) return std::nullopt;

  auto parse_hex8 = [](const uint8_t* p) -> uint32_t {
    uint32_t val = 0;
    for (int i = 0; i < 8; ++i) {
      const char c = static_cast<char>(p[i]);
      val <<= 4;
      if (c >= '0' && c <= '9') val |= static_cast<uint32_t>(c - '0');
      else if (c >= 'a' && c <= 'f') val |= static_cast<uint32_t>(c - 'a' + 10);
      else if (c >= 'A' && c <= 'F') val |= static_cast<uint32_t>(c - 'A' + 10);
    }
    return val;
  };

  std::vector<ArchiveEntry> entries;
  size_t pos = 0;
  size_t total_bytes = 0;

  while (pos + 110 <= span.size()) {
    if (std::memcmp(span.data() + pos, "070701", 6) != 0 &&
        std::memcmp(span.data() + pos, "070702", 6) != 0) {
      break;
    }
    const uint32_t mode = parse_hex8(span.data() + pos + 14);
    const uint32_t filesize = parse_hex8(span.data() + pos + 54);
    const uint32_t namesize = parse_hex8(span.data() + pos + 94);
    pos += 110;
    if (namesize == 0 || namesize > span.size() - pos) break;

    std::string raw_name(reinterpret_cast<const char*>(span.data() + pos), namesize);
    while (!raw_name.empty() && raw_name.back() == '\0') raw_name.pop_back();
    const size_t name_padded = (110 + namesize + 3) & ~size_t{3};
    pos = pos - 110 + name_padded;
    if (pos > span.size() || raw_name == "TRAILER!!!") break;

    if (filesize > span.size() - pos) break;
    const auto payload = span.subspan(pos, filesize);
    const size_t file_padded = (filesize + 3) & ~size_t{3};
    pos += std::min(file_padded, span.size() - pos);

    const std::string clean = sanitize_archive_path(raw_name);
    if (clean.empty()) continue;

    if (total_bytes + payload.size() > max_output_bytes) break;
    total_bytes += payload.size();

    ArchiveEntry entry;
    entry.path = clean;
    const bool is_reg = (mode & 0170000U) == 0100000U;
    entry.typeflag = is_reg ? '0' : '5';
    if (is_reg) {
      entry.data.assign(payload.begin(), payload.end());
    }
    entries.push_back(std::move(entry));
  }

  return entries;
}

}  // namespace bin_cbom
