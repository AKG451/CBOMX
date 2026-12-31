#include "bin_cbom/containers/archive_reader.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstring>
#include <limits>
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

bool valid_tar_checksum(const uint8_t* header) {
  const uint64_t expected = parse_tar_number(header + 148, 8);
  uint64_t sum = 0;
  for (size_t i = 0; i < 512; ++i) {
    sum += (i >= 148 && i < 156) ? static_cast<uint64_t>(' ') : header[i];
  }
  return expected != 0 && sum == expected;
}

std::optional<std::string> extract_pax_path(std::span<const uint8_t> pax_data) {
  std::string_view sv(reinterpret_cast<const char*>(pax_data.data()), pax_data.size());
  size_t pos = 0;
  while (pos < sv.size()) {
    const size_t sp = sv.find(' ', pos);
    if (sp == std::string_view::npos) break;
    size_t rec_len = 0;
    const auto len_sv = sv.substr(pos, sp - pos);
    const auto [ptr, ec] = std::from_chars(len_sv.data(), len_sv.data() + len_sv.size(), rec_len);
    if (ec != std::errc{} || ptr != len_sv.data() + len_sv.size()) break;
    if (rec_len == 0 || rec_len > sv.size() - pos) break;
    const size_t header_len = sp + 1 - pos;
    if (rec_len <= header_len) break;
    const std::string_view rec = sv.substr(sp + 1, rec_len - header_len);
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
                                                             size_t max_output_bytes,
                                                             bool* truncated) {
  z_stream zs{};
  if (inflateInit2(&zs, window_bits) != Z_OK) return std::nullopt;

  std::vector<uint8_t> out;
  uint8_t chunk[65536];
  size_t in_offset = 0;
  int ret = Z_OK;

  do {
    if (zs.avail_in == 0 && in_offset < data.size()) {
      const size_t rem = data.size() - in_offset;
      const size_t feed = std::min<size_t>(rem, std::numeric_limits<uInt>::max());
      zs.next_in = const_cast<Bytef*>(data.data() + in_offset);
      zs.avail_in = static_cast<uInt>(feed);
      in_offset += feed;
    }
    zs.next_out = chunk;
    zs.avail_out = sizeof(chunk);
    ret = inflate(&zs, Z_NO_FLUSH);
    if (ret != Z_OK && ret != Z_STREAM_END) {
      inflateEnd(&zs);
      return std::nullopt;
    }
    const size_t produced = sizeof(chunk) - zs.avail_out;
    if (produced > max_output_bytes || out.size() > max_output_bytes - produced) {
      if (truncated) *truncated = true;
      inflateEnd(&zs);
      return std::nullopt;
    }
    out.insert(out.end(), chunk, chunk + produced);
    if (ret == Z_STREAM_END) break;
    if (zs.avail_in == 0 && in_offset >= data.size() && produced == 0) break;
  } while (true);

  inflateEnd(&zs);
  if (ret != Z_STREAM_END) return std::nullopt;
  return out;
}

std::optional<std::vector<uint8_t>> decompress_internal(std::span<const uint8_t> data,
                                                        CompressionType type,
                                                        size_t max_output_bytes,
                                                        bool* truncated) {
  if (type == CompressionType::None) {
    if (data.size() > max_output_bytes) {
      if (truncated) *truncated = true;
      return std::nullopt;
    }
    return std::vector<uint8_t>(data.begin(), data.end());
  }
  if (type == CompressionType::Gzip) {
    return decompress_zlib_internal(data, 16 + MAX_WBITS, max_output_bytes, truncated);
  }
  if (type == CompressionType::Zlib) {
    return decompress_zlib_internal(data, MAX_WBITS, max_output_bytes, truncated);
  }
#ifdef BIN_CBOM_HAS_ZSTD
  if (type == CompressionType::Zstd) {
    ZSTD_DStream* dstream = ZSTD_createDStream();
    if (!dstream) return std::nullopt;
    ZSTD_initDStream(dstream);

    std::vector<uint8_t> out;
    std::vector<uint8_t> chunk(ZSTD_DStreamOutSize());
    ZSTD_inBuffer in_buf{data.data(), data.size(), 0};
    size_t res = 1;
    bool stream_complete = false;

    while (in_buf.pos < in_buf.size || res > 0) {
      ZSTD_outBuffer out_buf{chunk.data(), chunk.size(), 0};
      res = ZSTD_decompressStream(dstream, &out_buf, &in_buf);
      if (ZSTD_isError(res)) {
        ZSTD_freeDStream(dstream);
        return std::nullopt;
      }
      if (out_buf.pos > max_output_bytes || out.size() > max_output_bytes - out_buf.pos) {
        if (truncated) *truncated = true;
        ZSTD_freeDStream(dstream);
        return std::nullopt;
      }
      if (out_buf.pos > 0) {
        out.insert(out.end(), chunk.data(), chunk.data() + out_buf.pos);
      }
      if (res == 0) {
        stream_complete = true;
        break;
      }
      if (in_buf.pos == in_buf.size && out_buf.pos == 0) {
        break;
      }
    }

    ZSTD_freeDStream(dstream);
    if (!stream_complete) {
      return std::nullopt;
    }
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
      if (produced > max_output_bytes || out.size() > max_output_bytes - produced) {
        if (truncated) *truncated = true;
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
  return decompress_internal(data, type, max_output_bytes, nullptr);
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
  return valid_tar_checksum(data.data());
}

bool ArchiveReader::is_cpio(std::span<const uint8_t> data) {
  return data.size() >= 110 &&
         (std::memcmp(data.data(), "070701", 6) == 0 ||
          std::memcmp(data.data(), "070702", 6) == 0);
}

bool ArchiveReader::walk_tar(std::span<const uint8_t> data,
                             const std::function<bool(const TarEntryView&)>& cb,
                             size_t max_output_bytes, bool* truncated) {
  if (truncated) *truncated = false;

  std::vector<uint8_t> decompressed_storage;
  std::span<const uint8_t> tar_span = data;

  const auto comp = sniff_compression(data);
  if (comp != CompressionType::None) {
    auto dec = decompress_internal(data, comp, max_output_bytes, truncated);
    if (!dec) return false;
    decompressed_storage = std::move(*dec);
    tar_span = decompressed_storage;
  }

  if (!is_tar(tar_span)) {
    return tar_span.size() >= 1024 && is_zero_block(tar_span.data()) &&
           is_zero_block(tar_span.data() + 512);
  }

  std::optional<std::string> next_long_name;
  size_t total_bytes = 0;
  size_t pos = 0;

  while (pos + 512 <= tar_span.size()) {
    const uint8_t* hdr = tar_span.data() + pos;
    pos += 512;
    if (is_zero_block(hdr)) return true;
    if (!valid_tar_checksum(hdr)) {
      if (truncated) *truncated = true;
      return false;
    }

    const uint64_t file_size = parse_tar_number(hdr + 124, 12);
    const char typeflag = hdr[156] == '\0' ? '0' : static_cast<char>(hdr[156]);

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

    if (file_size > tar_span.size() - pos) {
      if (truncated) *truncated = true;
      return true;
    }
    const uint64_t padded_u64 = ((file_size + 511ULL) / 512ULL) * 512ULL;
    if (padded_u64 > tar_span.size() - pos) {
      if (truncated) *truncated = true;
    }
    const auto payload = tar_span.subspan(pos, static_cast<size_t>(file_size));
    const size_t advance = static_cast<size_t>(
        std::min<uint64_t>(padded_u64, static_cast<uint64_t>(tar_span.size() - pos)));
    pos += advance;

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

    if (payload.size() > max_output_bytes || total_bytes > max_output_bytes - payload.size()) {
      if (truncated) *truncated = true;
      break;
    }
    total_bytes += payload.size();

    TarEntryView view;
    view.path = clean_path;
    view.typeflag = typeflag;
    if (typeflag == '0') {
      view.data = payload;
    }
    if (!cb(view)) {
      return true;
    }
  }

  if (truncated) *truncated = true;
  return true;
}

std::optional<std::vector<ArchiveEntry>> ArchiveReader::read_tar(std::span<const uint8_t> data,
                                                                 size_t max_output_bytes) {
  std::vector<ArchiveEntry> entries;
  bool truncated = false;
  const bool ok = walk_tar(
      data,
      [&entries](const TarEntryView& view) {
        ArchiveEntry entry;
        entry.path = view.path;
        entry.typeflag = view.typeflag;
        if (view.typeflag == '0' && !view.data.empty()) {
          entry.data.assign(view.data.begin(), view.data.end());
        }
        entries.push_back(std::move(entry));
        return true;
      },
      max_output_bytes, &truncated);
  if (!ok || truncated) return std::nullopt;
  return entries;
}

std::optional<std::vector<ArchiveEntry>> ArchiveReader::read_cpio(std::span<const uint8_t> data,
                                                                  size_t max_output_bytes,
                                                                  bool stop_at_trailer) {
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

  auto parse_hex8 = [](const uint8_t* p) -> std::optional<uint32_t> {
    const auto begin = reinterpret_cast<const char*>(p);
    uint32_t value = 0;
    const auto [end, error] = std::from_chars(begin, begin + 8, value, 16);
    if (error != std::errc{} || end != begin + 8) return std::nullopt;
    return value;
  };

  std::vector<ArchiveEntry> entries;
  size_t pos = 0;
  size_t total_bytes = 0;

  while (pos < span.size()) {
    // Linux initramfs permits zero padding and concatenated newc archives.
    while (pos < span.size() && span[pos] == 0) ++pos;
    if (pos == span.size()) break;
    if (!is_cpio(span.subspan(pos))) return std::nullopt;
    const auto mode = parse_hex8(span.data() + pos + 14);
    const auto file_size = parse_hex8(span.data() + pos + 54);
    const auto name_size = parse_hex8(span.data() + pos + 94);
    pos += 110;
    if (!mode || !file_size || !name_size || *name_size == 0 ||
        *name_size > span.size() - pos || span[pos + *name_size - 1] != 0) {
      return std::nullopt;
    }

    std::string raw_name(reinterpret_cast<const char*>(span.data() + pos), *name_size);
    while (!raw_name.empty() && raw_name.back() == '\0') raw_name.pop_back();
    const size_t name_padded = (110 + static_cast<size_t>(*name_size) + 3) & ~size_t{3};
    pos = pos - 110 + name_padded;
    if (pos > span.size()) return std::nullopt;
    if (raw_name == "TRAILER!!!") {
      if (*file_size != 0) return std::nullopt;
      if (stop_at_trailer) return entries;
      continue;
    }

    if (*file_size > span.size() - pos || *file_size > max_output_bytes ||
        total_bytes > max_output_bytes - *file_size) return std::nullopt;
    const auto payload = span.subspan(pos, *file_size);
    const size_t file_padded = (static_cast<size_t>(*file_size) + 3) & ~size_t{3};
    pos += std::min(file_padded, span.size() - pos);

    const std::string clean = sanitize_archive_path(raw_name);
    if (clean.empty()) continue;

    total_bytes += payload.size();

    ArchiveEntry entry;
    entry.path = clean;
    const bool is_reg = (*mode & 0170000U) == 0100000U;
    entry.typeflag = is_reg ? '0' : '5';
    if (is_reg) {
      entry.data.assign(payload.begin(), payload.end());
    }
    entries.push_back(std::move(entry));
  }

  return entries;
}

}  // namespace bin_cbom
