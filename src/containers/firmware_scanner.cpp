#include "bin_cbom/containers/firmware_scanner.hpp"
#include "bin_cbom/containers/archive_reader.hpp"
#include "bin_cbom/core/byte_reader.hpp"
#include "bin_cbom/core/sha256.hpp"
#include "bin_cbom/parsers/binary_parser.hpp"
#include "bin_cbom/scanners/cert_scanner.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <zlib.h>

#ifdef BIN_CBOM_HAS_ZSTD
#include <zstd.h>
#endif

#ifdef BIN_CBOM_HAS_LZMA
#include <lzma.h>
#endif

#ifndef _WIN32
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace bin_cbom {

namespace {

constexpr uint32_t UIMAGE_MAGIC = 0x27051956U;
constexpr uint32_t SQUASHFS_LE_MAGIC = 0x73717368U;  // "hsqs"
constexpr uint32_t SQUASHFS_BE_MAGIC = 0x68737173U;  // "sqsh"
constexpr uint32_t FDT_MAGIC = 0xD00DFEEDU;

// SquashFS v4 constants
constexpr uint16_t SQFS_COMP_GZIP = 1;
constexpr uint16_t SQFS_COMP_LZMA = 2;
constexpr uint16_t SQFS_COMP_LZO = 3;
constexpr uint16_t SQFS_COMP_XZ = 4;
constexpr uint16_t SQFS_COMP_LZ4 = 5;
constexpr uint16_t SQFS_COMP_ZSTD = 6;

constexpr uint16_t SQFS_INODE_DIR = 1;
constexpr uint16_t SQFS_INODE_FILE = 2;
constexpr uint16_t SQFS_INODE_LDIR = 8;
constexpr uint16_t SQFS_INODE_LFILE = 9;

constexpr uint32_t SQFS_NO_FRAGMENT = 0xFFFFFFFFU;
constexpr uint64_t SQFS_INVALID_OFFSET = 0xFFFFFFFFFFFFFFFFULL;
constexpr size_t SQFS_META_MAX_SIZE = 8192;
constexpr size_t SQFS_MAX_META_CACHE = 4096;
constexpr uint64_t SQFS_MAX_FILE_BYTES = 128ULL * 1024ULL * 1024ULL;
constexpr uint64_t SQFS_MAX_TOTAL_BYTES = 512ULL * 1024ULL * 1024ULL;
constexpr int SQFS_MAX_DIR_DEPTH = 64;
constexpr size_t SQFS_MAX_ENTRIES = 200000;

std::string to_lower(std::string_view s) {
  std::string out(s);
  for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return out;
}

bool is_cert_or_key_filename(std::string_view path) {
  const std::string low = to_lower(path);
  static const char* exts[] = {".pem", ".crt", ".cer", ".der", ".key", ".pub", ".p7b", ".pkcs7"};
  for (const char* ext : exts) {
    const size_t elen = std::strlen(ext);
    if (low.size() >= elen && low.compare(low.size() - elen, elen, ext) == 0) {
      return true;
    }
  }
  return false;
}

void scan_extracted_file(std::span<const uint8_t> data, std::string_view vpath,
                         std::string_view display_name, const BinaryScanner& scanner,
                         CertScanner& cert_scanner, FirmwareScanOutput& out) {
  if (data.empty()) return;
  if (BinaryParser::sniff_format(data) != BinaryFormat::Unknown) {
    auto res = scanner.scan_buffer(data, vpath, false);
    for (auto& r : res) {
      if (!r.findings.empty() || !r.library_dependencies.empty()) {
        out.artifacts.push_back(std::move(r));
      }
    }
  } else if (is_cert_or_key_filename(display_name)) {
    auto certs = cert_scanner.scan(data, nullptr, vpath);
    if (!certs.empty()) {
      ArtifactScanResult r;
      r.target_id = std::string(vpath);
      r.display_name = std::string(display_name);
      r.component_type = "data";
      r.sha256 = Sha256::hex_digest(data);
      r.size_bytes = data.size();
      r.findings = std::move(certs);
      out.artifacts.push_back(std::move(r));
    }
  }
}

enum class SqfsParseStatus {
  Ok = 0,
  UnsupportedCompression,
  Corrupt
};

bool decompress_sqfs_block(std::span<const uint8_t> src, bool uncompressed, uint16_t compression,
                           size_t max_out, std::vector<uint8_t>& out) {
  out.clear();
  if (uncompressed) {
    if (src.size() > max_out) return false;
    out.assign(src.begin(), src.end());
    return true;
  }

  if (compression == SQFS_COMP_GZIP) {
    z_stream zs{};
    if (inflateInit2(&zs, MAX_WBITS) != Z_OK) return false;
    zs.next_in = const_cast<Bytef*>(src.data());
    zs.avail_in = static_cast<uInt>(src.size());
    uint8_t chunk[16384];
    int ret = Z_OK;
    do {
      zs.next_out = chunk;
      zs.avail_out = sizeof(chunk);
      ret = inflate(&zs, Z_NO_FLUSH);
      if (ret != Z_OK && ret != Z_STREAM_END) {
        inflateEnd(&zs);
        return false;
      }
      const size_t produced = sizeof(chunk) - zs.avail_out;
      if (produced > max_out || out.size() > max_out - produced) {
        inflateEnd(&zs);
        return false;
      }
      out.insert(out.end(), chunk, chunk + produced);
    } while (ret != Z_STREAM_END && zs.avail_in > 0);
    inflateEnd(&zs);
    return ret == Z_STREAM_END;
  }

#ifdef BIN_CBOM_HAS_LZMA
  if (compression == SQFS_COMP_XZ || compression == SQFS_COMP_LZMA) {
    lzma_stream strm = LZMA_STREAM_INIT;
    const lzma_ret init_ret = (compression == SQFS_COMP_XZ)
                                  ? lzma_stream_decoder(&strm, UINT64_MAX, 0)
                                  : lzma_alone_decoder(&strm, UINT64_MAX);
    if (init_ret != LZMA_OK) return false;
    strm.next_in = src.data();
    strm.avail_in = src.size();
    uint8_t chunk[16384];
    lzma_ret ret = LZMA_OK;
    do {
      strm.next_out = chunk;
      strm.avail_out = sizeof(chunk);
      ret = lzma_code(&strm, LZMA_FINISH);
      if (ret != LZMA_OK && ret != LZMA_STREAM_END) {
        lzma_end(&strm);
        return false;
      }
      const size_t produced = sizeof(chunk) - strm.avail_out;
      if (produced > max_out || out.size() > max_out - produced) {
        lzma_end(&strm);
        return false;
      }
      out.insert(out.end(), chunk, chunk + produced);
    } while (ret != LZMA_STREAM_END);
    lzma_end(&strm);
    return true;
  }
#endif

#ifdef BIN_CBOM_HAS_ZSTD
  if (compression == SQFS_COMP_ZSTD) {
    ZSTD_DStream* dstream = ZSTD_createDStream();
    if (!dstream) return false;
    ZSTD_initDStream(dstream);
    std::vector<uint8_t> chunk(std::min<size_t>(max_out, ZSTD_DStreamOutSize()));
    ZSTD_inBuffer in_buf{src.data(), src.size(), 0};
    size_t res = 1;
    while (in_buf.pos < in_buf.size || res > 0) {
      ZSTD_outBuffer out_buf{chunk.data(), chunk.size(), 0};
      res = ZSTD_decompressStream(dstream, &out_buf, &in_buf);
      if (ZSTD_isError(res)) {
        ZSTD_freeDStream(dstream);
        return false;
      }
      if (out_buf.pos > max_out || out.size() > max_out - out_buf.pos) {
        ZSTD_freeDStream(dstream);
        return false;
      }
      if (out_buf.pos > 0) {
        out.insert(out.end(), chunk.data(), chunk.data() + out_buf.pos);
      }
      if (res == 0) break;
      if (in_buf.pos == in_buf.size && out_buf.pos == 0) {
        ZSTD_freeDStream(dstream);
        return false;
      }
    }
    ZSTD_freeDStream(dstream);
    return res == 0;
  }
#endif

  return false;
}

bool is_supported_sqfs_compression(uint16_t comp) {
  if (comp == SQFS_COMP_GZIP) return true;
#ifdef BIN_CBOM_HAS_LZMA
  if (comp == SQFS_COMP_XZ || comp == SQFS_COMP_LZMA) return true;
#endif
#ifdef BIN_CBOM_HAS_ZSTD
  if (comp == SQFS_COMP_ZSTD) return true;
#endif
  return false;
}

class SquashFsReader {
 public:
  SquashFsReader(std::span<const uint8_t> data, Endianness endian)
      : data_(data), endian_(endian), reader_(data, endian) {}

  SqfsParseStatus parse_and_scan(std::string_view vprefix, const BinaryScanner& scanner,
                                 FirmwareScanOutput& out) {
    if (data_.size() < 96) return SqfsParseStatus::Corrupt;

    inodes_ = reader_.read_u32(4).value_or(0);
    block_size_ = reader_.read_u32(12).value_or(0);
    fragments_ = reader_.read_u32(16).value_or(0);
    compression_ = reader_.read_u16(20).value_or(0);
    const uint16_t block_log = reader_.read_u16(22).value_or(0);
    const uint16_t s_major = reader_.read_u16(28).value_or(0);
    root_inode_ = reader_.read_u64(32).value_or(0);
    const uint64_t bytes_used = reader_.read_u64(40).value_or(0);
    inode_table_start_ = reader_.read_u64(64).value_or(SQFS_INVALID_OFFSET);
    directory_table_start_ = reader_.read_u64(72).value_or(SQFS_INVALID_OFFSET);
    fragment_table_start_ = reader_.read_u64(80).value_or(SQFS_INVALID_OFFSET);

    if (s_major != 4 || inodes_ == 0) return SqfsParseStatus::Corrupt;
    if (block_size_ < 4096U || block_size_ > 1048576U ||
        (block_size_ & (block_size_ - 1U)) != 0U) {
      return SqfsParseStatus::Corrupt;
    }
    if (block_log < 12 || block_log > 20 || (1U << block_log) != block_size_) {
      return SqfsParseStatus::Corrupt;
    }
    if (bytes_used < 96 || bytes_used > data_.size()) {
      return SqfsParseStatus::Corrupt;
    }
    if (inode_table_start_ < 96 || inode_table_start_ >= bytes_used ||
        directory_table_start_ < 96 || directory_table_start_ > bytes_used) {
      return SqfsParseStatus::Corrupt;
    }
    if (fragments_ > 0) {
      if (fragments_ > 1000000U || fragment_table_start_ == SQFS_INVALID_OFFSET ||
          fragment_table_start_ < 96 || fragment_table_start_ >= bytes_used) {
        return SqfsParseStatus::Corrupt;
      }
      const uint64_t lookup_blocks = (static_cast<uint64_t>(fragments_) + 511ULL) / 512ULL;
      if (lookup_blocks * 8ULL > bytes_used - fragment_table_start_) {
        return SqfsParseStatus::Corrupt;
      }
    }

    if (!is_supported_sqfs_compression(compression_)) {
      return SqfsParseStatus::UnsupportedCompression;
    }

    // Restrict data_ view to bytes_used
    data_ = data_.subspan(0, static_cast<size_t>(bytes_used));
    reader_ = ByteReader(data_, endian_);

    const uint64_t root_block = (root_inode_ >> 16) & 0xFFFFFFFFULL;
    const uint16_t root_off = static_cast<uint16_t>(root_inode_ & 0xFFFFU);

    CertScanner cert_scanner;
    scan_directory(root_block, root_off, "", 0, vprefix, scanner, cert_scanner, out);
    return SqfsParseStatus::Ok;
  }

 private:
  struct MetaBlock {
    uint64_t next_off = 0;
    std::vector<uint8_t> data;
  };

  const MetaBlock* get_meta_block(uint64_t abs_off) {
    if (abs_off < 96 || abs_off + 2 > data_.size()) return nullptr;
    auto it = meta_cache_.find(abs_off);
    if (it != meta_cache_.end()) return &it->second;

    const auto hdr_opt = reader_.read_u16(static_cast<size_t>(abs_off));
    if (!hdr_opt) return nullptr;
    const uint16_t hdr = *hdr_opt;
    const size_t disk_sz = static_cast<size_t>(hdr & 0x7FFFU);
    const bool uncomp = (hdr & 0x8000U) != 0;
    if (disk_sz == 0 || disk_sz > data_.size() - static_cast<size_t>(abs_off + 2)) {
      return nullptr;
    }

    MetaBlock blk;
    blk.next_off = abs_off + 2 + disk_sz;
    if (!decompress_sqfs_block(data_.subspan(static_cast<size_t>(abs_off + 2), disk_sz), uncomp,
                               compression_, SQFS_META_MAX_SIZE, blk.data)) {
      return nullptr;
    }
    if (meta_cache_.size() >= SQFS_MAX_META_CACHE) {
      meta_cache_.clear();
    }
    auto [ins_it, ok] = meta_cache_.emplace(abs_off, std::move(blk));
    (void)ok;
    return &ins_it->second;
  }

  bool read_meta_cursor(uint64_t& cur_abs, size_t& cur_off, size_t len,
                        std::vector<uint8_t>& out) {
    out.clear();
    out.reserve(len);
    size_t hops = 0;
    while (out.size() < len) {
      if (++hops > 4096) return false;
      const MetaBlock* blk = get_meta_block(cur_abs);
      if (!blk || cur_off > blk->data.size()) return false;
      if (cur_off == blk->data.size()) {
        if (blk->next_off <= cur_abs) return false;
        cur_abs = blk->next_off;
        cur_off = 0;
        continue;
      }
      const size_t take = std::min(len - out.size(), blk->data.size() - cur_off);
      out.insert(out.end(), blk->data.begin() + static_cast<std::ptrdiff_t>(cur_off),
                 blk->data.begin() + static_cast<std::ptrdiff_t>(cur_off + take));
      cur_off += take;
    }
    return true;
  }

  bool read_meta_bytes(uint64_t table_start, uint64_t block_rel, uint16_t inner_off, size_t len,
                       std::vector<uint8_t>& out) {
    if (block_rel > data_.size() || table_start > data_.size() - block_rel) return false;
    uint64_t cur_abs = table_start + block_rel;
    size_t cur_off = inner_off;
    return read_meta_cursor(cur_abs, cur_off, len, out);
  }

  bool read_fragment_data(uint32_t frag_idx, std::vector<uint8_t>& out_frag_block) {
    if (frag_idx >= fragments_ || fragment_table_start_ == SQFS_INVALID_OFFSET) return false;
    if (cached_frag_valid_ && cached_frag_idx_ == frag_idx) {
      out_frag_block = cached_frag_data_;
      return true;
    }

    const uint64_t lookup_idx = frag_idx / 512ULL;
    const size_t inner_idx = static_cast<size_t>(frag_idx % 512ULL);
    const auto meta_off_opt =
        reader_.read_u64(static_cast<size_t>(fragment_table_start_ + lookup_idx * 8ULL));
    if (!meta_off_opt) return false;

    std::vector<uint8_t> entry_bytes;
    if (!read_meta_bytes(*meta_off_opt, 0, static_cast<uint16_t>(inner_idx * 16U), 16,
                         entry_bytes)) {
      return false;
    }
    ByteReader er(entry_bytes, endian_);
    const uint64_t start_block = er.read_u64(0).value_or(0);
    const uint32_t size_field = er.read_u32(8).value_or(0);
    const uint32_t disk_sz = size_field & 0x00FFFFFFU;
    const bool uncomp = (size_field & 0x01000000U) != 0;
    if (disk_sz == 0 || start_block < 96 || start_block >= data_.size() ||
        disk_sz > data_.size() - static_cast<size_t>(start_block)) {
      return false;
    }

    if (!decompress_sqfs_block(data_.subspan(static_cast<size_t>(start_block), disk_sz), uncomp,
                               compression_, block_size_, cached_frag_data_)) {
      cached_frag_valid_ = false;
      return false;
    }
    cached_frag_idx_ = frag_idx;
    cached_frag_valid_ = true;
    out_frag_block = cached_frag_data_;
    return true;
  }

  bool extract_regular_file(uint64_t block_rel, uint16_t inner_off,
                            std::vector<uint8_t>& file_data, FirmwareScanOutput& out) {
    file_data.clear();
    if (block_rel > data_.size() || inode_table_start_ > data_.size() - block_rel) return false;
    uint64_t cur_abs = inode_table_start_ + block_rel;
    size_t cur_off = inner_off;

    std::vector<uint8_t> hdr;
    if (!read_meta_cursor(cur_abs, cur_off, 32, hdr)) return false;
    ByteReader hr(hdr, endian_);
    const uint16_t itype = hr.read_u16(0).value_or(0);

    uint64_t blocks_start = 0;
    uint64_t file_size = 0;
    uint32_t fragment = SQFS_NO_FRAGMENT;
    uint32_t frag_offset = 0;

    if (itype == SQFS_INODE_FILE) {
      blocks_start = hr.read_u32(16).value_or(0);
      fragment = hr.read_u32(20).value_or(SQFS_NO_FRAGMENT);
      frag_offset = hr.read_u32(24).value_or(0);
      file_size = hr.read_u32(28).value_or(0);
    } else if (itype == SQFS_INODE_LFILE) {
      std::vector<uint8_t> ext;
      if (!read_meta_cursor(cur_abs, cur_off, 24, ext)) return false;
      hdr.insert(hdr.end(), ext.begin(), ext.end());
      ByteReader lhr(hdr, endian_);
      blocks_start = lhr.read_u64(16).value_or(0);
      file_size = lhr.read_u64(24).value_or(0);
      fragment = lhr.read_u32(44).value_or(SQFS_NO_FRAGMENT);
      frag_offset = lhr.read_u32(48).value_or(0);
    } else {
      return false;
    }

    if (file_size == 0) return true;
    if (file_size > SQFS_MAX_FILE_BYTES || total_extracted_ + file_size > SQFS_MAX_TOTAL_BYTES) {
      if (!warned_cap_) {
        out.warnings.push_back("SquashFS extraction cap reached; skipping oversized file(s)");
        warned_cap_ = true;
      }
      return false;
    }

    const bool has_frag = (fragment != SQFS_NO_FRAGMENT);
    const uint64_t num_blocks =
        has_frag ? (file_size / block_size_) : ((file_size + block_size_ - 1ULL) / block_size_);
    if (num_blocks > 65536ULL) return false;

    std::vector<uint8_t> blist_bytes;
    if (num_blocks > 0) {
      if (!read_meta_cursor(cur_abs, cur_off, static_cast<size_t>(num_blocks * 4ULL), blist_bytes)) {
        return false;
      }
    }

    ByteReader br(blist_bytes, endian_);
    file_data.reserve(static_cast<size_t>(file_size));
    uint64_t cur_data_off = blocks_start;
    std::vector<uint8_t> block_buf;

    for (uint64_t b = 0; b < num_blocks; ++b) {
      const uint32_t bval = br.read_u32(static_cast<size_t>(b * 4ULL)).value_or(0);
      const uint32_t disk_sz = bval & 0x00FFFFFFU;
      const bool uncomp = (bval & 0x01000000U) != 0;
      const size_t expected_out = static_cast<size_t>(
          std::min<uint64_t>(block_size_, file_size - static_cast<uint64_t>(file_data.size())));
      if (disk_sz == 0) {
        file_data.insert(file_data.end(), expected_out, 0);
        continue;
      }
      if (cur_data_off < 96 || cur_data_off >= data_.size() ||
          disk_sz > data_.size() - static_cast<size_t>(cur_data_off)) {
        return false;
      }
      if (!decompress_sqfs_block(data_.subspan(static_cast<size_t>(cur_data_off), disk_sz), uncomp,
                                 compression_, block_size_, block_buf) ||
          block_buf.size() < expected_out) {
        return false;
      }
      file_data.insert(file_data.end(), block_buf.begin(),
                       block_buf.begin() + static_cast<std::ptrdiff_t>(expected_out));
      cur_data_off += disk_sz;
    }

    if (has_frag && file_data.size() < file_size) {
      const size_t tail = static_cast<size_t>(file_size - file_data.size());
      std::vector<uint8_t> frag_buf;
      if (!read_fragment_data(fragment, frag_buf)) return false;
      if (frag_offset > frag_buf.size() || tail > frag_buf.size() - frag_offset) return false;
      file_data.insert(file_data.end(),
                       frag_buf.begin() + static_cast<std::ptrdiff_t>(frag_offset),
                       frag_buf.begin() + static_cast<std::ptrdiff_t>(frag_offset + tail));
    }

    total_extracted_ += file_data.size();
    return true;
  }

  void scan_directory(uint64_t inode_block_rel, uint16_t inode_inner_off,
                      const std::string& rel_dir, int depth, std::string_view vprefix,
                      const BinaryScanner& scanner, CertScanner& cert_scanner,
                      FirmwareScanOutput& out) {
    if (depth > SQFS_MAX_DIR_DEPTH || visited_entries_ >= SQFS_MAX_ENTRIES) return;
    const uint64_t dir_key = (inode_block_rel << 16) | inode_inner_off;
    if (!visited_dirs_.insert(dir_key).second) return;

    std::vector<uint8_t> dir_inode;
    if (!read_meta_bytes(inode_table_start_, inode_block_rel, inode_inner_off, 32, dir_inode)) {
      return;
    }
    ByteReader ir(dir_inode, endian_);
    const uint16_t itype = ir.read_u16(0).value_or(0);

    uint32_t dir_block_start = 0;
    uint16_t dir_off = 0;
    uint32_t raw_dir_size = 0;

    if (itype == SQFS_INODE_DIR) {
      dir_block_start = ir.read_u32(16).value_or(0);
      raw_dir_size = ir.read_u16(24).value_or(0);
      dir_off = ir.read_u16(26).value_or(0);
    } else if (itype == SQFS_INODE_LDIR) {
      std::vector<uint8_t> ext;
      if (!read_meta_bytes(inode_table_start_, inode_block_rel, inode_inner_off, 40, ext)) {
        return;
      }
      ByteReader lir(ext, endian_);
      raw_dir_size = lir.read_u32(20).value_or(0);
      dir_block_start = lir.read_u32(24).value_or(0);
      dir_off = lir.read_u16(34).value_or(0);
    } else {
      return;
    }

    if (raw_dir_size < 3) return;
    const size_t dir_bytes = static_cast<size_t>(raw_dir_size - 3U);
    if (dir_bytes == 0 || dir_bytes > 16ULL * 1024ULL * 1024ULL) return;

    std::vector<uint8_t> dir_data;
    if (!read_meta_bytes(directory_table_start_, dir_block_start, dir_off, dir_bytes, dir_data)) {
      return;
    }

    ByteReader dr(dir_data, endian_);
    size_t p = 0;
    std::vector<uint8_t> file_buf;

    while (p + 12 <= dir_data.size() && visited_entries_ < SQFS_MAX_ENTRIES) {
      const uint32_t count_minus_1 = dr.read_u32(p).value_or(0);
      const uint32_t entry_inode_block = dr.read_u32(p + 4).value_or(0);
      p += 12;
      if (count_minus_1 > 255U) break;
      const uint32_t count = count_minus_1 + 1U;

      for (uint32_t i = 0; i < count && visited_entries_ < SQFS_MAX_ENTRIES; ++i) {
        if (p + 8 > dir_data.size()) return;
        const uint16_t entry_off = dr.read_u16(p).value_or(0);
        const uint16_t entry_type = dr.read_u16(p + 4).value_or(0);
        const uint16_t name_sz = dr.read_u16(p + 6).value_or(0);
        p += 8;

        const size_t name_len = static_cast<size_t>(name_sz) + 1U;
        if (name_len > 256U || p + name_len > dir_data.size()) return;
        std::string name(reinterpret_cast<const char*>(dir_data.data() + p), name_len);
        p += name_len;
        ++visited_entries_;

        if (name.empty() || name == "." || name == ".." ||
            name.find('/') != std::string::npos || name.find('\0') != std::string::npos) {
          continue;
        }

        const std::string child_rel = rel_dir.empty() ? name : (rel_dir + "/" + name);

        if (entry_type == SQFS_INODE_DIR || entry_type == SQFS_INODE_LDIR) {
          scan_directory(entry_inode_block, entry_off, child_rel, depth + 1, vprefix, scanner,
                         cert_scanner, out);
        } else if (entry_type == SQFS_INODE_FILE || entry_type == SQFS_INODE_LFILE) {
          if (extract_regular_file(entry_inode_block, entry_off, file_buf, out) &&
              !file_buf.empty()) {
            const std::string vpath = std::string(vprefix) + "/" + child_rel;
            scan_extracted_file(file_buf, vpath, name, scanner, cert_scanner, out);
          }
        }
      }
    }
  }

  std::span<const uint8_t> data_;
  Endianness endian_;
  ByteReader reader_;

  uint32_t inodes_ = 0;
  uint32_t block_size_ = 0;
  uint32_t fragments_ = 0;
  uint16_t compression_ = 0;
  uint64_t root_inode_ = 0;
  uint64_t inode_table_start_ = 0;
  uint64_t directory_table_start_ = 0;
  uint64_t fragment_table_start_ = 0;

  std::unordered_map<uint64_t, MetaBlock> meta_cache_;
  std::unordered_set<uint64_t> visited_dirs_;
  size_t visited_entries_ = 0;
  uint64_t total_extracted_ = 0;
  bool warned_cap_ = false;

  bool cached_frag_valid_ = false;
  uint32_t cached_frag_idx_ = 0;
  std::vector<uint8_t> cached_frag_data_;
};

#ifndef _WIN32
struct TempDirGuard {
  std::filesystem::path path;
  explicit TempDirGuard(std::string_view prefix) {
    std::error_code ec;
    const auto base = std::filesystem::temp_directory_path(ec);
    if (ec) return;
    std::string tmpl = (base / (std::string(prefix) + "XXXXXX")).string();
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');
    if (char* res = ::mkdtemp(buf.data())) {
      path = res;
    }
  }
  ~TempDirGuard() {
    if (!path.empty()) {
      std::error_code ec;
      std::filesystem::remove_all(path, ec);
    }
  }
  TempDirGuard(const TempDirGuard&) = delete;
  TempDirGuard& operator=(const TempDirGuard&) = delete;
};

bool run_unsquashfs_fallback(const std::filesystem::path& sqfs_file,
                             const std::filesystem::path& out_dir) {
  const pid_t pid = ::fork();
  if (pid < 0) return false;
  if (pid == 0) {
    if (FILE* devnull = std::fopen("/dev/null", "w")) {
      ::dup2(fileno(devnull), STDOUT_FILENO);
      ::dup2(fileno(devnull), STDERR_FILENO);
      std::fclose(devnull);
    }
    const std::string out_arg = out_dir.string();
    const std::string in_arg = sqfs_file.string();
    char* const argv[] = {
        const_cast<char*>("unsquashfs"),
        const_cast<char*>("-f"),
        const_cast<char*>("-no-xattrs"),
        const_cast<char*>("-d"),
        const_cast<char*>(out_arg.c_str()),
        const_cast<char*>(in_arg.c_str()),
        nullptr};
    ::execvp("unsquashfs", argv);
    ::_exit(127);
  }
  int status = 0;
  if (::waitpid(pid, &status, 0) < 0) return false;
  return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

void scan_extracted_directory(const std::filesystem::path& root, std::string_view vprefix,
                              const BinaryScanner& scanner, FirmwareScanOutput& out) {
  std::error_code ec;
  std::vector<std::filesystem::path> files;
  for (auto it = std::filesystem::recursive_directory_iterator(
           root, std::filesystem::directory_options::skip_permission_denied, ec);
       it != std::filesystem::recursive_directory_iterator(); it.increment(ec)) {
    if (ec) continue;
    if (it->is_symlink(ec)) continue;
    if (it->is_regular_file(ec)) {
      files.push_back(it->path());
    }
  }
  std::sort(files.begin(), files.end());

  CertScanner cert_scanner;
  for (const auto& p : files) {
    const auto sz = std::filesystem::file_size(p, ec);
    if (ec || sz == 0 || sz > SQFS_MAX_FILE_BYTES) continue;
    if (sz > static_cast<uintmax_t>(std::numeric_limits<std::streamsize>::max())) continue;

    std::ifstream ifs(p, std::ios::binary);
    if (!ifs) continue;
    std::vector<uint8_t> data(static_cast<size_t>(sz));
    if (!ifs.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(sz))) {
      const auto got = static_cast<size_t>(ifs.gcount());
      if (got == 0) continue;
      data.resize(got);
    }

    const std::string rel = std::filesystem::relative(p, root, ec).generic_string();
    const std::string vpath = std::string(vprefix) + "/" + rel;
    scan_extracted_file(data, vpath, p.filename().string(), scanner, cert_scanner, out);
  }
}
#endif

// Computes bounded ELF extent from program headers and non-NOBITS section headers.
// Returns {extent_bytes, has_structured_headers}.
std::pair<size_t, bool> compute_elf_extent(std::span<const uint8_t> elf_blob) {
  if (elf_blob.size() < 52 || elf_blob[0] != 0x7f || elf_blob[1] != 'E' ||
      elf_blob[2] != 'L' || elf_blob[3] != 'F') {
    return {0, false};
  }
  const uint8_t ei_class = elf_blob[4];
  const uint8_t ei_data = elf_blob[5];
  if ((ei_class != 1 && ei_class != 2) || (ei_data != 1 && ei_data != 2)) {
    return {0, false};
  }
  const bool is64 = (ei_class == 2);
  const size_t min_ehdr = is64 ? 64 : 52;
  if (elf_blob.size() < min_ehdr) return {0, false};

  const ByteReader r(elf_blob, ei_data == 2 ? Endianness::Big : Endianness::Little);

  uint64_t e_phoff = 0;
  uint64_t e_shoff = 0;
  uint16_t e_phentsize = 0;
  uint16_t e_phnum = 0;
  uint16_t e_shentsize = 0;
  uint16_t e_shnum = 0;

  if (is64) {
    e_phoff = r.read_u64(32).value_or(0);
    e_shoff = r.read_u64(40).value_or(0);
    e_phentsize = r.read_u16(54).value_or(0);
    e_phnum = r.read_u16(56).value_or(0);
    e_shentsize = r.read_u16(58).value_or(0);
    e_shnum = r.read_u16(60).value_or(0);
  } else {
    e_phoff = r.read_u32(28).value_or(0);
    e_shoff = r.read_u32(32).value_or(0);
    e_phentsize = r.read_u16(42).value_or(0);
    e_phnum = r.read_u16(44).value_or(0);
    e_shentsize = r.read_u16(46).value_or(0);
    e_shnum = r.read_u16(48).value_or(0);
  }

  uint64_t extent = min_ehdr;
  bool has_headers = false;

  const uint16_t min_ph = is64 ? 56 : 32;
  if (e_phoff > 0 && e_phnum > 0 && e_phentsize >= min_ph && e_phoff <= elf_blob.size()) {
    const uint64_t ph_table_bytes = static_cast<uint64_t>(e_phnum) * e_phentsize;
    if (ph_table_bytes <= elf_blob.size() - e_phoff) {
      has_headers = true;
      extent = std::max(extent, e_phoff + ph_table_bytes);
      for (uint16_t i = 0; i < e_phnum; ++i) {
        const size_t off = static_cast<size_t>(e_phoff + static_cast<uint64_t>(i) * e_phentsize);
        const uint64_t p_offset =
            is64 ? r.read_u64(off + 8).value_or(0) : r.read_u32(off + 4).value_or(0);
        const uint64_t p_filesz =
            is64 ? r.read_u64(off + 32).value_or(0) : r.read_u32(off + 16).value_or(0);
        if (p_filesz > 0 && p_offset <= elf_blob.size() && p_filesz <= elf_blob.size() - p_offset) {
          extent = std::max(extent, p_offset + p_filesz);
        }
      }
    }
  }

  const uint16_t min_sh = is64 ? 64 : 40;
  if (e_shoff > 0 && e_shnum > 0 && e_shentsize >= min_sh && e_shoff <= elf_blob.size()) {
    const uint64_t sh_table_bytes = static_cast<uint64_t>(e_shnum) * e_shentsize;
    if (sh_table_bytes <= elf_blob.size() - e_shoff) {
      has_headers = true;
      extent = std::max(extent, e_shoff + sh_table_bytes);
      for (uint16_t i = 0; i < e_shnum; ++i) {
        const size_t off = static_cast<size_t>(e_shoff + static_cast<uint64_t>(i) * e_shentsize);
        const uint32_t sh_type = r.read_u32(off + 4).value_or(0);
        if (sh_type == 8U /* SHT_NOBITS */) continue;
        const uint64_t sh_offset =
            is64 ? r.read_u64(off + 24).value_or(0) : r.read_u32(off + 16).value_or(0);
        const uint64_t sh_size =
            is64 ? r.read_u64(off + 32).value_or(0) : r.read_u32(off + 20).value_or(0);
        if (sh_size > 0 && sh_offset <= elf_blob.size() && sh_size <= elf_blob.size() - sh_offset) {
          extent = std::max(extent, sh_offset + sh_size);
        }
      }
    }
  }

  if (!has_headers) {
    return {std::min<size_t>(elf_blob.size(), 4096), false};
  }
  return {static_cast<size_t>(std::min<uint64_t>(extent, elf_blob.size())), true};
}

constexpr std::array<bool, 256> make_magic_lead_table() {
  std::array<bool, 256> tbl{};
  tbl[0x27] = true;  // uImage (0x27051956)
  tbl['h'] = true;   // SquashFS LE ("hsqs")
  tbl['s'] = true;   // SquashFS BE ("sqsh")
  tbl[0x1f] = true;  // gzip (0x1f 0x8b)
  tbl[0xfd] = true;  // xz (0xfd 7zXZ\0)
  tbl[0x28] = true;  // zstd (0x28 0xb5 0x2f 0xfd)
  tbl[0x7f] = true;  // ELF (0x7f 'E' 'L' 'F')
  tbl[0xd0] = true;  // FDT (0xd00dfeed)
  tbl['0'] = true;   // cpio ("070701" / "070702")
  return tbl;
}

constexpr std::array<bool, 256> kMagicLead = make_magic_lead_table();

void scan_blob_recursive(std::span<const uint8_t> blob, std::string_view source_name,
                         const BinaryScanner& scanner, int depth, int max_depth,
                         FirmwareScanOutput& out) {
  if (blob.empty()) return;
  if (depth > max_depth) {
    out.warnings.push_back("Firmware nesting limit reached: " + std::string(source_name));
    return;
  }

  // 1. Check if the buffer itself is a TAR or CPIO archive
  if (ArchiveReader::is_tar(blob)) {
    bool truncated = false;
    bool walked = ArchiveReader::walk_tar(
        blob,
        [&](const TarEntryView& e) {
          if (e.typeflag == '0' && !e.data.empty()) {
            scan_blob_recursive(e.data, std::string(source_name) + ":" + e.path, scanner, depth + 1,
                                max_depth, out);
          }
          return true;
        },
        ArchiveReader::kDefaultMaxOutputBytes, &truncated);
    if (walked) {
      out.carved_regions.push_back(std::string(source_name) + " (tar)");
      if (truncated) {
        out.warnings.push_back("Firmware tar region truncated at size limit: " +
                               std::string(source_name));
      }
      return;
    }
    out.warnings.push_back("Malformed firmware tar: " + std::string(source_name));
  }
  if (ArchiveReader::is_cpio(blob)) {
    if (auto entries = ArchiveReader::read_cpio(blob)) {
      out.carved_regions.push_back(std::string(source_name) + " (cpio)");
      for (const auto& e : *entries) {
        if (e.typeflag == '0' && !e.data.empty()) {
          scan_blob_recursive(e.data, std::string(source_name) + ":" + e.path, scanner, depth + 1,
                              max_depth, out);
        }
      }
      return;
    }
    out.warnings.push_back("Malformed or oversized firmware CPIO: " + std::string(source_name));
  }

  // 2. If it's a directly recognized ELF/PE/Mach-O/Archive, scan as executable
  if (BinaryParser::sniff_format(blob) != BinaryFormat::Unknown) {
    auto res = scanner.scan_buffer(blob, source_name, false);
    if (res.empty()) {
      out.warnings.push_back("Unable to parse recognized firmware binary: " + std::string(source_name));
    }
    for (auto& r : res) {
      out.artifacts.push_back(std::move(r));
    }
    return;
  }

  // 3. Carve embedded structures across the firmware blob using fast lead-byte anchor scan
  const uint8_t* raw = blob.data();
  const size_t n = blob.size();
  size_t pos = 0;

  while (pos + 16 <= n) {
    while (pos + 16 <= n && !kMagicLead[raw[pos]]) {
      ++pos;
    }
    if (pos + 16 > n) break;

    const uint8_t b0 = raw[pos];

    // U-Boot uImage header (64 bytes, 0x27051956 BE)
    if (b0 == 0x27 && raw[pos + 1] == 0x05 && raw[pos + 2] == 0x19 && raw[pos + 3] == 0x56 &&
        pos + 64 <= n) {
      const ByteReader reader(blob.subspan(pos, 64), Endianness::Big);
      const uint32_t img_size = reader.read_u32_be(12).value_or(0);
      const std::string img_name = reader.read_fixed_str(32, 32);
      if (img_size > 0 && img_size <= n - (pos + 64)) {
        char b[32];
        std::snprintf(b, sizeof(b), "%zx", pos);
        const std::string label =
            std::string(source_name) + "@0x" + b + ":uImage(" + img_name + ")";
        out.carved_regions.push_back(label);
        scan_blob_recursive(blob.subspan(pos + 64, img_size), label, scanner, depth + 1, max_depth,
                            out);
        pos += 64 + img_size;
        continue;
      }
    }

    // SquashFS v4 superblock ("hsqs" LE or "sqsh" BE)
    if (((b0 == 'h' && raw[pos + 1] == 's' && raw[pos + 2] == 'q' && raw[pos + 3] == 's') ||
         (b0 == 's' && raw[pos + 1] == 'q' && raw[pos + 2] == 's' && raw[pos + 3] == 'h')) &&
        pos + 96 <= n) {
      const bool sq_le = (b0 == 'h');
      const Endianness sq_endian = sq_le ? Endianness::Little : Endianness::Big;
      ByteReader sqr(blob.subspan(pos, 96), sq_endian);
      const uint16_t s_major = sqr.read_u16(28).value_or(0);
      const uint64_t bytes_used = sqr.read_u64(40).value_or(0);
      if (s_major == 4 && bytes_used >= 96 && bytes_used <= n - pos) {
        const std::string region = std::string(source_name) + ":squashfs";
        const auto sqfs_span = blob.subspan(pos, static_cast<size_t>(bytes_used));
        SquashFsReader sqfs_reader(sqfs_span, sq_endian);
        const SqfsParseStatus st = sqfs_reader.parse_and_scan(region, scanner, out);
        if (st == SqfsParseStatus::Ok) {
          out.carved_regions.push_back(region);
          pos += static_cast<size_t>(bytes_used);
          continue;
        }
        if (st == SqfsParseStatus::UnsupportedCompression) {
          out.carved_regions.push_back(region);
#ifndef _WIN32
          TempDirGuard tmp("bin_cbom_sqfs_");
          if (!tmp.path.empty()) {
            const auto sqfs_file = tmp.path / "image.sqfs";
            const auto extract_dir = tmp.path / "root";
            {
              std::ofstream ofs(sqfs_file, std::ios::binary);
              ofs.write(reinterpret_cast<const char*>(sqfs_span.data()),
                        static_cast<std::streamsize>(sqfs_span.size()));
            }
            if (run_unsquashfs_fallback(sqfs_file, extract_dir)) {
              scan_extracted_directory(extract_dir, region, scanner, out);
              pos += static_cast<size_t>(bytes_used);
              continue;
            }
          }
#endif
          out.warnings.push_back("Unsupported SquashFS compression; falling back to raw scan for " +
                                 region);
        } else {
          out.warnings.push_back("Malformed SquashFS region: " + region);
        }
      } else if (pos == 0) {
        out.warnings.push_back("Unsupported or truncated SquashFS image: " + std::string(source_name));
      }
    }

    // Compressed stream carving (gzip / xz / zstd)
    if ((b0 == 0x1f && raw[pos + 1] == 0x8b && raw[pos + 2] == 0x08 && raw[pos + 3] < 0x20) ||
        (b0 == 0xfd && pos + 6 <= n && std::memcmp(raw + pos, "\xfd" "7zXZ\0", 6) == 0) ||
        (b0 == 0x28 && raw[pos + 1] == 0xb5 && raw[pos + 2] == 0x2f && raw[pos + 3] == 0xfd)) {
      const auto comp = ArchiveReader::sniff_compression(blob.subspan(pos));
      if (comp != CompressionType::None) {
        if (auto dec = ArchiveReader::decompress(blob.subspan(pos), comp,
                                                 64ULL * 1024ULL * 1024ULL)) {
          if (dec->size() >= 64) {
            char hex_off[32];
            std::snprintf(hex_off, sizeof(hex_off), "0x%zx", pos);
            const std::string sub_name = std::string(source_name) + "@" + hex_off;
            out.carved_regions.push_back(sub_name);
            scan_blob_recursive(*dec, sub_name, scanner, depth + 1, max_depth, out);
            pos += 16;
            continue;
          }
        }
      }
    }

    // Embedded ELF header at offset > 0 inside raw firmware (strictly bounded by ELF extent)
    if (pos > 0 && b0 == 0x7f && raw[pos + 1] == 'E' && raw[pos + 2] == 'L' &&
        raw[pos + 3] == 'F') {
      const auto [elf_extent, has_headers] = compute_elf_extent(blob.subspan(pos));
      if (elf_extent >= 52) {
        const auto elf_slice = blob.subspan(pos, elf_extent);
        auto parsed = BinaryParser::parse(elf_slice, std::string(source_name) + ":elf");
        if (!parsed.empty()) {
          char hex_off[32];
          std::snprintf(hex_off, sizeof(hex_off), "0x%zx", pos);
          const std::string elf_name = std::string(source_name) + "@" + hex_off + ".elf";
          auto res = scanner.scan_buffer(elf_slice, elf_name, false);
          for (auto& r : res) {
            if (!r.findings.empty() || !r.library_dependencies.empty()) {
              out.artifacts.push_back(std::move(r));
            }
          }
          pos += has_headers ? elf_extent : 64;
          continue;
        }
      }
    }

    // Embedded CPIO newc archive at offset > 0
    if (pos > 0 && b0 == '0' && raw[pos + 1] == '7' && pos + 110 <= n &&
        (std::memcmp(raw + pos, "070701", 6) == 0 || std::memcmp(raw + pos, "070702", 6) == 0)) {
      if (auto entries = ArchiveReader::read_cpio(blob.subspan(pos),
                                                  ArchiveReader::kDefaultMaxOutputBytes, true)) {
        if (!entries->empty()) {
          char hex_off[32];
          std::snprintf(hex_off, sizeof(hex_off), "0x%zx", pos);
          const std::string cpio_name = std::string(source_name) + "@" + hex_off + ".cpio";
          out.carved_regions.push_back(cpio_name);
          for (const auto& e : *entries) {
            if (e.typeflag == '0' && !e.data.empty()) {
              scan_blob_recursive(e.data, cpio_name + ":" + e.path, scanner, depth + 1, max_depth,
                                  out);
            }
          }
          pos += 110;
          continue;
        }
      }
    }

    // Embedded FDT / FIT header check
    if (b0 == 0xd0 && raw[pos + 1] == 0x0d && raw[pos + 2] == 0xfe && raw[pos + 3] == 0xed &&
        pos + 40 <= n) {
      const ByteReader reader(blob.subspan(pos, 40), Endianness::Big);
      const uint32_t totalsize = reader.read_u32_be(4).value_or(0);
      if (totalsize >= 40 && totalsize <= n - pos) {
        out.carved_regions.push_back(std::string(source_name) + ":fdt");
      }
    }

    ++pos;
  }

  // 4. Always perform raw bare-metal crypto scan on the blob itself
  auto raw_res = scanner.scan_buffer(blob, source_name, true);
  for (auto& r : raw_res) {
    out.artifacts.push_back(std::move(r));
  }
}

}  // namespace

bool FirmwareScanner::looks_like_firmware_container(std::span<const uint8_t> data) {
  if (data.size() < 16) return false;
  ByteReader r(data, Endianness::Big);
  const uint32_t be = r.read_u32_be(0).value_or(0);
  const uint32_t le = r.read_u32_le(0).value_or(0);
  return be == UIMAGE_MAGIC || be == FDT_MAGIC || le == SQUASHFS_LE_MAGIC ||
         be == SQUASHFS_BE_MAGIC || ArchiveReader::is_cpio(data);
}

FirmwareScanOutput FirmwareScanner::scan_blob(std::span<const uint8_t> blob,
                                              std::string_view source_name,
                                              const BinaryScanner& scanner, int max_depth) {
  FirmwareScanOutput output;
  scan_blob_recursive(blob, source_name, scanner, 0, max_depth, output);
  return output;
}

}  // namespace bin_cbom
