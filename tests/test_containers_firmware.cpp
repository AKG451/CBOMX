#include <catch2/catch.hpp>

#include "bin_cbom/containers/archive_reader.hpp"
#include "bin_cbom/containers/docker_scanner.hpp"
#include "bin_cbom/containers/firmware_scanner.hpp"
#include "bin_cbom/core/sha256.hpp"
#include "bin_cbom/scanners/oid_scanner.hpp"
#include "bin_cbom/scanners/target_scanner.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <nlohmann/json.hpp>
#include <string_view>
#include <zlib.h>
#ifdef BIN_CBOM_HAS_ZSTD
#include <zstd.h>
#endif

using namespace bin_cbom;

namespace {

void append_tar_entry(std::vector<uint8_t>& tar, std::string_view name,
                      std::span<const uint8_t> data) {
  uint8_t hdr[512]{};
  const size_t nlen = std::min<size_t>(name.size(), 99);
  std::memcpy(hdr, name.data(), nlen);
  std::snprintf(reinterpret_cast<char*>(hdr + 100), 8, "%07o", 0644);
  std::snprintf(reinterpret_cast<char*>(hdr + 108), 8, "%07o", 0);
  std::snprintf(reinterpret_cast<char*>(hdr + 116), 8, "%07o", 0);
  std::snprintf(reinterpret_cast<char*>(hdr + 124), 12, "%011llo",
                static_cast<unsigned long long>(data.size()));
  std::snprintf(reinterpret_cast<char*>(hdr + 136), 12, "%011o", 0);
  std::memset(hdr + 148, ' ', 8);
  hdr[156] = '0';
  std::memcpy(hdr + 257, "ustar", 5);
  hdr[263] = '0';
  hdr[264] = '0';

  uint32_t csum = 0;
  for (size_t i = 0; i < 512; ++i) csum += hdr[i];
  std::snprintf(reinterpret_cast<char*>(hdr + 148), 7, "%06o", csum);
  hdr[155] = ' ';

  tar.insert(tar.end(), hdr, hdr + 512);
  tar.insert(tar.end(), data.begin(), data.end());
  const size_t rem = data.size() % 512;
  if (rem != 0) {
    tar.insert(tar.end(), 512 - rem, 0);
  }
}

void finish_tar(std::vector<uint8_t>& tar) {
  tar.insert(tar.end(), 1024, 0);
}

std::vector<uint8_t> gzip_compress(std::span<const uint8_t> input) {
  z_stream zs{};
  REQUIRE(deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 16 + MAX_WBITS, 8,
                       Z_DEFAULT_STRATEGY) == Z_OK);
  zs.next_in = const_cast<Bytef*>(input.data());
  zs.avail_in = static_cast<uInt>(input.size());
  std::vector<uint8_t> out;
  uint8_t buf[16384];
  int ret = Z_OK;
  do {
    zs.next_out = buf;
    zs.avail_out = sizeof(buf);
    ret = deflate(&zs, Z_FINISH);
    out.insert(out.end(), buf, buf + (sizeof(buf) - zs.avail_out));
  } while (ret == Z_OK);
  deflateEnd(&zs);
  return out;
}

std::vector<uint8_t> make_minimal_elf_with_crypto() {
  // Minimal ELF64 LE binary with embedded AES S-box & ML-KEM DER OID
  std::vector<uint8_t> elf(256, 0);
  elf[0] = 0x7f;
  elf[1] = 'E';
  elf[2] = 'L';
  elf[3] = 'F';
  elf[4] = 2;   // 64-bit
  elf[5] = 1;   // LE
  elf[6] = 1;
  elf[16] = 2;  // ET_EXEC
  elf[18] = 62; // EM_X86_64
  elf[20] = 1;

  const uint8_t aes_sbox[32] = {0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67,
                                0x2b, 0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59,
                                0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0};
  std::memcpy(elf.data() + 96, aes_sbox, 32);

  const auto mlkem_oid = OidScanner::encode_der_oid("2.16.840.1.101.3.4.4.2");
  std::memcpy(elf.data() + 144, mlkem_oid.data(), mlkem_oid.size());
  return elf;
}

void append_cpio_entry(std::vector<uint8_t>& cpio, std::string_view name,
                       std::span<const uint8_t> data) {
  std::string name_nul = std::string(name) + '\0';
  char hdr[111];
  std::snprintf(hdr, sizeof(hdr),
                "070701"
                "%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x",
                1u, 0100755u, 0u, 0u, 1u, 0u,
                static_cast<unsigned>(data.size()),
                0u, 0u, 0u, 0u,
                static_cast<unsigned>(name_nul.size()), 0u);
  cpio.insert(cpio.end(), hdr, hdr + 110);
  cpio.insert(cpio.end(), name_nul.begin(), name_nul.end());
  while (cpio.size() % 4 != 0) cpio.push_back(0);
  cpio.insert(cpio.end(), data.begin(), data.end());
  while (cpio.size() % 4 != 0) cpio.push_back(0);
}

}  // namespace

TEST_CASE("ArchiveReader sanitizes traversal paths and reads gzipped tar and cpio",
          "[containers][archive]") {
  REQUIRE(ArchiveReader::sanitize_archive_path("./../../etc/passwd") == "etc/passwd");
  REQUIRE(ArchiveReader::sanitize_archive_path("usr/local/../bin/app") == "usr/bin/app");

  const std::string payload = "hello-cbom";
  std::vector<uint8_t> tar;
  append_tar_entry(tar, "./usr/bin/hello.txt",
                   std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(payload.data()),
                                            payload.size()));
  finish_tar(tar);

  const auto gz = gzip_compress(tar);
  const auto entries = ArchiveReader::read_tar(gz);
  REQUIRE(entries.has_value());
  REQUIRE(entries->size() == 1);
  REQUIRE((*entries)[0].path == "usr/bin/hello.txt");
  REQUIRE((*entries)[0].data.size() == payload.size());

  std::vector<uint8_t> cpio;
  append_cpio_entry(cpio, "bin/hello",
                    {reinterpret_cast<const uint8_t*>(payload.data()), payload.size()});
  const auto cpio_entries = ArchiveReader::read_cpio(cpio);
  REQUIRE(cpio_entries.has_value());
  REQUIRE(cpio_entries->size() == 1);
  cpio.resize(112);
  REQUIRE_FALSE(ArchiveReader::read_cpio(cpio).has_value());
}

TEST_CASE("DockerScanner handles multi-layer docker save tarballs with whiteouts and OCI layout",
          "[containers][docker]") {
  const auto elf_keep = make_minimal_elf_with_crypto();

  std::vector<uint8_t> elf_delete(128, 0);
  elf_delete[0] = 0x7f;
  elf_delete[1] = 'E';
  elf_delete[2] = 'L';
  elf_delete[3] = 'F';
  elf_delete[4] = 2;
  elf_delete[5] = 1;
  elf_delete[6] = 1;
  const std::string old_oid = " 1.2.840.113549.2.5 ";
  std::memcpy(elf_delete.data() + 72, old_oid.data(), old_oid.size());

  // Layer 0 tar
  std::vector<uint8_t> layer0;
  append_tar_entry(layer0, "usr/bin/keep_app", elf_keep);
  append_tar_entry(layer0, "usr/bin/deleted_app", elf_delete);
  finish_tar(layer0);

  // Layer 1 tar: whiteout usr/bin/deleted_app
  std::vector<uint8_t> layer1;
  append_tar_entry(layer1, "usr/bin/.wh.deleted_app", {});
  finish_tar(layer1);

  const nlohmann::json manifest = nlohmann::json::array({{
      {"Config", "config.json"},
      {"RepoTags", {"ghcr.io/example/pqc-service:1.0"}},
      {"Layers", {"layer0/layer.tar", "layer1/layer.tar"}},
  }});
  const std::string manifest_str = manifest.dump();

  std::vector<uint8_t> docker_tar;
  append_tar_entry(docker_tar, "manifest.json",
                   std::span<const uint8_t>(
                       reinterpret_cast<const uint8_t*>(manifest_str.data()), manifest_str.size()));
  append_tar_entry(docker_tar, "layer0/layer.tar", layer0);
  append_tar_entry(docker_tar, "layer1/layer.tar", layer1);
  finish_tar(docker_tar);

  BinaryScanner bin_scanner;
  const auto out = DockerScanner::scan_tarball(docker_tar, "image.tar", bin_scanner);
  REQUIRE(out.image_name == "ghcr.io/example/pqc-service:1.0");
  REQUIRE(out.layer_ids.size() == 2);
  REQUIRE(out.artifacts.size() == 1);
  REQUIRE(out.artifacts[0].target_id == "layer[0]:/usr/bin/keep_app");
  const auto all_layers =
      DockerScanner::scan_tarball(docker_tar, "image.tar", bin_scanner, 1, {{}, true});
  REQUIRE(all_layers.artifacts.size() == 2);

  // Also test OCI layout tarball
  const std::string l0_hash = Sha256::hex_digest(gzip_compress(layer0));
  const auto l0_gz = gzip_compress(layer0);
  const nlohmann::json oci_manifest = {
      {"schemaVersion", 2},
      {"layers", {{{"mediaType", "application/vnd.oci.image.layer.v1.tar+gzip"},
                   {"digest", "sha256:" + l0_hash}}}},
  };
  const std::string m_str = oci_manifest.dump();
  const std::string m_hash = Sha256::hex_digest(
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(m_str.data()), m_str.size()));
  const nlohmann::json oci_index = {
      {"schemaVersion", 2},
      {"manifests", {{{"digest", "sha256:" + m_hash},
                      {"annotations", {{"org.opencontainers.image.ref.name", "oci-app:latest"}}}}}},
  };
  const std::string idx_str = oci_index.dump();
  const std::string layout_str = R"({"imageLayoutVersion":"1.0.0"})";

  std::vector<uint8_t> oci_tar;
  append_tar_entry(oci_tar, "oci-layout",
                   std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(layout_str.data()),
                                            layout_str.size()));
  append_tar_entry(oci_tar, "index.json",
                   std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(idx_str.data()),
                                            idx_str.size()));
  append_tar_entry(oci_tar, "blobs/sha256/" + m_hash,
                   std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(m_str.data()),
                                            m_str.size()));
  append_tar_entry(oci_tar, "blobs/sha256/" + l0_hash, l0_gz);
  finish_tar(oci_tar);

  const auto oci_out = DockerScanner::scan_tarball(oci_tar, "oci.tar", bin_scanner);
  REQUIRE(oci_out.image_name == "oci-app:latest");
  REQUIRE(oci_out.artifacts.size() == 2);  // Both ELF binaries from layer 0 (no whiteout in OCI test)
}

TEST_CASE("FirmwareScanner carves uImage -> gzip -> CPIO -> ELF and scans raw MCU blobs",
          "[containers][firmware]") {
  const auto elf = make_minimal_elf_with_crypto();
  std::vector<uint8_t> cpio;
  append_cpio_entry(cpio, "bin/crypto_daemon", elf);
  append_cpio_entry(cpio, "TRAILER!!!", {});
  const auto gz_cpio = gzip_compress(cpio);

  // Build 64-byte U-Boot uImage header
  std::vector<uint8_t> fw(64 + gz_cpio.size(), 0);
  fw[0] = 0x27;
  fw[1] = 0x05;
  fw[2] = 0x19;
  fw[3] = 0x56;
  const uint32_t sz = static_cast<uint32_t>(gz_cpio.size());
  fw[12] = static_cast<uint8_t>((sz >> 24) & 0xffU);
  fw[13] = static_cast<uint8_t>((sz >> 16) & 0xffU);
  fw[14] = static_cast<uint8_t>((sz >> 8) & 0xffU);
  fw[15] = static_cast<uint8_t>(sz & 0xffU);
  std::memcpy(fw.data() + 32, "iot-router-initramfs", 20);
  std::memcpy(fw.data() + 64, gz_cpio.data(), gz_cpio.size());

  BinaryScanner scanner;
  const auto out = FirmwareScanner::scan_blob(fw, "router.bin", scanner);
  REQUIRE(!out.carved_regions.empty());

  const bool found_daemon = std::any_of(
      out.artifacts.begin(), out.artifacts.end(), [](const ArtifactScanResult& a) {
        return a.target_id.find("bin/crypto_daemon") != std::string::npos && !a.findings.empty();
      });
  REQUIRE(found_daemon);
}

TEST_CASE("TargetScanner scans directories with multiple threads", "[containers][target]") {
  const auto tmp = std::filesystem::temp_directory_path() / "bin_cbom_dir_scan_test";
  std::filesystem::remove_all(tmp);
  std::filesystem::create_directories(tmp / "sub");

  const auto elf = make_minimal_elf_with_crypto();
  {
    std::ofstream f1(tmp / "app1.elf", std::ios::binary);
    f1.write(reinterpret_cast<const char*>(elf.data()), static_cast<std::streamsize>(elf.size()));
    std::ofstream f2(tmp / "sub" / "fw.bin", std::ios::binary);
    f2.write(reinterpret_cast<const char*>(elf.data() + 64), 128);  // raw crypto bytes
  }

  TargetScanner ts;
  ScanOptions opts;
  opts.threads = 2;
  const auto rep = ts.scan_path(tmp, opts);
  std::filesystem::remove_all(tmp);

  REQUIRE(rep.artifacts.size() == 2);
}

namespace {

void write_le16(std::vector<uint8_t>& buf, size_t off, uint16_t v) {
  buf[off] = static_cast<uint8_t>(v & 0xffU);
  buf[off + 1] = static_cast<uint8_t>((v >> 8) & 0xffU);
}

void write_le32(std::vector<uint8_t>& buf, size_t off, uint32_t v) {
  buf[off] = static_cast<uint8_t>(v & 0xffU);
  buf[off + 1] = static_cast<uint8_t>((v >> 8) & 0xffU);
  buf[off + 2] = static_cast<uint8_t>((v >> 16) & 0xffU);
  buf[off + 3] = static_cast<uint8_t>((v >> 24) & 0xffU);
}

void write_le64(std::vector<uint8_t>& buf, size_t off, uint64_t v) {
  for (size_t i = 0; i < 8; ++i) {
    buf[off + i] = static_cast<uint8_t>((v >> (i * 8)) & 0xffULL);
  }
}

std::vector<uint8_t> zlib_compress(std::span<const uint8_t> input) {
  z_stream zs{};
  REQUIRE(deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, MAX_WBITS, 8,
                       Z_DEFAULT_STRATEGY) == Z_OK);
  zs.next_in = const_cast<Bytef*>(input.data());
  zs.avail_in = static_cast<uInt>(input.size());
  std::vector<uint8_t> out;
  uint8_t buf[16384];
  int ret = Z_OK;
  do {
    zs.next_out = buf;
    zs.avail_out = sizeof(buf);
    ret = deflate(&zs, Z_FINISH);
    out.insert(out.end(), buf, buf + (sizeof(buf) - zs.avail_out));
  } while (ret == Z_OK);
  deflateEnd(&zs);
  return out;
}

std::vector<uint8_t> make_synthetic_squashfs_v4(std::span<const uint8_t> file_payload,
                                                bool compress_zlib,
                                                bool cyclic_dir = false) {
  // Layout:
  // [0..95]   : SquashFS v4 LE superblock (96 bytes)
  // [96..]    : File data block (compressed or raw)
  // [inode_table_start..] : Inode metadata block (root dir inode + file inode)
  // [dir_table_start..]   : Directory metadata block
  std::vector<uint8_t> img(96, 0);

  const std::vector<uint8_t> data_block =
      compress_zlib ? zlib_compress(file_payload)
                    : std::vector<uint8_t>(file_payload.begin(), file_payload.end());
  const uint64_t blocks_start = 96;
  img.insert(img.end(), data_block.begin(), data_block.end());

  const uint64_t inode_table_start = img.size();
  // Build uncompressed inode block: root dir inode (32B) + regular file inode (36B)
  const uint16_t entry_type = cyclic_dir ? 1 : 2;  // 1=DIR (cyclic), 2=FILE
  const uint16_t entry_off = cyclic_dir ? 0 : 32;
  const std::string fname = "app.elf";
  const size_t dir_bytes = 12 + 8 + fname.size();

  std::vector<uint8_t> inode_raw(68, 0);
  // Root DIR inode @ 0
  write_le16(inode_raw, 0, 1);  // SQFS_INODE_DIR
  write_le32(inode_raw, 16, 0); // dir_block_start = 0
  write_le16(inode_raw, 24, static_cast<uint16_t>(dir_bytes + 3));
  write_le16(inode_raw, 26, 0); // dir_off = 0

  // Regular FILE inode @ 32
  write_le16(inode_raw, 32 + 0, 2);  // SQFS_INODE_FILE
  write_le32(inode_raw, 32 + 16, static_cast<uint32_t>(blocks_start));
  write_le32(inode_raw, 32 + 20, 0xFFFFFFFFU);  // SQFS_NO_FRAGMENT
  write_le32(inode_raw, 32 + 24, 0);
  write_le32(inode_raw, 32 + 28, static_cast<uint32_t>(file_payload.size()));
  const uint32_t bval =
      static_cast<uint32_t>(data_block.size()) | (compress_zlib ? 0U : 0x01000000U);
  write_le32(inode_raw, 32 + 32, bval);

  const std::vector<uint8_t> inode_blk = compress_zlib ? zlib_compress(inode_raw) : inode_raw;
  const uint16_t inode_hdr =
      static_cast<uint16_t>(inode_blk.size()) | (compress_zlib ? 0U : 0x8000U);
  img.push_back(static_cast<uint8_t>(inode_hdr & 0xffU));
  img.push_back(static_cast<uint8_t>((inode_hdr >> 8) & 0xffU));
  img.insert(img.end(), inode_blk.begin(), inode_blk.end());

  const uint64_t dir_table_start = img.size();
  std::vector<uint8_t> dir_raw(dir_bytes, 0);
  write_le32(dir_raw, 0, 0);   // count - 1 = 0 (1 entry)
  write_le32(dir_raw, 4, 0);   // entry_inode_block = 0
  write_le32(dir_raw, 8, 2);   // inode_number
  write_le16(dir_raw, 12, entry_off);
  write_le16(dir_raw, 16, entry_type);
  write_le16(dir_raw, 18, static_cast<uint16_t>(fname.size() - 1));
  std::memcpy(dir_raw.data() + 20, fname.data(), fname.size());

  const std::vector<uint8_t> dir_blk = compress_zlib ? zlib_compress(dir_raw) : dir_raw;
  const uint16_t dir_hdr =
      static_cast<uint16_t>(dir_blk.size()) | (compress_zlib ? 0U : 0x8000U);
  img.push_back(static_cast<uint8_t>(dir_hdr & 0xffU));
  img.push_back(static_cast<uint8_t>((dir_hdr >> 8) & 0xffU));
  img.insert(img.end(), dir_blk.begin(), dir_blk.end());

  // Fill superblock
  write_le32(img, 0, 0x73717368U);  // "hsqs"
  write_le32(img, 4, 2);            // inodes
  write_le32(img, 12, 4096);        // block_size
  write_le32(img, 16, 0);           // fragments
  write_le16(img, 20, 1);           // SQFS_COMP_GZIP
  write_le16(img, 22, 12);          // block_log (1 << 12 = 4096)
  write_le16(img, 28, 4);           // s_major = 4
  write_le64(img, 32, 0);           // root_inode = (0 << 16) | 0
  write_le64(img, 40, img.size());  // bytes_used
  write_le64(img, 64, inode_table_start);
  write_le64(img, 72, dir_table_start);
  write_le64(img, 80, 0xFFFFFFFFFFFFFFFFULL);
  return img;
}

std::vector<uint8_t> make_bounded_elf_with_crypto() {
  // Valid ELF64 with 1 PT_LOAD header covering [0..256) so compute_elf_extent returns 256
  std::vector<uint8_t> elf(256, 0);
  elf[0] = 0x7f;
  elf[1] = 'E';
  elf[2] = 'L';
  elf[3] = 'F';
  elf[4] = 2;
  elf[5] = 1;
  elf[6] = 1;
  write_le16(elf, 16, 2);    // ET_EXEC
  write_le16(elf, 18, 62);   // EM_X86_64
  write_le32(elf, 20, 1);
  write_le64(elf, 32, 64);   // e_phoff = 64
  write_le16(elf, 52, 64);   // e_ehsize
  write_le16(elf, 54, 56);   // e_phentsize
  write_le16(elf, 56, 1);    // e_phnum = 1
  // PT_LOAD @ 64
  write_le32(elf, 64 + 0, 1);    // p_type = PT_LOAD
  write_le64(elf, 64 + 8, 0);    // p_offset = 0
  write_le64(elf, 64 + 32, 256); // p_filesz = 256
  write_le64(elf, 64 + 40, 256); // p_memsz = 256

  const uint8_t aes_sbox[32] = {0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67,
                                0x2b, 0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59,
                                0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0};
  std::memcpy(elf.data() + 128, aes_sbox, 32);
  const auto mlkem_oid = OidScanner::encode_der_oid("2.16.840.1.101.3.4.4.2");
  std::memcpy(elf.data() + 176, mlkem_oid.data(), mlkem_oid.size());
  return elf;
}

}  // namespace

TEST_CASE("ArchiveReader walk_tar zero-copy, truncation reporting, and Zstd trailing garbage",
          "[containers][archive][walk_tar]") {
  const std::vector<uint8_t> p1(100, 0x41);
  const std::vector<uint8_t> p2(200, 0x42);
  std::vector<uint8_t> tar;
  append_tar_entry(tar, "dir/a.bin", p1);
  append_tar_entry(tar, "dir/b.bin", p2);
  finish_tar(tar);

  // Zero-copy walk_tar
  bool truncated = true;
  std::vector<std::string> visited;
  REQUIRE(ArchiveReader::walk_tar(
      tar,
      [&](const TarEntryView& v) {
        visited.push_back(v.path);
        REQUIRE(v.data.data() >= tar.data());
        REQUIRE(v.data.data() + v.data.size() <= tar.data() + tar.size());
        return true;
      },
      1024, &truncated));
  REQUIRE_FALSE(truncated);
  REQUIRE(visited == std::vector<std::string>{"dir/a.bin", "dir/b.bin"});

  // Truncation reporting when max_output_bytes exceeded
  truncated = false;
  visited.clear();
  REQUIRE(ArchiveReader::walk_tar(
      tar,
      [&](const TarEntryView& v) {
        visited.push_back(v.path);
        return true;
      },
      150, &truncated));
  REQUIRE(truncated);
  REQUIRE(visited.size() == 1);

  // Early stop via callback
  truncated = false;
  visited.clear();
  REQUIRE(ArchiveReader::walk_tar(
      tar,
      [&](const TarEntryView& v) {
        visited.push_back(v.path);
        return false;
      },
      1024, &truncated));
  REQUIRE_FALSE(truncated);
  REQUIRE(visited.size() == 1);

#ifdef BIN_CBOM_HAS_ZSTD
  const size_t bound = ZSTD_compressBound(tar.size());
  std::vector<uint8_t> zst(bound);
  const size_t csz = ZSTD_compress(zst.data(), zst.size(), tar.data(), tar.size(), 1);
  REQUIRE_FALSE(ZSTD_isError(csz));
  zst.resize(csz);
  // Append trailing non-zstd garbage bytes after frame end
  const uint8_t garbage[] = {0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x11, 0x22, 0x33};
  zst.insert(zst.end(), garbage, garbage + sizeof(garbage));

  REQUIRE(ArchiveReader::sniff_compression(zst) == CompressionType::Zstd);
  const auto dec = ArchiveReader::decompress(zst, CompressionType::Zstd);
  REQUIRE(dec.has_value());
  REQUIRE(*dec == tar);
#endif
}

TEST_CASE("DockerScanner resolves nested multi-arch OCI Image Index, whiteouts, and parallel threads",
          "[containers][docker][oci]") {
  const auto elf_keep = make_minimal_elf_with_crypto();
  std::vector<uint8_t> elf_gone(128, 0);
  elf_gone[0] = 0x7f;
  elf_gone[1] = 'E';
  elf_gone[2] = 'L';
  elf_gone[3] = 'F';
  elf_gone[4] = 2;
  elf_gone[5] = 1;
  elf_gone[6] = 1;
  const auto md5_oid = OidScanner::encode_der_oid("1.2.840.113549.2.5");
  std::memcpy(elf_gone.data() + 64, md5_oid.data(), md5_oid.size());

  std::vector<uint8_t> l0_tar;
  append_tar_entry(l0_tar, "usr/bin/keep1", elf_keep);
  append_tar_entry(l0_tar, "usr/bin/keep2", elf_keep);
  append_tar_entry(l0_tar, "usr/bin/obsolete", elf_gone);
  finish_tar(l0_tar);
  const auto l0_gz = gzip_compress(l0_tar);
  const std::string l0_hash = Sha256::hex_digest(l0_gz);

  std::vector<uint8_t> l1_tar;
  append_tar_entry(l1_tar, "usr/bin/.wh.obsolete", {});
  finish_tar(l1_tar);
  const auto l1_gz = gzip_compress(l1_tar);
  const std::string l1_hash = Sha256::hex_digest(l1_gz);

  // Image manifest for linux/amd64
  const nlohmann::json amd64_manifest = {
      {"schemaVersion", 2},
      {"layers",
       {{{"mediaType", "application/vnd.oci.image.layer.v1.tar+gzip"},
         {"digest", "sha256:" + l0_hash}},
        {{"mediaType", "application/vnd.oci.image.layer.v1.tar+gzip"},
         {"digest", "sha256:" + l1_hash}}}},
  };
  const std::string am_str = amd64_manifest.dump();
  const std::string am_hash = Sha256::hex_digest(
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(am_str.data()), am_str.size()));

  // Nested Image Index (e.g., multi-arch index referenced by top-level index.json)
  const nlohmann::json nested_index = {
      {"schemaVersion", 2},
      {"manifests",
       {{{"digest", "sha256:0000000000000000000000000000000000000000000000000000000000000000"},
         {"platform", {{"os", "linux"}, {"architecture", "arm64"}}}},
        {{"digest", "sha256:" + am_hash},
         {"platform", {{"os", "linux"}, {"architecture", "amd64"}}}}}},
  };
  const std::string ni_str = nested_index.dump();
  const std::string ni_hash = Sha256::hex_digest(
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(ni_str.data()), ni_str.size()));

  const nlohmann::json top_index = {
      {"schemaVersion", 2},
      {"manifests",
       {{{"mediaType", "application/vnd.oci.image.index.v1+json"},
         {"digest", "sha256:" + ni_hash},
         {"annotations", {{"org.opencontainers.image.ref.name", "multiarch-app:v2"}}}}}},
  };
  const std::string ti_str = top_index.dump();
  const std::string layout_str = R"({"imageLayoutVersion":"1.0.0"})";

  std::vector<uint8_t> oci_tar;
  append_tar_entry(oci_tar, "oci-layout",
                   std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(layout_str.data()),
                                            layout_str.size()));
  append_tar_entry(oci_tar, "index.json",
                   std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(ti_str.data()),
                                            ti_str.size()));
  append_tar_entry(oci_tar, "blobs/sha256/" + ni_hash,
                   std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(ni_str.data()),
                                            ni_str.size()));
  append_tar_entry(oci_tar, "blobs/sha256/" + am_hash,
                   std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(am_str.data()),
                                            am_str.size()));
  append_tar_entry(oci_tar, "blobs/sha256/" + l0_hash, l0_gz);
  append_tar_entry(oci_tar, "blobs/sha256/" + l1_hash, l1_gz);
  finish_tar(oci_tar);

  BinaryScanner scanner;
  const auto out1 = DockerScanner::scan_tarball(oci_tar, "multiarch.tar", scanner, 1);
  const auto out4 = DockerScanner::scan_tarball(oci_tar, "multiarch.tar", scanner, 4);

  REQUIRE(out1.image_name == "multiarch-app:v2");
  REQUIRE(out1.layer_ids.size() == 2);
  REQUIRE(out1.artifacts.size() == 2);  // keep1 & keep2; obsolete whited out
  REQUIRE(out1.artifacts[0].target_id == "layer[0]:/usr/bin/keep1");
  REQUIRE(out1.artifacts[1].target_id == "layer[0]:/usr/bin/keep2");

  // Parallel determinism
  REQUIRE(out4.artifacts.size() == out1.artifacts.size());
  for (size_t i = 0; i < out1.artifacts.size(); ++i) {
    REQUIRE(out4.artifacts[i].target_id == out1.artifacts[i].target_id);
    REQUIRE(out4.artifacts[i].findings.size() == out1.artifacts[i].findings.size());
  }
}

TEST_CASE("FirmwareScanner parses pure-C++ SquashFS v4, rejects malformed/cyclic images, and bounds carved ELFs",
          "[containers][firmware][squashfs]") {
  const auto elf = make_minimal_elf_with_crypto();
  BinaryScanner scanner;

  // 1. Uncompressed SquashFS v4 image
  const auto sqfs_raw = make_synthetic_squashfs_v4(elf, false);
  REQUIRE(FirmwareScanner::looks_like_firmware_container(sqfs_raw));
  const auto out_raw = FirmwareScanner::scan_blob(sqfs_raw, "fw_raw.sqfs", scanner);
  const bool found_raw = std::any_of(
      out_raw.artifacts.begin(), out_raw.artifacts.end(), [](const ArtifactScanResult& a) {
        return a.target_id.find("squashfs/app.elf") != std::string::npos && !a.findings.empty();
      });
  REQUIRE(found_raw);

  // 2. Zlib-compressed SquashFS v4 image
  const auto sqfs_z = make_synthetic_squashfs_v4(elf, true);
  const auto out_z = FirmwareScanner::scan_blob(sqfs_z, "fw_zlib.sqfs", scanner);
  const bool found_z = std::any_of(
      out_z.artifacts.begin(), out_z.artifacts.end(), [](const ArtifactScanResult& a) {
        return a.target_id.find("squashfs/app.elf") != std::string::npos && !a.findings.empty();
      });
  REQUIRE(found_z);

  // 3. Malformed / oversized / cyclic SquashFS rejection without crash or hang
  auto bad_blk = sqfs_raw;
  write_le32(bad_blk, 12, 4097);  // Non-power-of-2 block_size
  REQUIRE_NOTHROW(FirmwareScanner::scan_blob(bad_blk, "bad_blk.sqfs", scanner));

  auto bad_sz = sqfs_raw;
  write_le64(bad_sz, 40, sqfs_raw.size() + 4096);  // bytes_used > buffer size
  REQUIRE_NOTHROW(FirmwareScanner::scan_blob(bad_sz, "bad_sz.sqfs", scanner));

  const auto cyclic_sqfs = make_synthetic_squashfs_v4(elf, false, true);
  REQUIRE_NOTHROW(FirmwareScanner::scan_blob(cyclic_sqfs, "cyclic.sqfs", scanner));

  // 4. Bounded carved ELF slice isolation: trailing MD5 OID after ELF must NOT attribute to ELF
  const auto bounded_elf = make_bounded_elf_with_crypto();
  const auto md5_oid = OidScanner::encode_der_oid("1.2.840.113549.2.5");
  std::vector<uint8_t> fw_blob(16 + bounded_elf.size() + 64, 0);
  std::memcpy(fw_blob.data() + 16, bounded_elf.data(), bounded_elf.size());
  std::memcpy(fw_blob.data() + 16 + bounded_elf.size() + 8, md5_oid.data(), md5_oid.size());

  const auto carved_out = FirmwareScanner::scan_blob(fw_blob, "bounded_fw.bin", scanner);
  const auto elf_it = std::find_if(
      carved_out.artifacts.begin(), carved_out.artifacts.end(), [](const ArtifactScanResult& a) {
        return a.format == BinaryFormat::Elf &&
               a.target_id.find("@0x10.elf") != std::string::npos;
      });
  REQUIRE(elf_it != carved_out.artifacts.end());
  const bool has_aes = std::any_of(elf_it->findings.begin(), elf_it->findings.end(),
                                   [](const CryptoFinding& f) { return f.asset_id == "AES"; });
  const bool has_md5 = std::any_of(elf_it->findings.begin(), elf_it->findings.end(),
                                   [](const CryptoFinding& f) { return f.asset_id == "MD5"; });
  REQUIRE(has_aes);
  REQUIRE_FALSE(has_md5);
}

TEST_CASE("TargetScanner scans .a static archive end-to-end", "[containers][target][ar]") {
  const auto tmp = std::filesystem::temp_directory_path() / "bin_cbom_ar_e2e_test";
  std::filesystem::remove_all(tmp);
  std::filesystem::create_directories(tmp);
  const auto ar_path = tmp / "libsample.a";

  const auto elf = make_minimal_elf_with_crypto();
  std::vector<uint8_t> ar;
  const char magic[] = "!<arch>\n";
  ar.insert(ar.end(), magic, magic + 8);
  char hdr[60];
  std::memset(hdr, ' ', sizeof(hdr));
  std::memcpy(hdr, "crypto.o/", 9);
  char field[32];
  std::snprintf(field, sizeof(field), "%-12d", 0);
  std::memcpy(hdr + 16, field, 12);
  std::snprintf(field, sizeof(field), "%-6d", 0);
  std::memcpy(hdr + 28, field, 6);
  std::memcpy(hdr + 34, field, 6);
  std::snprintf(field, sizeof(field), "%-8o", 0100644);
  std::memcpy(hdr + 40, field, 8);
  std::snprintf(field, sizeof(field), "%-10zu", elf.size());
  std::memcpy(hdr + 48, field, 10);
  hdr[58] = 0x60;
  hdr[59] = '\n';
  ar.insert(ar.end(), reinterpret_cast<const uint8_t*>(hdr),
            reinterpret_cast<const uint8_t*>(hdr) + 60);
  ar.insert(ar.end(), elf.begin(), elf.end());
  if ((elf.size() & 1U) != 0) ar.push_back('\n');

  {
    std::ofstream ofs(ar_path, std::ios::binary);
    ofs.write(reinterpret_cast<const char*>(ar.data()), static_cast<std::streamsize>(ar.size()));
  }

  TargetScanner ts;
  const auto rep = ts.scan_path(ar_path, ScanOptions{});
  std::filesystem::remove_all(tmp);

  REQUIRE(rep.artifacts.size() == 1);
  REQUIRE(rep.artifacts[0].format == BinaryFormat::Archive);
  REQUIRE(rep.artifacts[0].component_type == "library");
  REQUIRE(rep.artifacts[0].findings.size() >= 2);
}

TEST_CASE("Container inspection keeps image filesystems separate and selects platforms",
          "[containers][docker][oci][coverage]") {
  const auto elf = make_minimal_elf_with_crypto();
  std::vector<uint8_t> amd64_layer;
  append_tar_entry(amd64_layer, "bin/amd64", elf);
  finish_tar(amd64_layer);
  std::vector<uint8_t> arm64_layer;
  append_tar_entry(arm64_layer, "bin/.wh.amd64", {});
  append_tar_entry(arm64_layer, "bin/arm64", elf);
  finish_tar(arm64_layer);

  const auto append_json = [](auto& tar, std::string_view path, const nlohmann::json& doc) {
    const std::string json = doc.dump();
    append_tar_entry(tar, path, {reinterpret_cast<const uint8_t*>(json.data()), json.size()});
  };

  std::vector<uint8_t> docker;
  append_json(docker, "manifest.json", nlohmann::json::array({
      {{"RepoTags", {"test:amd64"}}, {"Config", "amd64.json"}, {"Layers", {"amd64.tar"}}},
      {{"RepoTags", {"test:arm64"}}, {"Config", "arm64.json"}, {"Layers", {"arm64.tar"}}},
  }));
  append_json(docker, "amd64.json", {{"os", "linux"}, {"architecture", "amd64"}});
  append_json(docker, "arm64.json", {{"os", "linux"}, {"architecture", "arm64"}});
  append_tar_entry(docker, "amd64.tar", amd64_layer);
  append_tar_entry(docker, "arm64.tar", arm64_layer);
  finish_tar(docker);

  std::vector<uint8_t> oci;
  append_json(oci, "oci-layout", {{"imageLayoutVersion", "1.0.0"}});
  auto descriptors = nlohmann::json::array();
  auto add_oci_image = [&](const std::vector<uint8_t>& layer, const std::string& arch) {
    const std::string layer_digest = Sha256::hex_digest(layer);
    append_tar_entry(oci, "blobs/sha256/" + layer_digest, layer);
    const auto manifest = nlohmann::json{
        {"schemaVersion", 2}, {"layers", {{{"digest", "sha256:" + layer_digest}}}}};
    const std::string serialized = manifest.dump();
    const auto digest = Sha256::hex_digest(
        {reinterpret_cast<const uint8_t*>(serialized.data()), serialized.size()});
    append_json(oci, "blobs/sha256/" + digest, manifest);
    descriptors.push_back({{"digest", "sha256:" + digest},
                           {"platform", {{"os", "linux"}, {"architecture", arch}}}});
  };
  add_oci_image(amd64_layer, "amd64");
  add_oci_image(arm64_layer, "arm64");
  append_json(oci, "index.json", {{"schemaVersion", 2}, {"manifests", descriptors}});
  finish_tar(oci);

  BinaryScanner scanner;
  for (const auto& archive : {docker, oci}) {
    const auto all = DockerScanner::scan_tarball(archive, "images.tar", scanner);
    REQUIRE(all.warnings.empty());
    REQUIRE(all.artifacts.size() == 2);
    REQUIRE(all.artifacts[0].target_id.ends_with("/bin/amd64"));
    REQUIRE(all.artifacts[1].target_id.ends_with("/bin/arm64"));
    const auto arm64 =
        DockerScanner::scan_tarball(archive, "images.tar", scanner, 1, {"linux/arm64"});
    REQUIRE(arm64.warnings.empty());
    REQUIRE(arm64.artifacts.size() == 1);
    REQUIRE(arm64.artifacts.front().target_id.ends_with("/bin/arm64"));
    REQUIRE_FALSE(DockerScanner::scan_tarball(archive, "images.tar", scanner, 1,
                                             {"linux/riscv64"}).warnings.empty());
  }

  std::vector<uint8_t> missing;
  append_json(missing, "manifest.json", nlohmann::json::array({
      {{"Layers", {"amd64.tar", "missing/layer.tar"}}},
  }));
  append_tar_entry(missing, "amd64.tar", amd64_layer);
  finish_tar(missing);
  const auto partial = DockerScanner::scan_tarball(missing, "partial.tar", scanner);
  REQUIRE(partial.artifacts.size() == 1);
  REQUIRE(partial.warnings.size() == 1);
  REQUIRE(partial.warnings.front().find("missing/layer.tar") != std::string::npos);
}
