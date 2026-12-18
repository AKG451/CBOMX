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
#include <zlib.h>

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
