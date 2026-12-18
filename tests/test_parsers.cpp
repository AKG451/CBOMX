#include <catch2/catch.hpp>

#include "bin_cbom/parsers/binary_parser.hpp"
#include "bin_cbom/parsers/elf_parser.hpp"
#include "bin_cbom/parsers/macho_parser.hpp"
#include "bin_cbom/parsers/pe_parser.hpp"

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <vector>

using namespace bin_cbom;

namespace {

void put_u16_le(std::vector<uint8_t>& buf, size_t off, uint16_t v) {
  buf[off] = static_cast<uint8_t>(v & 0xffU);
  buf[off + 1] = static_cast<uint8_t>((v >> 8) & 0xffU);
}

void put_u32_le(std::vector<uint8_t>& buf, size_t off, uint32_t v) {
  buf[off] = static_cast<uint8_t>(v & 0xffU);
  buf[off + 1] = static_cast<uint8_t>((v >> 8) & 0xffU);
  buf[off + 2] = static_cast<uint8_t>((v >> 16) & 0xffU);
  buf[off + 3] = static_cast<uint8_t>((v >> 24) & 0xffU);
}

void put_u64_le(std::vector<uint8_t>& buf, size_t off, uint64_t v) {
  for (size_t i = 0; i < 8; ++i) {
    buf[off + i] = static_cast<uint8_t>((v >> (i * 8)) & 0xffU);
  }
}

void put_u32_be(std::vector<uint8_t>& buf, size_t off, uint32_t v) {
  buf[off] = static_cast<uint8_t>((v >> 24) & 0xffU);
  buf[off + 1] = static_cast<uint8_t>((v >> 16) & 0xffU);
  buf[off + 2] = static_cast<uint8_t>((v >> 8) & 0xffU);
  buf[off + 3] = static_cast<uint8_t>(v & 0xffU);
}

std::vector<uint8_t> build_synthetic_elf64() {
  // Layout:
  // 0x000: Elf64_Ehdr (64 bytes)
  // 0x040: .shstrtab (32 bytes): "\0.shstrtab\0.dynsym\0.dynstr\0.dynamic\0"
  // 0x060: .dynstr (64 bytes): "\0libcrypto.so.3\0EVP_aes_256_gcm\0"
  // 0x0a0: .dynsym (2 * 24 = 48 bytes)
  // 0x0d0: .dynamic (3 * 16 = 48 bytes): DT_NEEDED, DT_STRTAB, DT_NULL
  // 0x100: 5 Elf64_Shdr (5 * 64 = 320 bytes)
  std::vector<uint8_t> buf(0x240, 0);

  // ELF magic
  buf[0] = 0x7f;
  buf[1] = 'E';
  buf[2] = 'L';
  buf[3] = 'F';
  buf[4] = 2;  // ELFCLASS64
  buf[5] = 1;  // ELFDATA2LSB
  buf[6] = 1;  // EV_CURRENT
  put_u16_le(buf, 16, 3);      // ET_DYN
  put_u16_le(buf, 18, 62);     // EM_X86_64
  put_u32_le(buf, 20, 1);      // EV_CURRENT
  put_u64_le(buf, 40, 0x100);  // e_shoff
  put_u16_le(buf, 52, 64);     // e_ehsize
  put_u16_le(buf, 58, 64);     // e_shentsize
  put_u16_le(buf, 60, 5);      // e_shnum
  put_u16_le(buf, 62, 1);      // e_shstrndx = 1

  const char shstr[] = "\0.shstrtab\0.dynsym\0.dynstr\0.dynamic";
  std::memcpy(buf.data() + 0x40, shstr, sizeof(shstr));

  const char dynstr[] = "\0libcrypto.so.3\0EVP_aes_256_gcm";
  std::memcpy(buf.data() + 0x60, dynstr, sizeof(dynstr));

  // .dynsym entry 1: EVP_aes_256_gcm (offset 16 in .dynstr), undef import
  put_u32_le(buf, 0xA0 + 24, 16);
  buf[0xA0 + 24 + 4] = (1 << 4) | 2;  // STB_GLOBAL, STT_FUNC
  put_u16_le(buf, 0xA0 + 24 + 6, 0);  // SHN_UNDEF

  // .dynamic: DT_NEEDED(1) -> offset 1 ("libcrypto.so.3"), DT_NULL(0)
  put_u64_le(buf, 0xD0, 1);
  put_u64_le(buf, 0xD8, 1);
  put_u64_le(buf, 0xE0, 0);

  auto write_shdr = [&](size_t idx, uint32_t name, uint32_t type, uint64_t off, uint64_t sz,
                        uint32_t link, uint64_t entsz) {
    const size_t base = 0x100 + idx * 64;
    put_u32_le(buf, base + 0, name);
    put_u32_le(buf, base + 4, type);
    put_u64_le(buf, base + 24, off);
    put_u64_le(buf, base + 32, sz);
    put_u32_le(buf, base + 40, link);
    put_u64_le(buf, base + 56, entsz);
  };

  // 0: NULL
  // 1: .shstrtab (name=1)
  write_shdr(1, 1, 3, 0x40, sizeof(shstr), 0, 0);
  // 2: .dynsym (name=11, link=3 -> .dynstr)
  write_shdr(2, 11, 11, 0xA0, 48, 3, 24);
  // 3: .dynstr (name=19)
  write_shdr(3, 19, 3, 0x60, sizeof(dynstr), 0, 0);
  // 4: .dynamic (name=27, link=3 -> .dynstr)
  write_shdr(4, 27, 6, 0xD0, 48, 3, 16);

  return buf;
}

std::vector<uint8_t> build_synthetic_pe64() {
  // Layout:
  // 0x000: DOS header (e_lfanew = 0x80)
  // 0x080: "PE\0\0" + FileHeader (20) + OptionalHeader64 (240) + 1 SectionHeader ".rdata" (40)
  //        Header total ends at 0x80 + 4 + 20 + 240 + 40 = 0x1A8 (pad to 0x200)
  // 0x200: .rdata section (VA = 0x1000, RawOffset = 0x200, Size = 0x200)
  //        - Import Descriptor at RVA 0x1000 (offset 0x200, 40 bytes)
  //        - ILT at RVA 0x1030 (offset 0x230, 16 bytes): Hint/Name RVA 0x1050, null
  //        - DLL name "bcrypt.dll\0" at RVA 0x1040 (offset 0x240)
  //        - Hint/Name {0, "BCryptEncrypt\0"} at RVA 0x1050 (offset 0x250)
  // 0x400: WIN_CERTIFICATE Authenticode blob (file offset 0x400, size 24)
  std::vector<uint8_t> buf(0x420, 0);
  put_u16_le(buf, 0, 0x5A4D);     // MZ
  put_u32_le(buf, 60, 0x80);      // e_lfanew
  put_u32_le(buf, 0x80, 0x4550);  // PE\0\0

  // COFF FileHeader @ 0x84
  put_u16_le(buf, 0x84, 0x8664);  // AMD64
  put_u16_le(buf, 0x86, 1);       // NumberOfSections
  put_u16_le(buf, 0x94, 240);     // SizeOfOptionalHeader
  put_u16_le(buf, 0x96, 0x0022);  // Characteristics

  // OptionalHeader64 @ 0x98
  put_u16_le(buf, 0x98, 0x020B);      // PE32+
  put_u32_le(buf, 0x98 + 60, 0x200);  // SizeOfHeaders
  put_u16_le(buf, 0x98 + 70, 0x0040); // DYNAMIC_BASE
  put_u32_le(buf, 0x98 + 108, 16);    // NumberOfRvaAndSizes
  // DataDirectory[1] = IMPORT @ 0x98 + 112 + 8 = 0x110
  put_u32_le(buf, 0x110, 0x1000);
  put_u32_le(buf, 0x114, 40);
  // DataDirectory[4] = SECURITY @ 0x98 + 112 + 32 = 0x128 (file offset!)
  put_u32_le(buf, 0x128, 0x400);
  put_u32_le(buf, 0x12C, 24);

  // Section Header ".rdata" @ 0x188
  std::memcpy(buf.data() + 0x188, ".rdata\0\0", 8);
  put_u32_le(buf, 0x188 + 8, 0x200);   // VirtualSize
  put_u32_le(buf, 0x188 + 12, 0x1000); // VirtualAddress
  put_u32_le(buf, 0x188 + 16, 0x200);  // SizeOfRawData
  put_u32_le(buf, 0x188 + 20, 0x200);  // PointerToRawData
  put_u32_le(buf, 0x188 + 36, 0x40000040);

  // Import Descriptor @ 0x200
  put_u32_le(buf, 0x200, 0x1030);      // OriginalFirstThunk
  put_u32_le(buf, 0x200 + 12, 0x1040); // Name RVA
  put_u32_le(buf, 0x200 + 16, 0x1030); // FirstThunk

  // ILT @ 0x230
  put_u64_le(buf, 0x230, 0x1050);

  // DLL Name @ 0x240
  std::memcpy(buf.data() + 0x240, "bcrypt.dll", 11);

  // Hint/Name @ 0x250
  std::memcpy(buf.data() + 0x252, "BCryptEncrypt", 14);

  // WIN_CERTIFICATE @ 0x400
  put_u32_le(buf, 0x400, 24);      // dwLength
  put_u16_le(buf, 0x404, 0x0200);  // wRevision
  put_u16_le(buf, 0x406, 0x0002);  // WIN_CERT_TYPE_PKCS_SIGNED_DATA
  std::memcpy(buf.data() + 0x408, "\x30\x82\x00\x0c", 4);

  return buf;
}

std::vector<uint8_t> build_synthetic_macho64(uint32_t cputype) {
  // Header (32) + LC_SEGMENT_64 w/ 1 section (72 + 80 = 152) + LC_LOAD_DYLIB (56) + LC_SYMTAB (24) = 264
  // Symbols @ 0x120 (1 * 16 bytes), Strings @ 0x130 ("\0_CCCrypt\0")
  std::vector<uint8_t> buf(0x160, 0);
  put_u32_le(buf, 0, 0xFEEDFACF);   // MH_MAGIC_64
  put_u32_le(buf, 4, cputype);
  put_u32_le(buf, 12, 2);           // MH_EXECUTE
  put_u32_le(buf, 16, 3);           // ncmds
  put_u32_le(buf, 20, 152 + 56 + 24);
  put_u32_le(buf, 24, 0x00200000);  // MH_PIE

  // LC_SEGMENT_64 @ 32 (size 152)
  put_u32_le(buf, 32, 0x19);
  put_u32_le(buf, 36, 152);
  std::memcpy(buf.data() + 40, "__TEXT", 6);
  put_u32_le(buf, 32 + 64, 1);  // nsects
  std::memcpy(buf.data() + 104, "__cstring", 9);
  std::memcpy(buf.data() + 120, "__TEXT", 6);
  put_u64_le(buf, 104 + 40, 16);
  put_u32_le(buf, 104 + 48, 0x140);

  // LC_LOAD_DYLIB @ 184 (size 56)
  put_u32_le(buf, 184, 0xC);
  put_u32_le(buf, 188, 56);
  put_u32_le(buf, 192, 24);  // name offset inside cmd
  std::memcpy(buf.data() + 184 + 24, "/usr/lib/libSystem.B.dylib", 27);

  // LC_SYMTAB @ 240 (size 24)
  put_u32_le(buf, 240, 0x2);
  put_u32_le(buf, 244, 24);
  put_u32_le(buf, 248, 0x120);  // symoff
  put_u32_le(buf, 252, 1);      // nsyms
  put_u32_le(buf, 256, 0x130);  // stroff
  put_u32_le(buf, 260, 16);     // strsize

  // nlist_64 @ 0x120: strx=1, N_EXT|N_UNDF
  put_u32_le(buf, 0x120, 1);
  buf[0x124] = 0x01;  // N_EXT, N_UNDF
  std::memcpy(buf.data() + 0x130, "\0_CCCrypt", 10);

  return buf;
}

}  // namespace

TEST_CASE("ElfParser extracts arch, sections, dynsym symbols, and DT_NEEDED", "[parsers][elf]") {
  const auto elf = build_synthetic_elf64();
  REQUIRE(BinaryParser::sniff_format(elf) == BinaryFormat::Elf);

  const auto parsed = BinaryParser::parse(elf, "synthetic.elf");
  REQUIRE(parsed.size() == 1);
  const auto& bin = parsed[0];

  REQUIRE(bin.format == BinaryFormat::Elf);
  REQUIRE(bin.arch == Architecture::X86_64);
  REQUIRE(bin.bitness == 64);
  REQUIRE(bin.is_pie);
  REQUIRE(bin.is_stripped);  // No .symtab
  REQUIRE(bin.dependencies == std::vector<std::string>{"libcrypto.so.3"});
  REQUIRE(bin.symbols.size() == 1);
  REQUIRE(bin.symbols[0].name == "EVP_aes_256_gcm");
  REQUIRE(bin.symbols[0].is_import);
}

TEST_CASE("PeParser extracts PE32+ imports, DLL deps, and Authenticode blob", "[parsers][pe]") {
  const auto pe = build_synthetic_pe64();
  REQUIRE(BinaryParser::sniff_format(pe) == BinaryFormat::Pe);

  const auto parsed = BinaryParser::parse(pe, "app.exe");
  REQUIRE(parsed.size() == 1);
  const auto& bin = parsed[0];

  REQUIRE(bin.format == BinaryFormat::Pe);
  REQUIRE(bin.arch == Architecture::X86_64);
  REQUIRE(bin.bitness == 64);
  REQUIRE(bin.dependencies == std::vector<std::string>{"bcrypt.dll"});
  REQUIRE(bin.symbols.size() == 1);
  REQUIRE(bin.symbols[0].name == "BCryptEncrypt");
  REQUIRE(bin.symbols[0].library == "bcrypt.dll");
  REQUIRE(bin.embedded_blobs.size() == 1);
  REQUIRE(bin.embedded_blobs[0].kind == "authenticode-pkcs7");
}

TEST_CASE("MachoParser handles thin and Fat Universal binaries and ignores Java .class", "[parsers][macho]") {
  const auto arm_slice = build_synthetic_macho64(0x0100000C);  // CPU_TYPE_ARM64
  const auto x86_slice = build_synthetic_macho64(0x01000007);  // CPU_TYPE_X86_64

  const auto thin = BinaryParser::parse(arm_slice, "tool");
  REQUIRE(thin.size() == 1);
  REQUIRE(thin[0].format == BinaryFormat::MachO);
  REQUIRE(thin[0].arch == Architecture::Arm64);
  REQUIRE(thin[0].dependencies == std::vector<std::string>{"/usr/lib/libSystem.B.dylib"});
  REQUIRE(thin[0].symbols.size() == 1);
  REQUIRE(thin[0].symbols[0].name == "_CCCrypt");

  // Build Universal Fat binary combining both slices
  std::vector<uint8_t> fat(48 + x86_slice.size() + arm_slice.size(), 0);
  put_u32_be(fat, 0, 0xCAFEBABEU);
  put_u32_be(fat, 4, 2);  // nfat_arch
  // Slice 0: x86_64 at offset 48
  put_u32_be(fat, 8, 0x01000007U);
  put_u32_be(fat, 16, 48);
  put_u32_be(fat, 20, static_cast<uint32_t>(x86_slice.size()));
  // Slice 1: arm64 at offset 48 + x86_slice.size()
  const uint32_t arm_off = 48 + static_cast<uint32_t>(x86_slice.size());
  put_u32_be(fat, 28, 0x0100000CU);
  put_u32_be(fat, 36, arm_off);
  put_u32_be(fat, 40, static_cast<uint32_t>(arm_slice.size()));
  std::memcpy(fat.data() + 48, x86_slice.data(), x86_slice.size());
  std::memcpy(fat.data() + arm_off, arm_slice.data(), arm_slice.size());

  REQUIRE(BinaryParser::sniff_format(fat) == BinaryFormat::MachOFat);
  const auto slices = BinaryParser::parse(fat, "universal_tool");
  REQUIRE(slices.size() == 2);
  REQUIRE(slices[0].arch == Architecture::X86_64);
  REQUIRE(slices[1].arch == Architecture::Arm64);

  // Java class file (CAFEBABE + version 0x00000034 = 52) must NOT match Mach-O Fat
  std::vector<uint8_t> java_class(64, 0);
  put_u32_be(java_class, 0, 0xCAFEBABEU);
  put_u32_be(java_class, 4, 0x00000034U);
  REQUIRE(BinaryParser::sniff_format(java_class) == BinaryFormat::Unknown);
}

TEST_CASE("ElfParser parses real host OpenSSL binary if present", "[parsers][elf][real]") {
  const std::string path = "/usr/bin/openssl";
  if (!std::filesystem::exists(path)) {
    SUCCEED("Skipping host /usr/bin/openssl test (not present)");
    return;
  }
  std::ifstream ifs(path, std::ios::binary);
  std::vector<uint8_t> data((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
  const auto parsed = BinaryParser::parse(data, path);
  REQUIRE(parsed.size() == 1);
  REQUIRE(parsed[0].format == BinaryFormat::Elf);
  REQUIRE(!parsed[0].sections.empty());
  REQUIRE(!parsed[0].dependencies.empty());
  const bool has_crypto_dep = std::any_of(
      parsed[0].dependencies.begin(), parsed[0].dependencies.end(),
      [](const std::string& d) { return d.find("libcrypto") != std::string::npos; });
  REQUIRE(has_crypto_dep);
}
