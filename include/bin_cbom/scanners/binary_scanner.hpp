#pragma once

#include "bin_cbom/core/types.hpp"
#include "bin_cbom/scanners/cert_scanner.hpp"
#include "bin_cbom/scanners/constant_scanner.hpp"
#include "bin_cbom/scanners/oid_scanner.hpp"
#include "bin_cbom/scanners/protocol_scanner.hpp"
#include "bin_cbom/scanners/symbol_scanner.hpp"

#include <span>
#include <string_view>

namespace bin_cbom {

/**
 * Coordinates all binary-level cryptographic scanners (Symbol, OID, Constant, Cert, Protocol)
 * over either parsed executables (ELF/PE/Mach-O) or raw firmware/file blobs.
 */
class BinaryScanner {
 public:
  BinaryScanner() = default;

  /**
   * Parses and scans an executable or raw buffer.
   * If the buffer is a recognized ELF/PE/Mach-O/Fat binary, returns one ArtifactScanResult per
   * binary (or per architecture slice for Fat Mach-O).
   * If scan_raw_fallback is true and the buffer is not a recognized executable, scans it as a
   * raw blob/firmware buffer.
   */
  std::vector<ArtifactScanResult> scan_buffer(std::span<const uint8_t> data,
                                              std::string_view virtual_path,
                                              bool scan_raw_fallback = false) const;

 private:
  SymbolScanner symbol_scanner_;
  OidScanner oid_scanner_;
  ConstantScanner constant_scanner_;
  CertScanner cert_scanner_;
  ProtocolScanner protocol_scanner_;
};

}  // namespace bin_cbom
