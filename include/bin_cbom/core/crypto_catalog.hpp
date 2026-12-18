#pragma once

#include "bin_cbom/core/types.hpp"

#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace bin_cbom {

/**
 * Central knowledge base of cryptographic algorithms, OIDs, security levels,
 * and EO 14412 / CNSA 2.0 / RBI Q-SAFE compliance classifications.
 */
class CryptoCatalog {
 public:
  static const CryptoCatalog& instance();

  std::optional<CryptoAlgorithmInfo> find_by_id(std::string_view id) const;
  std::optional<CryptoAlgorithmInfo> find_by_oid(std::string_view oid) const;
  const std::vector<CryptoAlgorithmInfo>& all() const noexcept { return algorithms_; }

  /**
   * Returns all canonical OID -> algorithm_id mappings.
   */
  const std::unordered_map<std::string, std::string>& oid_index() const noexcept {
    return oid_to_id_;
  }

 private:
  CryptoCatalog();
  void register_algo(CryptoAlgorithmInfo info);

  std::vector<CryptoAlgorithmInfo> algorithms_;
  std::unordered_map<std::string, size_t> id_to_index_;
  std::unordered_map<std::string, std::string> oid_to_id_;
};

}  // namespace bin_cbom
