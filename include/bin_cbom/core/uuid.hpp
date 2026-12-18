#pragma once

#include <string>
#include <string_view>

namespace bin_cbom {

/**
 * Generates RFC 4122 UUIDs:
 * - generate_random_v4(): random UUIDv4 using std::random_device
 * - generate_deterministic_v5(ns, name): SHA-256 truncated deterministic UUID for stable bom-refs
 */
std::string generate_uuid_v4();
std::string generate_deterministic_uuid(std::string_view namespace_tag, std::string_view name);
std::string current_iso8601_utc();

}  // namespace bin_cbom
