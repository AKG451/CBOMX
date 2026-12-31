#include "bin_cbom/containers/docker_scanner.hpp"
#include "bin_cbom/core/sha256.hpp"
#include "bin_cbom/parsers/binary_parser.hpp"
#include "bin_cbom/scanners/cert_scanner.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstring>
#include <map>
#include <nlohmann/json.hpp>
#include <thread>
#include <unordered_map>
#include <unordered_set>

namespace bin_cbom {

namespace {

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
  return low.find("ca-certificates") != std::string::npos;
}

std::optional<std::span<const uint8_t>> find_outer_entry(
    const std::unordered_map<std::string, std::span<const uint8_t>>& index,
    std::string_view path) {
  auto it = index.find(ArchiveReader::sanitize_archive_path(path));
  if (it == index.end()) return std::nullopt;
  return it->second;
}

using ArchiveIndex = std::unordered_map<std::string, std::span<const uint8_t>>;
using Layer = std::pair<std::string, std::span<const uint8_t>>;

struct Image {
  std::string name;
  std::string platform;
  std::vector<Layer> layers;
};

std::string image_platform(const nlohmann::json& platform) {
  const auto os = platform.value("os", "");
  const auto arch = platform.value("architecture", "");
  const auto variant = platform.value("variant", "");
  if (os.empty() || arch.empty() || os == "unknown" || arch == "unknown") return {};
  return os + "/" + arch + (variant.empty() ? "" : "/" + variant);
}

bool matches_platform(std::string_view actual, std::string_view requested) {
  return requested.empty() || actual == requested ||
         (actual.starts_with(requested) && actual[requested.size()] == '/');
}

std::optional<std::string> oci_blob_path(std::string_view digest) {
  constexpr std::string_view prefix = "sha256:";
  if (!digest.starts_with(prefix)) return std::nullopt;
  const auto hex = digest.substr(prefix.size());
  if (hex.size() != 64 || hex.find_first_not_of("0123456789abcdef") != std::string_view::npos) {
    return std::nullopt;
  }
  return "blobs/sha256/" + std::string(hex);
}

void add_layer(Image& image, const ArchiveIndex& entries, std::string id,
               const std::string& path, ContainerScanOutput& output) {
  if (auto entry = find_outer_entry(entries, path)) {
    image.layers.emplace_back(std::move(id), *entry);
  } else {
    output.warnings.push_back("Missing layer in " + image.name + ": " + path);
  }
}

void resolve_oci_images(const nlohmann::json& doc, const ArchiveIndex& entries,
                        std::unordered_set<std::string>& ancestors, Image image,
                        std::string_view requested, std::vector<Image>& images,
                        ContainerScanOutput& output) {
  if (doc.contains("artifactType")) return;
  if (doc.contains("layers") && doc["layers"].is_array()) {
    if (image.platform.empty() && !requested.empty() && doc.contains("config")) {
      if (const auto config_path = oci_blob_path(doc["config"].value("digest", ""))) {
        if (const auto config = find_outer_entry(entries, *config_path)) {
          image.platform = image_platform(nlohmann::json::parse(config->begin(), config->end()));
        }
      }
    }
    if (image.platform.empty() && !requested.empty()) {
      output.warnings.push_back("Cannot determine OCI image platform: " + image.name);
    }
    if (!matches_platform(image.platform, requested)) return;
    for (const auto& descriptor : doc["layers"]) {
      const auto digest = descriptor.value("digest", "");
      if (auto path = oci_blob_path(digest)) {
        add_layer(image, entries, digest, *path, output);
      } else {
        output.warnings.push_back("Invalid OCI layer digest in " + image.name + ": " + digest);
      }
    }
    images.push_back(std::move(image));
    return;
  }

  if (!doc.contains("manifests") || !doc["manifests"].is_array()) {
    output.warnings.push_back("Invalid OCI manifest or index: " + image.name);
    return;
  }
  for (const auto& descriptor : doc["manifests"]) {
    try {
      const auto annotations = descriptor.value("annotations", nlohmann::json::object());
      if (annotations.value("vnd.docker.reference.type", "") == "attestation-manifest" ||
          descriptor.contains("artifactType")) continue;
      Image child;
      child.name = annotations.value("org.opencontainers.image.ref.name", image.name);
      child.platform = image_platform(descriptor.value("platform", nlohmann::json::object()));
      if (child.platform.empty()) child.platform = image.platform;
      if (!child.platform.empty() && !matches_platform(child.platform, requested) &&
          !std::string_view(requested).starts_with(child.platform + "/")) continue;

      const auto digest = descriptor.value("digest", "");
      const auto path = oci_blob_path(digest);
      const auto blob = path ? find_outer_entry(entries, *path) : std::nullopt;
      if (!blob) {
        output.warnings.push_back("Missing or invalid OCI manifest: " + digest);
        continue;
      }
      if (ancestors.size() >= 8 || !ancestors.insert(digest).second) {
        output.warnings.push_back("OCI manifest cycle or nesting limit: " + digest);
        continue;
      }
      try {
        resolve_oci_images(nlohmann::json::parse(blob->begin(), blob->end()), entries,
                           ancestors, std::move(child), requested, images, output);
      } catch (const nlohmann::json::exception& ex) {
        output.warnings.push_back(std::string("Invalid OCI manifest ") + digest + ": " + ex.what());
      }
      ancestors.erase(digest);
    } catch (const nlohmann::json::exception& ex) {
      output.warnings.push_back(std::string("Invalid OCI manifest descriptor: ") + ex.what());
    }
  }
}

struct LayerFile {
  size_t layer_index = 0;
  std::span<const uint8_t> archive_data;
  std::vector<uint8_t> decompressed_data;

  std::span<const uint8_t> bytes() const {
    return decompressed_data.empty() ? archive_data : std::span<const uint8_t>(decompressed_data);
  }
};

struct LayerUpdate {
  std::string path;
  LayerFile file;
};

bool apply_layer_tar(std::span<const uint8_t> layer_tar, size_t layer_idx,
                     std::map<std::string, LayerFile>& filesystem,
                     bool& truncated) {
  std::vector<std::string> opaque_dirs;
  std::vector<std::string> whiteout_targets;
  std::vector<LayerUpdate> updates;
  const bool compressed = ArchiveReader::sniff_compression(layer_tar) != CompressionType::None;

  const bool ok = ArchiveReader::walk_tar(
      layer_tar,
      [&](const TarEntryView& entry) {
        const auto slash = entry.path.rfind('/');
        const std::string dir = (slash == std::string::npos) ? "" : entry.path.substr(0, slash);
        const std::string base =
            (slash == std::string::npos) ? entry.path : entry.path.substr(slash + 1);

        if (base == ".wh..wh..opq") {
          opaque_dirs.push_back(dir);
          return true;
        }
        if (base.rfind(".wh.", 0) == 0) {
          const std::string target_name = base.substr(4);
          whiteout_targets.push_back(dir.empty() ? target_name : (dir + "/" + target_name));
          return true;
        }
        if (entry.typeflag != '0') return true;

        LayerUpdate upd;
        upd.path = entry.path;
        if (!entry.data.empty() &&
            (BinaryParser::sniff_format(entry.data) != BinaryFormat::Unknown ||
             is_cert_or_key_filename(entry.path))) {
          upd.file.layer_index = layer_idx;
          // Uncompressed entries borrow the caller's archive. The tar walker owns
          // and releases the decompression buffer before this function returns.
          if (compressed) {
            upd.file.decompressed_data.assign(entry.data.begin(), entry.data.end());
          } else {
            upd.file.archive_data = entry.data;
          }
        }
        updates.push_back(std::move(upd));
        return true;
      },
      ArchiveReader::kDefaultMaxContainerBytes, &truncated);

  if (!ok) return false;

  // Apply opaque whiteouts first: dir/.wh..wh..opq clears dir/*
  for (const auto& dir : opaque_dirs) {
    const std::string prefix = dir.empty() ? "" : (dir + "/");
    for (auto it = filesystem.begin(); it != filesystem.end();) {
      if (prefix.empty() || it->first.rfind(prefix, 0) == 0) {
        it = filesystem.erase(it);
      } else {
        ++it;
      }
    }
  }

  // Apply file/directory whiteouts
  for (const auto& target_path : whiteout_targets) {
    filesystem.erase(target_path);
    const std::string dir_prefix = target_path + "/";
    for (auto it = filesystem.begin(); it != filesystem.end();) {
      if (it->first.rfind(dir_prefix, 0) == 0) {
        it = filesystem.erase(it);
      } else {
        ++it;
      }
    }
  }

  // Apply regular file additions/overwrites, moving payloads and dropping non-scannable overwrites
  for (auto& upd : updates) {
    if (!upd.file.bytes().empty()) {
      filesystem[std::move(upd.path)] = std::move(upd.file);
    } else {
      filesystem.erase(upd.path);
    }
  }

  return true;
}

void scan_files(std::map<std::string, LayerFile>& effective_fs, std::string_view prefix,
                const BinaryScanner& scanner, size_t threads, ContainerScanOutput& output) {
  if (effective_fs.empty()) return;

  std::vector<std::pair<std::string, LayerFile>> items;
  items.reserve(effective_fs.size());
  for (auto& [path, lfile] : effective_fs) {
    items.emplace_back(path, std::move(lfile));
  }
  effective_fs.clear();

  const size_t num_threads =
      std::max<size_t>(1, std::min<size_t>(threads == 0 ? 1 : threads, items.size()));
  std::vector<std::vector<ArtifactScanResult>> per_item(items.size());
  std::atomic<size_t> next_idx{0};

  auto worker = [&] {
    CertScanner cert_scanner;
    while (true) {
      const size_t idx = next_idx.fetch_add(1);
      if (idx >= items.size()) break;

      const auto& path = items[idx].first;
      const auto& lfile = items[idx].second;
      const auto bytes = lfile.bytes();
      const std::string virtual_path =
          std::string(prefix) + "layer[" + std::to_string(lfile.layer_index) + "]:/" + path;

      if (BinaryParser::sniff_format(bytes) != BinaryFormat::Unknown) {
        auto res = scanner.scan_buffer(bytes, virtual_path, false);
        if (res.empty()) {
          ArtifactScanResult unparsed;
          unparsed.target_id = virtual_path;
          unparsed.display_name = path;
          unparsed.warnings.push_back("Unable to parse recognized binary: " + virtual_path);
          res.push_back(std::move(unparsed));
        }
        per_item[idx] = std::move(res);
      } else if (is_cert_or_key_filename(path)) {
        auto cert_findings = cert_scanner.scan(bytes, nullptr, virtual_path);
        if (!cert_findings.empty()) {
          ArtifactScanResult res;
          res.target_id = virtual_path;
          res.display_name = path;
          res.component_type = "data";
          res.sha256 = Sha256::hex_digest(bytes);
          res.size_bytes = bytes.size();
          res.findings = std::move(cert_findings);
          per_item[idx].push_back(std::move(res));
        }
      }
    }
  };

  if (num_threads == 1) {
    worker();
  } else {
    std::vector<std::thread> pool;
    pool.reserve(num_threads);
    for (size_t t = 0; t < num_threads; ++t) {
      pool.emplace_back(worker);
    }
    for (auto& th : pool) th.join();
  }

  for (auto& vec : per_item) {
    for (auto& r : vec) {
      output.artifacts.push_back(std::move(r));
    }
  }
}

}  // namespace

bool DockerScanner::is_container_image(const std::vector<ArchiveEntry>& entries) {
  bool has_manifest = false;
  bool has_oci_layout = false;
  for (const auto& e : entries) {
    if (e.path == "manifest.json") has_manifest = true;
    if (e.path == "oci-layout") has_oci_layout = true;
  }
  return has_manifest || has_oci_layout;
}

ContainerScanOutput DockerScanner::scan_tarball(std::span<const uint8_t> tarball_data,
                                                std::string_view source_name,
                                                const BinaryScanner& scanner,
                                                size_t threads,
                                                const ContainerScanOptions& options) {
  ContainerScanOutput output;
  output.image_name = std::string(source_name);

  std::vector<uint8_t> outer_decompressed;
  std::span<const uint8_t> outer_span = tarball_data;
  const auto comp = ArchiveReader::sniff_compression(tarball_data);
  if (comp != CompressionType::None) {
    auto dec = ArchiveReader::decompress(tarball_data, comp,
                                         ArchiveReader::kDefaultMaxContainerBytes);
    if (!dec) {
      output.warnings.push_back("Failed to decompress container tarball (or exceeded 2 GiB limit): " +
                                std::string(source_name));
      return output;
    }
    outer_decompressed = std::move(*dec);
    outer_span = outer_decompressed;
  }

  std::unordered_map<std::string, std::span<const uint8_t>> outer_entries;
  bool outer_truncated = false;
  const bool walk_ok = ArchiveReader::walk_tar(
      outer_span,
      [&](const TarEntryView& view) {
        if (view.typeflag == '0') {
          outer_entries[view.path] = view.data;
        }
        return true;
      },
      ArchiveReader::kDefaultMaxContainerBytes, &outer_truncated);

  if (!walk_ok) {
    output.warnings.push_back("Failed to read container tarball: " + std::string(source_name));
    return output;
  }
  if (outer_truncated) {
    output.warnings.push_back("Container tarball exceeded size limit and was truncated: " +
                              std::string(source_name));
  }

  std::vector<Image> images;
  if (find_outer_entry(outer_entries, "oci-layout")) {
    if (const auto index = find_outer_entry(outer_entries, "index.json")) {
      try {
        std::unordered_set<std::string> ancestors;
        resolve_oci_images(nlohmann::json::parse(index->begin(), index->end()), outer_entries,
                           ancestors, Image{std::string(source_name), {}, {}}, options.platform,
                           images, output);
      } catch (const nlohmann::json::exception& ex) {
        output.warnings.push_back(std::string("Failed to parse OCI index: ") + ex.what());
      }
    } else {
      output.warnings.push_back("OCI layout is missing index.json: " + std::string(source_name));
    }
  } else if (const auto manifest = find_outer_entry(outer_entries, "manifest.json")) {
    try {
      const auto doc = nlohmann::json::parse(manifest->begin(), manifest->end());
      if (!doc.is_array() || doc.empty()) {
        output.warnings.push_back("Docker manifest.json must contain a nonempty array of images");
      } else {
        for (const auto& desc : doc) {
          try {
            Image image{std::string(source_name), {}, {}};
            if (desc.contains("RepoTags") && desc["RepoTags"].is_array() && !desc["RepoTags"].empty()) {
              image.name = desc["RepoTags"][0].get<std::string>();
            }
            if (!options.platform.empty()) {
              if (const auto config = find_outer_entry(outer_entries, desc.value("Config", ""))) {
                image.platform = image_platform(nlohmann::json::parse(config->begin(), config->end()));
              }
              if (image.platform.empty()) {
                output.warnings.push_back("Cannot determine Docker image platform: " + image.name);
              }
              if (!matches_platform(image.platform, options.platform)) continue;
            }
            if (!desc.contains("Layers") || !desc["Layers"].is_array()) {
              output.warnings.push_back("Docker manifest is missing a Layers array: " + image.name);
              continue;
            }
            for (const auto& layer : desc["Layers"]) {
              const auto path = layer.get<std::string>();
              add_layer(image, outer_entries, path, path, output);
            }
            images.push_back(std::move(image));
          } catch (const nlohmann::json::exception& ex) {
            output.warnings.push_back(std::string("Invalid Docker manifest entry: ") + ex.what());
          }
        }
      }
    } catch (const nlohmann::json::exception& ex) {
      output.warnings.push_back(std::string("Failed to parse manifest.json: ") + ex.what());
    }
  } else if (options.platform.empty()) {
    images.push_back({std::string(source_name), {}, {{"archive", outer_span}}});
  }

  if (images.empty()) {
    output.warnings.push_back(options.platform.empty()
        ? "No image manifests could be inspected in " + std::string(source_name)
        : "No image matches platform " + options.platform + " in " + std::string(source_name));
    return output;
  }
  if (images.size() == 1) output.image_name = images.front().name;

  for (size_t image_index = 0; image_index < images.size(); ++image_index) {
    const auto& image = images[image_index];
    const std::string prefix = images.size() == 1 ? "" :
        "image[" + std::to_string(image_index) + "](" + image.name +
        (image.platform.empty() ? "" : "@" + image.platform) + "):";
    std::map<std::string, LayerFile> filesystem;
    for (size_t layer_index = 0; layer_index < image.layers.size(); ++layer_index) {
      const auto& [id, bytes] = image.layers[layer_index];
      output.layer_ids.push_back(id);
      bool truncated = false;
      if (!apply_layer_tar(bytes, layer_index, filesystem, truncated)) {
        output.warnings.push_back("Could not unpack layer: " + id);
        continue;
      }
      if (truncated) output.warnings.push_back("Container layer was truncated: " + id);
      if (options.all_layers) scan_files(filesystem, prefix, scanner, threads, output);
    }
    scan_files(filesystem, prefix, scanner, threads, output);
  }

  return output;
}

}  // namespace bin_cbom
