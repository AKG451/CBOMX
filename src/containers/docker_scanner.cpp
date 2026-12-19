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

std::string strip_sha256_prefix(std::string_view digest) {
  constexpr std::string_view kPrefix = "sha256:";
  if (digest.rfind(kPrefix, 0) == 0) {
    return std::string(digest.substr(kPrefix.size()));
  }
  return std::string(digest);
}

int score_oci_manifest_descriptor(const nlohmann::json& desc) {
  if (desc.contains("annotations") && desc["annotations"].is_object()) {
    const auto& ann = desc["annotations"];
    if (ann.value("vnd.docker.reference.type", "") == "attestation-manifest") {
      return -100;
    }
  }
  if (desc.contains("platform") && desc["platform"].is_object()) {
    const auto& plat = desc["platform"];
    const std::string os = plat.value("os", "");
    const std::string arch = plat.value("architecture", "");
    if (arch == "unknown" || os == "unknown") return -50;
    if (os == "linux" && arch == "amd64") return 100;
    if (os == "linux" && arch == "arm64") return 80;
    if (os == "linux") return 50;
  }
  return 10;
}

bool resolve_oci_layers(
    const nlohmann::json& doc,
    const std::unordered_map<std::string, std::span<const uint8_t>>& outer_entries,
    std::unordered_set<std::string>& visited_digests,
    int depth,
    std::vector<std::pair<std::string, std::span<const uint8_t>>>& layers,
    ContainerScanOutput& output,
    std::string_view source_name) {
  if (depth > 8) return false;

  if (doc.contains("layers") && doc["layers"].is_array()) {
    for (const auto& ldesc : doc["layers"]) {
      const std::string ldigest = strip_sha256_prefix(ldesc.value("digest", ""));
      if (ldigest.empty()) continue;
      const std::string blob_path = "blobs/sha256/" + ldigest;
      if (auto lentry = find_outer_entry(outer_entries, blob_path)) {
        const std::string short_id =
            "sha256:" + (ldigest.size() >= 12 ? ldigest.substr(0, 12) : ldigest);
        layers.emplace_back(short_id, *lentry);
      } else {
        output.warnings.push_back("Missing OCI layer blob: " + blob_path);
      }
    }
    return true;
  }

  if (doc.contains("manifests") && doc["manifests"].is_array() && !doc["manifests"].empty()) {
    std::vector<size_t> order;
    order.reserve(doc["manifests"].size());
    for (size_t i = 0; i < doc["manifests"].size(); ++i) {
      order.push_back(i);
    }
    std::stable_sort(order.begin(), order.end(), [&](size_t a, size_t b) {
      return score_oci_manifest_descriptor(doc["manifests"][a]) >
             score_oci_manifest_descriptor(doc["manifests"][b]);
    });

    for (const size_t idx : order) {
      const auto& mdesc = doc["manifests"][idx];
      const std::string mdigest = strip_sha256_prefix(mdesc.value("digest", ""));
      if (mdigest.empty() || visited_digests.count(mdigest) != 0) continue;

      const std::string blob_path = "blobs/sha256/" + mdigest;
      const auto mblob = find_outer_entry(outer_entries, blob_path);
      if (!mblob) continue;

      visited_digests.insert(mdigest);
      const auto mjson = nlohmann::json::parse(mblob->begin(), mblob->end());
      if (resolve_oci_layers(mjson, outer_entries, visited_digests, depth + 1, layers, output,
                             source_name)) {
        if (output.image_name == source_name && mdesc.contains("annotations") &&
            mdesc["annotations"].is_object() &&
            mdesc["annotations"].contains("org.opencontainers.image.ref.name")) {
          output.image_name =
              mdesc["annotations"]["org.opencontainers.image.ref.name"].get<std::string>();
        }
        return true;
      }
    }
  }

  return false;
}

struct LayerFile {
  size_t layer_index = 0;
  std::string layer_id;
  std::vector<uint8_t> data;
};

struct LayerUpdate {
  std::string path;
  bool scannable = false;
  std::vector<uint8_t> data;
};

bool apply_layer_tar(std::span<const uint8_t> layer_tar, size_t layer_idx,
                     const std::string& layer_id,
                     std::map<std::string, LayerFile>& filesystem,
                     bool& truncated) {
  std::vector<std::string> opaque_dirs;
  std::vector<std::string> whiteout_targets;
  std::vector<LayerUpdate> updates;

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
          upd.scannable = true;
          upd.data.assign(entry.data.begin(), entry.data.end());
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
    if (upd.scannable) {
      LayerFile lf;
      lf.layer_index = layer_idx;
      lf.layer_id = layer_id;
      lf.data = std::move(upd.data);
      filesystem[std::move(upd.path)] = std::move(lf);
    } else {
      filesystem.erase(upd.path);
    }
  }

  return true;
}

}  // namespace

bool DockerScanner::is_container_image(const std::vector<ArchiveEntry>& entries) {
  bool has_manifest = false;
  bool has_oci_layout = false;
  bool has_index = false;
  for (const auto& e : entries) {
    if (e.path == "manifest.json") has_manifest = true;
    if (e.path == "oci-layout") has_oci_layout = true;
    if (e.path == "index.json") has_index = true;
  }
  return has_manifest || (has_oci_layout && has_index);
}

ContainerScanOutput DockerScanner::scan_tarball(std::span<const uint8_t> tarball_data,
                                                std::string_view source_name,
                                                const BinaryScanner& scanner,
                                                size_t threads) {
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

  std::vector<std::pair<std::string, std::span<const uint8_t>>> layers;

  // 1. Docker `docker save` manifest.json
  if (const auto manifest_entry = find_outer_entry(outer_entries, "manifest.json")) {
    try {
      const auto j = nlohmann::json::parse(manifest_entry->begin(), manifest_entry->end());
      if (j.is_array() && !j.empty()) {
        const auto& img = j[0];
        if (img.contains("RepoTags") && img["RepoTags"].is_array() && !img["RepoTags"].empty()) {
          output.image_name = img["RepoTags"][0].get<std::string>();
        }
        if (img.contains("Layers") && img["Layers"].is_array()) {
          for (const auto& l : img["Layers"]) {
            const std::string lpath = l.get<std::string>();
            if (const auto lentry = find_outer_entry(outer_entries, lpath)) {
              layers.emplace_back(lpath, *lentry);
            } else {
              output.warnings.push_back("Missing layer in tarball: " + lpath);
            }
          }
        }
      }
    } catch (const std::exception& ex) {
      output.warnings.push_back(std::string("Failed to parse manifest.json: ") + ex.what());
    }
  } else if (const auto idx_entry = find_outer_entry(outer_entries, "index.json")) {
    // 2. OCI Image Layout (oci-layout + index.json -> recursive multi-arch index/manifest -> layers)
    try {
      const auto idx_json = nlohmann::json::parse(idx_entry->begin(), idx_entry->end());
      std::unordered_set<std::string> visited_digests;
      if (!resolve_oci_layers(idx_json, outer_entries, visited_digests, 0, layers, output,
                              source_name)) {
        output.warnings.push_back("Could not resolve any OCI image manifest with layers in " +
                                  std::string(source_name));
      }
    } catch (const std::exception& ex) {
      output.warnings.push_back(std::string("Failed to parse OCI index/manifest: ") + ex.what());
    }
  } else {
    // Fallback: plain tar archive treated as a single layer
    layers.emplace_back("archive", outer_span);
  }

  // Reconstruct effective container filesystem across layers (honoring whiteouts)
  std::map<std::string, LayerFile> effective_fs;
  for (size_t i = 0; i < layers.size(); ++i) {
    output.layer_ids.push_back(layers[i].first);
    bool layer_truncated = false;
    if (!apply_layer_tar(layers[i].second, i, layers[i].first, effective_fs, layer_truncated)) {
      output.warnings.push_back("Could not unpack layer: " + layers[i].first);
      continue;
    }
    if (layer_truncated) {
      output.warnings.push_back("Container layer exceeded size limit and was truncated: " +
                                layers[i].first);
    }
  }

  // Release outer container memory before parallel binary scanning
  outer_entries.clear();
  layers.clear();
  outer_decompressed.clear();
  outer_decompressed.shrink_to_fit();

  if (effective_fs.empty()) return output;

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
      const std::string virtual_path =
          "layer[" + std::to_string(lfile.layer_index) + "]:/" + path;

      if (BinaryParser::sniff_format(lfile.data) != BinaryFormat::Unknown) {
        auto res = scanner.scan_buffer(lfile.data, virtual_path, false);
        for (auto& r : res) {
          if (!r.findings.empty() || !r.library_dependencies.empty()) {
            per_item[idx].push_back(std::move(r));
          }
        }
      } else if (is_cert_or_key_filename(path)) {
        auto cert_findings = cert_scanner.scan(lfile.data, nullptr, virtual_path);
        if (!cert_findings.empty()) {
          ArtifactScanResult res;
          res.target_id = virtual_path;
          res.display_name = path;
          res.component_type = "data";
          res.sha256 = Sha256::hex_digest(lfile.data);
          res.size_bytes = lfile.data.size();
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

  return output;
}

}  // namespace bin_cbom
