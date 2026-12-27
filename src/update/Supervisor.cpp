// SPDX-License-Identifier: BSD-3-Clause

#include <update/Supervisor.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <common/FileUtil.hpp>
#include <common/Version.hpp>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <filesystem>
#include <format>
#include <limits>
#include <memory>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <poll.h>
#include <print>
#include <span>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <update/ReleaseSignature.hpp>
#include <update/SelfUpdater.hpp>
#include <utility>

extern char **environ; // NOLINT(readability-redundant-declaration)

namespace nxdrop {
namespace {
namespace NXDROP_TU {

constexpr int kFastIpcTimeoutMs = 5000;
constexpr int kSlowIpcTimeoutMs = 45000;
constexpr std::string_view kDefaultUpdateBinDir = "/var/lib/nxdrop/bin";
constexpr std::string_view kManagedBinName = "nxdrop";
constexpr std::string_view kManagedManifestName = "nxdrop.manifest";
constexpr std::string_view kManagedSigName = "nxdrop.sig";
constexpr std::string_view kPrevBinName = "nxdrop.prev";
constexpr std::string_view kPrevManifestName = "nxdrop.prev.manifest";
constexpr std::string_view kPrevSigName = "nxdrop.prev.sig";
constexpr std::string_view kPendingMarkerName = "pending_update";
constexpr std::string_view kRollbackReasonName = "last_rollback_reason";
constexpr std::size_t kManifestSuffixBytes = 9U; // ".manifest"
constexpr std::string_view kNoSigningKeysReason = "self-update signing keys are not configured in this build";

constexpr std::string_view kReasonRestoredPrev =
    "Automatic rollback: previous update crashed before becoming healthy; restored prior binary.\n";
constexpr std::string_view kReasonRevertedImage =
    "Automatic rollback: previous update crashed before becoming healthy; reverted to container image binary.\n";

struct UniqueFd {
  int fd{-1};
  UniqueFd() = default;
  explicit UniqueFd(int f) noexcept : fd(f) {}
  ~UniqueFd() { reset(); }
  UniqueFd(const UniqueFd &) = delete;
  UniqueFd &operator=(const UniqueFd &) = delete;
  UniqueFd(UniqueFd &&other) noexcept : fd(other.fd) { other.fd = -1; }
  UniqueFd &operator=(UniqueFd &&other) noexcept {
    if (this != &other) {
      reset();
      fd = other.fd;
      other.fd = -1;
    }
    return *this;
  }
  void reset() noexcept {
    if (fd >= 0) {
      (void)::close(fd);
      fd = -1;
    }
  }
};

struct EvpMdCtxDeleter {
  void operator()(EVP_MD_CTX *ctx) const noexcept {
    if (ctx != nullptr) {
      EVP_MD_CTX_free(ctx);
    }
  }
};

template <typename Fn> class ScopeExit {
public:
  explicit ScopeExit(Fn f) noexcept : fn_(std::move(f)) {}
  ~ScopeExit() {
    if (active_) {
      fn_();
    }
  }
  ScopeExit(const ScopeExit &) = delete;
  ScopeExit &operator=(const ScopeExit &) = delete;
  ScopeExit(ScopeExit &&) = delete;
  ScopeExit &operator=(ScopeExit &&) = delete;
  void dismiss() noexcept { active_ = false; }

private:
  Fn fn_;
  bool active_{true};
};

volatile sig_atomic_t g_sig_pipe_write_fd = -1;

void supervisor_signal_handler(int sig) noexcept {
  const int saved_errno = errno;
  const int wfd = static_cast<int>(g_sig_pipe_write_fd);
  if (wfd >= 0) {
    const auto b = static_cast<unsigned char>(sig);
    (void)::write(wfd, &b, 1U);
  }
  errno = saved_errno;
}

class SignalGuard {
public:
  explicit SignalGuard(int pipe_write_fd) noexcept {
    g_sig_pipe_write_fd = pipe_write_fd;
    struct sigaction sa{};
    sa.sa_handler = &supervisor_signal_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;
    (void)::sigaction(SIGTERM, &sa, &old_term_);
    (void)::sigaction(SIGINT, &sa, &old_int_);
    (void)::sigaction(SIGHUP, &sa, &old_hup_);
    (void)::sigaction(SIGCHLD, &sa, &old_chld_);

    struct sigaction pipe_sa{};
    pipe_sa.sa_handler = SIG_IGN;
    sigemptyset(&pipe_sa.sa_mask);
    pipe_sa.sa_flags = 0;
    (void)::sigaction(SIGPIPE, &pipe_sa, &old_pipe_);
  }

  ~SignalGuard() {
    (void)::sigaction(SIGTERM, &old_term_, nullptr);
    (void)::sigaction(SIGINT, &old_int_, nullptr);
    (void)::sigaction(SIGHUP, &old_hup_, nullptr);
    (void)::sigaction(SIGCHLD, &old_chld_, nullptr);
    (void)::sigaction(SIGPIPE, &old_pipe_, nullptr);
    g_sig_pipe_write_fd = -1;
  }

  SignalGuard(const SignalGuard &) = delete;
  SignalGuard &operator=(const SignalGuard &) = delete;

private:
  struct sigaction old_term_{};
  struct sigaction old_int_{};
  struct sigaction old_hup_{};
  struct sigaction old_chld_{};
  struct sigaction old_pipe_{};
};

void reset_child_signals() noexcept {
  struct sigaction dfl{};
  dfl.sa_handler = SIG_DFL;
  sigemptyset(&dfl.sa_mask);
  dfl.sa_flags = 0;
  (void)::sigaction(SIGTERM, &dfl, nullptr);
  (void)::sigaction(SIGINT, &dfl, nullptr);
  (void)::sigaction(SIGHUP, &dfl, nullptr);
  (void)::sigaction(SIGCHLD, &dfl, nullptr);
  (void)::sigaction(SIGPIPE, &dfl, nullptr);
}

[[nodiscard]] std::string sanitize_tab_field(std::string_view sv) {
  std::string out;
  out.reserve(sv.size());
  for (const char c : sv) {
    if (c == '\0' || c == '\r' || c == '\n' || c == '\t') {
      out.push_back(' ');
    } else {
      out.push_back(c);
    }
  }
  return out;
}

[[nodiscard]] bool is_safe_filename_char(char c) noexcept {
  return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
}

[[nodiscard]] std::string read_env_nonempty(const char *name) {
  const char *val = std::getenv(name); // NOLINT(concurrency-mt-unsafe)
  if (val == nullptr || *val == '\0') {
    return {};
  }
  return {val};
}

[[nodiscard]] bool is_self_update_disabled_env() {
  const std::string raw = read_env_nonempty("NXDROP_DISABLE_SELF_UPDATE");
  return raw == "1" || raw == "true" || raw == "TRUE" || raw == "yes" || raw == "YES";
}

[[nodiscard]] SupervisorOptions resolve_effective_options(const SupervisorOptions &opts) {
  SupervisorOptions out = opts;
  if (out.image_bin_path.empty()) {
    out.image_bin_path = update_detail::read_self_exe_path();
  }
  if (!out.image_bin_path.empty()) {
    std::error_code ec;
    const std::filesystem::path resolved = std::filesystem::canonical(out.image_bin_path, ec);
    if (!ec && !resolved.empty() && update_detail::is_safe_abs_path(resolved.string())) {
      out.image_bin_path = resolved.string();
    } else {
      out.image_bin_path.clear();
    }
  }
  if (out.update_bin_dir.empty()) {
    out.update_bin_dir = read_env_nonempty("NXDROP_UPDATE_BIN_DIR");
    if (out.update_bin_dir.empty()) {
      out.update_bin_dir = std::string(kDefaultUpdateBinDir);
    }
  }
  if (out.staging_dir.empty()) {
    out.staging_dir = read_env_nonempty("NXDROP_UPDATE_STAGING_DIR");
    if (out.staging_dir.empty()) {
      const std::filesystem::path bin_parent = std::filesystem::path(out.update_bin_dir).parent_path();
      out.staging_dir = (bin_parent.empty() ? std::filesystem::path(".") : bin_parent / "staging").string();
    }
  }
  return out;
}

[[nodiscard]] bool is_regular_non_symlink(const std::string &path, bool require_exec = false) noexcept {
  struct stat st{};
  if (::lstat(path.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) {
    return false;
  }
  if (require_exec &&
      (static_cast<unsigned int>(st.st_mode) & static_cast<unsigned int>(S_IXUSR | S_IXGRP | S_IXOTH)) == 0U) {
    return false;
  }
  return true;
}

[[nodiscard]] bool path_absent(const std::string &path) noexcept {
  struct stat st{};
  return ::lstat(path.c_str(), &st) != 0 && errno == ENOENT;
}

[[nodiscard]] std::string_view effective_target(const SupervisorOptions &opts) noexcept {
  if (opts.target_override.has_value()) {
    return *opts.target_override;
  }
  return kSelfUpdateTarget;
}

void unlink_managed_artifacts(const std::filesystem::path &bin_dir) noexcept {
  (void)::unlink((bin_dir / kManagedBinName).c_str());
  (void)::unlink((bin_dir / kManagedManifestName).c_str());
  (void)::unlink((bin_dir / kManagedSigName).c_str());
}

void unlink_prev_artifacts(const std::filesystem::path &bin_dir) noexcept {
  (void)::unlink((bin_dir / kPrevBinName).c_str());
  (void)::unlink((bin_dir / kPrevManifestName).c_str());
  (void)::unlink((bin_dir / kPrevSigName).c_str());
}

[[nodiscard]] Result<std::string> resolve_regular_file_path(const std::string &path, std::string_view label) {
  if (!update_detail::is_safe_abs_path(path) || path.contains("..")) {
    return std::unexpected(Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = label});
  }
  std::error_code ec;
  const std::filesystem::file_status st = std::filesystem::symlink_status(path, ec);
  if (ec || !std::filesystem::is_regular_file(st)) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = ec ? ec.value() : ELOOP, .message = label});
  }
  const std::filesystem::path canon = std::filesystem::canonical(path, ec);
  if (ec || canon.empty() || !update_detail::is_safe_abs_path(canon.string())) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = ec.value(), .message = label});
  }
  return canon.string();
}

[[nodiscard]] Result<std::string> read_bounded_regular_file(const std::string &path, std::size_t max_bytes,
                                                            bool require_single_link, std::string_view label) {
  const auto resolved = resolve_regular_file_path(path, label);
  if (!resolved) {
    return std::unexpected(resolved.error());
  }
  const UniqueFd fd(::open(resolved->c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
  if (fd.fd < 0) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = label});
  }
  struct stat st{};
  if (::fstat(fd.fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    return std::unexpected(Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = label});
  }
  if (require_single_link && st.st_nlink != 1U) {
    return std::unexpected(Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = label});
  }
  if (st.st_size < 0 || std::cmp_greater(st.st_size, max_bytes)) {
    return std::unexpected(Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = label});
  }

  std::string out;
  out.reserve(static_cast<std::size_t>(st.st_size));
  std::array<char, 8192> buf{};
  for (;;) {
    const std::size_t remaining_plus_one = (max_bytes - out.size()) + 1U;
    const std::size_t to_read = std::min(buf.size(), remaining_plus_one);
    const ssize_t n = ::read(fd.fd, buf.data(), to_read);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = label});
    }
    if (n == 0) {
      break;
    }
    const auto count = static_cast<std::size_t>(n);
    if (count > max_bytes - out.size()) {
      return std::unexpected(Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = label});
    }
    out.append(buf.data(), count);
  }
  return out;
}

[[nodiscard]] Result<std::string> write_new_file_excl_sync(const std::filesystem::path &dir, std::string_view base_name,
                                                           std::string_view tag, std::string_view data,
                                                           std::uint32_t mode) {
  const std::string dir_str = dir.string();
  if (!update_detail::is_safe_abs_path(dir_str) || dir_str.contains("..") ||
      !supervisor_detail::is_safe_staged_filename(base_name) || !supervisor_detail::is_safe_staged_filename(tag)) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "metadata temp file path is invalid"});
  }
  std::error_code ec;
  const std::filesystem::path canon_dir = std::filesystem::canonical(dir, ec);
  if (ec || canon_dir.empty() || !update_detail::is_safe_abs_path(canon_dir.string())) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = ec.value(), .message = "failed resolving metadata directory"});
  }
  const std::string tmp_name = update_detail::make_unique_tmp_path(std::string(base_name), tag);
  std::string path = (canon_dir / tmp_name).string();
  UniqueFd dst(::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, static_cast<mode_t>(mode)));
  if (dst.fd < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "failed to create metadata temp file"});
  }
  std::size_t off = 0;
  while (off < data.size()) {
    const ssize_t w = ::write(dst.fd, data.data() + off, data.size() - off);
    if (w < 0) {
      if (errno == EINTR) {
        continue;
      }
      const int err = errno;
      dst.reset();
      (void)::unlink(path.c_str());
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "failed writing metadata temp file"});
    }
    off += static_cast<std::size_t>(w);
  }
  if (::fchmod(dst.fd, static_cast<mode_t>(mode)) != 0 || ::fsync(dst.fd) != 0) {
    const int err = errno;
    dst.reset();
    (void)::unlink(path.c_str());
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "failed syncing metadata temp file"});
  }
  return path;
}

[[nodiscard]] Status compute_file_sha256_and_size(const std::string &path, std::uint64_t max_bytes,
                                                  std::optional<std::uint64_t> expected_size,
                                                  std::array<std::uint8_t, 32> &sha_out, std::uint64_t &size_out) {
  const auto resolved = resolve_regular_file_path(path, "binary verification path is invalid");
  if (!resolved) {
    return std::unexpected(resolved.error());
  }
  const UniqueFd fd(::open(resolved->c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
  if (fd.fd < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "failed to open binary for verification"});
  }
  struct stat st{};
  if (::fstat(fd.fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "binary is not a regular file"});
  }
  const auto file_size = static_cast<std::uint64_t>(st.st_size);
  if (file_size > max_bytes || (expected_size.has_value() && file_size != *expected_size)) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "binary size does not match expected"});
  }

  const std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter> ctx(EVP_MD_CTX_new());
  if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1) {
    ERR_clear_error();
    return std::unexpected(
        Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "failed to initialize SHA-256 context"});
  }

  const std::uint64_t limit = expected_size.has_value() ? *expected_size : max_bytes;
  std::array<unsigned char, 65536> buf{};
  std::uint64_t total = 0;
  for (;;) {
    std::size_t to_read = buf.size();
    if (limit != std::numeric_limits<std::uint64_t>::max()) {
      const std::uint64_t rem = limit - total;
      if (rem < buf.size()) {
        to_read = static_cast<std::size_t>(rem) + 1U;
      }
    }
    const ssize_t n = ::read(fd.fd, buf.data(), to_read);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "failed reading binary for verification"});
    }
    if (n == 0) {
      break;
    }
    const auto count = static_cast<std::uint64_t>(n);
    if (count > limit - total) {
      return std::unexpected(
          Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "binary exceeds allowed size"});
    }
    if (EVP_DigestUpdate(ctx.get(), buf.data(), static_cast<std::size_t>(n)) != 1) {
      ERR_clear_error();
      return std::unexpected(Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "SHA-256 update failed"});
    }
    total += count;
  }

  if (expected_size.has_value() && total != *expected_size) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "binary size mismatch during read"});
  }
  unsigned int digest_len = 0;
  if (EVP_DigestFinal_ex(ctx.get(), sha_out.data(), &digest_len) != 1 || digest_len != sha_out.size()) {
    ERR_clear_error();
    return std::unexpected(Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "SHA-256 finalize failed"});
  }
  size_out = total;
  return {};
}

[[nodiscard]] bool matches_image_binary(const std::string &candidate_path, const std::string &image_path) {
  if (image_path.empty()) {
    return false;
  }
  std::array<std::uint8_t, 32> cand_sha{};
  std::uint64_t cand_size = 0;
  std::array<std::uint8_t, 32> img_sha{};
  std::uint64_t img_size = 0;

  if (!compute_file_sha256_and_size(image_path, std::numeric_limits<std::uint64_t>::max(), std::nullopt, img_sha,
                                    img_size)) {
    return false;
  }
  if (!compute_file_sha256_and_size(candidate_path, std::numeric_limits<std::uint64_t>::max(), img_size, cand_sha,
                                    cand_size)) {
    return false;
  }
  return cand_size == img_size && update_detail::sha256_bytes_equal(cand_sha, img_sha);
}

[[nodiscard]] Result<ReleaseManifest> verify_binary_on_disk(const std::string &bin_path,
                                                            const std::string &manifest_path,
                                                            const std::string &sig_path, std::string_view target,
                                                            std::span<const TrustedReleaseKey> trusted_keys,
                                                            bool require_single_link = false) {
  if (target.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "self-update target is not configured"});
  }
  if (trusted_keys.empty()) {
    return std::unexpected(Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = kNoSigningKeysReason});
  }
  const auto manifest_bytes = read_bounded_regular_file(manifest_path, kMaxReleaseManifestBytes, require_single_link,
                                                        "release manifest is missing, oversized, or invalid");
  if (!manifest_bytes) {
    return std::unexpected(manifest_bytes.error());
  }
  const auto sig_bytes = read_bounded_regular_file(sig_path, kMaxReleaseSigFileBytes, require_single_link,
                                                   "release signature is missing, oversized, or invalid");
  if (!sig_bytes) {
    return std::unexpected(sig_bytes.error());
  }
  auto manifest = update_detail::verify_release_manifest(*manifest_bytes, *sig_bytes, trusted_keys);
  if (!manifest) {
    return std::unexpected(manifest.error());
  }
  const ReleaseArtifactEntry *artifact = update_detail::find_manifest_artifact(*manifest, target);
  if (artifact == nullptr) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "release manifest lacks current target"});
  }
  std::array<std::uint8_t, 32> actual_sha{};
  std::uint64_t actual_size = 0;
  const auto hash_st = compute_file_sha256_and_size(bin_path, kMaxArchiveDecompressedBytes, artifact->binary_size,
                                                    actual_sha, actual_size);
  if (!hash_st) {
    return std::unexpected(hash_st.error());
  }
  if (actual_size != artifact->binary_size || !update_detail::sha256_bytes_equal(actual_sha, artifact->binary_sha256)) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "binary SHA-256 does not match manifest"});
  }
  return manifest;
}

[[nodiscard]] std::optional<SemVer> probe_version_from_bin(const std::string &bin_path) {
  const auto res = update_detail::exec_capture(bin_path, {"--version"}, 5000);
  if (!res || !res->exited_ok) {
    return std::nullopt;
  }
  std::string_view out = res->output;
  while (!out.empty() && (out.front() == ' ' || out.front() == '\t' || out.front() == '\r' || out.front() == '\n')) {
    out.remove_prefix(1);
  }
  while (!out.empty() && (out.back() == ' ' || out.back() == '\t' || out.back() == '\r' || out.back() == '\n')) {
    out.remove_suffix(1);
  }
  if (const std::size_t nl = out.find('\n'); nl != std::string_view::npos) {
    out = out.substr(0, nl);
    while (!out.empty() && (out.back() == ' ' || out.back() == '\t' || out.back() == '\r')) {
      out.remove_suffix(1);
    }
  }
  if (out.starts_with("nxdrop ")) {
    out.remove_prefix(7U);
  }
  return parse_semver(out);
}

[[nodiscard]] std::optional<SemVer> resolve_image_version(const SupervisorOptions &effective_opts,
                                                          std::string_view image_version_override = {}) {
  if (!image_version_override.empty()) {
    return parse_semver(image_version_override);
  }
  const std::string self_exe = update_detail::read_self_exe_path();
  if (!effective_opts.image_bin_path.empty() && effective_opts.image_bin_path != self_exe) {
    return probe_version_from_bin(effective_opts.image_bin_path);
  }
  return parse_semver(kVersion);
}

void populate_boot_info(const SupervisorOptions &effective_opts, SupervisorBootInfo &info,
                        const std::optional<SemVer> &image_ver_opt = std::nullopt) {
  info = SupervisorBootInfo{};
  info.staging_dir = effective_opts.staging_dir;
  info.update_bin_dir = effective_opts.update_bin_dir;

  std::vector<TrustedReleaseKey> key_backing;
  const std::span<const TrustedReleaseKey> trusted_keys =
      update_detail::resolve_trusted_release_keys(effective_opts.trusted_keys_override, key_backing);
  const std::string_view eff_target = effective_target(effective_opts);

  const std::filesystem::path bin_dir(effective_opts.update_bin_dir);
  const std::string prev_bin = (bin_dir / kPrevBinName).string();
  const std::string prev_manifest = (bin_dir / kPrevManifestName).string();
  const std::string prev_sig = (bin_dir / kPrevSigName).string();
  const std::string reason_path = (bin_dir / kRollbackReasonName).string();

  if (is_regular_non_symlink(prev_bin)) {
    if (const auto verified = verify_binary_on_disk(prev_bin, prev_manifest, prev_sig, eff_target, trusted_keys);
        verified.has_value()) {
      info.rollback_available = true;
      info.rollback_version = format_semver(verified->version);
    } else if (path_absent(prev_manifest) && path_absent(prev_sig) &&
               matches_image_binary(prev_bin, effective_opts.image_bin_path)) {
      info.rollback_available = true;
      const auto img_ver = image_ver_opt.has_value() ? image_ver_opt : resolve_image_version(effective_opts);
      if (img_ver.has_value()) {
        info.rollback_version = format_semver(*img_ver);
      }
    }
  }
  if (const auto reason = update_detail::read_small_text_file(reason_path); reason.has_value() && !reason->empty()) {
    info.last_rollback_reason = *reason;
  }
  (void)update_detail::is_dir_writable_and_exec(effective_opts.update_bin_dir, info.apply_disabled_reason);
  if (trusted_keys.empty() && info.apply_disabled_reason.empty()) {
    info.apply_disabled_reason = std::string(kNoSigningKeysReason);
  }
}

[[nodiscard]] SelectedBinaryInfo select_for_respawn(const SupervisorOptions &effective_opts) {
  SelectedBinaryInfo out{};
  std::vector<TrustedReleaseKey> key_backing;
  const std::span<const TrustedReleaseKey> trusted_keys =
      update_detail::resolve_trusted_release_keys(effective_opts.trusted_keys_override, key_backing);
  const std::string_view eff_target = effective_target(effective_opts);
  const std::optional<SemVer> image_ver = resolve_image_version(effective_opts);

  const std::filesystem::path bin_dir(effective_opts.update_bin_dir);
  const std::string managed_bin = (bin_dir / kManagedBinName).string();
  const std::string managed_manifest = (bin_dir / kManagedManifestName).string();
  const std::string managed_sig = (bin_dir / kManagedSigName).string();
  const std::string pending_marker = (bin_dir / kPendingMarkerName).string();

  if (is_regular_non_symlink(managed_bin, true)) {
    if (const auto verified =
            verify_binary_on_disk(managed_bin, managed_manifest, managed_sig, eff_target, trusted_keys);
        verified.has_value()) {
      out.exec_path = managed_bin;
      out.using_managed_binary = true;
      out.version = verified->version;
    } else {
      unlink_managed_artifacts(bin_dir);
      (void)::unlink(pending_marker.c_str());
      update_detail::fsync_parent_dir(managed_bin);
      out.exec_path = effective_opts.image_bin_path;
      out.using_managed_binary = false;
      out.version = image_ver;
    }
  } else {
    out.exec_path = effective_opts.image_bin_path;
    out.using_managed_binary = false;
    out.version = image_ver;
  }
  populate_boot_info(effective_opts, out.boot_info, image_ver);
  return out;
}

void clean_staging_dir(const std::string &staging_dir) noexcept {
  DIR *dir = ::opendir(staging_dir.c_str());
  if (dir == nullptr) {
    return;
  }
  while (const dirent *ent = ::readdir(dir)) { // NOLINT(concurrency-mt-unsafe)
    const std::string_view name(ent->d_name);
    if (name == "." || name == "..") {
      continue;
    }
    const std::string full = (std::filesystem::path(staging_dir) / name).string();
    struct stat st{};
    if (::lstat(full.c_str(), &st) == 0 && !S_ISDIR(st.st_mode)) {
      (void)::unlink(full.c_str());
    }
  }
  (void)::closedir(dir);
}

[[nodiscard]] std::filesystem::path normalize_dir_path(std::string_view raw) {
  std::error_code ec;
  std::filesystem::path p = std::filesystem::weakly_canonical(std::filesystem::path(raw), ec);
  if (ec) {
    p = std::filesystem::path(raw).lexically_normal();
  }
  while (p != p.root_path() && p.filename().empty()) {
    p = p.parent_path();
  }
  return p;
}

[[nodiscard]] bool dirs_overlap_or_equal(std::string_view dir_a, std::string_view dir_b) {
  const std::filesystem::path a = normalize_dir_path(dir_a);
  const std::filesystem::path b = normalize_dir_path(dir_b);
  std::error_code ec;
  if (std::filesystem::equivalent(a, b, ec) && !ec) {
    return true;
  }
  const auto is_prefix = [](const std::filesystem::path &anc, const std::filesystem::path &tgt) {
    auto ait = anc.begin();
    const auto aend = anc.end();
    auto tit = tgt.begin();
    const auto tend = tgt.end();
    for (; ait != aend; ++ait, ++tit) {
      if (tit == tend || *tit != *ait) {
        return false;
      }
    }
    return true;
  };
  return is_prefix(a, b) || is_prefix(b, a);
}

[[nodiscard]] Status ensure_supervisor_dirs(const SupervisorOptions &opts) {
  if (dirs_overlap_or_equal(opts.update_bin_dir, opts.staging_dir)) {
    return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                 .sys_errno = 0,
                                 .message = "update_bin_dir and staging_dir must be disjoint directories"});
  }
  std::error_code ec;
  std::filesystem::create_directories(opts.update_bin_dir, ec);
  if (ec) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = ec.value(), .message = "failed to create update bin directory"});
  }
  std::filesystem::create_directories(opts.staging_dir, ec);
  if (ec) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = ec.value(), .message = "failed to create update staging dir"});
  }
  if (dirs_overlap_or_equal(opts.update_bin_dir, opts.staging_dir)) {
    return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                 .sys_errno = 0,
                                 .message = "update_bin_dir and staging_dir must be disjoint directories"});
  }
  (void)::chmod(opts.staging_dir.c_str(), 0700U);
  return {};
}

[[nodiscard]] bool is_running_under_sanitizer() noexcept {
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
  return true;
#elifdef __has_feature
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
  return true;
#else
  return false;
#endif
#else
  return false;
#endif
}

void apply_supervisor_hardening() noexcept {
  const std::string allow_dumps = read_env_nonempty("NXDROP_ALLOW_CORE_DUMPS");
  if (!is_running_under_sanitizer() && allow_dumps != "1") {
    (void)::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
  }
  (void)::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
}

[[nodiscard]] int remaining_timeout_ms(std::chrono::steady_clock::time_point deadline) noexcept {
  const auto now = std::chrono::steady_clock::now();
  if (now >= deadline) {
    return 0;
  }
  const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
  return static_cast<int>(std::min<std::int64_t>(ms, 60000));
}

[[nodiscard]] bool send_seqpacket(int fd, std::string_view wire) noexcept {
  for (;;) {
    const ssize_t n = ::send(fd, wire.data(), wire.size(), MSG_NOSIGNAL);
    if (n >= 0) {
      return static_cast<std::size_t>(n) == wire.size();
    }
    if (errno == EINTR) {
      continue;
    }
    return false;
  }
}

[[nodiscard]] std::vector<std::string> build_child_env(const SupervisorOptions &opts, int worker_fd) {
  std::vector<std::string> env;
  if (environ != nullptr) {
    for (const char *const *ep = environ; *ep != nullptr; ++ep) {
      const std::string_view entry(*ep);
      if (entry.starts_with("NXDROP_SUPERVISOR_FD=") || entry.starts_with("NXDROP_UPDATE_BIN_DIR=") ||
          entry.starts_with("NXDROP_UPDATE_STAGING_DIR=")) {
        continue;
      }
      env.emplace_back(entry);
    }
  }
  env.push_back(std::format("NXDROP_SUPERVISOR_FD={}", worker_fd));
  env.push_back("NXDROP_UPDATE_BIN_DIR=" + opts.update_bin_dir);
  env.push_back("NXDROP_UPDATE_STAGING_DIR=" + opts.staging_dir);
  return env;
}

[[nodiscard]] std::optional<pid_t> spawn_worker(const SupervisorOptions &opts, const SelectedBinaryInfo &selected,
                                                UniqueFd &out_sup_fd) {
  std::array<int, 2> fds{-1, -1};
  if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, fds.data()) != 0) {
    std::println(stderr, "nxdrop supervisor: socketpair failed: errno {}", errno);
    return std::nullopt;
  }
  UniqueFd sup_fd(fds[0]);
  UniqueFd worker_fd(fds[1]);

  std::vector<std::string> argv_storage;
  argv_storage.reserve(opts.worker_args.size() + 1U);
  argv_storage.push_back(selected.exec_path);
  for (const std::string &arg : opts.worker_args) {
    argv_storage.push_back(arg);
  }
  std::vector<char *> exec_argv;
  exec_argv.reserve(argv_storage.size() + 1U);
  for (std::string &s : argv_storage) {
    exec_argv.push_back(s.data());
  }
  exec_argv.push_back(nullptr);

  std::vector<std::string> env_storage = build_child_env(opts, worker_fd.fd);
  std::vector<char *> exec_envp;
  exec_envp.reserve(env_storage.size() + 1U);
  for (std::string &s : env_storage) {
    exec_envp.push_back(s.data());
  }
  exec_envp.push_back(nullptr);

  const pid_t pid = ::fork();
  if (pid < 0) {
    std::println(stderr, "nxdrop supervisor: fork failed: errno {}", errno);
    return std::nullopt;
  }
  if (pid == 0) {
    reset_child_signals();
    sup_fd.reset();
    const int flags = ::fcntl(worker_fd.fd, F_GETFD, 0);
    if (flags >= 0) {
      const unsigned int cleared = static_cast<unsigned int>(flags) & ~static_cast<unsigned int>(FD_CLOEXEC);
      (void)::fcntl(worker_fd.fd, F_SETFD, static_cast<int>(cleared));
    }
    ::execve(selected.exec_path.c_str(), exec_argv.data(), exec_envp.data());
    ::_exit(127);
  }

  worker_fd.reset();
  out_sup_fd = std::move(sup_fd);
  return pid;
}

[[nodiscard]] Status copy_and_hash_from_fd(int src_fd, const std::string &dst_path, std::uint64_t expected_size,
                                           UniqueFd &out_dst_fd, std::array<std::uint8_t, 32> &sha_out,
                                           std::uint64_t &bytes_copied_out) {
  UniqueFd dst(::open(dst_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600U));
  if (dst.fd < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "failed to create private staged binary"});
  }
  const std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter> ctx(EVP_MD_CTX_new());
  if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1) {
    ERR_clear_error();
    dst.reset();
    (void)::unlink(dst_path.c_str());
    return std::unexpected(
        Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "failed to initialize SHA-256 context"});
  }

  std::array<char, 65536> buf{};
  std::uint64_t total = 0;
  for (;;) {
    const std::uint64_t rem = expected_size - total;
    const std::size_t to_read = (rem < buf.size()) ? (static_cast<std::size_t>(rem) + 1U) : buf.size();
    const ssize_t n = ::read(src_fd, buf.data(), to_read);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      const int err = errno;
      dst.reset();
      (void)::unlink(dst_path.c_str());
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "failed reading staged binary"});
    }
    if (n == 0) {
      break;
    }
    const auto count = static_cast<std::size_t>(n);
    if (std::cmp_greater(count, rem)) {
      dst.reset();
      (void)::unlink(dst_path.c_str());
      return std::unexpected(Error{
          .code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "staged binary exceeds manifest size"});
    }
    if (EVP_DigestUpdate(ctx.get(), buf.data(), count) != 1) {
      ERR_clear_error();
      dst.reset();
      (void)::unlink(dst_path.c_str());
      return std::unexpected(
          Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "SHA-256 update failed for staged binary"});
    }
    std::size_t off = 0;
    while (off < count) {
      const ssize_t w = ::write(dst.fd, buf.data() + off, count - off);
      if (w < 0) {
        if (errno == EINTR) {
          continue;
        }
        const int err = errno;
        dst.reset();
        (void)::unlink(dst_path.c_str());
        return std::unexpected(
            Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "failed writing private staged binary"});
      }
      off += static_cast<std::size_t>(w);
    }
    total += count;
  }

  unsigned int digest_len = 0;
  if (EVP_DigestFinal_ex(ctx.get(), sha_out.data(), &digest_len) != 1 || digest_len != sha_out.size()) {
    ERR_clear_error();
    dst.reset();
    (void)::unlink(dst_path.c_str());
    return std::unexpected(
        Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "SHA-256 finalize failed for staged binary"});
  }
  bytes_copied_out = total;
  out_dst_fd = std::move(dst);
  return {};
}

[[nodiscard]] bool restore_managed_metadata(const std::filesystem::path &bin_dir, std::string_view manifest,
                                            std::string_view sig) noexcept {
  const std::string managed_manifest = (bin_dir / kManagedManifestName).string();
  const std::string managed_sig = (bin_dir / kManagedSigName).string();
  const auto mf_st = write_file_atomic(managed_manifest, manifest, 0644U);
  const auto sg_st = write_file_atomic(managed_sig, sig, 0644U);
  update_detail::fsync_parent_dir(managed_manifest);
  return mf_st.has_value() && sg_st.has_value();
}

[[nodiscard]] Status promote_prev_copy_to_managed(const std::filesystem::path &bin_dir) {
  const std::string managed_bin = (bin_dir / kManagedBinName).string();
  const std::string managed_manifest = (bin_dir / kManagedManifestName).string();
  const std::string managed_sig = (bin_dir / kManagedSigName).string();
  const std::string prev_bin = (bin_dir / kPrevBinName).string();
  const std::string prev_manifest = (bin_dir / kPrevManifestName).string();
  const std::string prev_sig = (bin_dir / kPrevSigName).string();

  const auto p_mf =
      read_bounded_regular_file(prev_manifest, kMaxReleaseManifestBytes, false, "previous manifest unavailable");
  if (!p_mf) {
    return std::unexpected(p_mf.error());
  }
  const auto p_sg =
      read_bounded_regular_file(prev_sig, kMaxReleaseSigFileBytes, false, "previous signature unavailable");
  if (!p_sg) {
    return std::unexpected(p_sg.error());
  }

  const std::string target_staged = update_detail::make_unique_tmp_path(managed_bin, "rec_bin");
  std::string target_mf_staged;
  std::string target_sg_staged;
  ScopeExit tmp_guard([&] {
    (void)::unlink(target_staged.c_str());
    if (!target_mf_staged.empty()) {
      (void)::unlink(target_mf_staged.c_str());
    }
    if (!target_sg_staged.empty()) {
      (void)::unlink(target_sg_staged.c_str());
    }
  });

  if (const auto s = update_detail::copy_file_atomic(prev_bin, target_staged, 0755U); !s) {
    return std::unexpected(s.error());
  }
  const auto mf_s = write_new_file_excl_sync(bin_dir, kManagedManifestName, "rec_mf", *p_mf, 0644U);
  if (!mf_s) {
    return std::unexpected(mf_s.error());
  }
  target_mf_staged = *mf_s;
  const auto sg_s = write_new_file_excl_sync(bin_dir, kManagedSigName, "rec_sg", *p_sg, 0644U);
  if (!sg_s) {
    return std::unexpected(sg_s.error());
  }
  target_sg_staged = *sg_s;

  if (::rename(target_mf_staged.c_str(), managed_manifest.c_str()) != 0 ||
      ::rename(target_sg_staged.c_str(), managed_sig.c_str()) != 0 ||
      ::rename(target_staged.c_str(), managed_bin.c_str()) != 0) {
    return std::unexpected(Error{.code = ErrorCode::IoError,
                                 .sys_errno = errno,
                                 .message = std::format("failed to restore previous binary: errno {}", errno)});
  }
  tmp_guard.dismiss();
  update_detail::fsync_parent_dir(managed_bin);
  return {};
}

[[nodiscard]] SupervisorResponse commit_verified_apply(const std::filesystem::path &bin_dir,
                                                       const SelectedBinaryInfo &selected, const SemVer &current_ver,
                                                       const SemVer &expected_ver, const std::string &private_copy,
                                                       std::string_view manifest_bytes, std::string_view sig_bytes,
                                                       bool &committed_private_copy) {
  const std::string pending_marker = (bin_dir / kPendingMarkerName).string();
  const std::string managed_bin = (bin_dir / kManagedBinName).string();
  const std::string managed_manifest = (bin_dir / kManagedManifestName).string();
  const std::string managed_sig = (bin_dir / kManagedSigName).string();
  const std::string prev_bin = (bin_dir / kPrevBinName).string();
  const std::string prev_manifest = (bin_dir / kPrevManifestName).string();
  const std::string prev_sig = (bin_dir / kPrevSigName).string();

  if (selected.exec_path.empty() || !is_regular_non_symlink(selected.exec_path)) {
    return SupervisorResponse{.ok = false, .payload = {}, .error = "current binary unavailable for backup"};
  }

  // Stage backup and metadata temp files before committing any rename.
  const std::string prev_tmp = update_detail::make_unique_tmp_path(prev_bin, "sup_prev");
  ScopeExit prev_tmp_guard([&] { (void)::unlink(prev_tmp.c_str()); });
  if (const auto bk = update_detail::copy_file_atomic(selected.exec_path, prev_tmp, 0755U); !bk) {
    return SupervisorResponse{.ok = false, .payload = {}, .error = std::string(bk.error().message)};
  }

  std::string saved_cur_manifest;
  std::string saved_cur_sig;
  std::string prev_manifest_tmp;
  std::string prev_sig_tmp;
  ScopeExit prev_meta_guard([&] {
    if (!prev_manifest_tmp.empty()) {
      (void)::unlink(prev_manifest_tmp.c_str());
    }
    if (!prev_sig_tmp.empty()) {
      (void)::unlink(prev_sig_tmp.c_str());
    }
  });
  if (selected.using_managed_binary) {
    const auto cur_manifest = read_bounded_regular_file(managed_manifest, kMaxReleaseManifestBytes, false,
                                                        "current managed manifest unavailable for backup");
    if (!cur_manifest) {
      return SupervisorResponse{.ok = false, .payload = {}, .error = std::string(cur_manifest.error().message)};
    }
    const auto cur_sig = read_bounded_regular_file(managed_sig, kMaxReleaseSigFileBytes, false,
                                                   "current managed signature unavailable for backup");
    if (!cur_sig) {
      return SupervisorResponse{.ok = false, .payload = {}, .error = std::string(cur_sig.error().message)};
    }
    saved_cur_manifest = *cur_manifest;
    saved_cur_sig = *cur_sig;
    const auto pmf = write_new_file_excl_sync(bin_dir, kPrevManifestName, "sup_pmf", saved_cur_manifest, 0644U);
    if (!pmf) {
      return SupervisorResponse{.ok = false, .payload = {}, .error = std::string(pmf.error().message)};
    }
    prev_manifest_tmp = *pmf;
    const auto psg = write_new_file_excl_sync(bin_dir, kPrevSigName, "sup_psg", saved_cur_sig, 0644U);
    if (!psg) {
      return SupervisorResponse{.ok = false, .payload = {}, .error = std::string(psg.error().message)};
    }
    prev_sig_tmp = *psg;
  }

  const auto mf_res = write_new_file_excl_sync(bin_dir, kManagedManifestName, "sup_mf", manifest_bytes, 0644U);
  if (!mf_res) {
    return SupervisorResponse{.ok = false, .payload = {}, .error = std::string(mf_res.error().message)};
  }
  const std::string &manifest_tmp = *mf_res;
  ScopeExit manifest_tmp_guard([&] { (void)::unlink(manifest_tmp.c_str()); });

  const auto sg_res = write_new_file_excl_sync(bin_dir, kManagedSigName, "sup_sg", sig_bytes, 0644U);
  if (!sg_res) {
    return SupervisorResponse{.ok = false, .payload = {}, .error = std::string(sg_res.error().message)};
  }
  const std::string &sig_tmp = *sg_res;
  ScopeExit sig_tmp_guard([&] { (void)::unlink(sig_tmp.c_str()); });

  if (::rename(prev_tmp.c_str(), prev_bin.c_str()) != 0) {
    return SupervisorResponse{
        .ok = false, .payload = {}, .error = std::format("failed to commit backup binary: errno {}", errno)};
  }
  prev_tmp_guard.dismiss();

  if (selected.using_managed_binary) {
    if (::rename(prev_manifest_tmp.c_str(), prev_manifest.c_str()) != 0 ||
        ::rename(prev_sig_tmp.c_str(), prev_sig.c_str()) != 0) {
      return SupervisorResponse{
          .ok = false, .payload = {}, .error = std::format("failed to commit backup metadata: errno {}", errno)};
    }
    prev_meta_guard.dismiss();
  } else {
    (void)::unlink(prev_manifest.c_str());
    (void)::unlink(prev_sig.c_str());
  }

  // Persist and sync pending_update BEFORE installing the candidate so power loss or SIGTERM
  // cannot leave an unconfirmed candidate on disk without automatic rollback protection.
  const std::string marker_body = std::format("{} -> {}\n", format_semver(current_ver), format_semver(expected_ver));
  if (const auto mk = write_file_atomic(pending_marker, marker_body, 0644U); !mk) {
    return SupervisorResponse{
        .ok = false, .payload = {}, .error = std::format("failed to persist pending_update: {}", mk.error().message)};
  }
  update_detail::fsync_parent_dir(pending_marker);
  bool managed_meta_modified = false;
  ScopeExit pending_marker_guard([&] {
    bool safe_to_clear_pending = true;
    if (managed_meta_modified) {
      if (selected.using_managed_binary) {
        safe_to_clear_pending = restore_managed_metadata(bin_dir, saved_cur_manifest, saved_cur_sig);
      } else {
        (void)::unlink(managed_manifest.c_str());
        (void)::unlink(managed_sig.c_str());
        update_detail::fsync_parent_dir(managed_manifest);
      }
    }
    if (safe_to_clear_pending) {
      (void)::unlink(pending_marker.c_str());
      update_detail::fsync_parent_dir(pending_marker);
    }
  });

  if (::rename(manifest_tmp.c_str(), managed_manifest.c_str()) != 0) {
    return SupervisorResponse{
        .ok = false, .payload = {}, .error = std::format("failed to install release manifest: errno {}", errno)};
  }
  managed_meta_modified = true;
  manifest_tmp_guard.dismiss();

  if (::rename(sig_tmp.c_str(), managed_sig.c_str()) != 0) {
    return SupervisorResponse{
        .ok = false, .payload = {}, .error = std::format("failed to install release signature: errno {}", errno)};
  }
  sig_tmp_guard.dismiss();

  if (::rename(private_copy.c_str(), managed_bin.c_str()) != 0) {
    return SupervisorResponse{
        .ok = false, .payload = {}, .error = std::format("failed to install updated binary: errno {}", errno)};
  }
  committed_private_copy = true;
  pending_marker_guard.dismiss();
  update_detail::fsync_parent_dir(managed_bin);
  return SupervisorResponse{.ok = true, .payload = {}, .error = {}};
}

[[nodiscard]] SupervisorResponse handle_apply_request(const SupervisorOptions &opts, const SelectedBinaryInfo &selected,
                                                      const SupervisorRequest &req, SupervisorChildState &child_state) {
  if (is_self_update_disabled_env()) {
    return SupervisorResponse{
        .ok = false, .payload = {}, .error = "self-update disabled by NXDROP_DISABLE_SELF_UPDATE"};
  }
  if (child_state != SupervisorChildState::Running) {
    return SupervisorResponse{.ok = false, .payload = {}, .error = "update or rollback already pending restart"};
  }
  if (!supervisor_detail::is_safe_staged_filename(req.arg1) ||
      req.arg1.size() > (kMaxStagedFilenameBytes - kManifestSuffixBytes)) {
    return SupervisorResponse{.ok = false, .payload = {}, .error = "invalid staged binary filename"};
  }
  const auto expected_ver = parse_semver(req.arg2);
  if (!expected_ver.has_value()) {
    return SupervisorResponse{.ok = false, .payload = {}, .error = "invalid expected version"};
  }

  const std::filesystem::path bin_dir(opts.update_bin_dir);
  const std::string staged_bin = (std::filesystem::path(opts.staging_dir) / req.arg1).string();
  const std::string staged_manifest = staged_bin + ".manifest";
  const std::string staged_sig = staged_bin + ".sig";
  const std::string managed_bin = (bin_dir / kManagedBinName).string();

  const auto cleanup_staged = [&] {
    (void)::unlink(staged_bin.c_str());
    (void)::unlink(staged_manifest.c_str());
    (void)::unlink(staged_sig.c_str());
  };
  ScopeExit staged_guard(cleanup_staged);

  const std::string_view eff_target = effective_target(opts);
  if (eff_target.empty()) {
    return SupervisorResponse{.ok = false, .payload = {}, .error = "self-update target is not configured"};
  }
  std::vector<TrustedReleaseKey> key_backing;
  const std::span<const TrustedReleaseKey> trusted_keys =
      update_detail::resolve_trusted_release_keys(opts.trusted_keys_override, key_backing);
  if (trusted_keys.empty()) {
    return SupervisorResponse{.ok = false, .payload = {}, .error = std::string(kNoSigningKeysReason)};
  }

  const auto manifest_bytes = read_bounded_regular_file(staged_manifest, kMaxReleaseManifestBytes, true,
                                                        "staged release manifest is missing, oversized, or invalid");
  const auto sig_bytes = read_bounded_regular_file(staged_sig, kMaxReleaseSigFileBytes, true,
                                                   "staged release signature is missing, oversized, or invalid");
  (void)::unlink(staged_manifest.c_str());
  (void)::unlink(staged_sig.c_str());
  if (!manifest_bytes) {
    return SupervisorResponse{.ok = false, .payload = {}, .error = std::string(manifest_bytes.error().message)};
  }
  if (!sig_bytes) {
    return SupervisorResponse{.ok = false, .payload = {}, .error = std::string(sig_bytes.error().message)};
  }

  const auto verified_manifest = update_detail::verify_release_manifest(*manifest_bytes, *sig_bytes, trusted_keys);
  if (!verified_manifest) {
    return SupervisorResponse{.ok = false, .payload = {}, .error = std::string(verified_manifest.error().message)};
  }
  if (verified_manifest->version != *expected_ver) {
    return SupervisorResponse{.ok = false, .payload = {}, .error = "release manifest version mismatch"};
  }
  if (!selected.version.has_value() ||
      compare_semver(verified_manifest->version, *selected.version) != std::strong_ordering::greater) {
    return SupervisorResponse{
        .ok = false, .payload = {}, .error = "release version must be newer than running version"};
  }
  const ReleaseArtifactEntry *artifact = update_detail::find_manifest_artifact(*verified_manifest, eff_target);
  if (artifact == nullptr) {
    return SupervisorResponse{.ok = false, .payload = {}, .error = "release manifest lacks entry for current target"};
  }

  const std::string private_copy = update_detail::make_unique_tmp_path(managed_bin, "sup_stage");
  UniqueFd private_fd;
  std::array<std::uint8_t, 32> computed_sha{};
  std::uint64_t bytes_copied = 0;
  {
    const auto resolved_staged =
        resolve_regular_file_path(staged_bin, "staged binary is missing or not a regular file");
    if (!resolved_staged) {
      return SupervisorResponse{.ok = false, .payload = {}, .error = std::string(resolved_staged.error().message)};
    }
    const UniqueFd fd(::open(resolved_staged->c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
    if (fd.fd < 0) {
      return SupervisorResponse{.ok = false, .payload = {}, .error = "staged binary is missing or not a regular file"};
    }
    struct stat st{};
    if (::fstat(fd.fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink != 1U) {
      return SupervisorResponse{
          .ok = false, .payload = {}, .error = "staged binary is not an unlinked regular file (nlink != 1)"};
    }
    const auto cp =
        copy_and_hash_from_fd(fd.fd, private_copy, artifact->binary_size, private_fd, computed_sha, bytes_copied);
    if (!cp) {
      return SupervisorResponse{.ok = false, .payload = {}, .error = std::string(cp.error().message)};
    }
  }
  // Remove worker-accessible staged file immediately after copying.
  (void)::unlink(staged_bin.c_str());
  staged_guard.dismiss();

  ScopeExit private_copy_guard([&] {
    private_fd.reset();
    (void)::unlink(private_copy.c_str());
  });

  if (bytes_copied != artifact->binary_size ||
      !update_detail::sha256_bytes_equal(computed_sha, artifact->binary_sha256)) {
    return SupervisorResponse{.ok = false, .payload = {}, .error = "staged binary SHA-256 or size mismatch"};
  }

  // Only grant execute permission after signature, version, target, size, and SHA-256 checks succeed.
  if (::fchmod(private_fd.fd, 0755U) != 0 || ::fsync(private_fd.fd) != 0) {
    return SupervisorResponse{
        .ok = false, .payload = {}, .error = std::format("failed finalizing verified binary: errno {}", errno)};
  }
  private_fd.reset();

  if (const auto pf = update_detail::run_preflight(private_copy, opts.config_path, expected_ver, nullptr); !pf) {
    return SupervisorResponse{.ok = false, .payload = {}, .error = std::string(pf.error().message)};
  }

  bool committed_private_copy = false;
  const SupervisorResponse commit_resp =
      commit_verified_apply(bin_dir, selected, *selected.version, *expected_ver, private_copy, *manifest_bytes,
                            *sig_bytes, committed_private_copy);
  if (committed_private_copy) {
    private_copy_guard.dismiss();
  }
  if (!commit_resp.ok) {
    return commit_resp;
  }
  child_state = SupervisorChildState::RespawnRequested;
  return commit_resp;
}

[[nodiscard]] SupervisorResponse commit_managed_rollback(const std::filesystem::path &bin_dir) {
  const std::string managed_bin = (bin_dir / kManagedBinName).string();
  const std::string managed_manifest = (bin_dir / kManagedManifestName).string();
  const std::string managed_sig = (bin_dir / kManagedSigName).string();
  const std::string prev_bin = (bin_dir / kPrevBinName).string();
  const std::string prev_manifest = (bin_dir / kPrevManifestName).string();
  const std::string prev_sig = (bin_dir / kPrevSigName).string();

  if (!is_regular_non_symlink(managed_bin)) {
    if (const auto st = promote_prev_copy_to_managed(bin_dir); !st) {
      unlink_managed_artifacts(bin_dir);
      update_detail::fsync_parent_dir(managed_bin);
      return SupervisorResponse{.ok = false, .payload = {}, .error = std::string(st.error().message)};
    }
    unlink_prev_artifacts(bin_dir);
    update_detail::fsync_parent_dir(prev_bin);
    return SupervisorResponse{.ok = true, .payload = {}, .error = {}};
  }

  const auto cur_mf = read_bounded_regular_file(managed_manifest, kMaxReleaseManifestBytes, false,
                                                "current managed manifest unavailable");
  const auto cur_sg =
      read_bounded_regular_file(managed_sig, kMaxReleaseSigFileBytes, false, "current managed signature unavailable");
  const auto p_mf =
      read_bounded_regular_file(prev_manifest, kMaxReleaseManifestBytes, false, "previous manifest unavailable");
  const auto p_sg =
      read_bounded_regular_file(prev_sig, kMaxReleaseSigFileBytes, false, "previous signature unavailable");
  if (!cur_mf || !cur_sg || !p_mf || !p_sg) {
    return SupervisorResponse{.ok = false, .payload = {}, .error = "rollback metadata missing or unreadable"};
  }

  const std::string target_staged = update_detail::make_unique_tmp_path(managed_bin, "rb_target");
  const std::string prev_staged = update_detail::make_unique_tmp_path(prev_bin, "rb_prev");
  std::string target_mf_staged;
  std::string target_sg_staged;
  std::string prev_mf_staged;
  std::string prev_sg_staged;

  ScopeExit rb_guard([&] {
    (void)::unlink(target_staged.c_str());
    (void)::unlink(prev_staged.c_str());
    if (!target_mf_staged.empty()) {
      (void)::unlink(target_mf_staged.c_str());
    }
    if (!target_sg_staged.empty()) {
      (void)::unlink(target_sg_staged.c_str());
    }
    if (!prev_mf_staged.empty()) {
      (void)::unlink(prev_mf_staged.c_str());
    }
    if (!prev_sg_staged.empty()) {
      (void)::unlink(prev_sg_staged.c_str());
    }
  });

  if (const auto s = update_detail::copy_file_atomic(managed_bin, prev_staged, 0755U); !s) {
    return SupervisorResponse{.ok = false, .payload = {}, .error = std::string(s.error().message)};
  }
  const auto pmf_s = write_new_file_excl_sync(bin_dir, kPrevManifestName, "rb_pmf", *cur_mf, 0644U);
  if (!pmf_s) {
    return SupervisorResponse{.ok = false, .payload = {}, .error = std::string(pmf_s.error().message)};
  }
  prev_mf_staged = *pmf_s;
  const auto psg_s = write_new_file_excl_sync(bin_dir, kPrevSigName, "rb_psg", *cur_sg, 0644U);
  if (!psg_s) {
    return SupervisorResponse{.ok = false, .payload = {}, .error = std::string(psg_s.error().message)};
  }
  prev_sg_staged = *psg_s;
  if (const auto s = update_detail::copy_file_atomic(prev_bin, target_staged, 0755U); !s) {
    return SupervisorResponse{.ok = false, .payload = {}, .error = std::string(s.error().message)};
  }
  const auto tmf_s = write_new_file_excl_sync(bin_dir, kManagedManifestName, "rb_tmf", *p_mf, 0644U);
  if (!tmf_s) {
    return SupervisorResponse{.ok = false, .payload = {}, .error = std::string(tmf_s.error().message)};
  }
  target_mf_staged = *tmf_s;
  const auto tsg_s = write_new_file_excl_sync(bin_dir, kManagedSigName, "rb_tsg", *p_sg, 0644U);
  if (!tsg_s) {
    return SupervisorResponse{.ok = false, .payload = {}, .error = std::string(tsg_s.error().message)};
  }
  target_sg_staged = *tsg_s;

  bool managed_meta_modified = false;
  if (::rename(target_mf_staged.c_str(), managed_manifest.c_str()) != 0) {
    return SupervisorResponse{
        .ok = false, .payload = {}, .error = std::format("failed to restore previous binary: errno {}", errno)};
  }
  managed_meta_modified = true;
  if (::rename(target_sg_staged.c_str(), managed_sig.c_str()) != 0 ||
      ::rename(target_staged.c_str(), managed_bin.c_str()) != 0) {
    const int err = errno;
    if (managed_meta_modified) {
      (void)restore_managed_metadata(bin_dir, *cur_mf, *cur_sg);
    }
    return SupervisorResponse{
        .ok = false, .payload = {}, .error = std::format("failed to restore previous binary: errno {}", err)};
  }
  update_detail::fsync_parent_dir(managed_bin);

  // Preserve the displaced release in nxdrop.prev*; if preservation fails partway, clear prev*
  // rather than leaving mixed metadata behind.
  const bool prev_ok = ::rename(prev_mf_staged.c_str(), prev_manifest.c_str()) == 0 &&
                       ::rename(prev_sg_staged.c_str(), prev_sig.c_str()) == 0 &&
                       ::rename(prev_staged.c_str(), prev_bin.c_str()) == 0;
  if (prev_ok) {
    rb_guard.dismiss();
  } else {
    const int err = errno;
    std::println(
        stderr,
        "nxdrop supervisor: rollback succeeded, but failed preserving displaced release (errno {}); clearing prev slot",
        err);
    unlink_prev_artifacts(bin_dir);
    update_detail::fsync_parent_dir(prev_bin);
  }
  return SupervisorResponse{.ok = true, .payload = {}, .error = {}};
}

[[nodiscard]] SupervisorResponse commit_image_rollback(const std::filesystem::path &bin_dir,
                                                       std::string_view eff_target,
                                                       std::span<const TrustedReleaseKey> trusted_keys) {
  const std::string managed_bin = (bin_dir / kManagedBinName).string();
  const std::string managed_manifest = (bin_dir / kManagedManifestName).string();
  const std::string managed_sig = (bin_dir / kManagedSigName).string();
  const std::string prev_bin = (bin_dir / kPrevBinName).string();
  const std::string prev_manifest = (bin_dir / kPrevManifestName).string();
  const std::string prev_sig = (bin_dir / kPrevSigName).string();

  // Rolling back to image binary: keep signed managed binary in nxdrop.prev* and remove nxdrop*
  // so select_for_respawn executes opts.image_bin_path directly.
  if (is_regular_non_symlink(managed_bin) &&
      verify_binary_on_disk(managed_bin, managed_manifest, managed_sig, eff_target, trusted_keys).has_value()) {
    const auto cur_mf = read_bounded_regular_file(managed_manifest, kMaxReleaseManifestBytes, false,
                                                  "current managed manifest unavailable");
    const auto cur_sg =
        read_bounded_regular_file(managed_sig, kMaxReleaseSigFileBytes, false, "current managed signature unavailable");
    if (cur_mf && cur_sg) {
      const std::string prev_staged = update_detail::make_unique_tmp_path(prev_bin, "rb_img_prev");
      std::string prev_mf_staged;
      std::string prev_sg_staged;
      ScopeExit img_rb_guard([&] {
        (void)::unlink(prev_staged.c_str());
        if (!prev_mf_staged.empty()) {
          (void)::unlink(prev_mf_staged.c_str());
        }
        if (!prev_sg_staged.empty()) {
          (void)::unlink(prev_sg_staged.c_str());
        }
      });
      if (const auto s = update_detail::copy_file_atomic(managed_bin, prev_staged, 0755U); !s) {
        return SupervisorResponse{.ok = false, .payload = {}, .error = std::string(s.error().message)};
      }
      const auto pmf_s = write_new_file_excl_sync(bin_dir, kPrevManifestName, "rb_img_pmf", *cur_mf, 0644U);
      if (!pmf_s) {
        return SupervisorResponse{.ok = false, .payload = {}, .error = std::string(pmf_s.error().message)};
      }
      prev_mf_staged = *pmf_s;
      const auto psg_s = write_new_file_excl_sync(bin_dir, kPrevSigName, "rb_img_psg", *cur_sg, 0644U);
      if (!psg_s) {
        return SupervisorResponse{.ok = false, .payload = {}, .error = std::string(psg_s.error().message)};
      }
      prev_sg_staged = *psg_s;
      if (::rename(prev_mf_staged.c_str(), prev_manifest.c_str()) != 0 ||
          ::rename(prev_sg_staged.c_str(), prev_sig.c_str()) != 0 ||
          ::rename(prev_staged.c_str(), prev_bin.c_str()) != 0) {
        return SupervisorResponse{.ok = false,
                                  .payload = {},
                                  .error = std::format("failed saving managed binary for rollback: errno {}", errno)};
      }
      img_rb_guard.dismiss();
    }
  } else {
    unlink_prev_artifacts(bin_dir);
  }
  unlink_managed_artifacts(bin_dir);
  return SupervisorResponse{.ok = true, .payload = {}, .error = {}};
}

[[nodiscard]] SupervisorResponse handle_rollback_request(const SupervisorOptions &opts,
                                                         SupervisorChildState &child_state) {
  if (child_state != SupervisorChildState::Running) {
    return SupervisorResponse{.ok = false, .payload = {}, .error = "update or rollback already pending restart"};
  }
  const std::filesystem::path bin_dir(opts.update_bin_dir);
  const std::string managed_bin = (bin_dir / kManagedBinName).string();
  const std::string prev_bin = (bin_dir / kPrevBinName).string();
  const std::string prev_manifest = (bin_dir / kPrevManifestName).string();
  const std::string prev_sig = (bin_dir / kPrevSigName).string();
  const std::string pending_marker = (bin_dir / kPendingMarkerName).string();

  if (!is_regular_non_symlink(prev_bin)) {
    return SupervisorResponse{.ok = false, .payload = {}, .error = "previous binary is missing or not a regular file"};
  }

  std::vector<TrustedReleaseKey> key_backing;
  const std::span<const TrustedReleaseKey> trusted_keys =
      update_detail::resolve_trusted_release_keys(opts.trusted_keys_override, key_backing);
  const std::string_view eff_target = effective_target(opts);

  // Verify rollback target before executing preflight.
  bool managed_prev = false;
  if (path_absent(prev_manifest) && path_absent(prev_sig)) {
    if (!matches_image_binary(prev_bin, opts.image_bin_path)) {
      return SupervisorResponse{
          .ok = false, .payload = {}, .error = "previous binary failed image integrity verification"};
    }
    managed_prev = false;
  } else {
    const auto verified = verify_binary_on_disk(prev_bin, prev_manifest, prev_sig, eff_target, trusted_keys);
    if (!verified) {
      return SupervisorResponse{.ok = false, .payload = {}, .error = std::string(verified.error().message)};
    }
    managed_prev = true;
  }

  if (const auto pf = update_detail::run_preflight(prev_bin, opts.config_path, std::nullopt, nullptr); !pf) {
    return SupervisorResponse{.ok = false, .payload = {}, .error = std::string(pf.error().message)};
  }

  const SupervisorResponse commit_resp =
      managed_prev ? commit_managed_rollback(bin_dir) : commit_image_rollback(bin_dir, eff_target, trusted_keys);
  if (!commit_resp.ok) {
    return commit_resp;
  }

  (void)::unlink(pending_marker.c_str());
  update_detail::fsync_parent_dir(managed_bin);
  child_state = SupervisorChildState::RespawnRequested;
  return commit_resp;
}

[[nodiscard]] SupervisorResponse handle_ipc_request(const SupervisorOptions &opts, const SelectedBinaryInfo &selected,
                                                    const SupervisorRequest &req, SupervisorChildState &child_state) {
  switch (req.cmd) {
  case SupervisorCommand::BootInfo:
    return SupervisorResponse{
        .ok = true, .payload = supervisor_detail::format_boot_info_payload(selected.boot_info), .error = {}};
  case SupervisorCommand::Healthy: {
    // Reject late HEALTHY from a retiring worker so it cannot clear the newly installed candidate's marker.
    if (child_state != SupervisorChildState::Running) {
      return SupervisorResponse{
          .ok = false, .payload = {}, .error = "cannot mark retiring worker healthy while restart is pending"};
    }
    const std::string pending_marker = (std::filesystem::path(opts.update_bin_dir) / kPendingMarkerName).string();
    if (::unlink(pending_marker.c_str()) == 0) {
      update_detail::fsync_parent_dir(pending_marker);
    }
    return SupervisorResponse{.ok = true, .payload = {}, .error = {}};
  }
  case SupervisorCommand::Apply:
    return handle_apply_request(opts, selected, req, child_state);
  case SupervisorCommand::Rollback:
    return handle_rollback_request(opts, child_state);
  }
  return SupervisorResponse{.ok = false, .payload = {}, .error = "unknown supervisor command"};
}

[[nodiscard]] int wait_exit_code(int wstatus) noexcept {
  if (WIFEXITED(wstatus)) {
    return WEXITSTATUS(wstatus);
  }
  if (WIFSIGNALED(wstatus)) {
    return 128 + WTERMSIG(wstatus);
  }
  return 1;
}

} // namespace NXDROP_TU
} // namespace

namespace supervisor_detail {

bool is_safe_staged_filename(std::string_view name) noexcept {
  if (name.empty() || name.size() > kMaxStagedFilenameBytes || name == "." || name == "..") {
    return false;
  }
  return std::ranges::all_of(name, NXDROP_TU::is_safe_filename_char);
}

std::string format_supervisor_request(const SupervisorRequest &req) {
  switch (req.cmd) {
  case SupervisorCommand::BootInfo:
    return "BOOT_INFO";
  case SupervisorCommand::Healthy:
    return "HEALTHY";
  case SupervisorCommand::Rollback:
    return "ROLLBACK";
  case SupervisorCommand::Apply:
    return "APPLY\n" + req.arg1 + "\n" + req.arg2;
  }
  return "BOOT_INFO";
}

Result<SupervisorRequest> parse_supervisor_request(std::string_view wire) {
  if (wire.empty() || wire.size() > kMaxSupervisorWireBytes) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "supervisor request size out of bounds"});
  }
  if (wire.contains('\0') || wire.contains('\r')) {
    return std::unexpected(Error{
        .code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "supervisor request contains control char"});
  }

  if (wire == "BOOT_INFO") {
    return SupervisorRequest{.cmd = SupervisorCommand::BootInfo, .arg1 = {}, .arg2 = {}};
  }
  if (wire == "HEALTHY") {
    return SupervisorRequest{.cmd = SupervisorCommand::Healthy, .arg1 = {}, .arg2 = {}};
  }
  if (wire == "ROLLBACK") {
    return SupervisorRequest{.cmd = SupervisorCommand::Rollback, .arg1 = {}, .arg2 = {}};
  }
  if (wire.starts_with("APPLY\n")) {
    const std::string_view rest = wire.substr(6U);
    const std::size_t sep = rest.find('\n');
    if (sep == std::string_view::npos) {
      return std::unexpected(Error{
          .code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "APPLY request missing version argument"});
    }
    const std::string_view arg1 = rest.substr(0, sep);
    const std::string_view arg2 = rest.substr(sep + 1U);
    if (arg1.empty() || arg2.empty() || arg2.contains('\n')) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "APPLY request has invalid arguments"});
    }
    return SupervisorRequest{.cmd = SupervisorCommand::Apply, .arg1 = std::string(arg1), .arg2 = std::string(arg2)};
  }
  return std::unexpected(
      Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "unknown supervisor request"});
}

std::string format_supervisor_response(const SupervisorResponse &resp) {
  if (resp.ok) {
    if (resp.payload.empty()) {
      return "OK";
    }
    return "OK\n" + resp.payload;
  }
  std::string err = resp.error;
  std::ranges::replace_if(err, [](char c) noexcept { return c == '\0' || c == '\r' || c == '\n'; }, ' ');
  const std::size_t max_err = kMaxSupervisorWireBytes - 4U;
  if (err.size() > max_err) {
    err.resize(max_err);
  }
  return "ERR\n" + err;
}

Result<SupervisorResponse> parse_supervisor_response(std::string_view wire) {
  if (wire.empty() || wire.size() > kMaxSupervisorWireBytes) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "supervisor response size out of bounds"});
  }
  if (wire.contains('\0') || wire.contains('\r')) {
    return std::unexpected(Error{
        .code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "supervisor response contains control char"});
  }
  if (wire == "OK") {
    return SupervisorResponse{.ok = true, .payload = {}, .error = {}};
  }
  if (wire.starts_with("OK\n")) {
    const std::string_view payload = wire.substr(3U);
    if (payload.contains('\n')) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "supervisor OK payload has newline"});
    }
    return SupervisorResponse{.ok = true, .payload = std::string(payload), .error = {}};
  }
  if (wire == "ERR") {
    return SupervisorResponse{.ok = false, .payload = {}, .error = {}};
  }
  if (wire.starts_with("ERR\n")) {
    const std::string_view err = wire.substr(4U);
    if (err.contains('\n')) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "supervisor ERR message has newline"});
    }
    return SupervisorResponse{.ok = false, .payload = {}, .error = std::string(err)};
  }
  return std::unexpected(
      Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "unknown supervisor response"});
}

std::string format_boot_info_payload(const SupervisorBootInfo &info) {
  const std::string flag = info.rollback_available ? "1" : "0";
  const std::string ver = NXDROP_TU::sanitize_tab_field(info.rollback_version);
  std::string reason = NXDROP_TU::sanitize_tab_field(info.last_rollback_reason);
  const std::string staging = NXDROP_TU::sanitize_tab_field(info.staging_dir);
  const std::string bin_dir = NXDROP_TU::sanitize_tab_field(info.update_bin_dir);
  std::string disabled = NXDROP_TU::sanitize_tab_field(info.apply_disabled_reason);

  // Reserve 3 bytes for "OK\n" and 5 bytes for '\t' delimiters; never truncate filesystem paths.
  const std::size_t core_len = 3U + 5U + flag.size() + ver.size() + staging.size() + bin_dir.size();
  const std::size_t budget = (core_len < kMaxSupervisorWireBytes) ? (kMaxSupervisorWireBytes - core_len) : 0U;
  if (disabled.size() > budget) {
    disabled.resize(budget);
  }
  const std::size_t max_reason = (disabled.size() < budget) ? (budget - disabled.size()) : 0U;
  if (reason.size() > max_reason) {
    reason.resize(max_reason);
  }
  return flag + '\t' + ver + '\t' + reason + '\t' + staging + '\t' + bin_dir + '\t' + disabled;
}

Result<SupervisorBootInfo> parse_boot_info_payload(std::string_view payload) {
  if (payload.contains('\0') || payload.contains('\r') || payload.contains('\n')) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "boot info payload has control char"});
  }
  std::array<std::string_view, 6> fields{};
  std::size_t pos = 0;
  std::size_t count = 0;
  for (;;) {
    const std::size_t tab = payload.find('\t', pos);
    if (count >= fields.size()) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "boot info payload has extra fields"});
    }
    if (tab == std::string_view::npos) {
      fields[count++] = payload.substr(pos);
      break;
    }
    fields[count++] = payload.substr(pos, tab - pos);
    pos = tab + 1U;
  }
  if (count < 5U) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "boot info payload missing fields"});
  }
  if (fields[0] != "0" && fields[0] != "1") {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "boot info rollback flag invalid"});
  }
  return SupervisorBootInfo{
      .rollback_available = (fields[0] == "1"),
      .rollback_version = std::string(fields[1]),
      .last_rollback_reason = std::string(fields[2]),
      .staging_dir = std::string(fields[3]),
      .update_bin_dir = std::string(fields[4]),
      .apply_disabled_reason = (count == 6U) ? std::string(fields[5]) : std::string{},
  };
}

Result<SelectedBinaryInfo> recover_and_select_binary(const SupervisorOptions &opts,
                                                     std::string_view image_version_override) {
  const SupervisorOptions eff = NXDROP_TU::resolve_effective_options(opts);
  if (!update_detail::is_safe_abs_path(eff.update_bin_dir) || eff.update_bin_dir.size() > kMaxSupervisorPathBytes) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "update_bin_dir must be absolute path"});
  }
  if (!eff.staging_dir.empty() && eff.staging_dir.size() > kMaxSupervisorPathBytes) {
    return std::unexpected(Error{
        .code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "staging_dir exceeds maximum path length"});
  }
  if (!eff.staging_dir.empty() && NXDROP_TU::dirs_overlap_or_equal(eff.update_bin_dir, eff.staging_dir)) {
    return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                 .sys_errno = 0,
                                 .message = "update_bin_dir and staging_dir must be disjoint directories"});
  }

  const std::filesystem::path bin_dir(eff.update_bin_dir);
  const std::string managed_bin = (bin_dir / NXDROP_TU::kManagedBinName).string();
  const std::string managed_manifest = (bin_dir / NXDROP_TU::kManagedManifestName).string();
  const std::string managed_sig = (bin_dir / NXDROP_TU::kManagedSigName).string();
  const std::string prev_bin = (bin_dir / NXDROP_TU::kPrevBinName).string();
  const std::string prev_manifest = (bin_dir / NXDROP_TU::kPrevManifestName).string();
  const std::string prev_sig = (bin_dir / NXDROP_TU::kPrevSigName).string();
  const std::string pending_marker = (bin_dir / NXDROP_TU::kPendingMarkerName).string();
  const std::string reason_path = (bin_dir / NXDROP_TU::kRollbackReasonName).string();

  std::vector<TrustedReleaseKey> key_backing;
  const std::span<const TrustedReleaseKey> trusted_keys =
      update_detail::resolve_trusted_release_keys(eff.trusted_keys_override, key_backing);
  const std::string_view eff_target = NXDROP_TU::effective_target(eff);

  SelectedBinaryInfo out{};
  out.exec_path = eff.image_bin_path;

  if (NXDROP_TU::is_regular_non_symlink(pending_marker)) {
    std::string_view reason = NXDROP_TU::kReasonRevertedImage;
    bool restored_prev = false;
    if (NXDROP_TU::is_regular_non_symlink(prev_bin, true) &&
        NXDROP_TU::verify_binary_on_disk(prev_bin, prev_manifest, prev_sig, eff_target, trusted_keys).has_value() &&
        NXDROP_TU::promote_prev_copy_to_managed(bin_dir).has_value()) {
      reason = NXDROP_TU::kReasonRestoredPrev;
      restored_prev = true;
    } else {
      NXDROP_TU::unlink_managed_artifacts(bin_dir);
      NXDROP_TU::unlink_prev_artifacts(bin_dir);
    }
    (void)::unlink(pending_marker.c_str());
    [[maybe_unused]] const auto reason_st = write_file_atomic(reason_path, reason, 0644U);
    update_detail::fsync_parent_dir(pending_marker);
    if (restored_prev) {
      // Keep prev* intact until the promoted release and pending_update removal are synced on disk.
      NXDROP_TU::unlink_prev_artifacts(bin_dir);
      update_detail::fsync_parent_dir(prev_bin);
    }
    out.recovered_from_crash = true;
  }

  const std::optional<SemVer> image_ver = NXDROP_TU::resolve_image_version(eff, image_version_override);
  out.version = image_ver;

  if (NXDROP_TU::is_regular_non_symlink(managed_bin, true)) {
    const auto verified =
        NXDROP_TU::verify_binary_on_disk(managed_bin, managed_manifest, managed_sig, eff_target, trusted_keys);
    if (!verified.has_value()) {
      NXDROP_TU::unlink_managed_artifacts(bin_dir);
      (void)::unlink(pending_marker.c_str());
      update_detail::fsync_parent_dir(managed_bin);
      out.exec_path = eff.image_bin_path;
      out.using_managed_binary = false;
      out.version = image_ver;
    } else {
      const SemVer local_ver = verified->version;
      const bool image_newer =
          image_ver.has_value() && compare_semver(*image_ver, local_ver) == std::strong_ordering::greater;
      if (image_newer) {
        NXDROP_TU::unlink_managed_artifacts(bin_dir);
        NXDROP_TU::unlink_prev_artifacts(bin_dir);
        (void)::unlink(pending_marker.c_str());
        update_detail::fsync_parent_dir(managed_bin);
        out.exec_path = eff.image_bin_path;
        out.using_managed_binary = false;
        out.version = image_ver;
      } else {
        out.exec_path = managed_bin;
        out.using_managed_binary = true;
        out.version = local_ver;
      }
    }
  }

  NXDROP_TU::populate_boot_info(eff, out.boot_info, image_ver);
  return out;
}

} // namespace supervisor_detail

// --- SupervisorClient ---

SupervisorClient::~SupervisorClient() {
  if (fd_ >= 0) {
    (void)::close(fd_);
    fd_ = -1;
  }
}

SupervisorClient::SupervisorClient(SupervisorClient &&other) noexcept : fd_(other.fd_) { other.fd_ = -1; }

SupervisorClient &SupervisorClient::operator=(SupervisorClient &&other) noexcept {
  if (this != &other) {
    if (fd_ >= 0) {
      (void)::close(fd_);
    }
    fd_ = other.fd_;
    other.fd_ = -1;
  }
  return *this;
}

Result<SupervisorClient> SupervisorClient::from_fd(int fd) {
  if (fd < 3) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "supervisor fd must be >= 3"});
  }
  const int flags = ::fcntl(fd, F_GETFD, 0);
  if (flags < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = errno, .message = "supervisor fd is not valid"});
  }
  const auto uflags = static_cast<unsigned int>(flags);
  const auto cloexec_mask = static_cast<unsigned int>(FD_CLOEXEC);
  if ((uflags & cloexec_mask) == 0U) {
    (void)::fcntl(fd, F_SETFD, static_cast<int>(uflags | cloexec_mask));
  }
  return SupervisorClient(fd);
}

std::optional<SupervisorClient> SupervisorClient::from_env() {
  const char *raw = std::getenv("NXDROP_SUPERVISOR_FD"); // NOLINT(concurrency-mt-unsafe)
  if (raw == nullptr || *raw == '\0') {
    return std::nullopt;
  }
  const std::string_view sv(raw);
  if (!std::ranges::all_of(sv, [](char c) noexcept { return c >= '0' && c <= '9'; })) {
    return std::nullopt;
  }
  int fd = -1;
  const auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), fd);
  if (ec != std::errc{} || ptr != sv.data() + sv.size() || fd < 3) {
    return std::nullopt;
  }
  auto client = from_fd(fd);
  if (!client) {
    return std::nullopt;
  }
  return std::move(*client);
}

void SupervisorClient::close_locked() const noexcept {
  if (fd_ >= 0) {
    (void)::close(fd_);
    fd_ = -1;
  }
}

Result<SupervisorResponse> SupervisorClient::send_request(const SupervisorRequest &req, int timeout_ms) const {
  const std::string wire = supervisor_detail::format_supervisor_request(req);
  if (wire.size() > kMaxSupervisorWireBytes) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "supervisor request exceeds size limit"});
  }

  const std::scoped_lock lock(mu_);
  if (fd_ < 0) {
    return std::unexpected(Error{.code = ErrorCode::Closed, .sys_errno = 0, .message = "supervisor IPC is closed"});
  }
  if (!NXDROP_TU::send_seqpacket(fd_, wire)) {
    const int err = errno;
    close_locked();
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "failed sending request to supervisor"});
  }

  const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  for (;;) {
    const int rem = NXDROP_TU::remaining_timeout_ms(deadline);
    if (rem <= 0) {
      close_locked();
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = ETIMEDOUT, .message = "timed out waiting for supervisor"});
    }
    pollfd pfd{};
    pfd.fd = fd_;
    pfd.events = POLLIN;
    const int prc = ::poll(&pfd, 1, rem);
    if (prc < 0) {
      if (errno == EINTR) {
        continue;
      }
      const int err = errno;
      close_locked();
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "poll failed waiting for supervisor"});
    }
    if (prc == 0) {
      close_locked();
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = ETIMEDOUT, .message = "timed out waiting for supervisor"});
    }
    const auto revents = static_cast<unsigned int>(pfd.revents);
    if ((revents & static_cast<unsigned int>(POLLIN)) != 0U) {
      std::array<char, kMaxSupervisorWireBytes + 1U> buf{};
      const ssize_t n = ::recv(fd_, buf.data(), buf.size(), 0); // NOLINT(clang-analyzer-unix.BlockInCriticalSection)
      if (n < 0) {
        if (errno == EINTR) {
          continue;
        }
        const int err = errno;
        close_locked();
        return std::unexpected(
            Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "recv failed from supervisor"});
      }
      if (n == 0) {
        close_locked();
        return std::unexpected(
            Error{.code = ErrorCode::Closed, .sys_errno = 0, .message = "supervisor closed IPC connection"});
      }
      if (std::cmp_greater(n, kMaxSupervisorWireBytes)) {
        close_locked();
        return std::unexpected(Error{
            .code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "supervisor response exceeds size limit"});
      }
      auto parsed =
          supervisor_detail::parse_supervisor_response(std::string_view(buf.data(), static_cast<std::size_t>(n)));
      if (!parsed) {
        close_locked();
      }
      return parsed;
    }
    if ((revents & static_cast<unsigned int>(POLLHUP | POLLERR | POLLNVAL)) != 0U) {
      close_locked();
      return std::unexpected(
          Error{.code = ErrorCode::Closed, .sys_errno = 0, .message = "supervisor IPC disconnected"});
    }
  }
}

Result<SupervisorBootInfo> SupervisorClient::query_boot_info() const {
  auto resp = send_request(SupervisorRequest{.cmd = SupervisorCommand::BootInfo, .arg1 = {}, .arg2 = {}},
                           NXDROP_TU::kFastIpcTimeoutMs);
  if (!resp) {
    return std::unexpected(resp.error());
  }
  if (!resp->ok) {
    return std::unexpected(
        Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "supervisor rejected BOOT_INFO request"});
  }
  return supervisor_detail::parse_boot_info_payload(resp->payload);
}

Status SupervisorClient::mark_healthy() const {
  auto resp = send_request(SupervisorRequest{.cmd = SupervisorCommand::Healthy, .arg1 = {}, .arg2 = {}},
                           NXDROP_TU::kFastIpcTimeoutMs);
  if (!resp) {
    return std::unexpected(resp.error());
  }
  if (!resp->ok) {
    return std::unexpected(
        Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "supervisor rejected HEALTHY request"});
  }
  return {};
}

Status SupervisorClient::request_apply(std::string_view staged_filename, std::string_view expected_version,
                                       std::string *out_error) const {
  if (!supervisor_detail::is_safe_staged_filename(staged_filename)) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid staged binary filename"});
  }
  auto resp = send_request(SupervisorRequest{.cmd = SupervisorCommand::Apply,
                                             .arg1 = std::string(staged_filename),
                                             .arg2 = std::string(expected_version)},
                           NXDROP_TU::kSlowIpcTimeoutMs);
  if (!resp) {
    return std::unexpected(resp.error());
  }
  if (!resp->ok) {
    if (out_error != nullptr) {
      *out_error = resp->error;
    }
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "supervisor rejected APPLY request"});
  }
  return {};
}

Status SupervisorClient::request_rollback(std::string *out_error) const {
  auto resp = send_request(SupervisorRequest{.cmd = SupervisorCommand::Rollback, .arg1 = {}, .arg2 = {}},
                           NXDROP_TU::kSlowIpcTimeoutMs);
  if (!resp) {
    return std::unexpected(resp.error());
  }
  if (!resp->ok) {
    if (out_error != nullptr) {
      *out_error = resp->error;
    }
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "supervisor rejected ROLLBACK request"});
  }
  return {};
}

// --- Supervisor main loop ---

namespace {
namespace NXDROP_SUP_LOOP {

void drain_supervisor_signals(int sig_read_fd, pid_t child_pid, SupervisorChildState &child_state) noexcept {
  std::array<unsigned char, 64> sbuf{};
  for (;;) {
    const ssize_t n = ::read(sig_read_fd, sbuf.data(), sbuf.size());
    if (n <= 0) {
      break;
    }
    for (ssize_t i = 0; i < n; ++i) {
      const int sig = static_cast<int>(sbuf[static_cast<std::size_t>(i)]);
      if (sig == SIGTERM || sig == SIGINT) {
        child_state = SupervisorChildState::Stopping;
        (void)::kill(child_pid, sig);
      } else if (sig == SIGHUP) {
        (void)::kill(child_pid, SIGHUP);
      }
    }
  }
}

void handle_supervisor_ipc_event(short rev, pid_t child_pid, NXDROP_TU::UniqueFd &sup_fd, const SupervisorOptions &eff,
                                 const SelectedBinaryInfo &selected, SupervisorChildState &child_state,
                                 bool &respawn_signal_sent) {
  const auto urev = static_cast<unsigned int>(rev);
  if ((urev & static_cast<unsigned int>(POLLIN)) != 0U) {
    std::array<char, kMaxSupervisorWireBytes + 1U> buf{};
    const ssize_t n = ::recv(sup_fd.fd, buf.data(), buf.size(), 0);
    if (n > 0) {
      if (std::cmp_greater(n, kMaxSupervisorWireBytes)) {
        if (!NXDROP_TU::send_seqpacket(sup_fd.fd,
                                       supervisor_detail::format_supervisor_response(SupervisorResponse{
                                           .ok = false, .payload = {}, .error = "request exceeds size limit"}))) {
          sup_fd.reset();
        }
      } else {
        auto req =
            supervisor_detail::parse_supervisor_request(std::string_view(buf.data(), static_cast<std::size_t>(n)));
        const SupervisorResponse resp =
            req ? NXDROP_TU::handle_ipc_request(eff, selected, *req, child_state)
                : SupervisorResponse{.ok = false, .payload = {}, .error = std::string(req.error().message)};
        if (!NXDROP_TU::send_seqpacket(sup_fd.fd, supervisor_detail::format_supervisor_response(resp))) {
          sup_fd.reset();
        }
      }
    } else if (n == 0 || (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)) {
      sup_fd.reset();
    }
  } else if ((urev & static_cast<unsigned int>(POLLHUP | POLLERR | POLLNVAL)) != 0U) {
    sup_fd.reset();
  }

  // If APPLY or ROLLBACK committed on disk but the worker timed out or disconnected before
  // receiving OK, signal the old worker to shut down so the supervisor completes the respawn.
  if (child_state == SupervisorChildState::RespawnRequested && sup_fd.fd < 0 && !respawn_signal_sent) {
    (void)::kill(child_pid, SIGTERM);
    respawn_signal_sent = true;
  }
}

struct ChildWaitResult {
  SupervisorChildState state{SupervisorChildState::Running};
  int exit_code{1};
};

[[nodiscard]] ChildWaitResult wait_for_child(pid_t child_pid, int sig_read_fd, NXDROP_TU::UniqueFd &sup_fd,
                                             const SupervisorOptions &eff, const SelectedBinaryInfo &selected) {
  ChildWaitResult res{};
  bool child_exited = false;
  bool respawn_signal_sent = false;
  while (!child_exited) {
    std::array<pollfd, 2> pfds{};
    nfds_t nfds = 0;
    pfds[nfds++] = pollfd{.fd = sig_read_fd, .events = POLLIN, .revents = 0};
    const int sup_poll_idx = (sup_fd.fd >= 0) ? static_cast<int>(nfds) : -1;
    if (sup_fd.fd >= 0) {
      pfds[nfds++] = pollfd{.fd = sup_fd.fd, .events = POLLIN, .revents = 0};
    }

    const int prc = ::poll(pfds.data(), nfds, -1);
    if (prc < 0) {
      if (errno == EINTR) {
        continue;
      }
      std::println(stderr, "nxdrop supervisor: poll failed: errno {}", errno);
      break;
    }

    if ((static_cast<unsigned int>(pfds[0].revents) & static_cast<unsigned int>(POLLIN)) != 0U) {
      drain_supervisor_signals(sig_read_fd, child_pid, res.state);
    }

    if (sup_poll_idx >= 0 && sup_fd.fd >= 0) {
      handle_supervisor_ipc_event(pfds[static_cast<std::size_t>(sup_poll_idx)].revents, child_pid, sup_fd, eff,
                                  selected, res.state, respawn_signal_sent);
    }

    int wstatus = 0;
    if (::waitpid(child_pid, &wstatus, WNOHANG) == child_pid) {
      res.exit_code = NXDROP_TU::wait_exit_code(wstatus);
      child_exited = true;
    }
  }
  sup_fd.reset();
  if (!child_exited) {
    int wstatus = 0;
    while (::waitpid(child_pid, &wstatus, 0) < 0 && errno == EINTR) {
    }
    res.exit_code = NXDROP_TU::wait_exit_code(wstatus);
    res.state = SupervisorChildState::Stopping;
  }
  return res;
}

} // namespace NXDROP_SUP_LOOP
} // namespace

int run_supervisor(const SupervisorOptions &opts) {
  const SupervisorOptions eff = NXDROP_TU::resolve_effective_options(opts);
  if (!update_detail::is_safe_abs_path(eff.image_bin_path)) {
    std::println(stderr, "nxdrop supervisor: unable to determine safe executable path");
    return 1;
  }
  if (!update_detail::is_safe_abs_path(eff.update_bin_dir) || !update_detail::is_safe_abs_path(eff.staging_dir) ||
      eff.update_bin_dir.size() > kMaxSupervisorPathBytes || eff.staging_dir.size() > kMaxSupervisorPathBytes) {
    std::println(stderr, "nxdrop supervisor: update_bin_dir and staging_dir must be clean absolute paths <= {} bytes",
                 kMaxSupervisorPathBytes);
    return 1;
  }

  NXDROP_TU::apply_supervisor_hardening();

  if (const auto st = NXDROP_TU::ensure_supervisor_dirs(eff); !st) {
    std::println(stderr, "nxdrop supervisor: {}", st.error().message);
    return 1;
  }
  NXDROP_TU::clean_staging_dir(eff.staging_dir);

  std::array<int, 2> sig_pipe{-1, -1};
  if (::pipe2(sig_pipe.data(), O_NONBLOCK | O_CLOEXEC) != 0) {
    std::println(stderr, "nxdrop supervisor: pipe2 failed: errno {}", errno);
    return 1;
  }
  const NXDROP_TU::UniqueFd sig_read(sig_pipe[0]);
  const NXDROP_TU::UniqueFd sig_write(sig_pipe[1]);
  const NXDROP_TU::SignalGuard sig_guard(sig_write.fd);

  auto selected_res = supervisor_detail::recover_and_select_binary(eff);
  if (!selected_res) {
    std::println(stderr, "nxdrop supervisor: failed to select binary: {}", selected_res.error().message);
    return 1;
  }
  SelectedBinaryInfo selected = std::move(*selected_res);

  bool crash_recovered_once = false;
  for (;;) {
    NXDROP_TU::UniqueFd sup_fd;
    const auto pid_opt = NXDROP_TU::spawn_worker(eff, selected, sup_fd);
    if (!pid_opt.has_value()) {
      return 1;
    }
    const pid_t child_pid = *pid_opt;
    auto waited = NXDROP_SUP_LOOP::wait_for_child(child_pid, sig_read.fd, sup_fd, eff, selected);
    if (waited.state == SupervisorChildState::Stopping) {
      return waited.exit_code;
    }

    if (waited.state == SupervisorChildState::RespawnRequested) {
      crash_recovered_once = false;
      selected = NXDROP_TU::select_for_respawn(eff);
      continue;
    }

    const std::string pending_marker =
        (std::filesystem::path(eff.update_bin_dir) / NXDROP_TU::kPendingMarkerName).string();
    if (!crash_recovered_once && NXDROP_TU::is_regular_non_symlink(pending_marker)) {
      std::println(stderr, "nxdrop supervisor: worker exited ({}) with pending update; rolling back once",
                   waited.exit_code);
      auto recovered = supervisor_detail::recover_and_select_binary(eff);
      if (!recovered) {
        return waited.exit_code;
      }
      selected = std::move(*recovered);
      crash_recovered_once = true;
      continue;
    }

    return waited.exit_code;
  }
}

} // namespace nxdrop
