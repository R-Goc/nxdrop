// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <common/Result.hpp>
#include <cstddef>
#include <string>
#include <string_view>

namespace nxdrop {

struct ListFetchRequest {
  std::string url;
  std::string dest_path;
  int timeout_ms{10000};
  std::size_t max_bytes{std::size_t{64} * 1024U * 1024U};
};

struct ListFetchResult {
  int status_code{0};
  bool updated{false};
  bool not_modified{false};
  std::size_t bytes_written{0};
  std::string etag;
  std::string last_modified;
};

[[nodiscard]] Result<ListFetchResult> fetch_filter_list(const ListFetchRequest &req);

namespace detail {
struct HttpRawResponse {
  int status_code{0};
  std::string etag;
  std::string last_modified;
  std::string location;
  std::string body;
};

[[nodiscard]] Result<std::string> decode_chunked_body(std::string_view raw, std::size_t max_bytes);
[[nodiscard]] Result<HttpRawResponse> parse_http1_response(std::string_view raw, std::size_t max_bytes);
[[nodiscard]] Result<std::string> resolve_redirect_url(std::string_view base_url, std::string_view location);
} // namespace detail

} // namespace nxdrop
