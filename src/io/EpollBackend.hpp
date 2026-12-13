#pragma once

#include <common/Result.hpp>
#include <io/IoBackend.hpp>

namespace nxdrop {

Result<IoBackend> create_epoll_backend(const IoBackendConfig &config = {});

} // namespace nxdrop
