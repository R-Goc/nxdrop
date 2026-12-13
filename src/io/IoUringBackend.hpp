#pragma once

#include <common/Result.hpp>
#include <io/IoBackend.hpp>

namespace nxdrop {

Result<IoBackend> try_create_io_uring_backend(const IoBackendConfig &config = {});

} // namespace nxdrop
