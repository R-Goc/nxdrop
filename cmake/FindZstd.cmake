# SPDX-License-Identifier: BSD-3-Clause
find_path(ZSTD_INCLUDE_DIR
    NAMES zstd.h
)

find_library(ZSTD_LIBRARY
    NAMES zstd
)

include(FindPackageHandleStandardArgs)
find_package_handle_standard_args(Zstd
    REQUIRED_VARS ZSTD_LIBRARY ZSTD_INCLUDE_DIR
)

if(Zstd_FOUND AND NOT TARGET Zstd::Zstd)
    add_library(Zstd::Zstd UNKNOWN IMPORTED)
    set_target_properties(Zstd::Zstd PROPERTIES
        IMPORTED_LOCATION "${ZSTD_LIBRARY}"
        INTERFACE_INCLUDE_DIRECTORIES "${ZSTD_INCLUDE_DIR}"
    )
endif()

mark_as_advanced(ZSTD_INCLUDE_DIR ZSTD_LIBRARY)
