# SPDX-License-Identifier: BSD-3-Clause
find_path(NGHTTP3_INCLUDE_DIR
    NAMES nghttp3/nghttp3.h
)

find_library(NGHTTP3_LIBRARY
    NAMES nghttp3
)

include(FindPackageHandleStandardArgs)
find_package_handle_standard_args(Nghttp3
    REQUIRED_VARS NGHTTP3_LIBRARY NGHTTP3_INCLUDE_DIR
)

if(Nghttp3_FOUND AND NOT TARGET Nghttp3::Nghttp3)
    add_library(Nghttp3::Nghttp3 UNKNOWN IMPORTED)
    set_target_properties(Nghttp3::Nghttp3 PROPERTIES
        IMPORTED_LOCATION "${NGHTTP3_LIBRARY}"
        INTERFACE_INCLUDE_DIRECTORIES "${NGHTTP3_INCLUDE_DIR}"
    )
endif()

mark_as_advanced(NGHTTP3_INCLUDE_DIR NGHTTP3_LIBRARY)
