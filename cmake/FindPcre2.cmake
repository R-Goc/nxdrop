# SPDX-License-Identifier: BSD-3-Clause
find_path(PCRE2_INCLUDE_DIR
    NAMES pcre2.h
)

find_library(PCRE2_8_LIBRARY
    NAMES pcre2-8
)

include(FindPackageHandleStandardArgs)
find_package_handle_standard_args(Pcre2
    REQUIRED_VARS PCRE2_8_LIBRARY PCRE2_INCLUDE_DIR
)

if(Pcre2_FOUND AND NOT TARGET Pcre2::8)
    add_library(Pcre2::8 UNKNOWN IMPORTED)
    set_target_properties(Pcre2::8 PROPERTIES
        IMPORTED_LOCATION "${PCRE2_8_LIBRARY}"
        INTERFACE_INCLUDE_DIRECTORIES "${PCRE2_INCLUDE_DIR}"
    )
endif()

if(Pcre2_FOUND AND NOT TARGET Pcre2::Pcre2)
    add_library(Pcre2::Pcre2 UNKNOWN IMPORTED)
    set_target_properties(Pcre2::Pcre2 PROPERTIES
        IMPORTED_LOCATION "${PCRE2_8_LIBRARY}"
        INTERFACE_INCLUDE_DIRECTORIES "${PCRE2_INCLUDE_DIR}"
    )
endif()

mark_as_advanced(PCRE2_INCLUDE_DIR PCRE2_8_LIBRARY)
