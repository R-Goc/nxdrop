# SPDX-License-Identifier: BSD-3-Clause
find_path(LDNS_INCLUDE_DIR
    NAMES ldns/ldns.h
)

find_library(LDNS_LIBRARY
    NAMES ldns
)

include(FindPackageHandleStandardArgs)
find_package_handle_standard_args(Ldns
    REQUIRED_VARS LDNS_LIBRARY LDNS_INCLUDE_DIR
)

if(Ldns_FOUND AND NOT TARGET Ldns::Ldns)
    add_library(Ldns::Ldns UNKNOWN IMPORTED)
    set_target_properties(Ldns::Ldns PROPERTIES
        IMPORTED_LOCATION "${LDNS_LIBRARY}"
        INTERFACE_INCLUDE_DIRECTORIES "${LDNS_INCLUDE_DIR}"
    )
endif()

mark_as_advanced(LDNS_INCLUDE_DIR LDNS_LIBRARY)
