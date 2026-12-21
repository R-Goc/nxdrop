# SPDX-License-Identifier: BSD-3-Clause
option(NXDROP_ENABLE_CCACHE "Use ccache compiler launcher when available" ON)

if(NXDROP_ENABLE_CCACHE
   AND NOT DEFINED CMAKE_C_COMPILER_LAUNCHER
   AND NOT DEFINED CMAKE_CXX_COMPILER_LAUNCHER)
    find_program(NXDROP_CCACHE_EXECUTABLE ccache)
    if(NXDROP_CCACHE_EXECUTABLE)
        set(_nxdrop_ccache_launcher
            "${NXDROP_CCACHE_EXECUTABLE}"
            "sloppiness=pch_defines,time_macros"
            "hash_dir=false"
            "base_dir=${CMAKE_SOURCE_DIR}"
        )
        set(CMAKE_C_COMPILER_LAUNCHER "${_nxdrop_ccache_launcher}" CACHE STRING "C compiler launcher")
        set(CMAKE_CXX_COMPILER_LAUNCHER "${_nxdrop_ccache_launcher}" CACHE STRING "C++ compiler launcher")
        message(STATUS "Using ccache: ${NXDROP_CCACHE_EXECUTABLE} (sloppiness=pch_defines,time_macros, hash_dir=false, base_dir=${CMAKE_SOURCE_DIR})")
    endif()
endif()
