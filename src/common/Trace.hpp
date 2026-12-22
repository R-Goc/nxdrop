// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#ifdef NXDROP_ENABLE_TRACY
#pragma push_macro("BLOCK_SIZE")
#undef BLOCK_SIZE
#include <tracy/Tracy.hpp>
#pragma pop_macro("BLOCK_SIZE")

#define NXDROP_TRACE_SCOPE() ZoneScoped
#define NXDROP_TRACE_SCOPE_N(name) ZoneScopedN(name)
#define NXDROP_TRACE_VALUE(val) ZoneValue(val)
#define NXDROP_TRACE_PLOT(name, val) TracyPlot(name, val)
#define NXDROP_TRACE_ALLOC(ptr, size) TracyAlloc(ptr, size)
#define NXDROP_TRACE_FREE(ptr) TracyFree(ptr)
#define NXDROP_TRACE_ALLOC_N(ptr, size, pool) TracyAllocN(ptr, size, pool)
#define NXDROP_TRACE_FREE_N(ptr, pool) TracyFreeN(ptr, pool)
#define NXDROP_TRACE_FRAME_MARK(name) FrameMarkNamed(name)
#else
#define NXDROP_TRACE_SCOPE() ((void)0)
#define NXDROP_TRACE_SCOPE_N(name) ((void)0)
#define NXDROP_TRACE_VALUE(val) ((void)0)
#define NXDROP_TRACE_PLOT(name, val) ((void)0)
#define NXDROP_TRACE_ALLOC(ptr, size) ((void)0)
#define NXDROP_TRACE_FREE(ptr) ((void)0)
#define NXDROP_TRACE_ALLOC_N(ptr, size, pool) ((void)0)
#define NXDROP_TRACE_FREE_N(ptr, pool) ((void)0)
#define NXDROP_TRACE_FRAME_MARK(name) ((void)0)
#endif
