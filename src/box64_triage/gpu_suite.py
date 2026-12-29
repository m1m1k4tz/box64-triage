# SPDX-License-Identifier: MIT
"""Reusable CUDA / NVML / ROCm (HIP + HSA) runtime verification harness for Box64.

Compiles lightweight mock native shared libraries (libcuda.so.1, libnvidia-ml.so.1,
libamdhip64.so, libhsa-runtime64.so.1) for the target host architecture alongside
x86_64 guest probes, then executes them under Box64 (natively or via QEMU) to
expose wrapper, callback, dladdr, export-table, and missing-library gaps without
requiring physical GPU hardware.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

from .qemu import resolve_qemu_prefix

_MOCK_LIBCUDA_C = r"""
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint32_t CUresult;
typedef void (*CUstreamCallback)(void *hStream, CUresult status, void *userData);
typedef void (*CUhostFn)(void *userData);
typedef size_t (*CUoccupancyB2DSize)(int blockSize);

typedef struct {
    CUhostFn fn;
    void *userData;
} CUDA_HOST_NODE_PARAMS;

static CUhostFn g_last_host_fn = NULL;
static void *g_last_host_data = NULL;
static int g_export_table_called = 0;

CUresult cuInit(unsigned int flags) {
    return (flags == 0) ? 0 : 1;
}

CUresult cuCtxCreate(void **pctx, unsigned int flags, int dev) {
    if (pctx) *pctx = (void *)(uintptr_t)0x1111;
    fprintf(stderr, "[mock-cuda] cuCtxCreate(flags=0x%x, dev=%d)\n", flags, dev);
    return 0;
}

CUresult cuCtxCreate_v2(void **pctx, unsigned int flags, int dev) {
    if (pctx) *pctx = (void *)(uintptr_t)0x2222;
    fprintf(stderr, "[mock-cuda] cuCtxCreate_v2(flags=0x%x, dev=%d)\n", flags, dev);
    return 0;
}

CUresult cuCtxCreate_v3(void **pctx, void *params, int numParams, unsigned int flags, int dev) {
    if (pctx) *pctx = (void *)(uintptr_t)0x3333;
    fprintf(stderr, "[mock-cuda] cuCtxCreate_v3(params=%p, numParams=%d, flags=0x%x, dev=%d)\n",
            params, numParams, flags, dev);
    if (params == NULL || ((uintptr_t)params >> 32) == 0xffffffffULL ||
        numParams != 2 || flags != 0x11 || dev != 7) {
        return 100; /* CUDA_ERROR_INVALID_VALUE sentinel for truncated/corrupted args */
    }
    const int *arr = (const int *)params;
    if (arr[0] != 1 || arr[1] != 2) {
        return 101;
    }
    return 0;
}

/* CUDA 11.3 v1 ABI: 4 arguments (no symbolStatus output pointer). */
CUresult cuGetProcAddress(const char *symbol, void **pfn, int cudaVersion, uint64_t flags) {
    (void)flags;
    if (!symbol || !pfn) return 1;
    if (strcmp(symbol, "cuInit") == 0) {
        *pfn = (void *)&cuInit;
        return 0;
    }
    if (strcmp(symbol, "cuCtxCreate") == 0) {
        *pfn = (cudaVersion >= 12000) ? (void *)&cuCtxCreate_v3 : (void *)&cuCtxCreate_v2;
        return 0;
    }
    *pfn = NULL;
    return 500;
}

/* CUDA 12.0 v2 ABI: 5 arguments (adds symbolStatus). */
CUresult cuGetProcAddress_v2(const char *symbol, void **pfn, int cudaVersion, uint64_t flags, int *status) {
    CUresult r = cuGetProcAddress(symbol, pfn, cudaVersion, flags);
    if (status) *status = (r == 0) ? 0 : 1;
    return r;
}

static uint32_t mock_export_fn(uint32_t x) {
    g_export_table_called++;
    return x + 41;
}

typedef struct {
    size_t struct_size;
    uint32_t (*fn)(uint32_t);
} mock_export_table_t;

static mock_export_table_t g_export_table = {
    sizeof(mock_export_table_t),
    mock_export_fn,
};

CUresult cuGetExportTable(const void **ppExportTable, const void *pExportTableId) {
    (void)pExportTableId;
    if (!ppExportTable) return 1;
    *ppExportTable = &g_export_table;
    return 0;
}

CUresult cuStreamAddCallback(void *hStream, CUstreamCallback callback, void *userData, unsigned int flags) {
    (void)flags;
    if (!callback) return 1;
    callback(hStream, 0, userData);
    return 0;
}

CUresult cuLaunchHostFunc(void *hStream, CUhostFn fn, void *userData) {
    (void)hStream;
    if (!fn) return 1;
    fn(userData);
    return 0;
}

CUresult cuGraphAddHostNode(void **pGraphNode, void *graph, const void **deps, size_t numDeps, const CUDA_HOST_NODE_PARAMS *pNodeParams) {
    (void)graph; (void)deps; (void)numDeps;
    if (!pNodeParams || !pNodeParams->fn) return 1;
    g_last_host_fn = pNodeParams->fn;
    g_last_host_data = pNodeParams->userData;
    if (pGraphNode) *pGraphNode = (void *)(uintptr_t)0x4444;
    pNodeParams->fn(pNodeParams->userData);
    return 0;
}

CUresult cuGraphHostNodeGetParams(void *hNode, CUDA_HOST_NODE_PARAMS *pNodeParams) {
    (void)hNode;
    if (!pNodeParams) return 1;
    pNodeParams->fn = g_last_host_fn;
    pNodeParams->userData = g_last_host_data;
    return 0;
}

CUresult cuOccupancyMaxPotentialBlockSize(int *minGridSize, int *blockSize, void *func,
                                          CUoccupancyB2DSize blockSizeToDynamicSMemSize,
                                          size_t dynamicSMemSize, int blockSizeLimit) {
    (void)func; (void)dynamicSMemSize; (void)blockSizeLimit;
    size_t smem = 0;
    if (blockSizeToDynamicSMemSize) {
        smem = blockSizeToDynamicSMemSize(256);
    }
    if (minGridSize) *minGridSize = (int)(smem / 1024);
    if (blockSize) *blockSize = 256;
    return 0;
}
"""

_MOCK_LIBNVML_C = r"""
#include <stdint.h>
#include <string.h>

typedef uint32_t nvmlReturn_t;
typedef void *nvmlDevice_t;

nvmlReturn_t nvmlInit(void) { return 0; }
nvmlReturn_t nvmlInit_v2(void) { return 0; }
nvmlReturn_t nvmlShutdown(void) { return 0; }

nvmlReturn_t nvmlDeviceGetCount(unsigned int *count) {
    if (!count) return 2;
    *count = 1;
    return 0;
}

nvmlReturn_t nvmlDeviceGetCount_v2(unsigned int *count) {
    if (!count) return 2;
    *count = 1;
    return 0;
}

nvmlReturn_t nvmlDeviceGetHandleByIndex_v2(unsigned int index, nvmlDevice_t *device) {
    if (index != 0 || !device) return 2;
    *device = (nvmlDevice_t)(uintptr_t)0x5555;
    return 0;
}

nvmlReturn_t nvmlDeviceGetName(nvmlDevice_t device, char *name, unsigned int length) {
    (void)device;
    if (!name || length < 16) return 2;
    strncpy(name, "Mock NVIDIA GPU", length - 1);
    name[length - 1] = '\0';
    return 0;
}
"""

_MOCK_LIBAMDHIP_C = r"""
#include <stdint.h>

typedef void (*hipStreamCallback_t)(void *stream, uint32_t status, void *userData);
typedef void (*hipHostFn_t)(void *userData);

int hipGetDeviceCount(int *count) {
    if (!count) return 1;
    *count = 1;
    return 0;
}

int hipDriverGetVersion(int *driverVersion) {
    if (!driverVersion) return 1;
    *driverVersion = 60200000;
    return 0;
}

uint32_t hipStreamAddCallback(void *stream, hipStreamCallback_t cb, void *userData, unsigned int flags) {
    (void)flags;
    if (!cb) return 1;
    cb(stream, 0, userData);
    return 0;
}

uint32_t hipLaunchHostFunc(void *stream, hipHostFn_t fn, void *userData) {
    (void)stream;
    if (!fn) return 1;
    fn(userData);
    return 0;
}
"""

_MOCK_LIBHSA_C = r"""
#include <stdint.h>

typedef struct { uint64_t handle; } hsa_agent_t;

int hsa_init(void) { return 0; }
int hsa_shut_down(void) { return 0; }

uint32_t hsa_iterate_agents(uint32_t (*callback)(hsa_agent_t agent, void *data), void *data) {
    if (!callback) return 1;
    hsa_agent_t a = { 0x1122334455667788ULL };
    return callback(a, data);
}
"""

_MOCK_LIBCUDART_C = r"""
#include <stdint.h>

typedef void (*cudaStreamCallback_t)(void *stream, uint32_t status, void *userData);
typedef void (*cudaHostFn_t)(void *userData);

uint32_t cudaGetDeviceCount(int *count) {
    if (!count) return 1;
    *count = 1;
    return 0;
}

uint32_t cudaRuntimeGetVersion(int *version) {
    if (!version) return 1;
    *version = 12040;
    return 0;
}

uint32_t cudaStreamAddCallback(void *stream, cudaStreamCallback_t cb, void *userData, unsigned int flags) {
    (void)flags;
    if (!cb) return 1;
    cb(stream, 0, userData);
    return 0;
}

uint32_t cudaLaunchHostFunc(void *stream, cudaHostFn_t fn, void *userData) {
    (void)stream;
    if (!fn) return 1;
    fn(userData);
    return 0;
}
"""

_MOCK_LIBROCMSMI_C = r"""
#include <stdint.h>

uint32_t rsmi_init(uint64_t flags) { (void)flags; return 0; }
uint32_t rsmi_shut_down(void) { return 0; }

uint32_t rsmi_num_monitor_devices(uint32_t *num_devices) {
    if (!num_devices) return 1;
    *num_devices = 2;
    return 0;
}
"""

_PROBE_CUDA_PROCADDR_VERSIONED = r"""
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>

typedef uint32_t (*cuGetProcAddress_v2_fn)(const char *, void **, int, uint64_t, int *);
typedef uint32_t (*cuCtxCreate_v3_fn)(void **, void *, int, unsigned int, int);

int main(void) {
    void *h = dlopen("libcuda.so.1", RTLD_NOW);
    if (!h) {
        fprintf(stderr, "FAIL: dlopen(libcuda.so.1) failed: %s\n", dlerror());
        return 1;
    }
    cuGetProcAddress_v2_fn get_proc = (cuGetProcAddress_v2_fn)dlsym(h, "cuGetProcAddress_v2");
    if (!get_proc) {
        fprintf(stderr, "FAIL: dlsym(cuGetProcAddress_v2) failed\n");
        return 2;
    }
    void *pfn = NULL;
    int status = -1;
    uint32_t r = get_proc("cuCtxCreate", &pfn, 12000, 0, &status);
    if (r != 0 || !pfn) {
        fprintf(stderr, "FAIL: cuGetProcAddress_v2(cuCtxCreate, 12000) returned r=%u pfn=%p\n", r, pfn);
        return 3;
    }
    void *ctx = NULL;
    int dummy_params[2] = { 1, 2 };
    cuCtxCreate_v3_fn create_v3 = (cuCtxCreate_v3_fn)pfn;
    uint32_t cr = create_v3(&ctx, dummy_params, 2, 0x11, 7);
    if (cr != 0 || ctx != (void *)(uintptr_t)0x3333) {
        fprintf(stderr, "FAIL: versioned cuCtxCreate_v3 via cuGetProcAddress_v2 got cr=%u ctx=%p (expected cr=0 ctx=0x3333; likely wrappedcuda.c !dladdr bug)\n",
                cr, ctx);
        return 4;
    }
    printf("PASS: cuda_procaddr_versioned\n");
    return 0;
}
"""

_PROBE_CUDA_PROCADDR_V1 = r"""
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>

typedef uint32_t (*cuGetProcAddress_v1_fn)(const char *, void **, int, uint64_t);
typedef uint32_t (*cuInit_fn)(unsigned int);

int main(void) {
    void *h = dlopen("libcuda.so.1", RTLD_NOW);
    if (!h) {
        fprintf(stderr, "FAIL: dlopen(libcuda.so.1) failed: %s\n", dlerror());
        return 1;
    }
    cuGetProcAddress_v1_fn get_proc = (cuGetProcAddress_v1_fn)dlsym(h, "cuGetProcAddress");
    if (!get_proc) {
        fprintf(stderr, "FAIL: dlsym(cuGetProcAddress) failed\n");
        return 2;
    }
    void *pfn = NULL;
    uint32_t r = get_proc("cuInit", &pfn, 11030, 0);
    if (r != 0 || !pfn) {
        fprintf(stderr, "FAIL: cuGetProcAddress(cuInit, 11030) returned r=%u pfn=%p\n", r, pfn);
        return 3;
    }
    cuInit_fn init_fn = (cuInit_fn)pfn;
    uint32_t ir = init_fn(0);
    if (ir != 0) {
        fprintf(stderr, "FAIL: cuInit(0) returned %u\n", ir);
        return 4;
    }
    printf("PASS: cuda_procaddr_v1_arity\n");
    return 0;
}
"""

_PROBE_CUDA_EXPORT_TABLE = r"""
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>

typedef struct {
    size_t struct_size;
    uint32_t (*fn)(uint32_t);
} mock_export_table_t;

typedef uint32_t (*cuGetExportTable_fn)(const void **, const void *);

int main(void) {
    void *h = dlopen("libcuda.so.1", RTLD_NOW);
    if (!h) {
        fprintf(stderr, "FAIL: dlopen(libcuda.so.1) failed: %s\n", dlerror());
        return 1;
    }
    cuGetExportTable_fn get_tbl = (cuGetExportTable_fn)dlsym(h, "cuGetExportTable");
    if (!get_tbl) {
        fprintf(stderr, "FAIL: dlsym(cuGetExportTable) failed\n");
        return 2;
    }
    const mock_export_table_t *tbl = NULL;
    uint8_t uuid[16] = { 1, 2, 3, 4 };
    uint32_t r = get_tbl((const void **)&tbl, uuid);
    if (r != 0 || !tbl || !tbl->fn) {
        fprintf(stderr, "FAIL: cuGetExportTable returned r=%u tbl=%p\n", r, (const void *)tbl);
        return 3;
    }
    uint32_t out = tbl->fn(1);
    if (out != 42) {
        fprintf(stderr, "FAIL: export_table->fn(1) returned %u (expected 42)\n", out);
        return 4;
    }
    printf("PASS: cuda_export_table\n");
    return 0;
}
"""

_PROBE_CUDA_CALLBACKS = r"""
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>

typedef struct {
    void (*fn)(void *);
    void *userData;
} CUDA_HOST_NODE_PARAMS;

typedef uint32_t (*cuStreamAddCallback_fn)(void *, void (*)(void *, uint32_t, void *), void *, uint32_t);
typedef uint32_t (*cuLaunchHostFunc_fn)(void *, void (*)(void *), void *);
typedef uint32_t (*cuGraphAddHostNode_fn)(void **, void *, const void **, size_t, const CUDA_HOST_NODE_PARAMS *);
typedef uint32_t (*cuGraphHostNodeGetParams_fn)(void *, CUDA_HOST_NODE_PARAMS *);

static int g_stream_hits = 0;
static int g_host_hits = 0;

static void stream_cb(void *s, uint32_t status, void *ud) {
    (void)s; (void)status;
    g_stream_hits += *(int *)ud;
}

static void host_cb_0(void *ud) { g_host_hits += *(int *)ud; }
static void host_cb_1(void *ud) { g_host_hits += *(int *)ud; }
static void host_cb_2(void *ud) { g_host_hits += *(int *)ud; }
static void host_cb_3(void *ud) { g_host_hits += *(int *)ud; }
static void host_cb_4(void *ud) { g_host_hits += *(int *)ud; }

int main(void) {
    void *h = dlopen("libcuda.so.1", RTLD_NOW);
    if (!h) {
        fprintf(stderr, "FAIL: dlopen(libcuda.so.1) failed: %s\n", dlerror());
        return 1;
    }
    cuStreamAddCallback_fn add_cb = (cuStreamAddCallback_fn)dlsym(h, "cuStreamAddCallback");
    cuLaunchHostFunc_fn launch_fn = (cuLaunchHostFunc_fn)dlsym(h, "cuLaunchHostFunc");
    cuGraphAddHostNode_fn add_node = (cuGraphAddHostNode_fn)dlsym(h, "cuGraphAddHostNode");
    cuGraphHostNodeGetParams_fn get_params = (cuGraphHostNodeGetParams_fn)dlsym(h, "cuGraphHostNodeGetParams");
    if (!add_cb || !launch_fn || !add_node || !get_params) {
        fprintf(stderr, "FAIL: missing callback symbols\n");
        return 2;
    }
    int one = 1;
    if (add_cb(NULL, stream_cb, &one, 0) != 0 || g_stream_hits != 1) {
        fprintf(stderr, "FAIL: cuStreamAddCallback hits=%d\n", g_stream_hits);
        return 3;
    }
    CUDA_HOST_NODE_PARAMS in = { host_cb_0, &one };
    void *node = NULL;
    if (add_node(&node, NULL, NULL, 0, &in) != 0) {
        fprintf(stderr, "FAIL: cuGraphAddHostNode failed\n");
        return 4;
    }
    CUDA_HOST_NODE_PARAMS out = { NULL, NULL };
    if (get_params(node, &out) != 0 || out.fn != host_cb_0) {
        fprintf(stderr, "FAIL: cuGraphHostNodeGetParams fn=%p expected=%p\n", (void *)out.fn, (void *)host_cb_0);
        return 5;
    }
    /* Exercise 5 distinct CuHostFn callbacks to detect the 4-slot SUPER() 0..3 cap. */
    void (*cbs[5])(void *) = { host_cb_0, host_cb_1, host_cb_2, host_cb_3, host_cb_4 };
    for (int i = 0; i < 5; ++i) {
        uint32_t r = launch_fn(NULL, cbs[i], &one);
        if (r != 0) {
            fprintf(stderr, "FAIL: cuLaunchHostFunc slot %d returned %u (4-slot callback cap exceeded)\n", i, r);
            return 6;
        }
    }
    if (g_host_hits != 6) {
        fprintf(stderr, "FAIL: expected 6 host callback hits, got %d\n", g_host_hits);
        return 7;
    }
    printf("PASS: cuda_callbacks\n");
    return 0;
}
"""

_PROBE_CUDA_OCCUPANCY_CB = r"""
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>

typedef size_t (*CUoccupancyB2DSize)(int);
typedef uint32_t (*cuOccupancyMaxPotentialBlockSize_fn)(int *, int *, void *, CUoccupancyB2DSize, size_t, int);

static size_t guest_b2d(int block_size) {
    return (size_t)block_size * 16; /* 256 * 16 = 4096 -> minGridSize = 4 */
}

int main(void) {
    void *h = dlopen("libcuda.so.1", RTLD_NOW);
    if (!h) {
        fprintf(stderr, "FAIL: dlopen(libcuda.so.1) failed: %s\n", dlerror());
        return 1;
    }
    cuOccupancyMaxPotentialBlockSize_fn occ =
        (cuOccupancyMaxPotentialBlockSize_fn)dlsym(h, "cuOccupancyMaxPotentialBlockSize");
    if (!occ) {
        fprintf(stderr, "FAIL: dlsym(cuOccupancyMaxPotentialBlockSize) failed\n");
        return 2;
    }
    int min_grid = -1, block_size = -1;
    uint32_t r = occ(&min_grid, &block_size, NULL, guest_b2d, 0, 0);
    if (r != 0 || min_grid != 4 || block_size != 256) {
        fprintf(stderr, "FAIL: cuOccupancyMaxPotentialBlockSize r=%u min_grid=%d block_size=%d\n",
                r, min_grid, block_size);
        return 3;
    }
    printf("PASS: cuda_occupancy_callback\n");
    return 0;
}
"""

_PROBE_NVML_COMPAT = r"""
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint32_t (*nvmlInit_fn)(void);
typedef uint32_t (*nvmlDeviceGetCount_fn)(unsigned int *);
typedef uint32_t (*nvmlDeviceGetHandleByIndex_fn)(unsigned int, void **);
typedef uint32_t (*nvmlDeviceGetName_fn)(void *, char *, unsigned int);

int main(void) {
    void *h = dlopen("libnvidia-ml.so.1", RTLD_NOW);
    if (!h) {
        fprintf(stderr, "FAIL: dlopen(libnvidia-ml.so.1) failed: %s\n", dlerror());
        return 1;
    }
    nvmlInit_fn init_v2 = (nvmlInit_fn)dlsym(h, "nvmlInit_v2");
    nvmlDeviceGetCount_fn count_v2 = (nvmlDeviceGetCount_fn)dlsym(h, "nvmlDeviceGetCount_v2");
    nvmlDeviceGetHandleByIndex_fn handle_v2 = (nvmlDeviceGetHandleByIndex_fn)dlsym(h, "nvmlDeviceGetHandleByIndex_v2");
    nvmlDeviceGetName_fn get_name = (nvmlDeviceGetName_fn)dlsym(h, "nvmlDeviceGetName");
    if (!init_v2 || !count_v2 || !handle_v2 || !get_name) {
        fprintf(stderr, "FAIL: missing v2 NVML symbols\n");
        return 2;
    }
    unsigned int count = 0;
    void *dev = NULL;
    char name[64] = {0};
    if (init_v2() != 0 || count_v2(&count) != 0 || count != 1 ||
        handle_v2(0, &dev) != 0 || get_name(dev, name, sizeof(name)) != 0 ||
        strcmp(name, "Mock NVIDIA GPU") != 0) {
        fprintf(stderr, "FAIL: NVML v2 call sequence failed (count=%u name=%s)\n", count, name);
        return 3;
    }
    /* Also probe unversioned legacy nvmlInit / nvmlDeviceGetCount (currently //GO in wrappednvml_private.h). */
    nvmlInit_fn init_v1 = (nvmlInit_fn)dlsym(h, "nvmlInit");
    nvmlDeviceGetCount_fn count_v1 = (nvmlDeviceGetCount_fn)dlsym(h, "nvmlDeviceGetCount");
    if (!init_v1 || !count_v1) {
        fprintf(stderr, "FAIL: legacy unversioned NVML symbols missing (nvmlInit=%p nvmlDeviceGetCount=%p)\n",
                (void *)init_v1, (void *)count_v1);
        return 4;
    }
    printf("PASS: nvml_compat\n");
    return 0;
}
"""

_PROBE_ROCM_HIP_HSA = r"""
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>

typedef struct { uint64_t handle; } hsa_agent_t;
typedef int (*hipGetDeviceCount_fn)(int *);
typedef uint32_t (*hipStreamAddCallback_fn)(void *, void (*)(void *, uint32_t, void *), void *, unsigned int);
typedef uint32_t (*hipLaunchHostFunc_fn)(void *, void (*)(void *), void *);
typedef int (*hsa_init_fn)(void);
typedef uint32_t (*hsa_iterate_agents_fn)(uint32_t (*)(hsa_agent_t, void *), void *);

static int g_hip_hits = 0;
static uint64_t g_hsa_agent_seen = 0;

static void hip_stream_cb(void *s, uint32_t st, void *ud) { (void)s; (void)st; g_hip_hits += *(int *)ud; }
static void hip_host_cb(void *ud) { g_hip_hits += *(int *)ud; }
static uint32_t hsa_agent_cb(hsa_agent_t a, void *ud) {
    g_hsa_agent_seen = a.handle;
    *(int *)ud += 1;
    return 0;
}

int main(void) {
    void *hip = dlopen("libamdhip64.so", RTLD_NOW);
    void *hsa = dlopen("libhsa-runtime64.so.1", RTLD_NOW);
    if (!hip || !hsa) {
        fprintf(stderr, "FAIL: ROCm native wrappers unavailable (libamdhip64.so=%p libhsa-runtime64.so.1=%p; last err=%s)\n",
                hip, hsa, dlerror());
        return 1;
    }
    hipGetDeviceCount_fn get_cnt = (hipGetDeviceCount_fn)dlsym(hip, "hipGetDeviceCount");
    hipStreamAddCallback_fn add_cb = (hipStreamAddCallback_fn)dlsym(hip, "hipStreamAddCallback");
    hipLaunchHostFunc_fn launch_fn = (hipLaunchHostFunc_fn)dlsym(hip, "hipLaunchHostFunc");
    hsa_init_fn hsa_init = (hsa_init_fn)dlsym(hsa, "hsa_init");
    hsa_iterate_agents_fn iter_agents = (hsa_iterate_agents_fn)dlsym(hsa, "hsa_iterate_agents");
    int count = -1, one = 1, agent_cnt = 0;
    if (!get_cnt || !add_cb || !launch_fn || !hsa_init || !iter_agents ||
        get_cnt(&count) != 0 || count != 1 || hsa_init() != 0 ||
        add_cb(NULL, hip_stream_cb, &one, 0) != 0 ||
        launch_fn(NULL, hip_host_cb, &one) != 0 ||
        iter_agents(hsa_agent_cb, &agent_cnt) != 0 ||
        g_hip_hits != 2 || agent_cnt != 1 || g_hsa_agent_seen != 0x1122334455667788ULL) {
        fprintf(stderr, "FAIL: ROCm HIP/HSA call/callback failed (count=%d hip_hits=%d agents=%d handle=0x%llx)\n",
                count, g_hip_hits, agent_cnt, (unsigned long long)g_hsa_agent_seen);
        return 2;
    }
    printf("PASS: rocm_hip_hsa_load\n");
    return 0;
}
"""

_PROBE_CUDART = r"""
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>

typedef uint32_t (*cudaGetDeviceCount_fn)(int *);
typedef uint32_t (*cudaRuntimeGetVersion_fn)(int *);
typedef uint32_t (*cudaStreamAddCallback_fn)(void *, void (*)(void *, uint32_t, void *), void *, unsigned int);
typedef uint32_t (*cudaLaunchHostFunc_fn)(void *, void (*)(void *), void *);

static int g_rt_hits = 0;
static void rt_stream_cb(void *s, uint32_t st, void *ud) { (void)s; (void)st; g_rt_hits += *(int *)ud; }
static void rt_host_cb(void *ud) { g_rt_hits += *(int *)ud; }

int main(void) {
    void *h = dlopen("libcudart.so.12", RTLD_NOW);
    if (!h) {
        fprintf(stderr, "FAIL: dlopen(libcudart.so.12) failed: %s\n", dlerror());
        return 1;
    }
    cudaGetDeviceCount_fn get_cnt = (cudaGetDeviceCount_fn)dlsym(h, "cudaGetDeviceCount");
    cudaRuntimeGetVersion_fn get_ver = (cudaRuntimeGetVersion_fn)dlsym(h, "cudaRuntimeGetVersion");
    cudaStreamAddCallback_fn add_cb = (cudaStreamAddCallback_fn)dlsym(h, "cudaStreamAddCallback");
    cudaLaunchHostFunc_fn launch_fn = (cudaLaunchHostFunc_fn)dlsym(h, "cudaLaunchHostFunc");
    int cnt = -1, ver = -1, one = 1;
    if (!get_cnt || !get_ver || !add_cb || !launch_fn ||
        get_cnt(&cnt) != 0 || cnt != 1 || get_ver(&ver) != 0 || ver != 12040 ||
        add_cb(NULL, rt_stream_cb, &one, 0) != 0 || launch_fn(NULL, rt_host_cb, &one) != 0 ||
        g_rt_hits != 2) {
        fprintf(stderr, "FAIL: libcudart calls/callbacks failed (cnt=%d ver=%d hits=%d)\n", cnt, ver, g_rt_hits);
        return 2;
    }
    printf("PASS: cudart_runtime_and_callbacks\n");
    return 0;
}
"""

_PROBE_ROCM_SMI = r"""
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>

typedef uint32_t (*rsmi_init_fn)(uint64_t);
typedef uint32_t (*rsmi_num_monitor_devices_fn)(uint32_t *);
typedef uint32_t (*rsmi_shut_down_fn)(void);

int main(void) {
    void *h = dlopen("librocm_smi64.so.1", RTLD_NOW);
    if (!h) {
        fprintf(stderr, "FAIL: dlopen(librocm_smi64.so.1) failed: %s\n", dlerror());
        return 1;
    }
    rsmi_init_fn init = (rsmi_init_fn)dlsym(h, "rsmi_init");
    rsmi_num_monitor_devices_fn num = (rsmi_num_monitor_devices_fn)dlsym(h, "rsmi_num_monitor_devices");
    rsmi_shut_down_fn shut = (rsmi_shut_down_fn)dlsym(h, "rsmi_shut_down");
    uint32_t devs = 0;
    if (!init || !num || !shut || init(0) != 0 || num(&devs) != 0 || devs != 2 || shut() != 0) {
        fprintf(stderr, "FAIL: librocm_smi64 calls failed (devs=%u)\n", devs);
        return 2;
    }
    printf("PASS: rocm_smi_load\n");
    return 0;
}
"""


GPU_PROBES: dict[str, dict[str, str]] = {
    "cuda_procaddr_versioned": {
        "description": "cuGetProcAddress_v2 versioned symbol resolution (exposes wrappedcuda.c !dladdr bug)",
        "source": _PROBE_CUDA_PROCADDR_VERSIONED,
    },
    "cuda_procaddr_v1_arity": {
        "description": "cuGetProcAddress v1 4-arg CUDA 11.3 ABI (exposes 5-arg GOM signature mismatch)",
        "source": _PROBE_CUDA_PROCADDR_V1,
    },
    "cuda_export_table": {
        "description": "cuGetExportTable function-pointer table call (exposes unwrapped native function pointers)",
        "source": _PROBE_CUDA_EXPORT_TABLE,
    },
    "cuda_callbacks": {
        "description": "cuStreamAddCallback / cuGraphAddHostNode / 5x cuLaunchHostFunc (exposes 4-slot SUPER() cap)",
        "source": _PROBE_CUDA_CALLBACKS,
    },
    "cuda_occupancy_callback": {
        "description": "cuOccupancyMaxPotentialBlockSize CUoccupancyB2DSize guest callback (exposes missing GOM wrapper)",
        "source": _PROBE_CUDA_OCCUPANCY_CB,
    },
    "cudart_runtime_and_callbacks": {
        "description": "libcudart.so.12 runtime calls + cudaStreamAddCallback/cudaLaunchHostFunc callbacks",
        "source": _PROBE_CUDART,
    },
    "nvml_compat": {
        "description": "NVML v2 basic calls + legacy unversioned nvmlInit/nvmlDeviceGetCount (exposes //GO stubs)",
        "source": _PROBE_NVML_COMPAT,
    },
    "rocm_hip_hsa_load": {
        "description": "libamdhip64.so + libhsa-runtime64.so.1 load, calls, and HIP/HSA callback bridges",
        "source": _PROBE_ROCM_HIP_HSA,
    },
    "rocm_smi_load": {
        "description": "librocm_smi64.so.1 load and rsmi_init / rsmi_num_monitor_devices / rsmi_shut_down",
        "source": _PROBE_ROCM_SMI,
    },
}

_MOCK_LIBS: tuple[tuple[str, str], ...] = (
    ("libcuda.so.1", _MOCK_LIBCUDA_C),
    ("libcudart.so.12", _MOCK_LIBCUDART_C),
    ("libnvidia-ml.so.1", _MOCK_LIBNVML_C),
    ("libamdhip64.so", _MOCK_LIBAMDHIP_C),
    ("libhsa-runtime64.so.1", _MOCK_LIBHSA_C),
    ("librocm_smi64.so.1", _MOCK_LIBROCMSMI_C),
)


@dataclass
class GpuCaseResult:
    name: str
    description: str
    passed: bool
    returncode: int
    duration_s: float
    stdout: str
    stderr: str
    command: list[str] = field(default_factory=list)


@dataclass
class GpuSuiteReport:
    box64_bin: str
    arch: str
    results: list[GpuCaseResult] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return all(r.passed for r in self.results)

    def to_dict(self) -> dict[str, object]:
        return {
            "box64_bin": self.box64_bin,
            "arch": self.arch,
            "passed": self.passed,
            "results": [
                {
                    "name": r.name,
                    "description": r.description,
                    "passed": r.passed,
                    "returncode": r.returncode,
                    "duration_s": round(r.duration_s, 4),
                    "stdout": r.stdout,
                    "stderr": r.stderr,
                    "command": r.command,
                }
                for r in self.results
            ],
        }


def resolve_host_compiler(arch: str) -> str:
    """Return a C compiler capable of building native shared libs for ``arch``."""
    candidates: dict[str, tuple[str, ...]] = {
        "x86_64": ("gcc", "cc", "clang"),
        "arm64": ("aarch64-linux-gnu-gcc", "aarch64-linux-gnu-gcc-14", "aarch64-linux-gnu-gcc-13"),
        "rv64": ("riscv64-linux-gnu-gcc-14", "riscv64-linux-gnu-gcc", "riscv64-linux-gnu-gcc-13"),
        "la64": ("loongarch64-linux-gnu-gcc",),
        "ppc64le": ("powerpc64le-linux-gnu-gcc",),
    }
    for tool in candidates.get(arch, ("gcc",)):
        found = shutil.which(tool)
        if found:
            return found
    raise RuntimeError(f"No C compiler found for host arch '{arch}' (tried {candidates.get(arch)})")


def resolve_guest_compiler() -> str:
    """Return an x86_64 C compiler for building guest probe binaries."""
    for tool in ("gcc", "x86_64-linux-gnu-gcc", "clang"):
        found = shutil.which(tool)
        if found:
            return found
    raise RuntimeError("No x86_64 C compiler found to build GPU guest probes.")


def _compile_mock_libs(native_dir: Path, host_cc: str) -> list[Path]:
    built: list[Path] = []
    for soname, src in _MOCK_LIBS:
        c_path = native_dir / f"{soname}.c"
        so_path = native_dir / soname
        c_path.write_text(src, encoding="utf-8")
        cmd = [host_cc, "-shared", "-fPIC", "-O2", f"-Wl,-soname,{soname}", "-o", str(so_path), str(c_path)]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(f"Failed to compile mock {soname} with {host_cc}:\n{proc.stderr}")
        built.append(so_path)
    return built


def _compile_guest_probe(guest_dir: Path, guest_cc: str, name: str, source: str) -> Path:
    c_path = guest_dir / f"{name}.c"
    bin_path = guest_dir / name
    c_path.write_text(source, encoding="utf-8")
    cmd = [guest_cc, "-O2", "-o", str(bin_path), str(c_path), "-ldl"]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"Failed to compile guest probe {name} with {guest_cc}:\n{proc.stderr}")
    return bin_path


def run_gpu_suite(
    box64_bin: str | Path,
    *,
    arch: str = "x86_64",
    cases: list[str] | None = None,
    qemu_bin: str | None = None,
    qemu_cpu: str | None = None,
    rv64_profile: str | None = None,
    sysroot: str | None = None,
    no_qemu: bool = False,
    timeout: float = 30.0,
) -> GpuSuiteReport:
    """Compile mock native CUDA/NVML/ROCm libs + x86_64 probes and run them under Box64."""
    box64_path = Path(box64_bin).resolve()
    if not box64_path.exists():
        raise FileNotFoundError(f"Box64 binary not found: {box64_path}")

    selected = cases or list(GPU_PROBES.keys())
    unknown = [c for c in selected if c not in GPU_PROBES]
    if unknown:
        raise ValueError(f"Unknown GPU probe(s): {', '.join(unknown)}. Available: {', '.join(GPU_PROBES)}")

    host_cc = resolve_host_compiler(arch)
    guest_cc = resolve_guest_compiler()
    qemu_prefix = resolve_qemu_prefix(
        arch,
        box64_bin=box64_path,
        use_qemu=not no_qemu,
        qemu_bin=qemu_bin,
        qemu_cpu=qemu_cpu,
        rv64_profile=rv64_profile,
        sysroot=sysroot,
    )

    report = GpuSuiteReport(box64_bin=str(box64_path), arch=arch)
    with tempfile.TemporaryDirectory(prefix="box64-gpu-suite-") as tmp:
        tmp_path = Path(tmp)
        native_dir = tmp_path / "native"
        guest_dir = tmp_path / "guest"
        native_dir.mkdir()
        guest_dir.mkdir()

        _compile_mock_libs(native_dir, host_cc)

        env = os.environ.copy()
        prev_ld = env.get("LD_LIBRARY_PATH", "")
        new_ld = f"{native_dir}:{prev_ld}" if prev_ld else str(native_dir)
        env["LD_LIBRARY_PATH"] = new_ld
        env["BOX64_LD_LIBRARY_PATH"] = str(native_dir)
        env["BOX64_DLSYM_ERROR"] = "1"
        env["BOX64_LOG"] = "1"
        if qemu_prefix:
            env["QEMU_LD_PREFIX"] = env.get("QEMU_LD_PREFIX", "")
            env["QEMU_SET_ENV"] = f"LD_LIBRARY_PATH={new_ld}"

        for name in selected:
            meta = GPU_PROBES[name]
            probe_bin = _compile_guest_probe(guest_dir, guest_cc, name, meta["source"])
            cmd = [*qemu_prefix, str(box64_path), str(probe_bin)]
            t0 = time.monotonic()
            try:
                proc = subprocess.run(
                    cmd,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    check=False,
                )
                rc = proc.returncode
                stdout = proc.stdout
                stderr = proc.stderr
            except subprocess.TimeoutExpired as exc:
                rc = 124
                stdout = (exc.stdout or "") if isinstance(exc.stdout, str) else ""
                stderr = f"TIMEOUT after {timeout}s"
            dt = time.monotonic() - t0
            passed = (rc == 0) and (f"PASS: {name}" in stdout)
            report.results.append(
                GpuCaseResult(
                    name=name,
                    description=meta["description"],
                    passed=passed,
                    returncode=rc,
                    duration_s=dt,
                    stdout=stdout.strip(),
                    stderr=stderr.strip(),
                    command=cmd,
                )
            )
    return report


def _signal_label(returncode: int) -> str:
    sig_names = {-4: "SIGILL", -6: "SIGABRT", -7: "SIGBUS", -8: "SIGFPE", -11: "SIGSEGV"}
    if returncode in sig_names:
        return f"crashed with {sig_names[returncode]} (rc={returncode})"
    if returncode < 0:
        return f"killed by signal {-returncode}"
    return ""


def format_gpu_report(report: GpuSuiteReport) -> str:
    """Render a compact human-readable table for a GPU compute suite run."""
    lines = [
        f"Box64 GPU Compute E2E Suite ({report.arch}): {report.box64_bin}",
        f"{'Case':<26} {'Status':<8} {'RC':>4} {'Time':>7}  Detail",
        "-" * 96,
    ]
    for r in report.results:
        status = "PASS" if r.passed else "FAIL"
        detail = ""
        if not r.passed:
            combined = (r.stderr + "\n" + r.stdout).splitlines()
            for line in combined:
                if "FAIL:" in line:
                    detail = line.strip()
                    break
            if not detail and r.returncode < 0:
                detail = _signal_label(r.returncode)
            if not detail:
                for line in combined:
                    if "Warning, program break not found" in line:
                        continue
                    if "Warning" in line or "Error" in line or "SIG" in line:
                        detail = line.strip()
                        break
            if not detail:
                detail = r.description
        else:
            detail = r.description
        lines.append(f"{r.name:<26} {status:<8} {r.returncode:>4} {r.duration_s:>6.2f}s  {detail}")
    passed_cnt = sum(1 for r in report.results if r.passed)
    lines.append(f"\nSummary: {passed_cnt}/{len(report.results)} passed")
    return "\n".join(lines)
