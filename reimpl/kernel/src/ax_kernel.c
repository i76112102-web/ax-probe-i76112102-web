//
//  ax_kernel.c
//  M010: kernelcache -> XPF -> 13 capability sets -> symbol values
//
//  The original binary (Tips) does exactly this in 0x100b0a380:
//      for (i = 0; i < 13; i++) {
//          if (!set_is_supported(name)) { log("unsupported"); continue; }
//          for (j = 0; metrics[j]; j++) {
//              v = xpf_item_resolve(metrics[j]);
//              if (!v) { log("Set \"%s\" failed on \"%s\""); return -1; }
//              dict[metrics[j]] = v;
//          }
//      }
//
#include "ax_kernel.h"
#include "ax_xpf_ext.h"

#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#include <xpf.h>

#include "ax_symbols.inc"

static char gAXError[512];
static bool gAXStarted = false;

static void ax_set_error(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(gAXError, sizeof(gAXError), fmt, ap);
    va_end(ap);
}

const char *ax_kernel_last_error(void)
{
    if (gAXError[0]) {
        return gAXError;
    }
    return xpf_get_error();
}

int ax_kernel_start_ex(const char *kernelcachePath, const char *sptmPath, const char *txmPath)
{
    if (!kernelcachePath) {
        ax_set_error("kernelcache path is NULL");
        return AX_KERNEL_ERR_ARG;
    }
    gAXError[0] = '\0';

    int r = xpf_start_with_kernel_path(kernelcachePath, sptmPath, txmPath);
    if (r != 0) {
        ax_set_error("xpf_start_with_kernel_path failed: %s",
                     xpf_get_error() ? xpf_get_error() : "unknown");
        return AX_KERNEL_ERR_PARSE;
    }
    gAXStarted = true;

    /* AX-only items: upstream XPF does not ship kernproc / pe_state. */
    ax_xpf_ext_register();
    return AX_KERNEL_OK;
}

int ax_kernel_start(const char *kernelcachePath)
{
    return ax_kernel_start_ex(kernelcachePath, NULL, NULL);
}

int ax_kernel_assemble(void)
{
    if (!gAXStarted) {
        ax_set_error("kernel not started");
        return AX_KERNEL_ERR_BASE;
    }

    /* base set is mandatory and always registered first (0x100b0a380). */
    for (uint32_t j = 0; kAXMetrics_base[j]; j++) {
        uint64_t v = xpf_item_resolve(kAXMetrics_base[j]);
        if (!v) {
            ax_set_error("base set failed on %s", kAXMetrics_base[j]);
            return AX_KERNEL_ERR_BASE;
        }
    }
    return AX_KERNEL_OK;
}

void ax_kernel_stop(void)
{
    if (gAXStarted) {
        xpf_stop();
        gAXStarted = false;
    }
}

bool ax_kernel_set_supported(const char *setName)
{
    if (!setName) {
        return false;
    }
    return xpf_set_is_supported(setName);
}

uint64_t ax_kernel_resolve(const char *symbolName)
{
    if (!symbolName) {
        return 0;
    }
    return xpf_item_resolve(symbolName);
}

bool ax_kernel_item_registered(const char *symbolName)
{
    if (!symbolName) {
        return false;
    }
    for (XPFItem *item = gXPF.firstItem; item; item = item->nextItem) {
        if (strcmp(item->name, symbolName) == 0) {
            return true;
        }
    }
    return false;
}

uint32_t ax_kernel_symbol_count(void)
{
    return AX_SYMBOL_COUNT;
}

const char *const *ax_kernel_symbol_names(void)
{
    return kAXSymbolNames;
}

/* The 13 descriptors reference 59 metric slots; a handful of names appear in
 * more than one set (ptov_table, exception_return, machine_* ...). The
 * original resolves through a dictionary keyed by name, so duplicates collapse.
 * Order is preserved so the dump lines up with the descriptor table. */
static const char *gAXMetricNames[128];
static uint32_t gAXMetricCount = 0;
static bool gAXMetricIndexed = false;

static void ax_build_metric_index(void)
{
    if (gAXMetricIndexed) {
        return;
    }
    gAXMetricCount = 0;
    for (uint32_t i = 0; i < AX_SET_COUNT; i++) {
        const ax_set_desc_t *set = &kAXSets[i];
        for (uint32_t j = 0; j < set->metricCount; j++) {
            const char *name = set->metrics[j];
            if (!name) {
                continue;
            }
            bool seen = false;
            for (uint32_t k = 0; k < gAXMetricCount; k++) {
                if (strcmp(gAXMetricNames[k], name) == 0) {
                    seen = true;
                    break;
                }
            }
            if (!seen && gAXMetricCount < (uint32_t)(sizeof(gAXMetricNames) / sizeof(gAXMetricNames[0]))) {
                gAXMetricNames[gAXMetricCount++] = name;
            }
        }
    }
    gAXMetricIndexed = true;
}

uint32_t ax_kernel_metric_count(void)
{
    ax_build_metric_index();
    return gAXMetricCount;
}

const char *ax_kernel_metric_name(uint32_t index)
{
    ax_build_metric_index();
    if (index >= gAXMetricCount) {
        return NULL;
    }
    return gAXMetricNames[index];
}

uint32_t ax_kernel_resolve_all(ax_symbol_value_t *out, uint32_t capacity)
{
    if (!out) {
        return 0;
    }
    ax_build_metric_index();
    uint32_t n = 0;
    for (uint32_t i = 0; i < gAXMetricCount && n < capacity; i++) {
        out[n].name = gAXMetricNames[i];
        out[n].value = xpf_item_resolve(gAXMetricNames[i]);
        out[n].resolved = out[n].value != 0;
        n++;
    }
    return n;
}

uint32_t ax_kernel_set_status(ax_set_status_t *out, uint32_t capacity)
{
    if (!out) {
        return 0;
    }
    uint32_t n = 0;
    for (uint32_t i = 0; i < AX_SET_COUNT && n < capacity; i++) {
        const ax_set_desc_t *set = &kAXSets[i];
        ax_set_status_t *st = &out[n++];
        st->setName = set->name;
        st->metricCount = set->metricCount;
        st->registeredCount = 0;
        st->resolvedCount = 0;
        st->unregisteredCount = 0;
        st->firstMissing = NULL;
        st->supported = xpf_set_is_supported(set->name);
        for (uint32_t j = 0; j < set->metricCount; j++) {
            const char *name = set->metrics[j];
            if (!name) {
                continue;
            }
            if (!ax_kernel_item_registered(name)) {
                st->unregisteredCount++;
                continue;
            }
            st->registeredCount++;
            if (xpf_item_resolve(name)) {
                st->resolvedCount++;
            } else if (!st->firstMissing) {
                st->firstMissing = name;
            }
        }
    }
    return n;
}

static void ax_json_escape(char *dst, size_t cap, const char *src)
{
    size_t o = 0;
    for (size_t i = 0; src[i] && o + 2 < cap; i++) {
        char c = src[i];
        if (c == '"' || c == '\\') {
            dst[o++] = '\\';
        }
        dst[o++] = c;
    }
    dst[o] = '\0';
}

char *ax_kernel_offsets_json(void)
{
    size_t cap = 256 + (size_t)AX_SYMBOL_COUNT * 96;
    char *buf = malloc(cap);
    if (!buf) {
        return NULL;
    }
    size_t o = 0;
    char esc[256];
    o += (size_t)snprintf(buf + o, cap - o, "{\n  \"schema\": 1,\n  \"sets\": [");
    for (uint32_t i = 0; i < AX_SET_COUNT; i++) {
        ax_json_escape(esc, sizeof(esc), kAXSets[i].name);
        o += (size_t)snprintf(buf + o, cap - o, "%s\"%s\"", i ? ", " : "", esc);
    }
    o += (size_t)snprintf(buf + o, cap - o, "],\n  \"symbols\": {\n");
    for (uint32_t i = 0; i < AX_SYMBOL_COUNT; i++) {
        uint64_t v = xpf_item_resolve(kAXSymbolNames[i]);
        ax_json_escape(esc, sizeof(esc), kAXSymbolNames[i]);
        if (v) {
            o += (size_t)snprintf(buf + o, cap - o, "    \"%s\": \"0x%llx\",\n",
                                  esc, (unsigned long long)v);
        } else {
            o += (size_t)snprintf(buf + o, cap - o, "    \"%s\": null,\n", esc);
        }
        if (o + 128 >= cap) {
            break;
        }
    }
    o += (size_t)snprintf(buf + o, cap - o, "  }\n}\n");
    return buf;
}
