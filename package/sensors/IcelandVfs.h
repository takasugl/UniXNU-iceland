/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* OPD2513 sensor PD. Keep the callback ABI used by UniXNU-sheng's
 * ShengSensorsVfs.h. All paths are virtual. The caller serializes operations,
 * owns the immutable board table and frees successful read/list results.
 * No filesystem, platform defaults, calibration constants or basename search.
 */
#ifndef ICELAND_SENSOR_VFS_H
#define ICELAND_SENSOR_VFS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const char *path;
    const uint8_t *data;
    uint32_t size;
} ShengSensorRegFile;

typedef void *(*ShengSnsAllocFn)(void *ctx, size_t n);
typedef void (*ShengSnsFreeFn)(void *ctx, void *p);

/* Match FlisFile.path including NUL. Never open a truncated path. */
#define ICELAND_SNS_PATH_CAP 160u
#define ICELAND_SNS_TABLE_CAP 1024u
#define ICELAND_SNS_READ_CAP (512u * 1024u)
#define ICELAND_SNS_OVERLAY_CAP (1024u * 1024u)
#define SHENG_SNS_RW_MAX_FILES 512u
#define SHENG_SNS_RW_MAX_BYTES 32768u

typedef struct {
    const ShengSensorRegFile *ro_files;
    uint32_t ro_count;
    ShengSnsAllocFn alloc_fn;
    ShengSnsFreeFn free_fn;
    void *alloc_ctx;
    /* Allocate the name and data after each file record, only on first write.
     * Keep this object in driver state, off the kernel thread's stack. */
    ShengSensorRegFile *rw[SHENG_SNS_RW_MAX_FILES];
    uint32_t rw_count;
    uint32_t rw_bytes;
} ShengSensorsVfs;

static inline void sheng_sns_vfs_init(ShengSensorsVfs *v,
                                      const ShengSensorRegFile *ro_files, uint32_t ro_count,
                                      ShengSnsAllocFn alloc_fn, ShengSnsFreeFn free_fn,
                                      void *alloc_ctx)
{
    if (!v) return;
    v->rw_count = v->rw_bytes = 0;
    v->ro_files = NULL;
    v->ro_count = 0;
    v->alloc_fn = NULL;
    v->free_fn = NULL;
    v->alloc_ctx = NULL;
    if (!alloc_fn || !free_fn || (ro_count && !ro_files) || ro_count > ICELAND_SNS_TABLE_CAP) return;
    v->ro_files = ro_files;
    v->ro_count = ro_count;
    v->alloc_fn = alloc_fn;
    v->free_fn = free_fn;
    v->alloc_ctx = alloc_ctx;
}

static inline void sheng_sns_vfs_shutdown(ShengSensorsVfs *v)
{
    if (!v) return;
    while (v->rw_count) v->free_fn(v->alloc_ctx, v->rw[--v->rw_count]);
    sheng_sns_vfs_init(v, NULL, 0, NULL, NULL, NULL);
}

static inline int iceland_sns_equal(const char *s, const char *t)
{
    while (*s && *s == *t) { ++s; ++t; }
    return *s == *t;
}

/* Return the path below a complete directory component, or NULL. */
static inline const char *iceland_sns_child(const char *path, const char *dir)
{
    while (*dir) if (*dir++ != *path++) return NULL;
    return *path == '/' ? path + 1 : NULL;
}

/* Canonical keys have no leading or trailing slash. Linux hexagonrpcd on
 * this board exposes vendor and persist from two roots each. Keep ODM
 * (singular "sensor") and vendor (plural "sensors") separate. */
static inline int iceland_sns_path(const char *req, int *trailing, char *out)
{
    if (!req) return -1;
    uint32_t n = 0;
    while (n < ICELAND_SNS_PATH_CAP && req[n]) ++n;
    if (!n || n == ICELAND_SNS_PATH_CAP) return -1;

    const char *p = req + (*req == '/');
    const char *end = req + n;
    if (trailing) {
        *trailing = end[-1] == '/';
        if (*trailing) --end;
    }
    if (p >= end) return -1;
    const char *prefix = "";
    if (iceland_sns_child(p, "system/vendor") || iceland_sns_equal(p, "system/vendor"))
        p += sizeof("system/") - 1;
    if (iceland_sns_child(p, "persist") || iceland_sns_equal(p, "persist")) {
        prefix = "mnt/vendor/";
    } else if (iceland_sns_child(p, "vendor/dsp/adsp") || iceland_sns_equal(p, "vendor/dsp/adsp")) {
        prefix = "usr/lib/qcom/";
        p += sizeof("vendor/dsp/") - 1;
    } else if (p == req && iceland_sns_equal(p, "sns_tppe.so")) {
        /* apps_std_fopen_with_env resolves this single relative library. */
        prefix = "usr/lib/qcom/adsp/";
    }
    uint32_t pos = 0;
    while (*prefix) out[pos++] = *prefix++;
    int first = 1;
    while (p < end) {
        const char c = *p++;
        if (pos + 1u >= ICELAND_SNS_PATH_CAP || (first && (c == '.' || c == '/'))) return -1;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == '/')) return -1;
        out[pos++] = c;
        first = c == '/';
    }
    if (first) return -1;
    out[pos] = 0;
    return 0;
}

#define ICELAND_SNS_REG "mnt/vendor/persist/sensors/registry"
static inline int iceland_sns_writable_key(const char *key)
{
    const char *name = iceland_sns_child(key, ICELAND_SNS_REG);
    if (!name) return 0;
    const char *leaf = iceland_sns_child(name, "registry");
    if (!leaf) return iceland_sns_equal(name, "sns_reg_version") ||
                      iceland_sns_equal(name, "parsed_file_list.csv") ||
                      iceland_sns_equal(name, "fstempfile");
    if (!*leaf) return 0;
    while (*leaf) if (*leaf++ == '/') return 0;
    return 1;
}

static inline int sheng_sns_vfs_can_write(const char *path)
{
    char key[ICELAND_SNS_PATH_CAP];
    return !iceland_sns_path(path, NULL, key) && iceland_sns_writable_key(key);
}

static inline const ShengSensorRegFile *iceland_sns_entry(const ShengSensorsVfs *v, uint32_t i)
{
    return i < v->rw_count ? v->rw[i] : &v->ro_files[i - v->rw_count];
}

/* Overlay entries have priority. If the file has no overlay, slot points at
 * the next unused record. Only trusted, canonical keys occur in the table. */
static inline const ShengSensorRegFile *iceland_sns_lookup(const ShengSensorsVfs *v,
                                                          const char *key, uint32_t *slot)
{
    if (slot) *slot = v->rw_count;
    for (uint32_t i = 0; i < v->rw_count + v->ro_count; ++i) {
        const ShengSensorRegFile *f = iceland_sns_entry(v, i);
        if (f->path && iceland_sns_equal(f->path, key)) {
            if (i < v->rw_count && slot) *slot = i;
            return f;
        }
    }
    return NULL;
}

static inline int sheng_sns_vfs_read(const ShengSensorsVfs *v, const char *req_path,
                                     uint8_t **out_buf, uint32_t *out_len)
{
    if (!out_buf || !out_len) return -1;
    *out_buf = NULL;
    *out_len = 0;
    char key[ICELAND_SNS_PATH_CAP];
    if (!v || !v->alloc_fn || iceland_sns_path(req_path, NULL, key)) return -1;
    const ShengSensorRegFile *f = iceland_sns_lookup(v, key, NULL);
    if (!f || f->size > ICELAND_SNS_READ_CAP || (f->size && !f->data)) return -1;
    uint8_t *buf = (uint8_t *)v->alloc_fn(v->alloc_ctx, f->size ? f->size : 1u);
    if (!buf) return -1;
    for (uint32_t i = 0; i < f->size; ++i) buf[i] = f->data[i];
    *out_buf = buf;
    *out_len = f->size;
    return 0;
}

/* A zero-length write at offset zero is the listener's O_TRUNC operation.
 * Otherwise preserve untouched bytes, including those from the board table.
 * Publish only after the complete replacement exists. */
static inline int sheng_sns_vfs_write_at(ShengSensorsVfs *v, const char *req_path,
                                         uint32_t offset, const uint8_t *data, uint32_t len)
{
    char key[ICELAND_SNS_PATH_CAP];
    if (!v || !v->alloc_fn || (len && !data) || offset > SHENG_SNS_RW_MAX_BYTES ||
        len > SHENG_SNS_RW_MAX_BYTES - offset || iceland_sns_path(req_path, NULL, key) ||
        !iceland_sns_writable_key(key)) return -1;
    uint32_t slot = 0;
    const ShengSensorRegFile *old = iceland_sns_lookup(v, key, &slot);
    if (slot >= SHENG_SNS_RW_MAX_FILES) return -1;
    if (!len && offset) return old ? 0 : -1;
    const uint32_t keep = old && len ? old->size : 0;
    if (keep > SHENG_SNS_RW_MAX_BYTES || (keep && !old->data)) return -1;
    const uint32_t size = keep > offset + len ? keep : offset + len;
    ShengSensorRegFile *prior = slot < v->rw_count ? v->rw[slot] : NULL;
    const uint32_t used = v->rw_bytes - (prior ? prior->size : 0);
    if (size > ICELAND_SNS_OVERLAY_CAP - used) return -1;
    uint32_t name_len = 1;
    while (key[name_len - 1u]) ++name_len;
    ShengSensorRegFile *next = (ShengSensorRegFile *)v->alloc_fn(v->alloc_ctx,
                                                                sizeof(*next) + name_len + size);
    if (!next) return -1;
    char *name = (char *)(next + 1);
    for (uint32_t i = 0; i < name_len; ++i) name[i] = key[i];
    uint8_t *dst = (uint8_t *)(name + name_len);
    for (uint32_t i = 0; i < size; ++i) dst[i] = i < keep ? old->data[i] : 0;
    for (uint32_t i = 0; i < len; ++i) dst[offset + i] = data[i];
    next->path = name;
    next->size = size;
    next->data = dst;
    v->rw[slot] = next;
    v->rw_bytes = used + size;
    if (prior) v->free_fn(v->alloc_ctx, prior);
    else ++v->rw_count;
    return 0;
}

static inline int sheng_sns_vfs_stat(const ShengSensorsVfs *v, const char *req_path,
                                     int *out_is_dir, uint64_t *out_size)
{
    if (out_is_dir) *out_is_dir = 0;
    if (out_size) *out_size = 0;
    char key[ICELAND_SNS_PATH_CAP];
    int trailing = 0;
    if (!v || !v->alloc_fn || iceland_sns_path(req_path, &trailing, key)) return -1;
    const ShengSensorRegFile *f = iceland_sns_lookup(v, key, NULL);
    if (f) {
        if (trailing || f->size > ICELAND_SNS_READ_CAP || (f->size && !f->data)) return -1;
        if (out_size) *out_size = f->size;
        return 0;
    }
    for (uint32_t i = 0; i < v->rw_count + v->ro_count; ++i) {
        const char *path = iceland_sns_entry(v, i)->path;
        if (path && iceland_sns_child(path, key)) {
            if (out_is_dir) *out_is_dir = 1;
            return 0;
        }
    }
    return -1;
}

/* The listener expects a packed sequence of NUL-terminated names. Enumerate
 * each immediate child just once even when it is a directory or a shadowed
 * file. A first pass bounds the allocation without a scratch list on stack. */
static inline int sheng_sns_vfs_list_dir(const ShengSensorsVfs *v, const char *req_path,
                                         uint8_t **out_names, uint32_t *out_len)
{
    if (!out_names || !out_len) return -1;
    *out_names = NULL;
    *out_len = 0;
    char key[ICELAND_SNS_PATH_CAP];
    int trailing = 0;
    if (!v || !v->alloc_fn || iceland_sns_path(req_path, &trailing, key)) return -1;
    uint32_t cap = 0, pos = 0;
    uint8_t *names = NULL;
    for (unsigned pass = 0; pass < 2; ++pass) {
        for (uint32_t i = 0; i < v->ro_count + v->rw_count; ++i) {
            const char *path = iceland_sns_entry(v, i)->path;
            const char *child = path ? iceland_sns_child(path, key) : NULL;
            if (!child || !*child) continue;
            uint32_t n = 0;
            while (n < ICELAND_SNS_PATH_CAP && child[n] && child[n] != '/') ++n;
            if (!pass) {
                if (!n || n == ICELAND_SNS_PATH_CAP) return -1;
                cap += n + 1;
                continue;
            }
            uint32_t start = 0;
            while (start < pos) {
                uint32_t k = 0;
                while (k < n && names[start + k] == (uint8_t)child[k]) ++k;
                if (k == n && !names[start + k]) break;
                while (names[start++]) {}
            }
            if (start < pos) continue;
            for (uint32_t j = 0; j < n; ++j) names[pos++] = (uint8_t)child[j];
            names[pos++] = 0;
        }
        if (!pass) {
            if (!cap || cap > ICELAND_SNS_READ_CAP) return -1;
            names = (uint8_t *)v->alloc_fn(v->alloc_ctx, cap);
            if (!names) return -1;
        }
    }
    *out_names = names;
    *out_len = pos;
    return 0;
}

#ifdef __cplusplus
}
#endif
#endif /* ICELAND_SENSOR_VFS_H */
