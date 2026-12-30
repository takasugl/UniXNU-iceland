/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Standalone synthetic tests. No firmware or device inputs. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../IcelandVfs.h"

#define VENDOR "vendor/etc/sensors/"
#define REG "mnt/vendor/persist/sensors/registry/"
#define DATA REG "registry/"
#define ALT "/persist/sensors/registry/registry/"
#define ENTRY(name, value) { name, (const uint8_t *)(value), sizeof(value) - 1 }
static const ShengSensorRegFile files[] = {
    ENTRY(VENDOR "sns_reg_config", "board"),
    ENTRY(VENDOR "config/sample", "A"),
    ENTRY(VENDOR "config/sub/first", "B"),
    ENTRY(VENDOR "config/sub/second", "C"),
    ENTRY(VENDOR "config2/sample", "D"),
    ENTRY("odm/etc/sensor/config/sample", "E"),
    ENTRY(DATA "sns_reg_config", "calibration"),
    ENTRY(DATA "sample", "01234"),
    ENTRY(REG "sns_reg_version", "meta"),
    ENTRY("sys/devices/soc0/hw_platform", "fixture"),
    ENTRY("usr/lib/qcom/adsp/sns_tppe.so", "library"),
    { "sys/devices/soc0/too_large", NULL, UINT32_MAX },
    { "sys/devices/soc0/missing", NULL, 32 },
};

static ShengSensorsVfs v;
static unsigned live;
static int fail;
static void *claim(void *ctx, size_t len)
{
    assert(ctx == &v && len && len <= ICELAND_SNS_READ_CAP);
    if (fail) return NULL;
    void *p = malloc(len);
    assert(p);
    ++live;
    return p;
}

static void drop(void *ctx, void *p)
{
    assert(ctx == &v && p && live);
    --live;
    free(p);
}

static void reset(void)
{
    sheng_sns_vfs_shutdown(&v);
    assert(!live);
    sheng_sns_vfs_init(&v, files, sizeof(files) / sizeof(files[0]), claim, drop, &v);
}

static void check(const char *path, const char *data, uint32_t len, int dir)
{
    int kind = -1;
    uint64_t size = UINT64_MAX;
    uint8_t *buf = NULL;
    uint32_t n = UINT32_MAX;
    assert(!sheng_sns_vfs_stat(&v, path, &kind, &size));
    assert(kind == dir && size == (dir ? 0 : len));
    if (dir) assert(!sheng_sns_vfs_list_dir(&v, path, &buf, &n));
    else assert(!sheng_sns_vfs_read(&v, path, &buf, &n));
    assert(buf && n == len && memcmp(buf, data, n) == 0);
    if (n) buf[0] ^= 1; /* caller owns an independent snapshot */
    drop(&v, buf);
}

#define FILE_IS(path, contents) check(path, contents, sizeof(contents) - 1, 0)
#define DIR_IS(path, contents) check(path, contents, sizeof(contents) - 1, 1)

static void missing(const char *path)
{
    uint8_t *p = (uint8_t *)&v;
    uint32_t n = 99;
    assert(sheng_sns_vfs_read(&v, path, &p, &n) < 0 && !p && !n);
    assert(sheng_sns_vfs_list_dir(&v, path, &p, &n) < 0 && !p && !n);
    assert(sheng_sns_vfs_stat(&v, path, NULL, NULL) < 0);
}

static void paths(void)
{
    static const char *const bad[] = {
        NULL, "", "/", "//" VENDOR "sns_reg_config", "sns_reg_config", "/etc/sns_reg_config",
        "/system/vendor2/etc/sensors/sns_reg_config", "/vendor/etc/sensors/config/../sns_reg_config",
        "/vendor/etc/sensors/./sns_reg_config", "/vendor/etc/sensors//sns_reg_config",
        "/vendor/etc/sensors/sns_reg_config/", "/vendor/etc/sensors/SNS_REG_CONFIG",
        "vendor\\etc\\sensors\\sns_reg_config", "sys/devices/soc0/soc_id",
        "sys/devices/soc0/missing", "sys/devices/soc0/too_large", "odm/etc/sensors/config",
        "persistx/sensors/registry/registry/sample", "x/" DATA "sample", "registry/sample",
        ALT "../sample", ALT "./sample", ALT ".hidden", ALT "a/b", ALT "a b", ALT "a:b",
        ALT "a\n", ALT "a\\b", ALT "a%20b", ALT "a\xfe", ALT "a//", ALT "sample/",
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        missing(bad[i]);
        assert(!sheng_sns_vfs_can_write(bad[i]));
        assert(sheng_sns_vfs_write_at(&v, bad[i], 0, NULL, 0) < 0);
    }
    FILE_IS("/system/" VENDOR "sns_reg_config", "board");
    FILE_IS(VENDOR "sns_reg_config", "board");
    FILE_IS(ALT "sns_reg_config", "calibration");
    FILE_IS(DATA "sns_reg_config", "calibration");
    FILE_IS("sys/devices/soc0/hw_platform", "fixture");
    FILE_IS("sns_tppe.so", "library");
    FILE_IS("/system/vendor/dsp/adsp/sns_tppe.so", "library");
    FILE_IS("/usr/lib/qcom/adsp/sns_tppe.so", "library");
    FILE_IS("/odm/etc/sensor/config/sample", "E");
    DIR_IS("/system/" VENDOR "config/", "sample\0sub\0");
    DIR_IS(VENDOR "config/sub", "first\0second\0");
    DIR_IS("odm/etc/sensor/config", "sample\0");
    DIR_IS(REG, "registry\0sns_reg_version\0");
    DIR_IS(ALT, "sns_reg_config\0sample\0");
    assert(!live);
}

static void writes(void)
{
    static const char *const denied[] = {
        VENDOR "config/sample", "sys/devices/soc0/hw_platform", "sns_tppe.so",
        "/odm/etc/sensor/config/sample", REG "registry", REG "unexpected",
        REG "other/sample", DATA "other/sample", "mnt/vendor/persist/sensors/odp/sample",
    };
    for (size_t i = 0; i < sizeof(denied) / sizeof(denied[0]); ++i) {
        assert(!sheng_sns_vfs_can_write(denied[i]));
        assert(sheng_sns_vfs_write_at(&v, denied[i], 0, NULL, 0) < 0);
    }
    const uint8_t x = 'x';
    assert(sheng_sns_vfs_can_write(ALT "sample"));
    assert(sheng_sns_vfs_can_write(REG "parsed_file_list.csv"));
    assert(sheng_sns_vfs_can_write(REG "sns_reg_version"));
    assert(sheng_sns_vfs_can_write(REG "fstempfile"));
    assert(!sheng_sns_vfs_write_at(&v, ALT "sample", 2, &x, 1));
    FILE_IS(DATA "sample", "01x34");
    FILE_IS(VENDOR "config/sample", "A");
    assert(!sheng_sns_vfs_write_at(&v, DATA "sample", 0, &x, 1));
    FILE_IS(ALT "sample", "x1x34");
    assert(!sheng_sns_vfs_write_at(&v, ALT "new", 2, &x, 1));
    FILE_IS(ALT "new", "\0\0x");
    DIR_IS(DATA, "sample\0new\0sns_reg_config\0");
    assert(live == 2);
    fail = 1;
    assert(sheng_sns_vfs_write_at(&v, DATA "sample", 0, NULL, 0) < 0);
    uint8_t *p = NULL;
    uint32_t n = 0;
    assert(sheng_sns_vfs_read(&v, ALT "sample", &p, &n) < 0);
    assert(sheng_sns_vfs_list_dir(&v, DATA, &p, &n) < 0);
    fail = 0;
    FILE_IS(ALT "sample", "x1x34");
    assert(!sheng_sns_vfs_write_at(&v, DATA "sample", 0, NULL, 0));
    FILE_IS(ALT "sample", "");
    reset();
    FILE_IS(ALT "sample", "01234");
    missing(ALT "new");
}

static void bounds(void)
{
    const uint8_t x = 'x';
    char path[ICELAND_SNS_PATH_CAP + 1];
    memset(path, 'z', sizeof(path));
    memcpy(path, DATA, sizeof(DATA) - 1);
    missing(path); /* unterminated within cap */
    path[ICELAND_SNS_PATH_CAP] = 0;
    assert(!sheng_sns_vfs_can_write(path));
    path[ICELAND_SNS_PATH_CAP - 1] = 0;
    assert(!sheng_sns_vfs_write_at(&v, path, 0, &x, 1));
    FILE_IS(path, "x");
    path[ICELAND_SNS_PATH_CAP - 1] = 'z';
    missing(path);
    memcpy(path, ALT, sizeof(ALT) - 1);
    path[ICELAND_SNS_PATH_CAP - 1] = 0;
    assert(!sheng_sns_vfs_can_write(path)); /* alias expansion overflows */
    reset();
    assert(sheng_sns_vfs_write_at(&v, ALT "z", 0, NULL, 1) < 0);
    assert(sheng_sns_vfs_write_at(&v, ALT "z", UINT32_MAX, &x, 1) < 0);
    assert(sheng_sns_vfs_write_at(&v, ALT "z", 1, &x, UINT32_MAX) < 0);
    assert(sheng_sns_vfs_write_at(&v, ALT "z", SHENG_SNS_RW_MAX_BYTES, &x, 1) < 0);
    for (unsigned i = 0; i < ICELAND_SNS_OVERLAY_CAP / SHENG_SNS_RW_MAX_BYTES; ++i) {
        snprintf(path, sizeof(path), ALT "%u", i);
        assert(!sheng_sns_vfs_write_at(&v, path, SHENG_SNS_RW_MAX_BYTES - 1, &x, 1));
    }
    assert(sheng_sns_vfs_write_at(&v, ALT "full", 0, &x, 1) < 0);
    assert(!sheng_sns_vfs_write_at(&v, path, 0, NULL, 0));
    assert(!sheng_sns_vfs_write_at(&v, ALT "full", 0, &x, 1));
    reset();
    for (unsigned i = 0; i < SHENG_SNS_RW_MAX_FILES; ++i) {
        snprintf(path, sizeof(path), ALT "%u", i);
        assert(!sheng_sns_vfs_write_at(&v, path, 0, NULL, 0));
    }
    assert(sheng_sns_vfs_write_at(&v, ALT "full", 0, NULL, 0) < 0);
    assert(!sheng_sns_vfs_write_at(&v, path, 0, &x, 1));
    FILE_IS(path, "x");
}

int main(void)
{
    reset();
    paths();
    writes();
    bounds();
    sheng_sns_vfs_shutdown(&v);
    sheng_sns_vfs_shutdown(&v);
    missing(ALT "sample");
    assert(!live);
    return 0;
}
