// SPDX-License-Identifier: GPL-2.0+
// Host-only harness. No disk access: the test supplies mock block callbacks.
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <setjmp.h>
#include <zlib.h>
#ifdef __APPLE__
#include <CommonCrypto/CommonDigest.h>
#define SHA256 CC_SHA256
#else
#include <openssl/sha.h>
#endif

typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
typedef unsigned long ulong;

#define CHAIN_PAGE 4096
#define CHAIN_BC_MAGIC "#BOOTCONFIG\n"
#define CHAIN_ARM64_MAGIC 0x644d5241
#define SHA256_SUM_LEN 32
#define SZ_1M 1048576UL
#define SZ_64K 65536
#define CHUNKSZ_SHA256 65536
#define CMD_RET_USAGE -1
#define CMD_RET_FAILURE 1
#define CMD_RET_SUCCESS 0
#define ES_TO_AARCH64 1
#define DIV_ROUND_UP(x,y) (((x)+(y)-1)/(y))
#define min(x,y) ((x)<(y)?(x):(y))
#define U_BOOT_CMD(...)
#define MAINT_KIT_SIZE 5301
static u8 maint_kit_sha[32];
#ifndef MAINT_REPO
#define MAINT_REPO "test/board"
#endif
static const u8 maint_origin_sha[32] = {[0 ... 31] = 0x42};
static u8 src_area[192 * SZ_1M], dst_area[203 * SZ_1M + 289];
#define ICELAND_SRC ((ulong)src_area)
#define ICELAND_DST ((ulong)dst_area)

struct cmd_tbl { int dummy; };
struct blk_desc { ulong blksz; };
struct disk_partition { u64 start, size; };
static struct blk_desc mock_dev;
static struct { const void *fdt_blob; } mock_gd, *gd = &mock_gd;
static int dt, failure;
static const char *mock_args;
static const u8 *mock_ramdisk;
static ulong ramdisk_size;
static char set_slot[16];
static jmp_buf booted;
static ulong (*io)(int, u64, ulong, void *);
static int launched, last_slot;

static uint16_t get_unaligned_le16(const void *p) { uint16_t n; memcpy(&n, p, 2); return n; }
static u32 get_unaligned_le32(const void *p) { u32 n; memcpy(&n, p, 4); return n; }
static u64 get_unaligned_le64(const void *p) { u64 n; memcpy(&n, p, 8); return n; }
static void sha256_csum_wd(const u8 *p, ulong n, u8 *sha, int chunk) { SHA256(p, n, sha); }
static int chain_find_part(const char *iface, const char *name, struct blk_desc **dev, struct disk_partition *part)
{
	if (strcmp(iface, "scsi") || strcmp(name, "unixnu") || failure == 1) return -1;
	mock_dev.blksz = failure == 2 ? 512 : CHAIN_PAGE;
	*dev = &mock_dev;
	part->start = 45801216 + (failure == 3);
	part->size = 78643200 - (failure == 4);
	return 0;
}
static ulong blk_dread(struct blk_desc *dev, u64 block, ulong n, void *data)
{
	if (dev != &mock_dev || n > 128 || (ulong)data < ICELAND_SRC ||
	    (ulong)data + n * CHAIN_PAGE > ICELAND_SRC + sizeof(src_area)) return 0;
	if (block == 45801216ULL + 78512128 + 200 * 256) last_slot = 1;
	if (block == 45801216ULL + 78512128 + 268 * 256) last_slot = 2;
	return io(0, block, n, data);
}
static ulong blk_dwrite(struct blk_desc *dev, u64 block, ulong n, const void *data)
{
	return io(1, block, n, (void *)data);
}
static int iceland_buffer_ok(ulong addr, ulong size)
{
	return (addr == ICELAND_SRC && size <= sizeof(src_area) && failure != 5) ||
	       (addr == ICELAND_DST && size <= sizeof(dst_area) && failure != 6);
}
static ulong get_prev_bl_fdt_addr(void) { return (ulong)&dt; }
static int fdt_path_offset(const void *p, const char *name) { return 1; }
static const void *fdt_getprop(const void *p, int node, const char *prop, int *len)
{
	*len = strlen(mock_args) + 1;
	return mock_args;
}
static ulong chain_addr_prop(const void *p, int node, const char *prop)
{
	return (ulong)mock_ramdisk + (strcmp(prop, "linux,initrd-end") ? 0 : ramdisk_size);
}
static int chain_in_ram(ulong addr, ulong size)
{
	return addr == (ulong)mock_ramdisk && size == ramdisk_size;
}
static int env_set(const char *name, const char *value)
{
	if (strcmp(name, "ice_abl_slot") || strlen(value) >= sizeof(set_slot) || failure == 7) return -1;
	strcpy(set_slot, value);
	return 0;
}
static int run_command(const char *cmd, int flag)
{
	if (strcmp(cmd, "run fastboot_android") || flag) return -1;
	launched = 3;
	return 0;
}
static int gunzip(void *dst, int max, u8 *src, ulong *size)
{
	z_stream z = {0};
	if (inflateInit2(&z, 31) != Z_OK) return -1;
	z.next_in = src; z.avail_in = *size;
	z.next_out = dst; z.avail_out = max;
	int result = inflate(&z, Z_FINISH);
	*size = z.total_out;
	inflateEnd(&z);
	return result == Z_STREAM_END ? 0 : -1;
}
static void cleanup_before_linux(void) {}
static void armv8_switch_to_el2(ulong fdt, int a, int b, int c, ulong entry, int mode)
{
	launched = (entry == ICELAND_DST && fdt == (ulong)&dt) ? last_slot : 99;
	longjmp(booted, 1);
}

#include "maint.inc"

const char *host_slot(void) { return set_slot; }
int host_run(ulong (*callback)(int, u64, ulong, void *), int rescue, int check, int fault,
	     const u8 *sha, const char *args, const u8 *initrd, ulong length)
{
	char *argv[] = {"ice", "check", NULL};
	failure = fault;
	launched = last_slot = 0;
	io = callback;
	mock_args = args;
	mock_ramdisk = initrd;
	ramdisk_size = length;
	set_slot[0] = 0;
	memcpy(maint_kit_sha, sha, 32);
	if (setjmp(booted))
		return launched;
	int ret = rescue ? ice_rescue(NULL, 0, 1 + check, argv) : ice_next(NULL, 0, 1 + check, argv);
	return launched ? launched : ret == CMD_RET_SUCCESS ? 4 : 0;
}
