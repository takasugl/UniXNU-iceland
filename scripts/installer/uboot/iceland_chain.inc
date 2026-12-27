// SPDX-License-Identifier: GPL-2.0+
// Included in android_chain.c for its ABL DT and unique partition helpers.
// All disk access here is read-only. The Android path is unchanged.
#include <asm/system.h>
#include <asm/u-boot-arm.h>
#include <gzip.h>
#include <u-boot/sha256.h>
#include "iceland_image.h"

#define ICELAND_SRC  0x980000000UL
#define ICELAND_DST  0x990000000UL

static int iceland_buffer_ok(ulong addr, ulong size)
{
	const void *dt = (const void *)(uintptr_t)get_prev_bl_fdt_addr();
	ulong rs, re;
	int chosen;

	if (!chain_in_ram(addr, size) || !dt ||
	    !chain_in_ram((ulong)dt, sizeof(struct fdt_header)) || fdt_check_header(dt) ||
	    !chain_in_ram((ulong)dt, fdt_totalsize(dt)) ||
	    chain_overlap(addr, size, (ulong)dt, fdt_totalsize(dt)) ||
	    chain_overlap(addr, size, gd->relocaddr, gd->mon_len))
		return 0;
	chosen = fdt_path_offset(dt, "/chosen");
	if (chosen < 0) return 0;
	rs = chain_addr_prop(dt, chosen, "linux,initrd-start");
	re = chain_addr_prop(dt, chosen, "linux,initrd-end");
	return rs && re > rs && !chain_overlap(addr, size, rs, re - rs);
}

static int iceland_menu(struct cmd_tbl *cmdtp, int flag, int argc, char *const argv[])
{
	ulong n = sizeof(iceland_art);
	if (!iceland_buffer_ok(ICELAND_SRC, ICELAND_BMP_SIZE) ||
	    gunzip((void *)ICELAND_SRC, ICELAND_BMP_SIZE + 1, iceland_art, &n) ||
	    n != ICELAND_BMP_SIZE)
		return CMD_RET_FAILURE;
	return run_command("opd_menu 0x980000000", 0);
}

#ifdef ICE_FIRST_ADT
/* Shared with the signed update path in maint.inc. */
static int ice_first_adt(struct blk_desc *dev, u8 *dst, ulong size, bool dry);
#endif

static int iceland_chain(struct cmd_tbl *cmdtp, int flag, int argc, char *const argv[])
{
	struct blk_desc *dev;
#ifdef ICE_FIRST_ADT
	struct blk_desc *unixnu;
#endif
	struct disk_partition part;
	u8 digest[SHA256_SUM_LEN];
	u8 *src = (u8 *)ICELAND_SRC, *dst = (u8 *)ICELAND_DST;
	ulong size = ICELAND_PACKED, n = DIV_ROUND_UP(size, CHAIN_PAGE);
	ulong fdt = get_prev_bl_fdt_addr();
	bool dry = argc == 2 && !strcmp(argv[1], "check");

	if (!iceland_buffer_ok(ICELAND_SRC, n * CHAIN_PAGE) ||
	    !iceland_buffer_ok(ICELAND_DST, ICELAND_RAW + 1))
		goto failed;
	if (chain_find_part("scsi", "unixnu", &dev, &part) ||
	    dev->blksz != CHAIN_PAGE || part.start != 45801216ULL ||
	    part.size != 78643200ULL || blk_dread(dev, part.start, 1, src) != 1) goto failed;
	if (!dry && memcmp(src, "SHNGROOT", 8)) {
		puts("macOS root unavailable. Returning to Android.\n");
		return CMD_RET_FAILURE;
	}
#ifdef ICE_FIRST_ADT
	unixnu = dev;
#endif
	// BootShim gzip stream starts exactly 1 MiB into boot_b.
	if (chain_find_part("scsi", "boot_b", &dev, &part) ||
	    dev->blksz != CHAIN_PAGE || part.start != 379830ULL ||
	    part.size != 24576ULL || 768 + n >= part.size)
		goto failed;
	for (ulong i = 0; i < n;) {
		// Preserve the original Android metadata in [40,42) MiB.
		const ulong split = 39 * 256UL;
		ulong offset = 256 + i + (i >= split ? 512 : 0);
		ulong num = min(128UL, n - i);
		if (i < split) num = min(num, split - i);
		if (blk_dread(dev, part.start + offset, num, src + i * CHAIN_PAGE) != num)
			goto failed;
		i += num;
	}
	sha256_csum_wd(src, size, digest, CHUNKSZ_SHA256);
	if (memcmp(digest, packed_sha, sizeof(digest)) ||
	    gunzip(dst, ICELAND_RAW + 1, src, &size) || size != ICELAND_RAW ||
	    get_unaligned_le32(dst + 56) != CHAIN_ARM64_MAGIC ||
	    get_unaligned_le64(dst + 16) != size)
		goto failed;
	sha256_csum_wd(dst, size, digest, CHUNKSZ_SHA256);
	if (memcmp(digest, raw_sha, sizeof(digest))) goto failed;
#ifdef ICE_FIRST_ADT
	if (!ice_first_adt(unixnu, dst, size, dry))
		goto failed;
#endif
	printf("Verified BootShim + UEFI + macOS at %#lx (%lu bytes)\n", ICELAND_DST, size);
	if (dry) return CMD_RET_SUCCESS;
	cleanup_before_linux();
	armv8_switch_to_el2(fdt, 0, 0, 0, ICELAND_DST, ES_TO_AARCH64);
failed:
	puts("macOS image or memory check failed. Returning to Android.\n");
	return CMD_RET_FAILURE;
}
U_BOOT_CMD(iceland_menu, 1, 0, iceland_menu, "OPD2513 system menu", "");
U_BOOT_CMD(iceland_chain, 2, 0, iceland_chain, "Start verified BootShim from boot_b", "[check]");
