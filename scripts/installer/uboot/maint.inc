// SPDX-License-Identifier: GPL-2.0+
// Include after iceland_chain.inc in android_chain.c. Only page 3 of the
// explicitly enrolled OPD2513 tail may be written, solely to consume a trial.
// The maintenance OS authenticates releases before installation. SHA256 here
// checks storage integrity; it is not a signature against a hostile disk.
#define ICE_START       45801216ULL
#define ICE_BLOCKS      78643200ULL
#define ICE_TAIL        (ICE_START + 78512128ULL)
#define ICE_MIB_PAGES   (SZ_1M / CHAIN_PAGE)
#define ICE_BOOT_MAX    (68UL * SZ_1M)
#define ICE_KIT_MAX     (192UL * SZ_1M)
#define ICE_SHIM        288UL
#define ICE_FV          (3UL * SZ_1M)
#define ICE_ESP         (200UL * SZ_1M)
#define ICE_RAW         (ICE_SHIM + ICE_FV + ICE_ESP)
#define ICE_SIGNED      (CHAIN_PAGE - SHA256_SUM_LEN)

struct ice_image {
	u32 id, version, size;
	u8 sha[SHA256_SUM_LEN];
};

struct ice_selector {
	u64 generation;
	u32 trial;
	struct ice_image active, candidate;
};

static int ice_zero(const u8 *p, ulong n)
{
	while (n--)
		if (*p++)
			return 0;
	return 1;
}

static int ice_sha(const u8 *data, ulong size, const u8 *expected)
{
	u8 digest[SHA256_SUM_LEN];

	sha256_csum_wd(data, size, digest, CHUNKSZ_SHA256);
	return !memcmp(digest, expected, sizeof(digest));
}

static int ice_sealed(const u8 *page, ulong used)
{
	return used <= ICE_SIGNED && ice_zero(page + used, ICE_SIGNED - used) &&
	       ice_sha(page, ICE_SIGNED, page + ICE_SIGNED);
}

static int ice_page(const u8 *page, const char *magic, ulong used)
{
	return !memcmp(page, magic, 8) && ice_sealed(page, used);
}

static int ice_payload_layout(const u8 *dst, ulong size)
{
	const u8 *fv, *esp;

	if (size != ICE_RAW)
		return 0;
	fv = dst + ICE_SHIM;
	esp = fv + ICE_FV;
	return get_unaligned_le64(dst + 8) == 0xa7100000ULL &&
	       get_unaligned_le64(dst + 16) == size &&
	       get_unaligned_le32(dst + 56) == CHAIN_ARM64_MAGIC &&
	       get_unaligned_le64(fv + 32) == ICE_FV && !memcmp(fv + 40, "_FVH", 4) &&
	       get_unaligned_le16(esp + 11) == 512 && get_unaligned_le32(esp + 32) == ICE_ESP / 512 &&
	       !memcmp(esp + 71, "ICELANDESP FAT32   ", 19) && !memcmp(esp + 510, "\x55\xaa", 2);
}

#ifdef ICE_FIRST_ADT
/*
 * The signed template fixes both /chosen properties in kernel.macho.adt.
 * Independently require both padded names to be unique in the entire ESP.
 * A shared Horspool table on the first 11 bytes skips zero runs and tests
 * unaligned candidates without trusting offsets supplied by the disk.
 */
static int ice_adt_fields(u8 *p, ulong left, const u8 *page, bool dry)
{
	static const u8 chip[32] = "unique-chip-id", seed[32] = "random-seed";
	u8 *id = NULL, *random = NULL, skip[256];

	memset(skip, 11, sizeof(skip));
	for (int i = 0; i < 10; i++) {
		skip[chip[i]] = 10 - i;
		skip[seed[i]] = 10 - i;
	}

	while (left >= 32) {
		u8 c = p[10], step = skip[c];

		if (c == chip[10] && !memcmp(p, chip, 32)) {
			if (id || left < 36 + 8 || get_unaligned_le32(p + 32) != 8 ||
			    !ice_zero(p + 36, 8))
				return 0;
			id = p + 36;
		} else if (c == seed[10] && !memcmp(p, seed, 32)) {
			if (random || left < 36 + 256 || get_unaligned_le32(p + 32) != 256 ||
			    !ice_zero(p + 36, 256))
				return 0;
			random = p + 36;
		}
		p += step;
		left -= step;
	}
	if (!id || !random)
		return 0;
	if (!dry) {
		memcpy(id, page + 8, 8);
		memcpy(random, page + 16, 256);
	}
	return 1;
}

/* Both callers verified the unixnu partition and the unmodified payload.
 * Reuse only the spent compressed buffer. The page is never written here.
 */
static int ice_first_adt(struct blk_desc *dev, u8 *dst, ulong size, bool dry)
{
	u8 *page = (u8 *)ICELAND_SRC;

	if (CHAIN_PAGE != 4096 || dev->blksz != CHAIN_PAGE || dst != (u8 *)ICELAND_DST ||
	    !iceland_buffer_ok(ICELAND_SRC, CHAIN_PAGE) || !ice_payload_layout(dst, size) ||
	    blk_dread(dev, ICE_TAIL + 3 * ICE_MIB_PAGES, 1, page) != 1 ||
	    !ice_page(page, "ICEADT01", 272) || ice_zero(page + 8, 8) || ice_zero(page + 16, 256))
		return 0;
	return ice_adt_fields(dst + ICE_SHIM + ICE_FV, ICE_ESP, page, dry);
}
#endif

static struct blk_desc *ice_enrolled(void)
{
	struct disk_partition part;
	struct blk_desc *dev;
	u8 *buf = (u8 *)ICELAND_SRC;

	if (CHAIN_PAGE != 4096 || !MAINT_KIT_SIZE || MAINT_KIT_SIZE > ICE_KIT_MAX ||
	    !iceland_buffer_ok(ICELAND_SRC, 4 * CHAIN_PAGE) ||
	    chain_find_part("scsi", "unixnu", &dev, &part) ||
	    dev->blksz != CHAIN_PAGE || part.start != ICE_START || part.size != ICE_BLOCKS ||
	    blk_dread(dev, ICE_START, 1, buf) != 1 || memcmp(buf, "SHNGROOT", 8) ||
	    blk_dread(dev, ICE_TAIL, 1, buf) != 1 || !ice_page(buf, "ICEMNT02", 80) ||
	    get_unaligned_le32(buf + 8) != 2 || get_unaligned_le32(buf + 12) != MAINT_KIT_SIZE ||
	    memcmp(buf + 16, maint_kit_sha, SHA256_SUM_LEN) ||
	    memcmp(buf + 48, maint_origin_sha, SHA256_SUM_LEN))
		return NULL;
	return dev;
}

/* Offsets are selected by the loader, never by disk metadata. */
static int ice_fetch(struct blk_desc *dev, ulong mib, ulong size, const u8 *expected)
{
	ulong pages = DIV_ROUND_UP(size, CHAIN_PAGE);
	u8 *buf = (u8 *)ICELAND_SRC;

	if (!size || size > ICE_KIT_MAX || mib > 512 ||
	    pages > (512 - mib) * ICE_MIB_PAGES ||
	    !iceland_buffer_ok(ICELAND_SRC, pages * CHAIN_PAGE))
		return 0;
	for (ulong pos = 0; pos < pages;) {
		ulong n = min(128UL, pages - pos);

		if (blk_dread(dev, ICE_TAIL + mib * ICE_MIB_PAGES + pos,
			      n, buf + pos * CHAIN_PAGE) != n)
			return 0;
		pos += n;
	}
	return ice_sha(buf, size, expected);
}

static int ice_image_info(const u8 *p, struct ice_image *im)
{
	im->id = get_unaligned_le32(p);
	im->version = get_unaligned_le32(p + 4);
	im->size = get_unaligned_le32(p + 8);
	memcpy(im->sha, p + 12, sizeof(im->sha));
	if (!im->id)
		return im->version == 32 && !im->size && ice_zero(im->sha, sizeof(im->sha));
	return im->id <= 2 && im->version > 32 && im->version <= 0x7fffffff &&
	       im->size >= 3 * CHAIN_PAGE && im->size <= ICE_BOOT_MAX &&
	       !(im->size % CHAIN_PAGE) && !ice_zero(im->sha, sizeof(im->sha));
}

static int ice_selector_read(struct blk_desc *dev, int index, struct ice_selector *sel)
{
	u8 *page = (u8 *)ICELAND_SRC + index * CHAIN_PAGE;

	if (blk_dread(dev, ICE_TAIL + index, 1, page) != 1 ||
	    !ice_page(page, "ICESEL02", 108))
		return 0;
	sel->generation = get_unaligned_le64(page + 8);
	sel->trial = get_unaligned_le32(page + 16);
	if (!sel->generation || sel->generation >= (1ULL << 63) || sel->trial > 1 ||
	    !ice_image_info(page + 20, &sel->active) ||
	    !ice_image_info(page + 64, &sel->candidate) ||
	    (sel->active.id && sel->active.id == sel->candidate.id))
		return 0;
	return !sel->trial || (sel->candidate.id && sel->candidate.version > sel->active.version);
}

/*
 * The signed envelope lives in a separate page per image. Check for torn
 * writes, an empty signature or a mismatch against the exact canonical JSON
 * authenticated by Linux. No Ed25519 provider is linked in this U-Boot.
 */
static int ice_authorization(struct blk_desc *dev, const struct ice_image *im)
{
	static const char digits[] = "0123456789abcdef";
	u8 *p = (u8 *)ICELAND_SRC;
	char hex[2 * SHA256_SUM_LEN + 1], json[512];
	int n;

	if (blk_dread(dev, ICE_TAIL + 2 * ICE_MIB_PAGES + im->id - 1, 1, p) != 1)
		return 0;
	for (int i = 0; i < SHA256_SUM_LEN; i++) {
		hex[2 * i] = digits[im->sha[i] >> 4];
		hex[2 * i + 1] = digits[im->sha[i] & 15];
	}
	hex[2 * SHA256_SUM_LEN] = 0;
	n = snprintf(json, sizeof(json),
		     "{\"device\":\"OPD2513\",\"file\":\"boot.img\",\"kind\":\"boot\","
		     "\"profile\":\"unixnu-300g-data-283g\",\"repo\":\"%s\","
		     "\"schema\":1,\"sha256\":\"%s\",\"size\":%u,\"version\":%u}\n",
		     MAINT_REPO, hex, im->size, im->version);
	return n > 0 && (ulong)n < sizeof(json) && get_unaligned_le32(p) == (u32)n &&
	       !ice_zero(p + 4, 64) && ice_sealed(p, 68 + n) && !memcmp(p + 68, json, n);
}

static int ice_trial_pending(struct blk_desc *dev, int index, u8 *token)
{
	u8 *match = (u8 *)ICELAND_SRC + index * CHAIN_PAGE;
	u8 *marker = (u8 *)ICELAND_SRC + 3 * CHAIN_PAGE;

	if (blk_dread(dev, ICE_TAIL + 3, 1, marker) != 1 || memcmp(match, marker, CHAIN_PAGE))
		return 0;
	memcpy(token, match + ICE_SIGNED, SHA256_SUM_LEN);
	return 1;
}

/* After image verification, the compressed buffer is scratch again. Recheck
 * the exact selector and marker to avoid consuming a stale trial ticket. */
static int ice_consume_trial(struct blk_desc *dev, int index, const u8 *token)
{
	u8 *match = (u8 *)ICELAND_SRC + index * CHAIN_PAGE;
	u8 *marker = (u8 *)ICELAND_SRC + 3 * CHAIN_PAGE;

	if (blk_dread(dev, ICE_TAIL + index, 1, match) != 1 ||
	    !ice_sha(match, ICE_SIGNED, token) || memcmp(match + ICE_SIGNED, token, SHA256_SUM_LEN) ||
	    blk_dread(dev, ICE_TAIL + 3, 1, marker) != 1 || memcmp(match, marker, CHAIN_PAGE))
		return 0;
	memset(marker, 0, CHAIN_PAGE);
	if (blk_dwrite(dev, ICE_TAIL + 3, 1, marker) != 1)
		return 0;
	/* Never trust the still-zero write buffer as a readback. */
	memset(marker, 0xff, CHAIN_PAGE);
	return blk_dread(dev, ICE_TAIL + 3, 1, marker) == 1 && ice_zero(marker, CHAIN_PAGE);
}

static int ice_launch(struct blk_desc *dev, const struct ice_image *im, bool dry,
		      int index, const u8 *trial_token)
{
	u8 *src = (u8 *)ICELAND_SRC, *dst = (u8 *)ICELAND_DST;
	u8 *gzip = src + CHAIN_PAGE;
	ulong size;
	ulong fdt = get_prev_bl_fdt_addr();

	if (!im->id || !iceland_buffer_ok(ICELAND_DST, ICE_RAW + 1) ||
	    !ice_authorization(dev, im) ||
	    !ice_fetch(dev, im->id == 1 ? 200 : 268, im->size, im->sha))
		return 0;
	size = get_unaligned_le32(src + 8);
	/* Only fixed gzip headers. U-Boot's optional name/comment scan is unbounded. */
	if (memcmp(src, "ANDROID!", 8) || size < 64 || size > im->size - 2 * CHAIN_PAGE ||
	    DIV_ROUND_UP(size, CHAIN_PAGE) + 2 != im->size / CHAIN_PAGE ||
	    !ice_zero(src + 12, 8) || get_unaligned_le32(src + 20) != 1584 ||
	    !ice_zero(src + 24, 16) || get_unaligned_le32(src + 40) != 4 ||
	    !ice_zero(src + 44, 1536) || get_unaligned_le32(src + 1580) != CHAIN_PAGE ||
	    !ice_zero(src + 1584, CHAIN_PAGE - 1584) ||
	    !ice_zero(gzip + size, im->size - CHAIN_PAGE - size) ||
	    memcmp(gzip, "\x1f\x8b\x08\x00", 4) ||
	    gunzip(dst, ICE_RAW + 1, gzip, &size))
		return 0;
#ifdef ICE_FIRST_ADT
	if (!ice_first_adt(dev, dst, size, dry))
		return 0;
#else
	if (!ice_payload_layout(dst, size))
		return 0;
#endif
	printf("Verified Iceland slot %u version %u\n", im->id, im->version);
	if (dry)
		return 1;
	if (trial_token && !ice_consume_trial(dev, index, trial_token))
		return 0;
	cleanup_before_linux();
	armv8_switch_to_el2(fdt, 0, 0, 0, ICELAND_DST, ES_TO_AARCH64);
	return 0;
}

/* A failure returns to the caller's immutable iceland_chain (embedded plus32). */
static int ice_next(struct cmd_tbl *cmdtp, int flag, int argc, char *const argv[])
{
	struct blk_desc *dev;
	struct ice_selector records[2], *sel;
	u8 token[SHA256_SUM_LEN];
	bool dry = argc == 2 && !strcmp(argv[1], "check");
	int a, b, i;

	if (argc != 1 && !dry)
		return CMD_RET_USAGE;
	dev = ice_enrolled();
	if (!dev)
		return CMD_RET_FAILURE;
	a = ice_selector_read(dev, 1, &records[0]);
	b = ice_selector_read(dev, 2, &records[1]);
	if (!a && !b)
		return CMD_RET_FAILURE;
	if (a && b && records[0].generation == records[1].generation)
		return CMD_RET_FAILURE;
	i = b && (!a || records[1].generation > records[0].generation);
	sel = &records[i];
	if (sel->trial && ice_trial_pending(dev, i + 1, token) &&
	    ice_launch(dev, &sel->candidate, dry, i + 1, token))
		return CMD_RET_SUCCESS;
	if (ice_launch(dev, &sel->active, dry, 0, NULL))
		return CMD_RET_SUCCESS;
	return CMD_RET_FAILURE;
}

static int ice_space(char c)
{
	return !c || c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

/* Accept only whole androidboot.slot[_suffix] keys and unambiguous a/b values. */
static void ice_slot_field(const char *p, const char *end, char *slot)
{
	static const char key[] = "androidboot.slot";
	static const char suffix[] = "_suffix";
	char v, quote = 0;
	int has_suffix = 0;

	while (p < end && ice_space(*p))
		p++;
	if ((ulong)(end - p) < sizeof(key) - 1 || memcmp(p, key, sizeof(key) - 1))
		return;
	p += sizeof(key) - 1;
	if ((ulong)(end - p) >= sizeof(suffix) - 1 && !memcmp(p, suffix, sizeof(suffix) - 1)) {
		p += sizeof(suffix) - 1;
		has_suffix = 1;
	}
	if (p < end && !ice_space(*p) && *p != '=')
		return;
	while (p < end && ice_space(*p))
		p++;
	if (p == end || *p++ != '=')
		goto bad;
	while (p < end && ice_space(*p))
		p++;
	if (p < end && (*p == '"' || *p == '\''))
		quote = *p++;
	if (has_suffix && (p == end || *p++ != '_'))
		goto bad;
	if (p == end || (*p != 'a' && *p != 'b'))
		goto bad;
	v = *p++;
	if (quote && (p == end || *p++ != quote))
		goto bad;
	while (p < end && (ice_space(*p) || *p == '\r'))
		p++;
	if (p != end || (*slot && *slot != v))
		goto bad;
	*slot = v;
	return;
bad:
	*slot = '!';
}

static void ice_slots(const char *p, unsigned int n, int config, char *slot)
{
	const char *end = p + n;

	while (p < end) {
		const char *start = p;
		char quote = 0;

		while (p < end && *p && *p != '\n') {
			if (quote) {
				if (*p == quote)
					quote = 0;
			} else if (*p == '"' || *p == '\'') {
				quote = *p;
			} else if (config ? *p == ';' || *p == '#' : ice_space(*p)) {
				break;
			}
			p++;
		}
		ice_slot_field(start, p, slot);
		if (config && p < end && *p == '#')
			while (p < end && *p != '\n')
				p++;
		if (p < end)
			p++;
	}
}

/* ice_enrolled() already checked that the original ABL DT is in RAM. */
static const char *ice_abl_slot(void)
{
	const void *dt = (const void *)(uintptr_t)get_prev_bl_fdt_addr();
	int chosen = fdt_path_offset(dt, "/chosen"), len;
	const char *args;
	ulong rs, re, ml = strlen(CHAIN_BC_MAGIC);
	char slot = 0;

	if (dt == gd->fdt_blob || chosen < 0)
		return "unknown";
	args = fdt_getprop(dt, chosen, "bootargs", &len);
	if (args && len > 0 && len <= SZ_64K && !args[len - 1])
		ice_slots(args, len, 0, &slot);
	rs = chain_addr_prop(dt, chosen, "linux,initrd-start");
	re = chain_addr_prop(dt, chosen, "linux,initrd-end");
	if (rs && re > rs && re - rs >= ml + 11 && chain_in_ram(rs, re - rs)) {
		for (ulong n = 0; n < 4; n++) {
			const u8 *magic = (const u8 *)(re - n - ml);
			const u8 *config;
			u32 bytes, checksum = 0;

			if (memcmp(magic, CHAIN_BC_MAGIC, ml))
				continue;
			bytes = get_unaligned_le32(magic - 8);
			if (!bytes || bytes > SZ_64K || bytes > (ulong)(magic - 8) - rs)
				break;
			config = magic - 8 - bytes;
			for (ulong j = 0; j < bytes; j++)
				checksum += config[j];
			if (checksum == get_unaligned_le32(magic - 4))
				ice_slots((const char *)config, bytes, 1, &slot);
			break;
		}
	}
	return slot == 'a' ? "a" : slot == 'b' ? "b" : "unknown";
}

static int ice_rescue(struct cmd_tbl *cmdtp, int flag, int argc, char *const argv[])
{
	struct blk_desc *dev;
	bool dry = argc == 2 && !strcmp(argv[1], "check");

	if (argc != 1 && !dry)
		return CMD_RET_USAGE;
	dev = ice_enrolled();
	/* Reserve extra room for U-Boot's fdt resize in fastboot_android. */
	if (!dev || !iceland_buffer_ok(ICELAND_SRC, MAINT_KIT_SIZE + 2 * CHAIN_PAGE) ||
	    !ice_fetch(dev, 4, MAINT_KIT_SIZE, maint_kit_sha))
		return CMD_RET_FAILURE;
	if (dry)
		return CMD_RET_SUCCESS;
	if (env_set("ice_abl_slot", ice_abl_slot()))
		return CMD_RET_FAILURE;
	return run_command("run fastboot_android", 0) ? CMD_RET_FAILURE : CMD_RET_SUCCESS;
}

U_BOOT_CMD(ice_next, 2, 0, ice_next, "Boot Iceland trial or active slot", "[check]");
U_BOOT_CMD(ice_rescue, 2, 0, ice_rescue, "Launch verified Iceland maintenance kit", "[check]");
