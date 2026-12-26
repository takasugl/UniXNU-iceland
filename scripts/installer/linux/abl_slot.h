// SPDX-License-Identifier: GPL-2.0+
/* The v4 ABL ramdisk must have a valid bootconfig. Never infer an Android
 * slot from the U-Boot source partition, GPT flags or maintenance slot. */
static void ice_slot_field(const char *p, const char *end, char *slot)
{
	static const char key[] = "androidboot.slot";
	static const char suffix[] = "_suffix";
	char v, quote = 0;
	int has_suffix = 0;

	while (p < end && abl_bm_space(*p))
		p++;
	if (end - p < sizeof(key) - 1 || memcmp(p, key, sizeof(key) - 1))
		return;
	p += sizeof(key) - 1;
	if (end - p >= sizeof(suffix) - 1 && !memcmp(p, suffix, sizeof(suffix) - 1)) {
		p += sizeof(suffix) - 1;
		has_suffix = 1;
	}
	if (p < end && !abl_bm_space(*p) && *p != '=')
		return;
	while (p < end && abl_bm_space(*p))
		p++;
	if (p == end || *p++ != '=')
		goto bad;
	while (p < end && abl_bm_space(*p))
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
	while (p < end && (abl_bm_space(*p) || *p == '\r'))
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
			} else if (config ? *p == ';' || *p == '#' : abl_bm_space(*p)) {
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

static const char *ice_slot_arg(char verified, char cmdline)
{
	if (cmdline && cmdline != verified)
		return NULL;
	if (verified == 'b')
		return "ice.abl_slot=b";
	if (verified == 'a')
		return "ice.abl_slot=a";
	return NULL;
}

#ifdef ICELAND_FIRST_INSTALL
/* A positive value must come from the checksum-checked ABL bootconfig.
 * The DT command line can veto it, never supply it. Invalid evidence is
 * sticky so a later positive field cannot undo a contradictory one.
 */
static void ice_unlock_field(const char *p, const char *end, char *state)
{
	static const struct {
		const char *key, *value;
	} fields[] = {
		{ "androidboot.verifiedbootstate", "orange" },
		{ "androidboot.vbmeta.device_state", "unlocked" },
		{ "androidboot.flash.locked", "0" },
	};
	unsigned int i;

	while (p < end && abl_bm_space(*p))
		p++;
	while (end > p && (abl_bm_space(end[-1]) || end[-1] == '\r'))
		end--;
	for (i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
		unsigned int k = strlen(fields[i].key);
		unsigned int n = strlen(fields[i].value);

		if (end - p < k || memcmp(p, fields[i].key, k))
			continue;
		p += k;
		while (p < end && abl_bm_space(*p))
			p++;
		if (p == end || *p++ != '=')
			goto bad;
		while (p < end && abl_bm_space(*p))
			p++;
		if (end - p >= 2 && (*p == '"' || *p == '\'') && *p == end[-1]) {
			p++;
			end--;
		}
		if (end - p != n || memcmp(p, fields[i].value, n))
			goto bad;
		if (!*state)
			*state = '1';
		return;
	}
	return;
bad:
	*state = '!';
}

static void ice_unlock_fields(const char *p, unsigned int n, int config, char *state)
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
			} else if (config ? *p == ';' || *p == '#' : abl_bm_space(*p)) {
				break;
			}
			p++;
		}
		if (quote)
			*state = '!';
		ice_unlock_field(start, p, state);
		if (config && p < end && *p == '#')
			while (p < end && *p != '\n')
				p++;
		if (p < end)
			p++;
	}
}

static const char *ice_unlock_arg(char verified, char cmdline)
{
	if (verified == '1' && (!cmdline || cmdline == '1'))
		return "ice.abl_unlocked=1";
	return NULL;
}
#endif
