// SPDX-License-Identifier: GPL-2.0-or-later
/* OPD2513 landscape startup picker, embedded BMP in scratch RAM. */
#include <button.h>
#include <cli.h>
#include <command.h>
#include <console.h>
#include <cyclic.h>
#include <dm.h>
#include <dm/device-internal.h>
#include <env.h>
#include <linux/delay.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include <time.h>
#include <video.h>
#include <video_console.h>
#include <vsprintf.h>

#define MENU_REF_W		3392
#define MENU_REF_H		2400
#define MENU_CARDS		4
#define MENU_TIMEOUT_MS		5000
#define MENU_QUIET_MS		200

static const char * const choice_name[MENU_CARDS] = {
	"macos", "android", "bootloader", "maintenance",
};

static int opd_buttons_pressed(void)
{
	struct udevice *dev;
	struct uclass *uc;
	int count = 0;

	uclass_id_foreach_dev(UCLASS_BUTTON, dev, uc) {
		struct button_uc_plat *plat = dev_get_uclass_plat(dev);

		if (!plat || !plat->label || device_probe(dev))
			continue;
		if (button_get_state(dev) == BUTTON_ON)
			count++;
	}

	return count;
}

static void opd_drain_console(void)
{
	int n;

	for (n = 0; n < 1024 && tstc(); n++)
		getchar();
}

static int opd_keys_released(int seconds)
{
	ulong start = get_timer(0);
	ulong quiet = start;

	for (;;) {
		opd_drain_console();
		if (opd_buttons_pressed()) {
			quiet = get_timer(0);
		} else if (get_timer(quiet) >= MENU_QUIET_MS) {
			opd_drain_console();
			return 0;
		}
		if (get_timer(start) >= (ulong)seconds * 1000) {
			opd_drain_console();
			return -1;
		}
		schedule();
		mdelay(10);
	}
}

static int opd_default_index(void)
{
	const char *value = env_get("opd_menu_default");

	if (value) {
		if (!strcmp(value, "android"))
			return 1;
		if (!strcmp(value, "bootloader"))
			return 2;
		if (!strcmp(value, "maintenance"))
			return 3;
	}

	return 0;
}

static void opd_set_choice(int index)
{
	index = clamp(index, 0, MENU_CARDS - 1);
	env_set("opd_menu_choice", choice_name[index]);
}

// One 24-bit bottom-up bitmap in scratch RAM. Move the outline and arrow by
// swapping only the background strips. No secondary buffer or live FB writes.
static int opd_focus;

static unsigned char *opd_pixel(ulong bmp, int x, int y)
{
	return (unsigned char *)bmp + 54 + 3 * ((MENU_REF_H - 1 - y) * MENU_REF_W + x);
}

static void opd_move_strip(ulong bmp, int from, int to, int y, int dx, int count)
{
	unsigned char *a = opd_pixel(bmp, from + dx, y);
	unsigned char *b = opd_pixel(bmp, to + dx, y);

	for (int i = 0; i < count * 3; i++) {
		unsigned char v = a[i];

		a[i] = b[i];
		b[i] = v;
	}
}

static int opd_show_menu(struct udevice *vid, ulong bmp, int selected)
{
	int a = 616 + opd_focus * 720;
	int b = 616 + selected * 720;

	if (selected < 0 || selected >= MENU_CARDS)
		return -1;
	if (opd_focus != selected) {
		for (int y = -304; y < 304; y++) {
			if (y < -220 || y >= 220) {
				opd_move_strip(bmp, a, b, 1030 + y, -304, 608);
			} else {
				opd_move_strip(bmp, a, b, 1030 + y, -304, 84);
				opd_move_strip(bmp, a, b, 1030 + y, 220, 84);
			}
		}
		for (int y = 1551; y < 1679; y++)
			opd_move_strip(bmp, a, b, y, -64, 128);
		opd_focus = selected;
	}
	return video_bmp_display(vid, bmp, 0, 0, false);
}

static void opd_cancel_auto(struct udevice *vid, ulong bmp)
{
	// Background is a vertical gradient. Restore the original scanlines
	// immediately, even if a key paused the timeout without moving focus.
	for (int y = 1850; y < 1970; y++)
		memcpy(opd_pixel(bmp, 1096, y), opd_pixel(bmp, 2296, y), 1000 * 3);
	(void)vid;
}

static int do_opd_menu(struct cmd_tbl *cmdtp, int flag, int argc,
		       char *const argv[])
{
	struct cli_ch_state cch;
	struct udevice *con;
	struct udevice *vid;
	ulong bmp;
	ulong start;
	int ch;
	int default_index;
	int key_seen = 0;
	int selected;

	default_index = opd_default_index();
	selected = default_index;
	opd_set_choice(selected);

	if (argc != 2)
		return CMD_RET_USAGE;
	bmp = hextoul(argv[1], NULL);
	if (!bmp)
		return CMD_RET_USAGE;

	if (uclass_first_device_err(UCLASS_VIDEO, &vid) ||
	    uclass_first_device_err(UCLASS_VIDEO_CONSOLE, &con)) {
		printf("opd_menu: no video console\n");
		return CMD_RET_FAILURE;
	}
	if (video_get_xsize(vid) != MENU_REF_W || video_get_ysize(vid) != MENU_REF_H) {
		printf("opd_menu: unsupported display size\n");
		return CMD_RET_FAILURE;
	}

	if (opd_keys_released(10)) {
		printf("opd_menu: key held, using default\n");
		return CMD_RET_SUCCESS;
	}

	opd_focus = 0;
	if (opd_show_menu(vid, bmp, selected)) {
		printf("opd_menu: BMP display failed\n");
		return CMD_RET_FAILURE;
	}

	cli_ch_init(&cch);
	start = get_timer(0);
	for (;;) {
		if (!key_seen && get_timer(start) >= MENU_TIMEOUT_MS) {
			selected = default_index;
			break;
		}
		if (!tstc()) {
			schedule();
			mdelay(10);
			continue;
		}

		ch = cli_ch_process(&cch, getchar());
		if (!ch)
			continue;
		if (!key_seen)
			opd_cancel_auto(vid, bmp);
		key_seen = 1;

		if (ch == CTL_CH('p') || ch == 'w' || ch == '+') {
			selected = (selected + MENU_CARDS - 1) % MENU_CARDS;
			opd_show_menu(vid, bmp, selected);
		} else if (ch == CTL_CH('n') || ch == 's' || ch == '-') {
			selected = (selected + 1) % MENU_CARDS;
			opd_show_menu(vid, bmp, selected);
		} else if (ch == '\n' || ch == ' ' || ch == '\r') {
			break;
		} else if (ch >= '1' && ch <= '4') {
			selected = ch - '1';
			break;
		} else if (ch == 0x1b) {
			selected = default_index;
			break;
		} else {
			opd_show_menu(vid, bmp, selected);
		}
	}

	opd_set_choice(selected);
	(void)con;

	return CMD_RET_SUCCESS;
}

U_BOOT_CMD(opd_menu, 2, 0, do_opd_menu,
	   "graphical macOS / Android / bootloader / maintenance menu",
	   "<bmp-address>  - display the menu loaded at <bmp-address>");
