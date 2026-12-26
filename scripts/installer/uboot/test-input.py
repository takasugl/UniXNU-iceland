#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Host test for the real OPD menu loop. Use --uboot with a compatible U-Boot source tree.

Uses the local U-Boot phone button mapping and CLI interpreter. No VM, device,
firmware or artwork needed. Drawing is replaced by a selection trace.
"""
import argparse
from pathlib import Path
import re
import subprocess
import tempfile

MENU = Path(__file__).resolve().with_name("opd_menu.c")


def extract(text, pattern):
    match = re.search(pattern, text, re.MULTILINE | re.DOTALL)
    if not match:
        raise ValueError(f"U-Boot source changed, missing {pattern!r}")
    return match.group(0) + "\n"


def function(text, name):
    return extract(text, rf"^static (?:int|void) {name}\(.*?^}}")


def sources(uboot, menu):
    cli = (uboot / "include/cli.h").read_text()
    buttons = (uboot / "drivers/button/button-uclass.c").read_text()
    keys = (uboot / "include/linux/input.h").read_text()
    input_c = (uboot / "drivers/input/input.c").read_text()
    getch = (uboot / "common/cli_getch.c").read_text()
    code = menu.read_text()
    yield PRELUDE
    yield extract(cli, r"^struct cli_ch_state \{.*?^};")
    yield extract(cli, r"^#define CTL_CH\(c\)[^\n]*")
    yield getch[getch.index("enum cli_esc_state_t {"):]
    for name in ("VOLUMEUP", "VOLUMEDOWN", "POWER", "UP", "DOWN", "ENTER"):
        yield extract(keys, rf"^#define KEY_{name}\s+\d+")
    yield function(buttons, "button_remap_phone_keys")
    yield extract(input_c, r"^static const uchar kbd_plain_xlate\[\] = \{.*?^};")
    for name in ("UP", "DOWN"):
        esc = extract(input_c, rf'\{{ KEY_{name},\s*"[^"]+"\}}').split('"')[1]
        yield f'#define ANSI_{name} "\\033{esc}"\n'
    yield "static int opd_focus;"
    yield from re.findall(r"^#define MENU_\w+\b[^\n]*", code, re.MULTILINE)
    yield extract(code, r"^static const char\s*\*\s*const\s+choice_name\[MENU_CARDS\]\s*=\s*\{.*?^};")
    for name in ("opd_buttons_pressed", "opd_drain_console", "opd_keys_released",
                 "opd_default_index", "opd_set_choice", "do_opd_menu"):
        yield function(code, name)
    yield TESTS


PRELUDE = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef unsigned long ulong;
typedef unsigned char uchar;
struct udevice { int unused; };
struct uclass { int unused; };
struct cmd_tbl { int unused; };
struct button_uc_plat { const char *label; };
enum { UCLASS_BUTTON=1, UCLASS_VIDEO, UCLASS_VIDEO_CONSOLE, BUTTON_ON=1 };
enum { CMD_RET_USAGE=-1, CMD_RET_FAILURE=1, CMD_RET_SUCCESS=0 };
static struct udevice sim_dev;
static struct button_uc_plat sim_plat = {"power"};
static struct {
    const char *default_choice, *choice;
    int missing, width, height, fail_show;
    ulong ms, hold_until, first_draw, cancelled_at;
    struct { ulong at; int byte; } events[64];
    unsigned next, count, frames, cancellations;
    char trace[32];
} sim;
#define clamp(x,lo,hi) ((x)<(lo)?(lo):(x)>(hi)?(hi):(x))
#define hextoul(str,end) strtoul(str,end,16)
#define uclass_id_foreach_dev(id,d,uc) for ((uc)=NULL,(d)=&sim_dev; (d) && !(uc); (d)=NULL)
#define dev_get_uclass_plat(d) (&sim_plat)
#define device_probe(d) 0
#define button_get_state(d) (sim.ms < sim.hold_until ? BUTTON_ON : 0)
#define video_get_xsize(d) sim.width
#define video_get_ysize(d) sim.height
#define schedule() ((void)0)
static int uclass_first_device_err(int id, struct udevice **d) {
    *d=&sim_dev;
    return sim.missing==id;
}
static const char *env_get(const char *name) {
    assert(!strcmp(name,"opd_menu_default"));
    return sim.default_choice;
}
static int env_set(const char *name,const char *value) {
    assert(!strcmp(name,"opd_menu_choice"));
    sim.choice=value;
    return 0;
}
static ulong get_timer(ulong start) { return sim.ms-start; }
static void mdelay(ulong ms) { sim.ms+=ms; assert(sim.ms<=30000); }
static int tstc(void) { return sim.next<sim.count && sim.events[sim.next].at<=sim.ms; }
static int console_getchar(void) { assert(tstc()); return sim.events[sim.next++].byte; }
#define getchar console_getchar
void opd_cancel_auto(struct udevice *vid, ulong bmp) {
    assert(vid==&sim_dev && bmp==1UL);
    sim.cancelled_at=sim.ms;
    ++sim.cancellations;
}
static int opd_show_menu(struct udevice *vid, ulong bmp, int selected) {
    assert(vid==&sim_dev && bmp==1UL);
    assert(selected>=0 && selected<4 && sim.frames+1<sizeof(sim.trace));
    if (!sim.frames) sim.first_draw=sim.ms;
    sim.trace[sim.frames++]=(char)('0'+selected);
    return sim.fail_show;
}
"""

TESTS = r"""
static unsigned runs;
static void reset(const char *initial) {
    memset(&sim,0,sizeof sim);
    sim.width=3392;
    sim.height=2400;
    sim.default_choice=initial;
}
static void queue(ulong ms,int byte) {
    assert(sim.count<64 && (!sim.count || sim.events[sim.count-1].at<=ms));
    sim.events[sim.count].at=ms;
    sim.events[sim.count++].byte=byte;
}
static void type(ulong ms,const char *text) {
    while (*text) queue(ms,*text++);
}
static void phone(ulong ms,int code) {
    switch (button_remap_phone_keys(code)) {
    case KEY_UP: type(ms,ANSI_UP); break;
    case KEY_DOWN: type(ms,ANSI_DOWN); break;
    case KEY_ENTER: queue(ms,kbd_plain_xlate[KEY_ENTER]); break;
    default: assert(false);
    }
}
static void expect(int argc,char *bmp,int rc,const char *choice,const char *trace,ulong ms) {
    char *argv[]={"opd_menu",bmp,NULL};
    ++runs;
    int result=do_opd_menu(NULL,0,argc,argv);
    if (result!=rc || !sim.choice || strcmp(sim.choice,choice) ||
        strcmp(sim.trace,trace) || sim.ms!=ms) {
        fprintf(stderr,"case %u: got rc=%d choice=%s trace=%s time=%lu, expected %d %s %s %lu\n",
                runs,result,sim.choice ? sim.choice : "(unset)",sim.trace,sim.ms,
                rc,choice,trace,ms);
        abort();
    }
}
#define run(rc,choice,trace,ms) expect(2,"1",rc,choice,trace,ms)
int main(void) {
    // The default timer starts after the keys have settled and first draw.
    reset(NULL); run(0,"macos","0",5200); assert(sim.first_draw==200);
    assert(!sim.cancellations);
    reset("invalid"); run(0,"macos","0",5200);
    reset("android"); run(0,"android","1",5200);
    reset("bootloader"); run(0,"bootloader","2",5200);
    reset("macos"); type(5200,"3"); run(0,"macos","0",5200); // timeout wins
    reset("macos"); type(5190,"2"); run(0,"android","0",5190);
    reset("android"); sim.hold_until=12000; run(0,"android","",10000);
    reset("macos"); sim.hold_until=510;
    type(0,"2"); type(500,"3"); type(700,"2"); type(710,"3");
    run(0,"bootloader","0",710); assert(sim.first_draw==700);

    // Real phone remap -> ANSI -> cli_ch_process -> menu. Keep waiting after navigation.
    reset("macos"); phone(250,KEY_VOLUMEUP); phone(8800,KEY_POWER);
    run(0,"maintenance","03",8800);
    assert(sim.cancellations==1 && sim.cancelled_at==250);
    reset("macos"); phone(250,KEY_VOLUMEDOWN); phone(260,KEY_POWER);
    run(0,"android","01",260);
    reset("bootloader"); phone(250,KEY_VOLUMEDOWN); phone(260,KEY_POWER);
    run(0,"maintenance","23",260);
    reset("maintenance"); phone(250,KEY_VOLUMEDOWN); phone(260,KEY_POWER);
    run(0,"macos","30",260);
    reset("android"); phone(250,KEY_POWER); run(0,"android","1",250);
    reset("macos"); type(250,"sssw++- "); run(0,"android","01232101",250);
    reset("macos"); type(250,"\033[B\033[B\n"); run(0,"bootloader","012",250);
    reset("macos"); type(250,"s\033"); queue(260,-ETIMEDOUT);
    run(0,"macos","01",260); // CLI reports a completed escape, not a bare ESC
    reset("android"); type(250,"1"); run(0,"macos","1",250);
    reset("bootloader"); type(250,"2"); run(0,"android","2",250);
    reset("macos"); type(250,"3"); run(0,"bootloader","0",250);

    reset("maintenance"); run(0,"maintenance","3",5200);
    reset("macos"); type(250,"4"); run(0,"maintenance","0",250);
    reset("macos"); type(250,"sss "); run(0,"maintenance","0123",250);

    // Return codes to the caller. Text bootmenu fallback itself lives in bootcmd.
    reset("macos"); expect(1,NULL,CMD_RET_USAGE,"macos","",0);
    reset("macos"); expect(2,"0",CMD_RET_USAGE,"macos","",0);
    reset("macos"); sim.missing=UCLASS_VIDEO; run(1,"macos","",0);
    reset("macos"); sim.missing=UCLASS_VIDEO_CONSOLE; run(1,"macos","",0);
    reset("macos"); sim.width=799; run(1,"macos","",0);
    reset("macos"); sim.height=599; run(1,"macos","",0);
    reset("macos"); sim.width=3391; run(1,"macos","",0);
    reset("macos"); sim.height=2401; run(1,"macos","",0);
    reset("android"); sim.fail_show=-1; run(1,"android","1",200);
    printf("PASS %u menu cases: defaults, timing, held keys, volume/power, serial, fallback\n",runs);
}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--uboot", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="opd-input-") as directory:
        exe = Path(directory) / "input"
        subprocess.run(
            ["clang", "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
             "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-x", "c", "-", "-o", exe],
            input="\n".join(sources(args.uboot, MENU)), text=True, check=True,
        )
        subprocess.run([exe], check=True, timeout=10)


if __name__ == "__main__":
    main()
