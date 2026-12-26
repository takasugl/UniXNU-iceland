#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Render all four selections using the exact U-Boot C code with a mock display."""
from pathlib import Path
import sys, struct, subprocess, tempfile
if len(sys.argv) != 2:
    raise SystemExit("usage: test-art.py RENDER_DIRECTORY")
o=Path(sys.argv[1]).resolve()
bmp = o / 'menu.bmp'
with bmp.open('rb') as f:
    header = f.read(54)
if (bmp.stat().st_size != 24422454 or header[:2] != b'BM' or
    struct.unpack_from('<I',header,2)[0] != 24422454 or
    struct.unpack_from('<IIIIHHI',header,10) != (54,40,3392,2400,1,24,0)):
    raise ValueError("Expected native bottom-up uncompressed 24-bit BMP3")
code=Path(__file__).resolve().with_name('opd_menu.c').read_text()
part=code[code.index('static int opd_focus;'):code.index('static int do_opd_menu(')]
src=r'''
#include <stdio.h>
#include <assert.h>
#include <string.h>
#include <stdlib.h>
#include <stdbool.h>
typedef unsigned long ulong;
#define MENU_REF_W 3392
#define MENU_REF_H 2400
#define MENU_CARDS 4
#define SZ 24422454
struct udevice { int dummy; };
int video_bmp_display(struct udevice *v,ulong bmp,int x,int y,bool f) {return 0;}
''' +part+ r'''
static unsigned char canvas[SZ], before[SZ];
int main(void) {
    FILE *f=fopen("menu.bmp","rb");assert(f);
    assert(fread(canvas,1,SZ,f)==SZ);fclose(f);
    memcpy(before,canvas,SZ);
    ulong buf=(ulong)canvas;
    assert(opd_show_menu(NULL,buf,-1)!=0 && opd_show_menu(NULL,buf,4)!=0);
    assert(opd_show_menu(NULL,buf,0)==0 && memcmp(canvas,before,SZ)==0);
    opd_cancel_auto(NULL,buf);
    assert(memcmp(canvas,before,SZ)!=0);
    memcpy(before,canvas,SZ);
    for(int i=1;i<=4;i++){
        assert(opd_show_menu(NULL,buf,i%4)==0);
        const char *name=i==1?"android.bmp":i==2?"bootloader.bmp":i==3?"maintenance.bmp":"paused.bmp";
        f=fopen(name,"wb");assert(f);assert(fwrite(canvas,1,SZ,f)==SZ);fclose(f);
        for(int j=0;j<4;j++){
            int x=616+720*j;
            for(int y=810;y<1250;y++){
                unsigned char *p=opd_pixel(buf,x-220,y);
                assert(!memcmp(p,&before[p-canvas],440*3));
            }
            assert((*opd_pixel(buf,x,1615-40)>180)==(j==i%4));
        }
    }
    assert(!memcmp(canvas,before,SZ));
    for(int n=0;n<100;n++) {
        assert(!opd_show_menu(NULL,buf,3)); assert(!opd_show_menu(NULL,buf,2)); assert(!opd_show_menu(NULL,buf,1));
        assert(!opd_show_menu(NULL,buf,0));
    }
    assert(!memcmp(canvas,before,SZ));
    puts("PASS focus, arrow, paused label, 404 changes, untouched icons and byte-exact round trip");
}
'''
with tempfile.TemporaryDirectory() as d:
    exe=Path(d)/'render'
    subprocess.run(['clang','-Wall','-Wextra','-Werror','-Wno-unused-parameter','-O1',
        '-fsanitize=address,undefined','-fno-sanitize-recover=all','-x','c','-','-o',exe],
        input=src,text=True,check=True)
    subprocess.run([exe],cwd=o,check=True)
    for name in ('android','bootloader','maintenance','paused'):
        subprocess.run(['magick',name+'.bmp','-resize','850x',name+'.png'],cwd=o,check=True)
