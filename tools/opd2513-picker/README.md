# OPD2513 横屏 U-Boot 启动菜单

本目录提供菜单源码和离线测试，独立于 UniXNU 板级构建。菜单显示 macOS 27.3、Android、Bootloader 三项。音量键循环选择，电源键确认。默认配置下，画面出现 5 秒后自动选择 macOS，开始导航后等待确认。启动时若持续按键达 10 秒，沿用默认项。

## 在 Mac 上复现

安装带 AppKit 和 CoreText 的 macOS SDK、Swift 编译器、Clang、ImageMagick 7 和 Python 3。进入本目录执行以下命令。请把输出放在源码树外，生成的字体和商标图形仅供个人在本机预览和私用。

```sh
out="$(mktemp -d)"
bash render.sh "$out"
python3 -B test-art.py "$out"
open "$out/preview.png" "$out/android.png" "$out/bootloader.png" "$out/paused.png"
```

`Artwork.swift` 使用本机字体排版。系统字体、栅格化和工具版本会影响输出字节。图形测试从本目录的 `opd_menu.c` 提取实际绘制函数，在模拟显示接口上执行 303 次切换，检查箭头位置、倒计时清除、图标区域与最终逐字节复原。修改布局后要同步修改 C 中的移动区域，并逐张检查预览。

按键测试需要一份兼容的 U-Boot 源码目录。已验证的版本基于 v2026.10-rc5，含手机按键重映射。将环境变量 `UBOOT_SRC` 指向该目录后运行下列命令。

```sh
python3 -B test-input.py --uboot "$UBOOT_SRC"
```

该测试使用 U-Boot 的按键映射和 CLI 解析器，以模拟时钟、按键输入及显示接口检查选择、超时、松键等待和错误返回。测试不会打开 USB 或启动设备。

## 集成边界

- `opd_menu.c` 是独立的 U-Boot 命令源码。板级维护者可在自己的命令构建中编入它，并配置视频、视频控制台、24 位 BMP 解码、手机按键重映射与按钮键盘。板级启动环境负责按选择分派启动目标及提供文字菜单回退。
- 调用形式为 `opd_menu <bmp-address>`，参数是由板级代码提供的十六进制内存地址。调用前必须验证整张图为 3392 × 2400、24 位、无压缩、从下至上存储的 BMP3，像素偏移 54 字节，总长 24,422,454 字节。命令会原地改写图像，每次调用前须重新装入可写、完整且经过校验的原图。该区域不得与固件、设备树、其他启动数据或正在执行的代码重叠。
- 启动环境应将 `opd_menu_default` 设置为 `macos`，与图中的静态文案一致。读取 `opd_menu_choice`，可选值为 `macos`、`android` 和 `bootloader`。视频初始化失败、显示尺寸不符或首次绘图失败时，调用方应处理失败并回退。
- 离线测试不验证实际显示、内存布局或启动链。实机验证仅限已核对硬件、镜像边界和回退路径的临时内存启动。保留原系统和启动槽位，确认可回到 Bootloader。这里不提供固件、镜像、刷写或分区操作。

## 许可与标识

源码按 GNU GPL 第 2 版或更新版本发布，详见 [COPYING](COPYING)。个人预览建议不限制 GPL 赋予的源码使用、修改和再分发权利。目录中不包含字体、Apple 标志图像、渲染产物或 U-Boot 源码树。Apple 标志由 CoreText 在本机读取系统字体字形，Apple、macOS 等商标归各自权利人。源码许可不授予商标或系统字体的使用授权。

Android 机器人图形参照 Google 创建并共享的作品重新绘制，按 [Creative Commons Attribution 3.0](https://creativecommons.org/licenses/by/3.0/) 标注来源。The Android robot is reproduced or modified from work created and shared by Google and used according to terms described in the Creative Commons 3.0 Attribution License.
