# OPD2513 四项启动菜单

本目录提供一加平板 3 Pro 的 U-Boot 菜单、维护中心启动模板与主机模拟测试。仅适用于 4096 字节扇区、300 GiB 的 `unixnu`、283 GiB 的 Data 和布局版本 2。其他分区布局需要独立适配。

音量键循环选择 macOS、Android、Bootloader 和维护中心。电源键确认。无人操作时，首次显示后 5 秒启动 macOS。按键会取消倒计时。充电模式直接走 Android。

## 主机测试

在本目录执行。测试程序在临时目录编译 C 代码，模拟块设备和启动跳转，无需连接平板。需要 Python 3、C 编译器和 zlib。Linux 另需 OpenSSL 开发头文件，macOS 使用 CommonCrypto。

```sh
python3 -B test_maint.py
python3 -B test_env.py
python3 -B test-input.py --uboot "$UBOOT_SOURCE"
```

最后一项使用目标 U-Boot 源码树的按键映射和命令行解析代码，需要 Clang、ASan 和 UBSan。`test_env.py` 使用本地 Bash 和命令模拟器检查路由及 EFI 地址计算，实际 Hush 解析与硬件启动另需验收。

在安装了 Swift、AppKit、CoreText 和 ImageMagick 的 macOS 上，可渲染并检查四个选中状态。指定一个仓库外的新目录。

```sh
python3 -B render.py "$NEW_ART_DIRECTORY"
```

已有签名离线包时可以交叉验证。下列命令需要上一级的更新模块和支持 Ed25519 的 OpenSSL。它会校验签名，随后用主机 C 代码验证槽位授权页、启动镜像和试启动票据，跳转被测试桩拦截。

```sh
python3 -B check-release.py "$RELEASE_DIRECTORY" --public-key "$PINNED_PUBLIC_KEY" --repo "$OWNER_REPO"
```

## 集成约定

- U-Boot 目标树需提供 OPD2513 手机按键映射、视频输出、SCSI/UFS、EFI、SHA256、gzip 和高通 Android 链式启动。使用私有构建副本。将 `opd_menu.c` 加入命令模块，按次序把 `iceland_chain.inc`、`maint.inc` 加到现有 `android_chain.c` 之后。已有代码须提供 ABL 设备树、内存范围和唯一分区检查函数。
- `loader.env` 是该设备的环境模板。维护路径读取原始 ABL 启动参数和带校验的 bootconfig，传递 `ice.abl_slot=a`、`b` 或 `unknown`。只在已核验 B 槽的维护系统中授权写入。
- 复制 `iceland_image.h.in` 到私有构建目录并填入可信构建数据。仓库为精确的 `owner/name`。尺寸单位为字节。四个摘要数组各填 32 个字节，依次绑定原始完整引导分区、Linux 维护包、内嵌回退用 gzip 流和解压后的 BootShim 载荷。图像数组填入 gzip 压缩后的 3392 × 2400、24 位 BMP3。禁止从待验证的机身记录反向生成可信摘要。
- `ice_next check` 和 `ice_rescue check` 只检查，跳过写入和启动。运行 `ice_next` 时，候选包、授权页、解压结构和试启动票据都匹配后，才会清零并回读维护区第 3 页。此处页号从 0 开始。它是本模块唯一写入的位置。跳转失败或票据已经消费时，回到已确认版本，再按需退回内嵌镜像和 Android。
- 两份选择器使用不同且递增的代数。授权页从尾部维护区的 2 MiB 处开始，每个镜像槽一页。维护系统使用固定的公钥对清单原始字节作 Ed25519 验签。清单由上一级签名工具生成，使用键排序、无多余空格的 UTF-8 JSON 和一个结尾换行。

## 信任边界

Linux 负责验证签名和授权更新。此 U-Boot 构建只校验机身记录、清单与所选镜像的一致性及 SHA256，无法独立验证 Ed25519 签名。它能检测传输错误、写入中断和记录损坏。若其他程序已能任意改写机身，可同时替换镜像和摘要，此设计不能防御这种攻击。票据已消费仅说明加载器准备跳转，无法证明进入桌面。保留新版仍需用户核验并确认。

代码按 GNU GPL 第 2 版或更新版本提供，见 [COPYING](COPYING)。菜单基于 OPD2513 picker。字体和 Apple 字形由用户本机的系统框架提供。源码许可不授予任何字体或商标权利。请将生成的头文件、图片、密钥、镜像、固件和实机日志保留在仓库外。
