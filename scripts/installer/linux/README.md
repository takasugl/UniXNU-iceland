# OPD2513 维护环境的本地构建

这个目录提供 RAM 启动链、触屏界面所需的 Linux 用户空间和启动脚本。构建只生成本地文件，不连接平板。这里没有系统镜像、设备转储、固件、网络配置、SSH 密钥或签名私钥。生成的镜像包含使用者提供的固件与公钥，应保留在本地。

## 准备

在隔离的 Ubuntu 24.04 ARM64 构建环境中运行。需要大小写敏感且可执行的临时目录。使用受信任的构建系统和源码。构建会用 `sudo -n chroot --userspec=65534:65534` 在新目录内运行非特权检查，不绑定宿主机的设备节点。应事先在构建环境中取得所需的 chroot 权限。用 `sudo -v` 可预先完成本机认证。

- 安装 Python 3.12 及完整标准库、BusyBox 静态版本、OpenSSL 3、ca-certificates、tzdata、iproute2、util-linux、binutils、kmod、zstd、lz4、cpio、device-tree-compiler 和 U-Boot 的 AArch64 编译依赖。用于生成启动镜像的 AOSP mkbootimg 目录需同时含有 `mkbootimg.py` 和 `unpack_bootimg.py`。
- 准备 [OPD2513 Linux 及其 U-Boot 子模块](https://github.com/wannacu/opd2513-linux/tree/49cfd50448417b8bfbae43e9501e04aaf0619020)。需要匹配的 64 位 EFI Image、模块、设备树和原机的内存布局。只针对 16 GB 国行板。请按该项目说明自行获取设备所需固件。
- 从 [UniXNU](https://github.com/UniXNU/UniXNU) 源码提供 `scripts/dual_sys/gpt.py` 和 `drivers/DarwinBoot/Test/packed_ramdisk.py`。
- 独立提供 Ed25519 公钥 PEM。签名和发布流程在主机进行。构建不需要也不接收私钥。

`ubuntu-noble.sha256` 固定 Pillow、Noto Sans CJK、iw、wpa_supplicant 和部分动态库的 Ubuntu 包。缺少缓存时脚本会按精确版本执行 `apt-get download` 并校验后解包，不改构建机的已安装包。已下架的包可用原始校验匹配的缓存。其余系统库仍需在当前环境可用，缺失时会提示具体库名。构建会检查镜像内的 ELF 依赖、内核模块版本和装载顺序。

## 触屏驱动与长按验收

先核对 [NT36536 原始轴补丁](nt36536-raw-axes.patch)。本板的设备树声明触控原始宽高为 24000 × 33920，反转 X 后交换两轴。Linux 的 `touchscreen_parse_properties()` 在交换前保存 `prop.max_x` 与 `prop.max_y`。如果驱动也交换范围再校验原始报文，横屏逻辑列 1200 至 1695 会丢失触点。补丁改用原始上限，并忽略无效的 0 号触点。保持设备树和界面坐标换算不变。

以下命令从板级仓库根目录运行。使用与目标 Image 相同的内核源码 `KERNEL_SRC` 和已完成编译的目录 `KERNEL_BUILD`（含生成头文件、匹配的 `Module.symvers` 和 `CONFIG_TOUCHSCREEN_NT36536_SPI=m`）。示例使用 LLVM 工具链。将现有匹配的 `spi-geni-qcom.ko` 路径放入 `SPI_MODULE`。操作只处理临时副本，已有等效修复时可直接使用对应模块。

```sh
set -eu
L="$PWD/scripts/installer/linux"
src="$KERNEL_SRC/drivers/input/touchscreen/nt36536"
tmp=$(mktemp -d)
cp "$src"/Makefile "$src"/nt36xxx*.c "$src"/nt36xxx*.h "$tmp/"
patch -d "$tmp" --forward --fuzz=0 -p1 -i "$L/nt36536-raw-axes.patch"
make -C "$KERNEL_BUILD" M="$tmp" ARCH=arm64 LLVM=1 modules
test "$(modinfo -F vermagic "$tmp/nt36536_ts.ko")" = "$(modinfo -F vermagic "$SPI_MODULE")"
TOUCH_MODULES=$(mktemp -d)
cp "$SPI_MODULE" "$TOUCH_MODULES/spi-geni-qcom.ko"
cp "$tmp/nt36536_ts.ko" "$TOUCH_MODULES/"
(cd scripts/installer && python3 -B -m unittest -v test_iceland_screen)
```

在只读 RAM 环境等待欢迎页检查完成。点右上角「退出并重启」后在同一位置连点，确认框应保留。轻点一次红色按钮应提示按住两秒，点「取消」应保留原来的结果。检查通过后点「继续」，在无线页面测试「重新扫描」的右半边。可另在配套 Linux 环境通过 `evtest` 检查横屏两端是否能读到接近 0 和 33919 的 `ABS_MT_POSITION_X`。单元测试只模拟 evdev 报文，不验证内核是否上报。

长按测试覆盖触屏、USB 鼠标和键盘触控板实体按键。界面使用 `contact()` 更新进度，抬起后通过 `held_seconds` 判定持续时间。危险操作须按住至少 2 秒，短按、超出 22 个逻辑像素后再返回、增加第二个触点、丢包或时间倒退均不得确认。请在模拟环境验证危险动作，实机只读测试无需写入。

## 无线和时钟

精简根文件系统没有 udev。初始化先装载 QRTR，再在 MHI 与 ath12k 之间显式装入 `qrtr_mhi`，使 IPCR 通道可用。仅解除 WLAN 的软阻塞。无线页面扫描失败时可以离线继续。W01 表示必需模块没有加载，W02 与 W03 分别表示未枚举到芯片、芯片未绑定驱动，W04 与 W05 对应 IPCR 通道未出现、未绑定，W06 表示仍在等待无线接口，W07 表示无法读取驱动状态。

当设备 RTC 停留在 1970 年时，向导会在联网检查前提示输入北京时间。手动确认只设置当前 Linux 环境的系统时钟，不调用 hwclock 或关闭证书验证。内核输入设备统一使用单调时钟，校时不会延长确认触点的持续时间。

## 生成根文件系统

从板级仓库根目录执行。下列环境变量分别指向本地的内核版本、模块目录、两个触摸模块所在的目录、触摸固件文件、无线固件目录、DSP 固件目录、无线监管数据库目录、UniXNU 源码树、公钥文件和输出目录。

```sh
L=scripts/installer/linux
python3 -B "$L/make_rootfs.py" \
    --kernel-release "$KERNEL_RELEASE" --modules "$MODULES" \
    --touch-modules "$TOUCH_MODULES" --touch-firmware "$TOUCH_FIRMWARE" \
    --wifi-firmware "$WIFI_FIRMWARE" --dsp-firmware "$DSP_FIRMWARE" \
    --regulatory "$REGULATORY" --unixnu "$UNIXNU" --public-key "$UPDATE_PUBLIC_KEY" \
    --debs "$OUT/deb-cache" --output "$OUT/root.cpio.lz4"
```

| 输入 | 所需内容 |
| --- | --- |
| MODULES | 对应内核的 modules.dep 和 kernel/ 下的 .ko.zst 文件 |
| TOUCH_MODULES | spi-geni-qcom.ko 和已修正原始坐标检查的 nt36536_ts.ko |
| TOUCH_FIRMWARE | novatek_nt36536_fw.bin |
| WIFI_FIRMWARE | ath12k/WCN7860/hw2.0/ 下的 amss.bin、aux_ucode.bin、board.bin、m3.bin、qdss.cfg、regdb.bin |
| DSP_FIRMWARE | adsp.mbn、adsp_dtb.mbn、cdsp.mbn、cdsp_dtb.mbn |
| REGULATORY | regulatory.db 和 regulatory.db.p7s |

仅构建根文件系统而未传入签名部署包时，尚未安装入口的设备会在检查中提示缺少配套安装包。首用版须添加 `--provision DIR`，推荐一并指定 `--offline DIR`。驻留版先独立生成，随后与引导头配对并在主机签名。

默认镜像把已枚举的 UFS 设备和分区设为只读，不挂载系统卷。初始化仅挂载虚拟文件系统，加载触控、无线、USB 和电源相关模块，随后启动 `/opt/iceland/tablet.py`。连接 Wi-Fi 和向可移动介质导出备份均由用户触发。没有自动关联、SSH、登录终端、无人值守安装或自动重试写入。界面缺失或程序退出时保留只读状态。

- `--offline DIR` 收录 `manifest.json`、`manifest.sig` 和 `boot.img`。
- `--provision DIR` 收录 `manifest.json`、`manifest.sig`、`loader.bin` 和 `linux-efi-kit.img`。
- 两类输入均会在目标根目录内重新验签与校验载荷。首用镜像可包含一个独立签名的驻留镜像。内嵌镜像的操作权限不会传给外层系统。
- `--operator` 只增加 GUI 操作者确认所需的标记。此时对各分区独立设置只读，保留整盘原有标志，避免 Linux 的整盘只读覆盖分区级状态。仍须通过机型、槽位、布局、备份与人工确认等应用检查。首次实机测试使用默认只读模式。

## 构建两个 RAM 镜像

`OPD` 指向上面的 Linux 仓库，`STOCK_DTB` 是设备自己的原始设备树。`HANDOFF` 必须使用针对本机的 handoff DTB，启用 UFS 和 Novatek 触控、禁用 simplefb 与外接 DP。构建器检查两个设备树和 U-Boot 的内存窗口。请同时核对实际机器的可用内存与保留区域。不要将本配置套到其他内存布局。

```sh
python3 -B "$L/check_abl_slot.py" "$OPD/u-boot"
python3 -B "$L/make_ram.py" \
    --uboot "$OPD/u-boot" --boot-files "$OPD/boot" --stock-dtb "$STOCK_DTB" \
    --kernel "$IMAGE" --handoff "$HANDOFF" --initramfs "$OUT/root.cpio.lz4" \
    --mkbootimg "$MKBOOTIMG" --output "$OUT/ram"
(cd "$OUT/ram" && sha256sum -c SHA256SUMS)
```

第一阶段 `boot-uboot.img` 为 Android v4 容器。构建在临时源码副本中完成，禁用 UFS、SCSI、MMC 和 fastboot 刷写。它会在内存中启动另一轮 fastboot，控制台标记为 `OPD2513_RAM_MAINT02_ABL`。第二阶段 `linux-efi-kit.img` 为 Android v2 容器，由该 U-Boot 经 EFI 启动。两个文件都用于内存测试，不应直接覆盖 Android 启动分区。若打算配对驻留套件，构建第二阶段时另加 `--resident` 检查 192 MiB 上限。

`abl_slot.py` 与 `abl_slot.h` 只在前级解析 ABL 已装载的 v4 bootconfig。长度和校验和均正确、槽位字段有效且 DT 参数无冲突时，才通过 `ice.abl_slot` 传递槽位。无法确认时不猜测，不修改槽位或 GPT。脚本同时保留 `abl_boot_mode` 原有逻辑。

`check_abl_slot.py` 覆盖截断、坏校验、重复、引号、冲突等输入。构建中的 ARM64 检查覆盖 Python、TLS、签名工具、Noto 中文字形、五个步骤、软键盘和 3392×2400 内存帧缓冲。真实触控方向、USB 主机协商、无线连接、硬件开机和重启仍需单独在本机验证。

## 可选的 USB 只读诊断

仅为已装双系统的 OPD2513 首用 RAM 版提供。普通构建、操作版和机身驻留版均不启用。使用独立的 Ed25519 诊断密钥，私钥只留在 Mac。不得使用更新签名密钥或将诊断密钥加入 Git。以下命令在 Mac 上生成一对新密钥，请把目录设在所有代码仓库外。

```sh
umask 077
DIAG=$(mktemp -d "$HOME/iceland-diag.XXXXXXXX")
openssl genpkey -algorithm ED25519 -out "$DIAG/host.pem"
openssl pkey -in "$DIAG/host.pem" -pubout -out "$DIAG/host.pub"
```

向上面的 ARM64 构建环境仅提供公钥。使用 make_rootfs.py 时同时指定 `--usb-host-public "$HOST_PUBLIC_KEY"`、`--provision "$PROVISION"` 和 `--offline "$OFFLINE"`。禁止同时使用 `--operator`。用授权的只读 RAM 流程引导，保持可信 USB 数据线直连，平板显示「USB 诊断就绪」后在 Mac 的板级仓库根目录执行以下命令。

```sh
python3 -B scripts/installer/linux/usb_client.py status --key "$DIAG/host.pem" --wait 30
```

用以下参数替换 status 即可。无需在平板连接 Wi-Fi，客户端不改 Mac 的网络设置。

| 参数 | 能看到的结果 |
| --- | --- |
| status | 电量、四项检查状态、B 槽确认标志、无线接口及必需模块状态。events 只含本次运行最近 12 条向导事件的固定代号，重启后清除 |
| space | 重新核对设备和布局后，仅统计固定维护区内非零的 4 KiB 页。页号从零开始，区间包含两端，最多显示八段。没有有效所有权证明时继续禁止覆盖 |
| scan | 扫描附近网络并返回数量、WPA2 数量和关联状态。不会返回名称、地址或密码，也不会加入新网络 |
| verify | 独立复核首用部署包和本地版本，不会改变向导的通过状态 |
| recheck | 仅在欢迎页空闲时请求再次执行本地检查，不会确认安装或重启 |

服务只绑定 USB NCM 的 IPv6 链路本地地址和对应网卡。每次请求都必须使用专用私钥签署新的随机挑战和命令编号。这个协议仅认证请求方，不加密传输或认证返回值，请仅在可信直连线上使用。没有远程终端、文件读写、原始日志、触控注入、重启和刷机接口。U01 表示启动环境未获确认，U02 表示 USB 网卡未建立，U03 表示不能绑定接口，U04 表示服务停止。退出临时系统后，诊断连接也会关闭。
