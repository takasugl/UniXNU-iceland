# OPD2513 首装与维护环境

新布局的开发流程见[统一 APFS 离线演练](../VOLUMES.md)。只有开发构建使用 `make_rootfs.py --volume-tools`，要求同时启用 `--operator --first-install --apfs-tools DIR --reference DIR`，不得携带私有安装输入、更新或接管包。生成的标记为 `OPD2513-volume-offline-v1`。主机助手和 `start.py` 会阻止发送到设备。下面的原厂安装与维护说明仍对应独立 Data 布局。

**原厂 Android 首装仍处于开发验证阶段。** 目标是国行一加平板 3 Pro（OPD2513 / SM8850P，16 GB 内存、512 GB 存储）和 macOS 27.3（26C5035r）。源码包含构建、核验和交互流程。完整的首装内核、配套引导、签名组件和实机验收仍是前提。只有源码或两个 RAM 镜像时，可先做相应的离线检查。

**确认首装会清除 Android 的应用、账户和个人文件。** 方案保留 Android 系统和当前 B 槽，重建约 169 GB 的 Android 用户分区，划出 300 GiB 的 `unixnu` 分区，其中 283 GiB 约合 304 GB 用于 macOS Data。请先自行把个人文件和账户恢复资料备份到另一份可靠存储，并验证能恢复。向导写到安装盘的原厂引导和分区表备份不能恢复个人数据。已有 macOS、Linux 或自定义分区的机器不适用原厂首装流程。

这个目录提供 RAM 启动链、触屏界面所需的 Linux 用户空间和启动脚本。构建只生成本地文件，不连接平板。这里没有系统镜像、设备转储、固件、网络配置、SSH 密钥或签名私钥。生成的镜像包含使用者提供的固件与公钥，应保留在本地。

## 单文件临时启动助手

### Apple Silicon Mac 自用版

设备所有者在可信 Mac 上准备本机只读启动目录、Android 平台工具、Xcode 命令行工具、Python 3.11+ 和 lz4。预先从独立记录取得清单和工具的 SHA-256。在仓库根目录执行，使用仅本人可访问的私有目录，放在 Git 和同步目录之外。

```sh
umask 077
TMPDIR="$PRIVATE" python3 -B scripts/installer/linux/mac_launcher.py "$RAM" "$PRIVATE/Iceland" \
  --manifest-sha256 "$RAM_PIN" --fastboot "$FASTBOOT" --fastboot-sha256 "$TOOL_PIN"
"$PRIVATE/Iceland" --check
```

`--check` 仅验证内置内容，不枚举 USB 设备。使用前另外核对完整助手的构建摘要。双击会出现本机确认框，默认取消。确认临时启动后才查找唯一的原厂 Fastboot 设备、检查 B 槽并完成两次内存传输。无需安装 U 盘。此版本只适用于已解锁且分区匹配的 OPD2513。局部签名和内部校验不能证明发行者身份。成品含所有者本地材料，禁止上传。

### Python 版与旧布局

完整版联网安装的用户操作见[首装流程](../README.md)。一个助手包含经过构建端核对的 U-Boot 和 Linux。对用户只有一次启动操作，内部仍有两次 Fastboot RAM 传输，无需制作 U 盘或在宿主机新建账户。电脑需要 Python 3.11+ 和可执行的 `fastboot`。不需要 Git、编译器或 lz4。使用前核对整个助手的独立可信 SHA-256，内置校验不能认证可执行代码本身。

开发包提示缺少联网工具或本机专用组件时，平板不会显示联网创建账户入口。签名组件未发布或 Apple 下载预检失败时不能确认清除。任何版本的助手都不能当作 `fastboot flash` 的输入。

## 在 Mac 上核对 U 盘首装包

可以直接双击本目录的「准备安装.command」，按终端提示拖入首装目录并粘贴独立取得的校验值。默认只做离线检查。确认制盘后再选择来源，准备阶段会重新检查安装包和 U 盘。以下命令适合需要明确指定路径和参数的使用者。

下面的命令都从板级仓库根目录执行。使用 Python 3.11 或更新版、OpenSSL 3 或更新版和 lz4。请将完整的 [UniXNU 源码](https://github.com/UniXNU/UniXNU) 放在板级仓库旁边的 `UniXNU` 目录。普通进程也可指定 `UNIXNU_ROOT`。管理员进程可能不会继承这个变量和普通用户的工具路径。请在可信本机环境核对依赖后再运行。

`SETUP` 指向本地完整发布目录。`RAM_PIN` 是从可信构建记录独立取得的 `ram/manifest.json` SHA-256，使用 64 位小写十六进制。请勿把待验证包自己提供的散列值当作独立信任凭据。

```text
SETUP/
  ram/
    boot-uboot.img
    linux-efi-kit.img
    manifest.json
    SHA256SUMS
  board/
    template.bin
    resident.img
    manifest.json
    manifest.sig
```

```sh
I=scripts/installer
L="$I/linux"
python3 -B "$L/install.py" "$SETUP" --sha256 "$RAM_PIN"
```

省略 `--usb` 时只验证本地文件，不接触设备、不调用管理员权限。程序检查 RAM 清单、两段镜像、内嵌启动配置和公钥，并用这把公钥验签板级组件，核对启动模板绑定的驻留镜像。缺少 `board/` 会停止。若只有 RAM 构建目录，可用下文的 `start.py` 单独核对。请保持 `ram/` 目录原样，包括避免 Finder 在其中增加隐藏文件。

## 制作私人安装盘

此节以已经核验的完整包为前提。使用一只在 Mac 上挂载到 `/Volumes` 下的独立可写 USB 盘，要求只有一个 exFAT 数据分区，可带 EFI 分区。建议 32 GB 或更大，至少留出 19 GiB 可用空间。FAT32 放不下单个 17,466,130,432 字节的 `ROOT.img`。向导不格式化 U 盘，已有 `Iceland-Install` 或 `Iceland-Original` 时会拒绝复用。保留旧备份，换一只盘。

在 Mac 终端用普通账户启动 `install.py`，不要给整个向导加 `sudo`。实际制作需要 Android Platform Tools 中的 fastboot。`USB` 为卷挂载路径。`IMAGES` 为已解密的 `141-22233-021.dmg`、`141-22145-021.dmg` 和 `141-22106-021.dmg` 所在目录。以下三条命令任选一条。

```sh
# 使用已有的三个系统组件，全程离线
python3 -B "$L/install.py" "$SETUP" --sha256 "$RAM_PIN" --usb "$USB" --images "$IMAGES"

# 使用本地 UniversalMac_27.3_26C5035r_Restore.ipsw
python3 -B "$L/install.py" "$SETUP" --sha256 "$RAM_PIN" --usb "$USB" --ipsw "$IPSW"

# 由上游工具按需读取 Apple 官方系统组件
python3 -B "$L/install.py" "$SETUP" --sha256 "$RAM_PIN" --usb "$USB"
```

仅第三条按需下载系统组件。后两条均需要 macOS 的 `aea`、`ipsw` 工具和联网的 AEA 解密步骤。脚本按固定的系统构建、BuildManifest、成员名、长度和 SHA-256 核对输入，再检查三个解出映像的摘要。临时缓存只供本次制作。使用已解密映像时建议 Mac 临时卷预留至少 22 GB，另外两种来源建议至少 54 GB，不含已存的 IPSW 和安装盘空间。

在 Mac 确认制作后，向导仅对制作步骤请求本机管理员权限，权限切换后和开始复制前都会重新核对 U 盘身份。请在本机终端设置平板专用的管理员账户和密码。脚本使用独立的新 APFS 卷，检查文件系统、账户、管理员组和登录标记。首启预计直接进入登录窗口，使用这里创建的账户。没有预设密码或自动登录。当前方案需要 Mac 制作账户，尚未验证平板原生“设置助理”能独立完成首次激活。

制作完成时，`Iceland-Install/` 中应有上述四份板级组件、`ROOT.img`、`metadata.bin`、`present.bin` 和 `personal.sha256`。发布者签名覆盖板级组件清单，清单也固定系统映像摘要。`personal.sha256` 是在 Mac 本地生成的个人数据卷完整性记录，用于发现损坏。它与个人数据同盘存放，不能证明账户来源。请只用亲自制作并保管的安装盘，禁止共享、上传或提交到 Git。制作失败时请勿使用残留目录。

**记下 Mac 回读完成后显示的 10 位安装盘编号。** 在平板确认安装前，与界面上的编号逐位核对。若编号不一致，请立即停止。

只想制盘时，在后续启动提示处直接回车结束。熟悉构建流程的维护者也能单独使用 `prepare.py`。这条命令使用独立取得的 `UPDATE_PUBLIC_KEY`，公钥文件应放在签名组件目录外。目标是已有的普通目录，调用者负责核对挂载卷。该命令不传送启动镜像。将 `--images "$IMAGES"` 换成 `--ipsw "$IPSW"` 或 `--apple` 可选择其他输入。

```sh
sudo python3 -B "$L/prepare.py" --images "$IMAGES" \
    --board "$SETUP/board" --key "$UPDATE_PUBLIC_KEY" --target "$USB"
```

## 临时进入 Linux

原厂首装要求已解锁、B 槽正常且已确认启动成功、设备布局与该版本的原厂记录匹配。向导不会替用户解锁或切换槽位。请确保电量至少 50%，保持稳定供电。只连接一台停在原厂 Fastboot 的目标平板，先从 Mac 安全弹出安装 U 盘。

主向导制盘后，只有再次明确输入 `GO` 才会临时引导。也可单独运行下面的命令。第一条离线验证，第二条才通过 Fastboot 依次发送内存中的 U-Boot 和 Linux，二者均不执行分区刷写。已由向导传送时不要再发送。

```sh
python3 -B "$L/start.py" "$SETUP/ram" --manifest-sha256 "$RAM_PIN" --first-install
python3 -B "$L/start.py" "$SETUP/ram" --manifest-sha256 "$RAM_PIN" --first-install --boot
```

`--first-install` 在这里用于核对镜像类型，不能把只读包变成可安装包。只读测试使用单独的只读构建和它的可信摘要，省略此标志。传送应答只能证明两次启动命令获接收。看到平板欢迎页后，再拆下数据线接入安装盘。只做验证时请停在检查或预览页面，通过右上角退出。

在合格的首装环境中，选择「使用安装 U 盘」可离线检查系统和账户。联网选项只从指定发布仓库取签名板级组件，系统和个人数据仍从 U 盘读取。准备提交前请再次确认清除范围。界面要求勾选同意并长按安装按钮两秒。此后向导计划先在 U 盘新建 `Iceland-Original/`，备份并回读原厂引导和分区表，再清除 Android 用户分区和相关元数据，按顺序写入并回读新布局、系统、数据卷和维护入口。需要时会先把本机原厂 `boot_b` 镜像复制到 `boot_a`，最后才替换 `boot_b`，保持 B 槽活动。操作期间禁止拔盘或断电。

中断时保留原安装盘、账户数据和设备自己的原始备份。只有原始布局、安装来源和中断记录通过核验后才能继续。禁止手动写回旧分区表、套用另一台机器的备份，或用空目录重新开始。清除后的个人数据无法由续装恢复。

## Linux 构建准备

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

同名网络按频段和认证方式分行显示。选择 5 GHz 时，向导只尝试该网络本次扫描到的 5 GHz 信道。接入后按实际关联频率显示频段。当前只支持 WPA2 个人版（PSK + CCMP）或包含该模式的混合网络。若路由器切换了信道，请重新扫描。

纯 Android 的只读检查通过后，连接 Wi-Fi 可直接预览联网安装方案，无需准备 U 盘或输入管理员资料。正式联网安装需要带本机组件和联网工具的专用启动助手，且会清空 Android 用户数据。只有主动选择离线安装或继续原安装盘任务时，才需要对应的安装盘。

用户加入 Wi-Fi 后，内存向导通过 UDP 123 向三家授时服务发起 SNTP 请求，最多等待 4 秒。至少两个不同公网地址的时间相差不超过 2 秒才自动校时。SNTP 不提供身份认证，后续的 HTTPS 证书和组件签名仍须独立验证。若网络阻止授时，保留连接，可点击时间手动输入北京时间。仅设置当前 Linux 会话的系统时间，不调用 hwclock。触控计时使用单调时钟。

## 生成根文件系统

从板级仓库根目录执行。`OUT` 是 Git 仓库外的私有构建目录。`KERNEL_RELEASE` 是内核版本，`UNIXNU` 是完整 UniXNU 源码目录，`UPDATE_PUBLIC_KEY` 是独立保存的发布公钥。使用下表中的硬件输入。

| 构建用途 | `make_rootfs.py` 参数 | `make_ram.py` 附加参数 | 边界 |
| --- | --- | --- | --- |
| 只读预检 | 不加操作标记 | 无 | 只核对硬件、触摸和界面 |
| 原厂首装 RAM | `--operator --first-install` | 无 | 临时进入首装界面，允许用户明确确认后写入 |
| 机身驻留维护 | `--operator --resident` | `--resident` | 仅把第二段打包进签名板级组件，不能用于原厂首装 |

三个类型不能混用。首装根文件系统必须包含 `OPD2513-stock-v1` 和操作标记，不能启用 USB 诊断或驻留。驻留包使用相同发布公钥，不含首装标记、诊断公钥、旧部署包或离线更新包。两套构建各自独立。以下函数先生成默认只读环境。

```sh
I=scripts/installer
L="$I/linux"
export UNIXNU_ROOT="$UNIXNU"
umask 077
mkdir -p "$OUT"
build_iceland_rootfs() {
    python3 -B "$L/make_rootfs.py" \
        --kernel-release "$KERNEL_RELEASE" --modules "$MODULES" \
        --touch-modules "$TOUCH_MODULES" --touch-firmware "$TOUCH_FIRMWARE" \
        --wifi-firmware "$WIFI_FIRMWARE" --dsp-firmware "$DSP_FIRMWARE" \
        --regulatory "$REGULATORY" --unixnu "$UNIXNU" --public-key "$UPDATE_PUBLIC_KEY" \
        --debs "$OUT/deb-cache" "$@"
}
build_iceland_rootfs --output "$OUT/root.cpio.lz4"
```

| 输入 | 所需内容 |
| --- | --- |
| MODULES | 对应内核的 modules.dep 和 kernel/ 下的 .ko.zst 文件 |
| TOUCH_MODULES | spi-geni-qcom.ko 和已修正原始坐标检查的 nt36536_ts.ko |
| TOUCH_FIRMWARE | novatek_nt36536_fw.bin |
| WIFI_FIRMWARE | ath12k/WCN7860/hw2.0/ 下的 amss.bin、aux_ucode.bin、board.bin、m3.bin、qdss.cfg、regdb.bin |
| DSP_FIRMWARE | adsp.mbn、adsp_dtb.mbn、cdsp.mbn、cdsp_dtb.mbn |
| REGULATORY | regulatory.db 和 regulatory.db.p7s |

未带联网工具的原厂首装从私人 U 盘读取文件。`--provision` 和 `--offline` 用于已有双系统的维护路径。已装双系统但尚未安装维护入口时，可用 `--provision DIR` 提供配套部署包，并按需指定 `--offline DIR`。

默认镜像把已枚举的 UFS 设备和分区设为只读，不挂载系统卷。初始化仅挂载虚拟文件系统，加载触控、无线、USB 和电源相关模块，随后启动 `/opt/iceland/tablet.py`。连接 Wi-Fi 和向可移动介质导出备份均由用户触发。没有自动关联、SSH、登录终端、无人值守安装或自动重试写入。界面缺失或程序退出时保留只读状态。

- `--offline DIR` 收录 `manifest.json`、`manifest.sig` 和 `boot.img`。
- `--provision DIR` 收录 `manifest.json`、`manifest.sig`、`loader.bin` 和 `linux-efi-kit.img`。
- 两类输入均会在目标根目录内重新验签与校验载荷。首用镜像可包含一个独立签名的驻留镜像。内嵌镜像的操作权限不会传给外层系统。
- `--operator` 只增加 GUI 操作者确认所需的标记。此时对各分区独立设置只读，保留整盘原有标志，避免 Linux 的整盘只读覆盖分区级状态。仍须通过机型、槽位、布局、备份与人工确认等应用检查。首次实机测试使用默认只读模式。

## 构建两个 RAM 镜像

`OPD` 指向上面的 Linux 仓库，`STOCK_DTB` 是设备自己的原始设备树。`HANDOFF` 必须使用针对本机的 handoff DTB，启用 UFS 和 Novatek 触控、禁用 simplefb 与外接 DP。构建器检查两个设备树和 U-Boot 的内存窗口。请同时核对实际机器的可用内存与保留区域。不要将本配置套到其他内存布局。

```sh
python3 -B "$L/check_abl_slot.py" "$OPD/u-boot"
build_iceland_ram() {
    python3 -B "$L/make_ram.py" \
        --uboot "$OPD/u-boot" --boot-files "$OPD/boot" --stock-dtb "$STOCK_DTB" \
        --kernel "$IMAGE" --handoff "$HANDOFF" --mkbootimg "$MKBOOTIMG" "$@"
}
build_iceland_ram --initramfs "$OUT/root.cpio.lz4" --output "$OUT/ram"
(cd "$OUT/ram" && sha256sum -c SHA256SUMS)
python3 -B "$L/start.py" "$OUT/ram"
```

第一阶段 `boot-uboot.img` 为 Android v4 容器。构建在临时源码副本中完成，禁用 UFS、SCSI、MMC 和 fastboot 刷写。它会在内存中启动另一轮 fastboot，控制台标记为 `OPD2513_RAM_MAINT02_ABL`。第二阶段 `linux-efi-kit.img` 为 Android v2 容器，由该 U-Boot 经 EFI 启动。两个文件都用于内存测试，不应直接覆盖 Android 启动分区。若打算配对驻留套件，构建第二阶段时另加 `--resident` 检查 192 MiB 上限。

`abl_slot.py` 与 `abl_slot.h` 只在前级解析 ABL 已装载的 v4 bootconfig。长度和校验和均正确、槽位字段有效且 DT 参数无冲突时，才通过 `ice.abl_slot` 传递槽位。无法确认时不猜测，不修改槽位或 GPT。脚本同时保留 `abl_boot_mode` 原有逻辑。

`check_abl_slot.py` 覆盖截断、坏校验、重复、引号、冲突等输入。构建中的 ARM64 检查覆盖 Python、TLS、签名工具、Noto 中文字形、五个步骤、软键盘和 3392×2400 内存帧缓冲。真实触控方向、USB 主机协商、无线连接、硬件开机和重启仍需单独在本机验证。

## 分别生成首装与驻留包

继续使用上面的两个函数。`SETUP` 是仓库外新的私人构建目录。这里的 `make_ram.py` 从 initramfs 识别首装模式，只有 `make_rootfs.py` 和 `start.py` 接收 `--first-install`。驻留第二段有 192 MiB 上限，首装包不能充当驻留包。以下命令没有设备操作。

```sh
SETUP="$OUT/setup"
mkdir "$SETUP"
build_iceland_rootfs --operator --resident --output "$OUT/resident.cpio.lz4"
build_iceland_ram --resident --initramfs "$OUT/resident.cpio.lz4" --output "$OUT/resident"
(cd "$OUT/resident" && sha256sum -c SHA256SUMS)

build_iceland_rootfs --operator --first-install --output "$OUT/first.cpio.lz4"
build_iceland_ram --initramfs "$OUT/first.cpio.lz4" --output "$SETUP/ram"
(cd "$SETUP/ram" && sha256sum -c SHA256SUMS)
sha256sum "$SETUP/ram/manifest.json"
python3 -B "$L/start.py" "$SETUP/ram" --first-install
```

构建者应把首装清单的 SHA-256 独立交付给验证者。未指定摘要的 `start.py` 只能核对本地内部一致性，不允许传送。`start.py` 不接受驻留构建作为临时启动包。驻留镜像的格式、内核、设备树、权限和公钥由模板构建器及签名工具检查。

## 打包联网工具

以下命令只构建工具测试版。配套的 UniXNU 树还需包含固定版 XnuPrelink、随附许可、符号映射及系统配置。缺少本机专用材料时，联网安装停用。私有完整构建另需给首装的 `build_iceland_rootfs` 传入 `--local-parts "$LOCAL_FIRST"`，驻留构建则传入 `--local-parts "$LOCAL_BOOT"`。具体目录见[组件与本地重建](../COMPONENTS.md)。禁止上传生成的助手或驻留环境。

在上述 ARM64 构建环境中，使用相同的两个构建函数。联网启动助手还需要 Linux 7.3 对应内核构建树、`CONFIG_NAMESPACES=y`、内置 ext4、至少三个空闲 loop 设备，以及 e2fsprogs、util-linux、python3-cryptography、python3-cffi-backend、OpenSSL 3 和 Mozilla 根证书。参考工程使用 [v0.16.0](https://github.com/yzddmr6/onepluspad-2pro-macos/tree/99d7077fe9ae0889d7c428395dc91a27b5b6fb83)，其路径由 `ERHAI` 指定。`APFS_SOURCES` 是按 [apfs_tools.py](apfs_tools.py) 和该工程 `pins/image-tools.lock.toml` 准备的本地目录，包含 `linux-apfs-rw-03187127.tar.gz` 和 `apfsprogs-1bd1c1c2.tar.gz`。内核工具和四个补丁都要通过摘要检查。不要挪用其他平板的内核或模组。

在 GNU/Linux 上从两个本地 Git 仓库的固定提交导出源码。先用 Git 导出 tar，再用 GNU gzip 压缩。直接使用 Git 自带的 gzip 输出会得到不同的摘要。以下命令不读取这两个仓库的工作区改动，也不拉取遗漏的对象。

```sh
set -eu
mkdir -p "$APFS_SOURCES"
export GIT_NO_LAZY_FETCH=1 GIT_ALLOW_PROTOCOL=''
for entry in linux-apfs-rw:03187127cd2e62cf78321cdb942eb3a7b17981f9 apfsprogs:1bd1c1c2140d13d1b6d2e03379316572bee70aa3
do
    name=${entry%:*}
    commit=${entry#*:}
    stem="$name-$(printf '%.8s' "$commit")"
    git --no-replace-objects -C "$APFS_GIT/$name" fsck --strict --no-reflogs --no-dangling "$commit"
    git --no-replace-objects -C "$APFS_GIT/$name" archive --format=tar --prefix="$stem/" "$commit" > "$APFS_SOURCES/$stem.tar"
    gzip -n -9 -c "$APFS_SOURCES/$stem.tar" > "$APFS_SOURCES/$stem.tar.gz"
done
unset GIT_NO_LAZY_FETCH GIT_ALLOW_PROTOCOL
```

`APFS_GIT` 指向本地 [linux-apfs-rw](https://github.com/linux-apfs/linux-apfs-rw) 和 [apfsprogs](https://github.com/linux-apfs/apfsprogs) 两个仓库的父目录。联网版在原有 Ubuntu 包之外，单独校验并解包 `liblzfse1_1.0-1_arm64.deb`，只复制运行库和版权信息，无需在宿主机安装。下面的 `--no-download` 要求所有包已在 `$OUT/deb-cache` 中，缺少时直接退出。构建自检在无设备节点的隔离目录解码合成 LZFSE 数据，并用一次性稀疏文件核对 283 GiB APFS 几何、干净卸载和打包回读。该检查不会挂载卷、创建用户或生成可供首装使用的系统基线。

```sh
python3 -B "$L/apfs_tools.py" --kernel-build "$KERNEL_BUILD" --kernel-release "$KERNEL_RELEASE" \
    --sources "$APFS_SOURCES" --reference "$ERHAI" --output "$OUT/apfs"
build_iceland_rootfs --no-download --operator --first-install --reference "$ERHAI" --apfs-tools "$OUT/apfs" \
    --output "$OUT/online.cpio.lz4"
build_iceland_ram --initramfs "$OUT/online.cpio.lz4" --output "$OUT/online-ram"
sha256sum "$OUT/online-ram/manifest.json"
python3 -B "$L/portable.py" "$OUT/online-ram" "$OUT/Iceland.command" --manifest-sha256 "$ONLINE_PIN"
python3 -B "$OUT/Iceland.command" --check
```

`ONLINE_PIN` 取自可信构建记录。`--check` 只离线校验，不枚举 USB。助手也可封装前一节的 U 盘版，缺少在线工具时会明确提示。联网版引入参考工程的 GPL-2.0-only 组件 `tools/apple_aea.py`，另有内核、字体、第三方库和固件等独立许可。这里的构建仅供本地验证，禁止上传私有固件、个人平台数据及本地镜像。任何分发安排都要单独审查授权和对应源码义务。

平板在清除前验证工具和设备、下载并核实用户 fork 的 `opd2513-components-first-stable`，通过 Apple 的固定 BuildManifest 字节范围核对系统版本。签名索引的原始 SHA-256 用于绑定本次安装。续装优先使用 `opd2513-components-first-<清单摘要>`，缺少该标签时仅接受内容相同的稳定版本。发布流程若变更稳定通道，须保留可用的旧版本及其签名。代码本身不会创建 Release。

只有用户明确同意清除后，才允许在旧 Android 用户区内创建机身引导备份。固定位置处于新布局 Data 之后、维护区之前，离维护区起点 200 MiB。联网首装只允许固定布局，64 GiB ext4 缓存受 loop 的起点和长度限制。中断后重新核对原始 A/B、GPT、来源和安装步骤，验证缓存内容再继续。账户信息不参与下载和续装索引。Apple 正式服务、目录模板、APFS 读写、系统首次登录和实际掉电恢复均须实机验收。

## 生成全新安装基线和启动模板

此节供构建者使用。所有组件、输出、个人数据与密钥留在 Git 之外。组装 ESP 前须按[平台标识处理要求](../uboot/README.md)生成零占位 ADT，首装和后续更新使用相同规则。

1. 在 Mac 上准备已解密的三个官方组件、审核过的 plus37 `IcelandDataPolicy.h` 模板和支持稀疏文件的本地 APFS 临时卷。`POLICY` 指向原模板，`BUILD` 指向新建的私有工作目录。需要 Swift 编译器、Clang 和 ImageMagick。系统镜像组装与核验也可单独在 Linux 上进行。

```sh
I=scripts/installer
python3 -B "$I/uboot/render.py" "$BUILD/art"
python3 -B "$I/iceland_clean.py" root "$IMAGES" "$BUILD/ROOT.img"
python3 -B "$I/iceland_clean.py" verify-root "$BUILD/ROOT.img"
sudo python3 -B "$I/iceland_clean.py" seed "$IMAGES" "$BUILD/BASE.dbr"
python3 -B "$I/iceland_clean.py" policy "$BUILD/BASE.dbr" "$POLICY" "$BUILD/IcelandDataPolicy.h"
```

2. 使用生成的策略头重新构建该版本的 ARM64e 内核和 UEFI 载荷。`BASE.dbr` 是无用户的固定 APFS 基线。首次安装另建独立的个人卷，把相对基线变化的页和位图写到机身。后续更新必须保留原基线与用户覆盖数据。内核与 ESP 要绑定同一基线，启用 `data-persist=2`。禁止复用任何设备的个人 Data、账户卷、旧内核、旧启动分区镜像或伪造空覆盖记录。此仓库的脚本不会自动生成未提供的内核与 BootShim 输入，缺少这些构件时停在此处。
3. 在隔离的 Linux 环境准备相同的 `BUILD` 输入。`KERNEL_MACHO` 为新内核，`PACKED` 是仅含 BootShim、UEFI 和 ESP 的单个 gzip 流，不能附加 Android 头、DTB 或填充。模板构建需使用通过校验的内核、设备树和驻留镜像。

```sh
python3 -B "$I/uboot/build_firstboot.py" \
    --uboot "$OPD/u-boot" --boot-files "$OPD/boot" --menu "$BUILD/art/menu.bmp" \
    --kit "$OUT/resident/linux-efi-kit.img" --packed "$PACKED" \
    --kernel "$KERNEL_MACHO" --seed "$BUILD/BASE.dbr" --output "$OUT/template"
(cd "$OUT/template" && sha256sum -c SHA256SUMS)
```

4. 发布维护者独立审核来源和内容后，在可信离线签名机执行。`OWNER_KEY` 是与首装和驻留公钥配对的 Ed25519 私钥，单独保存在构建目录外，权限为 0600。不要把私钥带到平板、制作盘或发给用户。

```sh
python3 -B "$I/uboot/sign_first.py" \
    --template "$OUT/template/template.bin" --resident "$OUT/resident/linux-efi-kit.img" \
    --key "$OWNER_KEY" --out "$SETUP/board"
python3 -B "$L/install.py" "$SETUP" --sha256 "$RAM_PIN"
```

## 离线测试与实机边界

在完整的板级与 UniXNU 源码环境中运行。测试使用合成分区、临时普通文件、一次性测试密钥及模拟网络，不调用真实 USB 写入。构建器的 chroot 检查与 Ubuntu 依赖下载不在这组命令内。

```sh
(
    cd scripts/installer
    python3 -B -m unittest test_iceland_clean test_iceland_media test_prepare test_install_assistant test_start
    python3 -B -m unittest test_iceland_apple test_iceland_account test_iceland_local test_iceland_adt
    python3 -B uboot/test_adt.py
    python3 -B -m unittest test_iceland_layout test_iceland_probe test_iceland_center test_iceland_update
    python3 -B -m unittest test_iceland_firstboot test_iceland_stock_gpt test_iceland_fresh \
        test_iceland_transaction test_iceland_origin test_iceland_install
    python3 -B uboot/test_build_firstboot.py
)
```

已单独核对本地 IPSW 清单和三个成员，实际组装、回读 26C5035r 的系统映像。两个临时的无用户 APFS 卷扩展到 283 GiB 后通过了 `fsck_apfs -n`，页差异可经 C++ 恢复策略回放。这些验证没有使用真实个人账户。联网获取、AEA 解密、真实管理员首次登录、外置盘切换、原厂平板写入、异常断电续装、双系统启动和机身维护入口仍需分别验收。通过单元测试或出现 Fastboot 接收应答均不能替代这些验收。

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
| status | 电量、四项检查状态、B 槽确认标志、无线接口及必需模块状态。info 表示说明行。events 只含本次运行最近 12 条向导事件的固定代号，重启后清除。capacity-insufficient 表示容量不足，layout-unqualified 表示布局尚未适配，space-occupied 表示维护区有未知内容 |
| space | 重新核对设备和布局后，仅统计固定维护区内非零的 4 KiB 页。页号从零开始，区间包含两端，最多显示八段。没有有效所有权证明时继续禁止覆盖 |
| scan | 扫描附近网络并返回分频段数量、WPA2 数量、关联状态和当前频段。不会返回名称、地址或密码，也不会加入新网络 |
| verify | 独立复核首用部署包和本地版本，不会改变向导的通过状态 |
| recheck | 仅在欢迎页空闲时请求再次执行本地检查，不会确认安装或重启 |

服务只绑定 USB NCM 的 IPv6 链路本地地址和对应网卡。每次请求都必须使用专用私钥签署新的随机挑战和命令编号。这个协议仅认证请求方，不加密传输或认证返回值，请仅在可信直连线上使用。没有远程终端、文件读写、原始日志、触控注入、重启和刷机接口。U01 表示启动环境未获确认，U02 表示 USB 网卡未建立，U03 表示不能绑定接口，U04 表示服务停止。退出临时系统后，诊断连接也会关闭。
