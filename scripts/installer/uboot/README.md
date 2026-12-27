# OPD2513 四项启动菜单

[统一 APFS 开发验证](../VOLUMES.md)另有独立的内核存储补丁和范围校验器。仅用 `python3 -B uboot/test_system_disk.py` 和 `python3 -B uboot/test_volume_map.py` 从上级目录测试。不要与本页的 `storage-resume.patch` 叠加。它们尚不能用于新机启动或现机升级。

本目录提供一加平板 3 Pro 的 U-Boot 菜单、维护中心启动模板与主机模拟测试。仅适用于 4096 字节扇区、300 GiB 的 `unixnu`、283 GiB 的 Data 和布局版本 2。其他分区布局需要独立适配。

音量键循环选择 macOS、Android、Bootloader 和维护中心。电源键确认。无人操作时，首次显示后 5 秒启动 macOS。按键会取消倒计时。充电模式直接走 Android。

## 原厂 Android 首装的本地构建

本节供维护者在仓库外制作一台设备的首装组件，目标为国行 OPD2513、16 GB 内存、512 GB 存储和 macOS 27.3（26C5035r）。下列命令只生成和验证本地文件。**不要把 `template.bin`、`resident.img` 或任一 RAM 镜像直接刷入启动分区。** 已运行 plus32 的维护接管走[现有部署流程](../README.md)，使用不同的清单和回退镜像。

本目录提供首装存储策略模板和驱动补丁。构建完整的 macOS 启动包还需要配套的 XNU 构建环境、UEFI 和固件。以下命令均从 `scripts/installer/uboot` 执行。每台构建主机分别设置绝对路径，`OUT` 指向仓库外已有的私有工作目录，输出文件和子目录必须尚未创建。用 `UNIXNU_ROOT` 指向配套的 UniXNU 源码树。

### 1. 在 Mac 准备基础数据卷和菜单

`IMAGES` 存放合法取得并解密的 26C5035r 映像，文件名见 [iceland_clean.py](../iceland_clean.py) 的 `WINDOWS`。需要 Python 3.11 或更高版本、Swift、AppKit、CoreText 和 ImageMagick。生成独立 APFS 卷需要管理员权限。

```sh
set -eu
umask 077
export UNIXNU_ROOT="$UNIXNU"
sudo env UNIXNU_ROOT="$UNIXNU_ROOT" "$(command -v python3)" -B ../iceland_clean.py \
    seed "$IMAGES" "$OUT/BASE.dbr"
python3 -B render.py "$OUT/art"
shasum -a 256 "$OUT/BASE.dbr" "$OUT/art/menu.bmp"
```

保留本次生成的 `BASE.dbr` 和摘要。后续更新复用同一个基础卷，账户在[个人安装盘制作阶段](../linux/prepare.py)单独创建。不要将已登录系统的 Data、个人覆盖层、旧版启动镜像或另一台设备的备份作为构建输入。生成时会检查账户状态，签名环节无法仅凭文件格式证明输入不含个人资料。

### 2. 配套编译 XNU 和 BootShim

使用组件流程时先按[本地重建](../COMPONENTS.md)生成可重复的 ESP。首装版只在符合 [uefi_flags.py](uefi_flags.py) 头部摘要的私有 UEFI 副本中应用 [ADT 补丁](iceland-uefi-adt.patch)。运行 `python3 -B uefi_flags.py "$OUT/ESP.img"`，用输出的五项定义替换原先两项再编译。每次改变 ESP 或布局都要重新生成参数、构建并验收配套的 UEFI。已有旧版不适用。

`DEVICE_COPY` 指向用户 fork 在 `2cddb4c3` 的全新独立构建副本。下面的命令检查基线并仅在副本中修改存储驱动和构建脚本。不要在正在开发的工作树上应用补丁。把上一步的 `BASE.dbr` 放到当前主机的 `OUT` 下，先核对其摘要。

```sh
set -eu
umask 077
export UNIXNU_ROOT="$UNIXNU"
test "$(git -C "$DEVICE_COPY" rev-parse HEAD)" = 2cddb4c3e372ffc77be608eb79eafc719f408e68
test -z "$(git -C "$DEVICE_COPY" status --porcelain)"
test ! -e "$DEVICE_COPY/package/IcelandDataPolicy.h"
test ! -L "$DEVICE_COPY/package/IcelandDataPolicy.h"
git -C "$DEVICE_COPY" apply --check "$PWD/storage-resume.patch"
git -C "$DEVICE_COPY" apply "$PWD/storage-resume.patch"
python3 -B make_data_policy.py --seed "$OUT/BASE.dbr" --output "$OUT/IcelandDataPolicy.h"
cp "$OUT/IcelandDataPolicy.h" "$DEVICE_COPY/package/IcelandDataPolicy.h"
cmp "$OUT/IcelandDataPolicy.h" "$DEVICE_COPY/package/IcelandDataPolicy.h"
```

[生成器](make_data_policy.py)校验[模板](IcelandDataPolicy.h.in)摘要、基础卷结构和固定分区布局后，写入与该卷相配的 `SHNGSEED2` 身份和根卷摘要。生成的头文件只放在私有构建副本中，不要提交。驱动仅接受 283 GiB 的 Data、代数至少为 2 且存在有效页的覆盖层。恢复前禁止写入，恢复后仍保护头块及尾部 512 MiB 维护区，始终不发布 Extra。

用打过补丁的副本重新构建存储驱动并链接 XNU。制作 UniXNU 载荷时传入同一份 `BASE.dbr`，不要再次修改种子或启用自动登录。默认板级配置中的 128 GiB 和一秒超时与这个流程不匹配。构建结果需满足以下条件。

- 在 200 MiB 的 `ICELANDESP` FAT32 卷内，`EFI/UniXNU/unixnu.toml` 默认启动唯一的 `xnu` 条目，设 `timeout = 0`，参数中恰好有一个 `data-persist=2`，不含 `data-reset` 或 `data-volatile-mib`。
- `EFI/UniXNU/Payloads` 中只有 `kernel.macho`、`kernel.macho.adt`、`kernel.macho.gpuaddon`、`kernel.macho.trustcache` 和 `scratch-data.img`。最后一项必须逐字节等于 `BASE.dbr`。`KERNEL_MACHO` 指向载荷中完成所有构建步骤后的实际内核文件。
- `BootShim.gz` 是单个 gzip 流，压缩后大于 39 MiB 且小于 92 MiB。展开顺序为 288 字节 BootShim、3 MiB UEFI 和上述 FAT32 卷。不得拼入 Android 头、尾随 DTB 或对齐填充。

**平台标识在新装平板上生成。** 仅使用公开 OPD2513 板级配置构建新的 ADT，构建期 `unique_chip_id` 可使用临时非零测试值。把下列命令的输出放入新 ESP 的 `Payloads/kernel.macho.adt`。首装及其更新均需这一步。工具仅接受与已审核的公开配置匹配的输入，不读取已安装系统。配置升级时须先审核差异。

```sh
python3 -B ../iceland_adt.py "$BUILD_ADT" "$OUT/kernel.macho.adt"
```

构建和安装检查 `/chosen` 中的 `unique-chip-id` 和 `random-seed`，要求值为零且两处属性头在整个 ESP 内各出现一次。首装在维护区相对偏移 3 MiB 建立并回读独立的本机记录。U-Boot 验证完整载荷和记录后只填充 RAM 副本。该标识随这次安装保留，随机种子按安装生成，不是每次开机刷新。它不是 Apple 设备序列号，也不提供 Apple 服务资格。未知记录、缺失或非零占位均会阻止启动。旧 plus32 继续使用原有标识，不执行这一步。

如果配套构建输出的是新生成的 Android v4 直启镜像 `BOOT_IMG`，可用下列离线检查取出第一段 gzip。若构建工具已直接生成符合要求的 `BootShim.gz`，跳过此步。

```sh
python3 -B - "$BOOT_IMG" "$OUT/BootShim.gz" <<'PY'
import io
from pathlib import Path
import struct
import sys
sys.path.insert(0, '..')
import iceland_probe as probe
import iceland_update as update

blob = probe.regular(Path(sys.argv[1]), 94 << 20, exact=False)
update._check_boot(io.BytesIO(blob), len(blob))
size, = struct.unpack_from('<I', blob, 8)
kernel = blob[4096:4096 + size]
_, used = probe._inflate(kernel, update.SHIM + update.UEFI + update.ESP)
with Path(sys.argv[2]).open('xb') as out:
    out.write(kernel[:used])
PY
```

### 3. 在 Linux 构建驻留维护环境和四菜单模板

按 [Linux 构建说明](../linux/README.md) 准备 Ubuntu 24.04 ARM64、Python 3.12、交叉编译器、模块、固件、设备树及软件包缓存。以下沿用该文档的路径变量。`UPDATE_PUBLIC_KEY` 是独立保管的 Ed25519 签名密钥对应的 PEM 公钥。只将公钥交给构建环境。将菜单和上两步的构建产物放在该主机的 `OUT` 中，核对传输前后的摘要。

```sh
set -eu
umask 077
export UNIXNU_ROOT="$UNIXNU"
L=../linux
python3 -B "$L/make_rootfs.py" --operator --resident \
    --kernel-release "$KERNEL_RELEASE" --modules "$MODULES" \
    --touch-modules "$TOUCH_MODULES" --touch-firmware "$TOUCH_FIRMWARE" \
    --wifi-firmware "$WIFI_FIRMWARE" --dsp-firmware "$DSP_FIRMWARE" \
    --regulatory "$REGULATORY" --unixnu "$UNIXNU" --public-key "$UPDATE_PUBLIC_KEY" \
    --debs "$OUT/deb-cache" --output "$OUT/resident.cpio.lz4"
python3 -B "$L/make_ram.py" --resident \
    --uboot "$OPD/u-boot" --boot-files "$OPD/boot" --stock-dtb "$STOCK_DTB" \
    --kernel "$IMAGE" --handoff "$HANDOFF" --initramfs "$OUT/resident.cpio.lz4" \
    --mkbootimg "$MKBOOTIMG" --output "$OUT/resident"
(cd "$OUT/resident" && sha256sum -c SHA256SUMS)
python3 -B build_firstboot.py \
    --uboot "$OPD/u-boot" --boot-files "$OPD/boot" --menu "$OUT/art/menu.bmp" \
    --kit "$OUT/resident/linux-efi-kit.img" --packed "$OUT/BootShim.gz" \
    --kernel "$KERNEL_MACHO" --seed "$OUT/BASE.dbr" --output "$OUT/first"
(cd "$OUT/first" && sha256sum -c SHA256SUMS)
```

驻留版必须带操作确认标记，不带首装标记、USB 诊断公钥、旧部署包或离线更新包。首装向导另行构建，使用 `make_rootfs.py --operator --first-install`，两个构建阶段均不加 `--resident`。两个环境需要同一发布公钥。驻留版只取第二阶段 `linux-efi-kit.img`，上限 192 MiB。

`build_firstboot.py` 在临时 U-Boot 副本中生成四菜单，核对 Android 引导源码、板级配置、Linux 内核、handoff DTB 和菜单环境的固定摘要。其他版本需重新验收。输出包含供[本地重建](../COMPONENTS.md)使用的私有 `loader.gz`、`template.bin`、`build.json` 和 `SHA256SUMS`。此时没有签名，报告中的 `device_tested` 为假。

### 4. 在独立签名主机离线签名和复核

以下输出仅供个人离线使用。不要将签名目录、`iceland_sign.py` 输出或校验过的整包上传为附件。网络通道请使用[独立组件流程](../COMPONENTS.md)。

准备 OpenSSL 3、`lz4`、Python 3.11 或更高版本及配套源码。`OWNER_KEY` 指向由当前用户独占的 Ed25519 私钥文件，权限建议为 `0600`。私钥应位于仓库、两个输入目录和输出目录之外，不能使用符号链接或额外的硬链接。签名前先核对构建来源、种子摘要和驻留包摘要。以下复核使用独立取得的公钥。

```sh
set -eu
umask 077
export UNIXNU_ROOT="$UNIXNU"
python3 -B sign_first.py --template "$OUT/first/template.bin" \
    --resident "$OUT/resident/linux-efi-kit.img" --key "$OWNER_KEY" --out "$OUT/signed"
python3 -B - "$OUT/signed" "$UPDATE_PUBLIC_KEY" <<'PY'
from pathlib import Path
import sys
sys.path.insert(0, '..')
import iceland_media

iceland_media.board(Path(sys.argv[1]), Path(sys.argv[2]))
print('首装清单签名及两个组件的长度和摘要均通过')
PY
```

签名工具检查驻留环境的模式、必需模块和内置公钥。签名目录仅含 `template.bin`、`resident.img`、`manifest.json` 和 `manifest.sig`，交给 `../linux/prepare.py --board` 使用。`check-release.py` 校验的是后续更新包。首装清单格式为 `ICESTOCK1`，不能与旧版 `ICEMNT02` 部署清单混用。

### 安装与恢复限制

首装会清除 Android 用户数据，需要另行备份。只接受已解锁、启动成功的 B 槽，两个启动分区各为 96 MiB，原始内容必须匹配 [iceland_firstboot.py](../iceland_firstboot.py) 的固定摘要。安装器先验证目标机自己的备份。若 A 与 B 不同，须单独确认将原厂 B 内核镜像复制到 A 并回读，之后才安装 B。Android 从 A 取内核，继续使用 B 的启动配置和 ramdisk，全程不切槽。

组装 B 时保留该机原始镜像中 40 MiB 至 42 MiB 的区域和载荷以后的尾部。原厂 AVB 签名不再覆盖修改后的镜像，不可据此重新锁定引导器。引导写入失败时先恢复 B 并回读，再按需恢复 A。这只能回退启动分区，无法恢复旧分区表或已清除的用户文件。

## 主机测试

在本目录执行。测试程序在临时目录编译 C 代码，模拟块设备和启动跳转，无需连接平板。需要 Python 3、C 编译器和 zlib。Linux 另需 OpenSSL 开发头文件，macOS 使用 CommonCrypto。

```sh
python3 -B test_maint.py
python3 -B test_env.py
python3 -B test-input.py --uboot "$UBOOT_SOURCE"
```

最后一项使用目标 U-Boot 源码树的按键映射和命令行解析代码，需要 Clang、ASan 和 UBSan。`test_env.py` 使用本地 Bash 和命令模拟器检查路由及 EFI 地址计算，实际 Hush 解析与硬件启动另需验收。

首装测试使用合成的启动分区、文件系统和临时签名密钥。需要配套 UniXNU 源码、C++17 编译器、OpenSSL 3 和 `lz4`。`test_data_policy.py` 在临时目录编译生成的策略头文件，使用 UniXNU 的 `drivers/RamBlock/PersistOverlay.h` 读取模拟头块和完整位图，检查空卷、旧代数、错误身份和越界读写。默认跳过 U-Boot 交叉编译，最后一条在 Linux 上设置两个变量后才实际编译临时副本，不保留模板。

```sh
export UNIXNU_ROOT="$UNIXNU"
python3 -B test_data_policy.py -v
(cd .. && python3 -B -m unittest test_iceland_firstboot test_iceland_origin)
python3 -B test_build_firstboot.py
FIRSTBOOT_SOURCE="$OPD" FIRSTBOOT_MENU="$OUT/art/menu.bmp" python3 -B test_build_firstboot.py -v
```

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
