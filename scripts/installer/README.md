# Iceland 安装与维护中心 v0.2 rc6

适配国行一加平板 3 Pro（OPD2513 / SM8850P，16 GB + 512 GB）和 macOS 27.3（26C5035r）。参考 [2 Pro v0.16.0](https://github.com/yzddmr6/onepluspad-2pro-macos/tree/v0.16.0) 的[电脑端准备](https://github.com/yzddmr6/onepluspad-2pro-macos/blob/v0.16.0/tools/installer/setup_server.py)与[触控向导](https://github.com/yzddmr6/onepluspad-2pro-macos/blob/v0.16.0/boot/installer/ui/ui.c)，使用 3 Pro 自己的 B 槽引导和固定存储布局。

**目前是开发候选版，尚无可供普通用户直接下载并完成首装的发行包。** 程序可离线构建和演练。实机曾验证较早版本的只读界面、触控、USB 诊断和 Wi-Fi 扫描。首装写盘、U 盘主机模式、无线关联、首个管理员登录、Android 重置后启动和机身回退仍待验收。

## 先确认你的设备属于哪一类

| 检查结果 | 向导提供的操作 | 数据影响 |
| --- | --- | --- |
| 原厂 Android，已解锁且 B 槽启动成功，分区与两份引导均符合固定版本 | 安装 macOS 和四项开机菜单 | **清空 Android 的应用、账户、文件和加密元数据。** 保留 Android 系统，需提前自行另存个人数据 |
| 已装兼容的 plus32 GMEM 双系统 | 检查维护空间、备份、安装维护入口、试用更新 | 保留 Android 和 macOS 用户数据，原分区大小不变 |
| 由本向导安装且能验证机身记录 | 从维护中心更新内核与驱动，确认试用或回退 | 保留两边的用户数据，更新必须兼容现有数据卷 |
| 其他容量、其他系统、自定义布局、无法确认归属的空间 | 显示原因并停止 | 不自动改为首装，不清空旧系统或未知空间 |

不提供动态分区、无损调整容量、Android OTA 或切槽功能。引导器保持解锁。不得将其他平板的备份用于本机。

## 从原厂 Android 安装

**材料准备**　需要 Mac、数据线、可切换 USB 主机模式的转接头、一只可信的 exFAT U 盘（建议 32 GB 以上，至少 19 GiB 可用），以及针对目标设备制作的完整首装目录和独立的校验值。建议使用支持传统 USB 大容量存储模式的 U 盘。Mac 可使用本机系统组件，也可通过配套工具获取 Apple 的固定版本。当前需要在 Mac 创建账户和制作私人安装盘。平板上的 Wi-Fi 可选，不能代替安装盘。

1. **电脑检查**　在满足[准备条件](linux/README.md)的 Mac 上双击 [准备安装.command](linux/准备安装.command)。将完整首装文件夹拖入终端，粘贴可信构建方另行提供的 SHA-256。检查完按回车即可结束。没有完整组件时不会请求管理员权限。
2. **制作安装盘**　检查通过后，选择制作并拖入 U 盘，按提示选择系统来源。仅制作时需要 Mac 管理员权限。账户和密码在本机交互输入。记录安装盘编号，安全弹出 U 盘。安装盘包含个人账户数据，请妥善保管。
3. **临时启动**　将平板停在原厂 Fastboot，直连 Mac。明确输入 `GO` 后才会传送两段内存引导。程序检查机型、槽位、启动成功标志、供电和 USB 路径。传送完成后仍要确认屏幕进入「你好」。
4. **平板安装**　保持电量至少 50%。看到欢迎页后换接安装 U 盘。确认是原厂 Android，点「继续」，连 Wi-Fi 或跳过，选择本地来源并点「检查安装文件」。核对 Mac 上记录的编号、容量和清除范围。勾选已另存个人文件后点「安装 macOS」，再在确认框内按住两秒并松开。写入期间请勿拔盘或断电。
5. **进入系统**　完成页出现前不主动重启。完成后从右上角退出并重启。开机菜单使用音量键选择、电源键确认，保留 macOS、Android、Bootloader 和维护中心，默认进入 macOS。充电模式保留 Android 路由。

命令行用户可在板级仓库根目录运行下列离线检查。参数和其余选项见 [Mac 准备与 Linux 引导](linux/README.md)。维护者可参阅[首装存储策略和四项菜单的构建步骤](uboot/README.md)。

```sh
python3 -B scripts/installer/linux/install.py "$SETUP" --sha256 "$RAM_PIN"
```

### 首装如何保护数据和处理中断

- 只接受实际验证过的 4 KiB 扇区和原厂 15 项 GPT。Android 用户区重建后约 169 GB，`unixnu` 占 300 GiB，其中 macOS Data 为 283 GiB（约 303.9 GB）。容量来自重新划分原厂用户区。
- 正式操作会先将本机原厂 A/B 引导、分区表和安装计划保存到安装盘的 `Iceland-Original`，卸载后重新挂为只读并回读。**这份备份不能恢复 Android 个人文件。**
- 清除已确认的用户区及 metadata 后，先写备 GPT 再写主 GPT，验证布局后写入系统、个人数据卷和维护环境。最后安装引导。需要时先把本机原厂 B 引导复制到 A 并核对。Android 从 A 读取内核，仍用 B 的启动配置。双启动写入 B，不改变活动槽位。
- 如果中断，保留原盘和备份。可识别的分区表写入步骤和已完成的 A 引导可从同一计划继续。仅首装的 Linux 允许在主 GPT 无效时读取备 GPT。每次续装都要重新核对设备、原始备份、安装来源和清除授权。
- 若引导写入报错且存储仍可用，程序尝试恢复并回读原始引导。若中途掉电留下未知引导、损坏的记录或无法验证的数据，程序会停止。不要盲目重试、重写分区表或重新上锁。
- 完整性校验能发现损坏，个人卷校验值不能证明 U 盘来源。仅使用本人制作并保管的安装盘。模板含平台相关数据，现阶段仅供对应设备本地使用。请勿上传系统、固件、设备信息、个人目录、日志或密钥。

## 已有双系统的维护

检查通过后可以继续联网或跳过。只有在需要操作时才显示可用方案。错误和结果直接显示在当前页，没有详情子菜单。「退出并重启」固定在右上角，任务运行时禁用，重新按住确认区两秒后松开才会执行。

首次接管 plus32 须重新核验启动包、SHNGROOT、匹配的种子和已初始化的非空 Data。检查只针对布局和元数据。若末尾维护空间存在未知数据，程序会保护现场。此时可以通过[受限 USB 只读诊断](linux/README.md#可选的-usb-只读诊断)查看占用范围和无线状态。不能仅依据容量推算这段空间可用。

- 接管需要至少 30% 电量和本次会话创建的外置引导备份。支持只有一个可用分区的 FAT32、exFAT 或 ext4 U 盘，至少 120 MiB 可用。备份含 boot_b、主备 GPT、系统头及 Data 元数据，不含个人文件。内存副本重启后丢失。
- 已有入口可从 Wi-Fi 或 U 盘根目录的 `Iceland-Update` 获取匹配的内核与驱动，验证签名及摘要后写入非活动位置。回退位置独立于 Android A/B 槽。版本试用只有一次，重启后需回维护中心确认。未确认时后续正常启动回到已确认版本。若设备卡死可能需人工重启。
- 已接管的 plus32 可在重新备份后移除入口。仅还原原始引导头，保留维护区，不重放旧分区表或 Data 元数据。新装设备可恢复内嵌首装版本，不提供还原 plus32 的选项。
- 更新仓库固定为 `takasugl/UniXNU-iceland`。引导更新使用 `opd2513-boot-stable`，联网首装组件使用 `opd2513-first-stable`。没有相应签名发布时请选择本地来源。推送源码不会发布更新。

### 维护区域

仅使用 `unixnu` 末尾 512 MiB。旧设备接管在首写前检查该区域全零，续写需匹配同一签名计划和已有内容。旧设备的启动分区写入只允许 boot_b 前 1 MiB。原厂首装有独立的写入范围和授权流程。两条路径均不启用旧 Extra。

| 相对起点 | 内容 |
| --- | --- |
| 0、4、8、12 KiB | 部署头、两份启动选择记录、一次性试启动票 |
| 1、2 MiB | 部署签名证明、两份更新授权页 |
| 4 MiB | 配对的驻留 Linux 环境，最多 192 MiB |
| 200、268 MiB | 两个 macOS 更新位置，每份最多 68 MiB |
| 336、432 MiB | 原始 boot_b 副本和安装记录 |
| 496 MiB | 首装中断标记，完成后清除 |

Linux 用 Ed25519 验签，U-Boot 核对完整性并在跳转前清票回读。已消费票据只能说明尝试了引导。此设计无法防御可以任意重写整盘的攻击者。

## 在开发机验证

需要 Python 3.11+、配套 UniXNU 源码、OpenSSL 3、lz4、Pillow、中文字体、C/C++ 编译器和 zlib。以下命令在本目录执行，无需连接设备。单元测试默认使用模拟数据。可选整卷演练通过 `ICELAND_TEST_LOCAL_ROOT` 指定本机只读系统来源，目标始终是新建的临时模拟盘。模拟盘和测试账户不能用于装机。

```sh
python3 -B -m unittest discover -p 'test*.py' -v
python3 -B tablet.py --preview "$PREVIEW_DIR"
python3 -B uboot/test_maint.py
python3 -B uboot/test_env.py
python3 -B uboot/test_data_policy.py
python3 -B linux/check_abl_slot.py "$UBOOT_SOURCE"
```

下列命令仅供维护者在本机演练**已有 plus32 设备**的接管。首次安装请使用 [U-Boot 首装工具](uboot/README.md)。`FIXTURE` 是按 `iceland_probe.py` 准备的独立模拟目录。演练在临时副本上完成，无法证明实机尾区可用。

```sh
python3 -B uboot/provision.py "$RESIDENT_KIT" "$PAIRED_BOOT" "$NEW_BUNDLE" \
  --base "$ORIGINAL_BOOT" --key "$OWNER_KEY" --public-key "$PUBLIC_KEY"
python3 -B iceland_sign.py --image "$QUALIFIED_BOOT" --version "$VERSION" \
  --key "$OWNER_KEY" --out "$NEW_UPDATE"
python3 -B uboot/check-release.py "$NEW_UPDATE" --public-key "$PUBLIC_KEY"
python3 -B uboot/rehearse.py "$FIXTURE" "$NEW_BUNDLE" "$NEW_UPDATE" "$PUBLIC_KEY"
```
