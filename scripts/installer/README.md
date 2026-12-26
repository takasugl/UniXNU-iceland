# Iceland 机身安装及维护中心 v0.2

本版为已装双系统的一加平板 3 Pro（OPD2513 / SM8850P，16 GB）增加维护入口。参考 [2 Pro v0.16.0](https://github.com/yzddmr6/onepluspad-2pro-macos/tree/v0.16.0) 的平板维护流程。首次启动用电脑把 U-Boot 和 Linux 送入内存。安装后可在开机菜单直接进入机身维护环境。菜单用音量和电源键操作，维护界面使用触摸屏或兼容指针。

**当前为 v0.2 rc5 候选版。** rc4 已在 OPD2513 上验证只读启动、USB 诊断、Wi-Fi 扫描和未知占用时停止。rc5 调整了退出确认和检查反馈。新版实际触控、无线关联、外接 U 盘、机身安装与回退仍需验收。

## 支持范围

- 仅接管现有 B 槽、96 MiB 的 plus32 GMEM 双系统启动包，完整摘要由 `iceland_probe.py` 和 `iceland_center.py` 校验。保留内置 macOS、原有 Android 链和 Bootloader。菜单默认启动 macOS，充电模式遵循原来的 Android 路由。
- 固定 4 KiB 扇区、300 GiB 的 unixnu、283 GiB 的 Data。需要有效的 SHNGROOT、匹配的 Data seed、第二代或更新且非空的 SHNGDATA。检查针对元数据，不能证明每个用户文件都完好。
- 禁止重分区、清空 userdata、向旧 Extra 写入、切换 Android 槽位或执行 Android OTA。只读布局模块可以预览几何信息，本版没有从空白盘创建系统的功能。
- macOS 内核和驱动作为一份匹配的完整启动包更新。签名前须独立审查其中的存储驱动。只接受与上述布局一致、禁止重新初始化 Data 且从未向旧 Extra 写入的构建。签名只标明批准了特定字节，不能替代对内核行为的审查。

## 首次使用

向导参考了 2 Pro v0.16.0 的 [设备识别和方案选择](https://github.com/yzddmr6/onepluspad-2pro-macos/blob/v0.16.0/tools/installer/setup_server.py) 与 [触控界面](https://github.com/yzddmr6/onepluspad-2pro-macos/blob/v0.16.0/boot/installer/ui/ui.c)。已经装有双系统的平板直接进入维护流程，跳过初始化分区、创建账户等新装步骤。

在 Android Bootloader 中核实机型、解锁状态、B 槽成功标志和供电。按 [Linux 构建说明](linux/README.md) 准备两阶段 RAM 镜像，首次验证使用无 operator 标记、带签名部署包的只读首用版。确认第一阶段 RAM U-Boot 的身份、正常模式与 USB 路径后才传入第二阶段。

| 步骤 | 向导会做什么 | 你需要做什么 |
| --- | --- | --- |
| 1　检查 | 识别设备、B 槽、启动环境和双系统布局，检查维护空间，创建并回读内存引导备份，验签本地包 | 等待四项结果。检测失败时查看原因，排除问题后点「重新检查」 |
| 2　联网 | 点「继续」后自动扫描附近网络 | 选择 WPA2 个人网络并在平板输入密码，或跳过联网。确认时间后点「检查更新并继续」 |
| 3　选择 | 按机身状态列出可行方案。下载或导入的包要通过签名、摘要和结构检查 | 首次默认只安装维护入口，也可以选新版试用。已有入口时可保留现状或更新 |
| 4　确认 | 列出启动版本、保留数据和备份要求。只读版仅预览 | 只读版点「完成只读检查」。另外授权的操作版首次安装要先接 U 盘做备份，再核对风险并按住确认键两秒后松开 |
| 5　完成 | 显示检查或写入结果，不自动重启 | 查看提示。需要重启时手动选择并确认 |

检查失败时，首页直接说明原因和下一步。遇到未知占用时，按包含非零内容的页数估算范围，停止安装。该数值无法说明内容归属。已安装的设备在「选择」步骤直接显示可用的回退操作。已有待确认的试用版本时，检查完成后直接进入试用选择。

「退出并重启」只在右上角出现，位置固定。进入确认框后，另行按住红色按钮至少两秒再松开。取消保留当前页面和提示。

无线连接只在本次启动有效，密码不进入命令行。若系统时钟异常，可对照手机输入北京时间再查更新，仍会验证 HTTPS 证书。驻留版也能从 U 盘根目录的 `Iceland-Update` 读取三份更新文件。

## 安装、试用和还原

- 操作版需要确认机身电量至少 30%。首次接管要在本次启动中新建独立备份，卸载后重新只读挂载并校验。使用受信任的单分区 U 盘，至少 120 MiB 可用，支持 FAT32、exFAT 或 ext4。内存副本重启会丢失，不能代替外置备份。
- 备份包括 boot_b、LUN0 主备 GPT、根头及 Data 元数据，保留启动 LUN 校验信息。它不包含个人文件。请将重要文件另存并妥善保管备份。
- 试用时重启选 macOS。进入桌面验证输入、显示和文件，再回维护中心确认保留。试用失败或没有确认时，再次启动会回到已确认版本。系统挂起时可能需要人工重启。可取消试用、切回上一版或恢复内置 plus32。
- 移除入口前要重新备份到外接盘。恢复操作会还原原始引导头，保留维护区，不重放分区表或旧 Data 元数据。boot_b 引导头的首次替换和还原都存在掉电风险。若在该窗口断电，请保留独立备份并用电脑离线检查，不要重复写入。

## 存储和回退

维护区仅限 unixnu 末尾 512 MiB。首次接管先验证固定布局和已知存储策略，再逐字节检查目标区域全零。发现未知占用即停止。首次准备中断后，只有相同的已签名部署证明、每一页均为空或完全匹配本次计划才允许续写。已完成接管的区域须验证所有权。涉及启动分区的写入白名单仅覆盖 boot_b 前 1 MiB，保留随后 95 MiB，包括 Android 元信息。

| 相对维护区起点 | 内容 |
| --- | --- |
| 0、4、8、12 KiB | 部署头、两份有代数的启动选择记录、一次性试启动票 |
| 1、2 MiB | 部署签名证明、两份更新授权页 |
| 4 MiB | SHA-256 与机身引导配对的驻留 Linux 镜像，最多 192 MiB |
| 200、268 MiB | 两个 macOS 更新位置，每份最多 68 MiB |
| 336、432 MiB | 原始 boot_b 的完整副本和引导校验资料 |

试用前先校验非活动区回读和签名，写入一次性票据后才提交新一代选择记录。引导器检查授权页、镜像摘要与解压结构，跳转前清票并回读。试启动票已消费不代表系统进过桌面。Linux 执行 Ed25519 验签，U-Boot 执行一致性与完整性检查，无法抵抗已能任意重写整盘的攻击者。详见 [引导器与主机测试](uboot/README.md)。

## 构建和验证

依赖配套 UniXNU 的 `scripts/dual_sys/gpt.py`、`drivers/DarwinBoot/Test/packed_ramdisk.py`。可用 UNIXNU_ROOT 指定该仓库。主机需 Python 3.10+、支持 Ed25519 的 OpenSSL、Pillow、中文字体、C 编译器和 zlib。以下命令在本目录运行。预览不访问设备。

```sh
python3 -B -m unittest discover -p 'test*.py' -v
python3 -B tablet.py --preview "$PREVIEW_DIR"
python3 -B uboot/test_maint.py
python3 -B uboot/test_env.py
python3 -B linux/check_abl_slot.py "$UBOOT_SOURCE"
```

按 [Linux](linux/README.md) 和 [U-Boot](uboot/README.md) 说明准备一份驻留 kit、配对后的完整双启动镜像、原始 plus32 双启动镜像。下列工具只在本地签名，签名密钥必须由所有者独立保管。不要将测试密钥、固件、引导镜像、设备标识或备份加入 Git。

```sh
python3 -B uboot/provision.py "$RESIDENT_KIT" "$PAIRED_BOOT" "$NEW_BUNDLE" \
  --base "$ORIGINAL_BOOT" --key "$OWNER_KEY" --public-key "$PUBLIC_KEY"
python3 -B iceland_sign.py --image "$QUALIFIED_BOOT" --version "$VERSION" \
  --key "$OWNER_KEY" --out "$NEW_UPDATE"
python3 -B uboot/check-release.py "$NEW_UPDATE" --public-key "$PUBLIC_KEY"
python3 -B uboot/rehearse.py "$FIXTURE" "$NEW_BUNDLE" "$NEW_UPDATE" "$PUBLIC_KEY"
```

演练所用 FIXTURE 为独立的普通文件目录，按 `iceland_probe.py` 的模拟输入准备。演练程序在新的临时目录中复制这些文件并创建全零模拟尾区，通过 C 测试桩拦截启动跳转，检查损坏拒绝、试启动、回退、确认和还原。它不能判断实机尾区是否可用，历史副本不得作为当前设备的恢复来源。

在线检查固定使用 `takasugl/UniXNU-iceland` 的 `opd2513-boot-stable` 发布标签。文件为 `manifest.json`、`manifest.sig` 和 `boot.img`。没有签名发布时界面显示尚未发布。推送源码不会发布或自动启用更新。

## 可选 USB 检查

只读首用版可在构建时添加[受限的 USB 诊断](linux/README.md#可选的-usb-只读诊断)。当检查被未知占用阻止时，可通过数据线了解空间分布和无线模块状态，仍不能用诊断结果代替备份、确认或写入授权。
