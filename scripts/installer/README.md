# Iceland 机身安装及维护中心 v0.2

本版为已装双系统的一加平板 3 Pro（OPD2513 / SM8850P，16 GB）增加维护入口。参考 [2 Pro v0.16.0](https://github.com/yzddmr6/onepluspad-2pro-macos/tree/v0.16.0) 的平板维护流程。首次启动用电脑把 U-Boot 和 Linux 送入内存。安装后可在开机菜单直接进入机身维护环境。菜单用音量和电源键操作，维护界面使用触摸屏或兼容指针。

**目前是候选版。** 代码有离线测试和 ARM64 用户空间验证。实际 EFI 引导、触控、电量、网络、USB 主机、启动头更新和故障回退均需在对应硬件验收。不要将单独的 macOS 启动镜像、Linux kit 或临时 U-Boot 写入启动分区。

## 支持范围

- 仅接管现有 B 槽、96 MiB 的 plus32 GMEM 双系统启动包，完整摘要由 `iceland_probe.py` 和 `iceland_center.py` 校验。保留内置 macOS、原有 Android 链和 Bootloader。菜单默认启动 macOS，充电模式遵循原来的 Android 路由。
- 固定 4 KiB 扇区、300 GiB 的 unixnu、283 GiB 的 Data。需要有效的 SHNGROOT、匹配的 Data seed、第二代或更新且非空的 SHNGDATA。检查针对元数据，不能证明每个用户文件都完好。
- 禁止重分区、清空 userdata、向旧 Extra 写入、切换 Android 槽位或执行 Android OTA。只读布局模块可以预览几何信息，本版没有从空白盘创建系统的功能。
- macOS 内核和驱动作为一份匹配的完整启动包更新。签名前须独立审查其中的存储驱动。只接受与上述布局一致、禁止重新初始化 Data 且从未向旧 Extra 写入的构建。签名只标明批准了特定字节，不能替代对内核行为的审查。

## 操作流程

1. 在正常的 Android Bootloader 先核实机型、解锁状态、B 槽成功标志和供电。按 [Linux 构建说明](linux/README.md) 准备两阶段 RAM 镜像。优先使用无 operator 标记的只读首用包。确认第一阶段 RAM U-Boot 的身份、正常模式与 USB 路径后才传入第二阶段。
2. 检查总览是否显示 B 槽和正确布局。可在“接管与备份”检查空间、备份到内存，在“系统更新”验证离线包。未知槽位或没有确认启动来源时停留在只读检查。内存备份重启即失效。
3. “无线网络”支持 WPA2 个人版。点击扫描，选择网络，在本机输入，密码不会进入命令行。连接只在本次启动有效。联网检查还要求系统时间可验证 HTTPS 证书。
4. 只有单独授权的操作版允许写入。首次接管需要电量至少 30%、用户确认、本次启动新建并重新挂载校验的 U 盘备份。使用一个受信任、单分区且有至少 120 MiB 空闲的 FAT32、exFAT 或 ext4 U 盘。引导备份含 boot_b、LUN0 主备 GPT、根头及 Data 元数据，保留启动 LUN 校验信息。它不包含个人文件。保存到安全位置，避免上传。
5. 完成机身接管后，在“系统更新”检查签名更新或验证离线包。驻留版可读取 U 盘根目录 `Iceland-Update` 中的三份签名发布文件。准备试启动后重启选 macOS，进桌面验证输入、画面和文件，再重启进入维护中心，亲自确认保留。试用失败时，下次启动回已确认版本。在“恢复与回退”可取消、切回上一版或选择内置 plus32。系统挂起时可能仍须人工重新开机。
6. 移除维护入口要求重新备份到外接盘，只恢复原始引导头。不会擦除维护区、重放分区表或回写旧 Data 元数据。原生 boot_b 头的首次替换和恢复都不是掉电原子操作。若在该窗口断电，请保留独立备份并用电脑离线检查，不要重复写入。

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
