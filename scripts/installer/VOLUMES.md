# OPD2513 统一 APFS 系统盘

**仅用于离线验证。** 新机的安装目标是让用户用电脑临时引导一次，后续在平板完成检查、联网、安装和系统维护。此版本可以在 Linux ARM64 中组装新盘，生成可核验的存储文件并演练更新。它没有给新布局开放设备写入、系统启动或现机迁移。不要用它覆盖已有系统。

## 分区与卷

| 层次 | 新布局 | 设计约束 |
| --- | --- | --- |
| 机身 | 国行 OPD2513，16 GB + 512 GB，外层 `unixnu` 300 GiB | 保留当前 B 槽 U-Boot 的 macOS 默认项及 Android、Bootloader、维护入口。Android 启动仍使用配对的 `boot_a`，不能拿它存回退包 |
| 分区内部 | 第 0 页是存储头，随后 2,392 页为位图，逻辑盘从第 2,393 页开始 | 每页 4 KiB。页数固定，按位图读取，未置位页返回零。逻辑盘之后剩余 1,063,940,096 字节，整段都不参与写入 |
| 逻辑盘 | 299 GiB，自带主备 GPT | 首尾各留 1 MiB。1 GiB 的 ISC 放 xART 与 Hardware。主容器为 319,972,966,400 字节 |
| 主容器 | Macintosh HD、Data、Preboot、VM | System 和 Data 组成卷组，各卷共享主容器剩余空间。可用容量会随系统和用户内容变化 |

上述余量包含原厂备份和 512 MiB 维护区所需的空间。计算余量不能证明机身空闲。未来的设备写入也必须识别归属并验证备份。

现有设备采用 SHNGROOT 加独立 283 GiB Data。旧向导识别到统一盘头或可辨认的受损标记，会在读取旧数据前停止。无自动转换，无 Extra 写入路径。原厂全新划分会清除 Android 用户数据，须另行备份及确认。维护现有系统时禁止执行该操作。

## 在隔离的 Linux 环境重建

先阅读[分发边界](../../DISTRIBUTION.md)。参考 [2 Pro v0.16.0 的系统盘实现](https://github.com/yzddmr6/onepluspad-2pro-macos/blob/99d7077fe9ae0889d7c428395dc91a27b5b6fb83/image/system_disk.py)。`iceland_volume.py` 只导入固定摘要的五个外部脚本，在临时目录执行。参考项目、APFS 依赖及对应许可由所有者单独准备。具体版本见 [Linux 构建说明](linux/README.md)。不要上传本地复现材料或生成结果。

以下命令在板级仓库根目录执行。准备已授权且通过 `iceland_clean.verify_root` 的干净 26C5035r 输入 `CLEAN_ROOT`，固定版本的参考目录 `ERHAI` 及工具 `MKAPFS`、`APFSCK`。设置 `LAB` 为 Git 之外的专用空目录，权限 0700，文件系统必须支持稀疏文件、硬链接、排他重命名与同步。使用专用 Linux ARM64 虚拟机，预先加载与虚拟机内核匹配且经过核验的 APFS 模块，提供至少三个空闲 loop。禁止把机身磁盘或分区作为输入。请在具有所需权限的隔离虚拟机内执行，宿主系统不需要挂载 APFS。

```sh
set -eu
umask 077
cd scripts/installer
unshare --mount --propagation private python3 -B iceland_volume_prepare.py \
  --reference "$ERHAI" --result "$LAB/trial" prepare \
  --root "$CLEAN_ROOT" --mkapfs "$MKAPFS" --apfsck "$APFSCK"
python3 -B iceland_volume_prepare.py --reference "$ERHAI" --result "$LAB/trial" check
```

1. 先核对来源与工具，复制 System，创建两个容器和六个卷。在原始输入上只读挂载三个来源。在新盘中只允许填充 Data 与 Preboot。
2. Data 按模板和 firmlinks 创建，命令行默认不创建个人账户。独立工作进程支持通过内存传入本地账户记录。不要把密码写进参数、日志、进度、环境或报告。
3. 填充两个 cryptex，卸载后执行两次 `apfsck -c`，再只读重挂，比对文件、属主、权限、链接、受支持的属性和容量。Linux 自动释放 loop 如有延迟会短暂等待，超时停止，不强制拆除。
4. 先写新存储文件的数据与位图，逐页复核后提交存储头。对照上游更新器核对同一版本。完成后独占发布整个结果目录，包含逻辑盘、存储文件、空页种子和本地报告。失败请使用新的空目录重新生成。意外停电留下的临时目录不具有完成凭据。
5. `check` 重算卷身份、逻辑内容与存储映射。它适用于刚构建的副本，不是运行后机身恢复命令。结果中的 `boot_verified` 和 `device_install_allowed` 必须为假。

## 范围核验与更新

对刚生成的测试盘生成保护范围清单。另存输出里的 `map_sha384` 用于交叉核对，不能从待验证的机身存储读取信任锚。

```sh
python3 -B iceland_volume_map.py --reference "$ERHAI" inventory \
  --disk "$LAB/trial/disk" --out "$LAB/trial.map"
python3 -B iceland_volume_map.py --reference "$ERHAI" check \
  --store "$LAB/trial/store" --mapping "$LAB/trial.map" --expected "$MAP_SHA384"
```

`ICEMAP01` 按 System 和 Preboot 的顺序记录卷身份、卷头位置和合并后的区间。每卷 SHA-384 覆盖全局头、卷描述、范围表和对应逻辑页。校验器还检查文件与元数据的分配范围，拒绝与 Data、VM 或空闲区重叠。C++ 范围检查器依赖独立验证过且保持不可变的映射。它只能拒绝写入，不能为卷授予挂载权限。

`iceland_volume_update.rehearse` 通过只读描述符访问旧存储和新逻辑盘。它在临时文件里演练四个步骤，依次准备页面、更新位图、提交新 checkpoint、更新容器首块。每步都要读回，提交前后检查保留卷的身份。中断时丢弃临时变更，原始输入保持不变。相同的 System 和 Preboot UUID 只表示无需按版本更换，无法证明内容相同。真实跨版本更新、机身断电恢复、试启动和回退均未验收。

```sh
python3 -B -m unittest test_iceland_store test_iceland_volume test_iceland_volume_mount \
  test_iceland_volume_files test_iceland_volume_prepare test_iceland_volume_map test_iceland_volume_update
python3 -B uboot/test_system_disk.py -v
python3 -B uboot/test_volume_map.py -v
# 这一项单独在非特权 Linux ARM64 环境运行。仅创建两套空白合成卷。
ICE_VOLUME_REFERENCE="$ERHAI" ICE_VOLUME_MKAPFS="$MKAPFS" \
  python3 -B -m unittest -v test_iceland_volume_transaction
```

## 在驱动发布存储设备前检查统一盘

只读实验构建把与该次组装匹配的映射放进私有存储驱动。构建者须从独立可信记录取得整图摘要，不能从待验证盘取得。主机可用相同的 C++ 代码读取测试存储文件，模拟启动阶段的检查。

1. `IcelandSystemDisk.h` 限制外层存储和 GPT 边界。读取存在位图时跳过未分配页，未置位的旧内容不会参与认证。
2. `IcelandCheckpoint.h` 扫描全部 96 个描述块，校验最新检查点与容器首块是否一致。逐卷核对对象映射、角色和卷组。即使内容一样，也拒绝把 System 或 Preboot 改指向其他位置。当前只支持已验证的单叶对象映射和固定几何参数。
3. `IcelandVolumeVerifier.h` 核对整图及两个卷的 SHA-384。`IcelandBootAudit.h` 通过实际存在位图读取保护区间。读完再次核对检查点和事务号。调用方必须在整个检查期间保持视图不变。
4. `build_volume_audit.py` 在临时构建目录中处理固定版本的存储代码，强制只读并在注册设备前执行上述检查。试编时移除旧窗口的创建、写入与同步路径，关闭写缓存、日志刷盘和定时重启。检查整个存储库中引用的板级接口，仅接受初始化、读盘和 GPT 检查。此检查没有覆盖完整内核，也不为 XNU 授予挂载许可。

以下命令从 `scripts/installer` 运行。主机需要 C++17 编译器、相邻的 UniXNU 源码和 CommonCrypto 或 OpenSSL 开发环境。可选的 arm64e 试编只用于已有可信 plus37 构建树的 Mac，使用 Xcode 与 llvm-objcopy。输出和任何调试信息必须保存在专用私有目录。

```sh
python3 -B uboot/test_volume_verifier.py
python3 -B uboot/test_checkpoint.py
python3 -B uboot/test_boot_audit.py
python3 -B uboot/test_boot_audit.py --check "$LAB/trial/store" \
  --mapping "$LAB/trial.map" --pin "$MAP_SHA384"
ICE_PLUS37_TREE="$TREE" python3 -B uboot/test_xnu_mounts.py
python3 -B uboot/build_volume_audit.py --tree "$TREE" --out "$LAB/StorageAudit.a" \
  --mapping "$LAB/trial.map" --pin "$MAP_SHA384"
```

可在 `test_boot_audit.py --check` 的参数末尾加 `--compare "$LAB/trial/disk" "$LAB/changed"`。第二份盘须为第一份的独立测试副本。先校验原始存储，再比较最多 8,192 个变化页。测试使用真实的 PersistOverlay 在内存中重放最终差异，检查写入和位图边界，丢弃内存位图后重开并完整复验。两个输入都只读。这项演练不包含真实写入顺序、同时访问、掉电或设备缓存行为。

## 启动仍待接通

`rehearse_xnu_mounts.py` 仅在临时目录中对原版和调整后的 XNU 挂载代码做对照编译。新代码要求只读 System 和 Preboot、可写 Data 和 VM，挂载后回查卷身份、系统缓存、Safari 路径和目录映射。它强制依赖 `iceland_verified_apfs_role`。该运行时接口尚未接通，必须在整个挂载期间验证同一设备、当前卷角色、可信来源和共享元数据。只读检查完成不代表此条件已满足。两份试编结果不能直接链接成可用的启动内核。

`uboot/system-disk.patch` 仅应用于固定基线的临时构建副本。配合 `IcelandSystemDisk.h` 和 `iceland-system-ufs.patch` 测试单个 NativeRamBlock 的 UFS 边界和位图重开。禁止与旧版独立 Data 补丁叠加。旧版 XNU 仍按三个只读窗口核对根卷和缓存，使用不同的挂载路径。新盘必须把系统卷、Preboot、设备身份、共享元数据和可信内容绑定，并在整个使用期间执行写保护。不能用固定 UUID、占位摘要或无条件放行代替核验。实际系统启动之前，仍须验证根卷认证、缓存加载、Data 挂载、新版引导配对、备份恢复和机身回退。
