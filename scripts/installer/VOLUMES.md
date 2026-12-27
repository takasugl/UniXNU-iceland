# OPD2513 统一 APFS 系统盘

**仅用于隔离验证。** 新机的安装目标是让用户用电脑临时引导一次，后续在平板完成检查、联网、安装和系统维护。此版本可以在 Linux ARM64 中组装新盘，生成可核验的存储文件并演练更新。它没有给新布局开放设备写入、系统启动或现机迁移。不要用它覆盖已有系统。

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
2. `IcelandCheckpoint.h` 扫描全部 96 个描述块，校验最新检查点与容器首块是否一致。逐卷核对对象映射、角色和卷组。即使内容一样，也拒绝把 System 或 Preboot 改指向其他位置。四卷都通过后才返回完整快照。当前只支持已验证的单叶对象映射和固定几何参数。
3. `IcelandVolumeVerifier.h` 核对整图及两个卷的 SHA-384。`IcelandBootAudit.h` 通过实际存在位图读取保护区间。读完再次核对检查点和事务号。调用方必须在整个检查期间保持视图不变。
4. `build_volume_audit.py` 在临时构建目录中处理固定版本的存储代码，强制只读并在注册设备前执行上述检查。试编时移除旧窗口的创建、写入与同步路径，关闭写缓存、日志刷盘和定时重启。检查整个存储库中引用的板级接口，仅接受初始化、读盘和 GPT 检查。此检查没有覆盖完整内核，也不为 XNU 授予挂载许可。

以下命令从 `scripts/installer` 运行。主机需要 C++17 编译器、相邻的 UniXNU 源码和 CommonCrypto 或 OpenSSL 开发环境。可选的 arm64e 试编只用于已有可信 plus37 构建树的 Mac，使用 Xcode 与 llvm-objcopy。输出和任何调试信息必须保存在专用私有目录。

```sh
python3 -B uboot/test_volume_verifier.py
python3 -B uboot/test_checkpoint.py
python3 -B uboot/test_boot_audit.py
python3 -B uboot/test_transition.py
python3 -B uboot/test_binding.py
python3 -B uboot/test_media_scan.py
python3 -B uboot/test_boot_audit.py --check "$LAB/trial/store" \
  --mapping "$LAB/trial.map" --pin "$MAP_SHA384"
ICE_PLUS37_TREE="$TREE" python3 -B uboot/test_xnu_mounts.py
python3 -B uboot/rehearse_xnu_mounts.py "$TREE" --mapping "$LAB/trial.map" --pin "$MAP_SHA384"
python3 -B uboot/build_volume_audit.py --tree "$TREE" --out "$LAB/StorageAudit.a" \
  --mapping "$LAB/trial.map" --pin "$MAP_SHA384"
```

可在 `test_boot_audit.py --check` 的参数末尾加 `--compare "$LAB/trial/disk" "$LAB/changed" --reference "$ERHAI"`。第二份盘须为第一份的独立测试副本。提供参考实现时还会重新遍历两个状态的文件分配区间、卷范围和空闲区。比较最多 8,192 个变化页。使用 PersistOverlay 在内存中重放最终差异，检查写入和位图边界，丢弃内存位图后重开并逐页回读。输入文件均只读。

`IcelandTransition.h` 比较两次已完成校验的检查点，要求事务号前进，容器、卷组、角色、对象身份和受保护卷保持一致。单次提交和跨多次提交的判断不同，多次写入后同一个对象可以重新使用旧页。测试会注入写入失败、位图更新失败和静默丢页。丢弃内存暂存区可以恢复原始视图，不能据此推断实际写入顺序、并发安全、掉电恢复或跨启动防回滚。

## rc11 如何核对同一块盘

在只读试编中，NativeRamBlock 注册前把本次设备的注册表编号和磁盘快照一起登记。XNU 调用 `iceland_observed_apfs_role` 时，`IcelandMediaScan.h` 在存储锁外连续两次遍历已发布的 IOMedia，核对四卷、所属容器、物理介质的父链与设备编号。`IcelandBinding.h` 还会核对请求的根设备、目标设备、卷标识和角色。首次绑定后若缺卷、换盘或驱动停止，旧结果立即失效。设备编号只在当前启动中使用。模拟注册表不能证明真机会按相同顺序和属性发布所有卷。

可选的部分链接使用本地构建的 arm64e 只读驱动和 XNU 挂载代码。在临时目录核对两部分之间的接口和必要的外部依赖，然后删除中间结果。试编保留挂载身份验证，额外移除启动 launchd 前的日志刷盘。只允许在查找源目录时跳过缺失的 `/AppleInternal`，已有源的目标缺失、链接冲突或读盘错误均中止。仅适用于本次验证的 26C5035r 目录表。

## rc12 如何验证写入中断

以下操作只使用普通文件。在上面的 `scripts/installer` 目录中执行。需要同一份盘的两个独立、已卸载的状态。第二份须保留原有 System 和 Preboot 的分配及内容，且 APFS 事务号已前进。macOS 上临时目录需与输入存储文件位于同一个支持克隆的 APFS 文件系统。

```sh
python3 -B uboot/test_write_batch.py
python3 -B uboot/test_transition.py
python3 -B uboot/test_boot_audit.py
python3 -B uboot/test_boot_audit.py --check "$LAB/trial/store" \
  --mapping "$LAB/trial.map" --pin "$MAP_SHA384" \
  --compare "$LAB/trial/disk" "$LAB/changed" --reference "$ERHAI" --crash-test
```

1. **确认写入范围**　`IcelandWriteBatch.h` 要求调用方用同一把锁管理最多八个未完成请求，每次最多 32 页，累计最多 8,192 页。拒绝跨界、重叠、重复完成和旧批次请求。提交前绕开暂存页，重新读取原盘的主容器头。测试程序逐一比对四个卷头，卷版本未变时内容也必须完全相同。
2. **准备恢复记录**　独立核对前后两份盘，重放差异并回读后，才可调用 `IcelandJournal.h`。记录绑定范围表摘要、容器、两个事务号及每个变化块的新旧内容。主容器头必须与描述符环中的副本及检查点映射一致。每个新增的位图标记必须有对应内容。
3. **测试中断**　写入进程可以在写日志、提交前后、三个阶段的部分写入及同步后退出。另起进程恢复，恢复过程中也可再次中断。部分写入按实际差异切开，独立回读确认新旧字节并存。若位图没有可分开的变化，明确跳过该中断点。另测日志截断、目标页短读、不同来源的字节、过期凭据、丢写与同步失败。
4. **验证结果**　恢复前先检查全部目标页，随后依次写入内容、位图、主容器头。各阶段同步与回读，最后再核对全部记录。重复恢复不得再次写入。常规测试仅投影涉及的块，macOS 还会克隆完整存储文件，再以只读方式重开、校验受保护范围并比对四卷快照。

父进程在内存中保管本轮可信凭据，日志自身没有授权能力。这里只验证两个已知状态之间的恢复，未捕获实际系统发出的每条写入。进程退出不能模拟控制器断电。仍缺少跨启动防回滚、独立持久凭据、已验证归属的日志空间，以及整个挂载期间的共享元数据和缓存保护。不能把日志放进机身尾部余量，也不能据此开放设备写入。

## rc13 如何核对签名来源和启动代码

在可信构建机上使用已核对的 [UniXNU VerifiedRoot](https://github.com/UniXNU/VerifiedRoot) 源码、OpenSSL 3 或更新版本、pkg-config 和 C/C++ 编译器。试编还需要 Mac、Xcode、配套的 plus37 树及本地工具链。所有步骤只读取普通文件。程序按固定摘要校验已在本地准备的参考源码，无在线下载。

这里验证的对象是完整的 `ICEMAP01` 范围表。签名清单使用主容器 UUID 绑定本次演练。外部可信记录必须独立提供公钥摘要、精确代次、预期容器 UUID 和最低事务号。不能从待验盘或下载目录读取这些期望值来证明其自身可信。测试中的临时签名只能验证流程，不能充当正式安装凭据。

```sh
python3 -B uboot/test_signed_map.py
python3 -B uboot/test_signed_boot.py
ICE_PLUS37_TREE="$TREE" python3 -B uboot/test_xnu_mounts.py
python3 -B uboot/rehearse_signed_boot.py --tree "$TREE" --reference "$ERHAI" \
  --installed "$LAB/trial/store" --mapping "$LAB/trial.map" \
  --manifest "$ENVELOPE" --anchor "$PUBLIC_ANCHOR" --anchor-sha256 "$ANCHOR_SHA256" \
  --generation "$GENERATION" --container "$CONTAINER_UUID" --minimum-xid "$MIN_XID"
```

- `signed_map.verify` 调用 `vr_open` 验证签名和完整哈希表，再用 `vr_verify_block` 逐块检查，包括最后不足一页的部分。随后核对整图摘要、卷标识与分配范围。缺少任何条件均不能改走未签名检查。
- `rehearse_signed_boot.py` 固定已打开的只读输入，独立遍历系统卷、Preboot 分配与空闲空间，执行四卷检查。随后将已经验签的同一份范围表用于只读试编。验证前后分别核对主容器头和输入身份。输出只含检查状态。
- `rehearse_xnu_mounts.py` 对照试编根认证、挂载和启动清单发布代码。保留系统原有认证及拒绝路径。所有者授权还要求实际根设备匹配选定设备，并重新核对只读 System 的文件系统类型、卷 UUID 与角色。原始清单发布者必须在部分链接中提供唯一定义。未完成的角色认证不得以观测接口、弱符号或固定返回值替代。

## rc13b 如何验证只读快照

默认的 `rehearse_xnu_mounts.py` 和 `rehearse_signed_boot.py` 只做部分链接，刻意保留 `iceland_verified_apfs_role` 这个强依赖。用默认路径做最终链接应当失败。显式指定下面的两份签名才能试编提供角色认证的只读驱动。

1. 在隔离副本上用 `frozen_store.build` 生成 `ICESTR01`。参数依次为存储副本路径、已验签范围表的 SHA-384 原始值、代次、容器 UUID 和精确事务号。由可信来源分别签署范围表和物理索引。不要用盘内的值代替独立记录。
2. 以 4 KiB 为一页，每 32 页核对一次。索引覆盖页号 0 到 78383448，包含盘头、位图、内层 GPT 和容器。缺省区域只能读到零。最后一段按实际长度核对，不读取维护余量。驱动校验完整分段后才返回请求的数据。
3. 用 DarwinBoot 自带的 `RamdiskLayout` 验证传输格式。保持打包状态时，唯一的区段承载内层空种子和两份校验表。驱动在释放引导内存前复制并核对表，只有 32 字节内层种子进入稀疏盘导入器。未开启 KeepPacked 的引导不能使用这条链。
4. 四卷必须来自同一个已核验的存储设备。首次发现可以等待。绑定后设备消失、读取校验失败、停止或收到写请求，均撤销本次授权。只有明确验证 System 角色后才能提供不可变卷的清单摘要。受保护文件打开前和取得文件节点后均复查当前根挂载，保留原始拒绝和关闭路径。

从 `scripts/installer` 执行。需要配套的 UniXNU 源码和本机已有的加密库。以下命令只操作隔离副本。

```sh
for name in frozen_store frozen_reader frozen_session frozen_driver frozen_audit frozen_boot frozen_vfs link_frozen_kernel
do
    ICE_PLUS37_TREE="$TREE" python3 -B "uboot/test_$name.py" || exit 1
done
python3 -B uboot/rehearse_frozen_boot.py --tree "$TREE" --reference "$ERHAI" \
  --installed "$CLONE" --mapping "$MAP" --manifest "$ENVELOPE" \
  --index "$INDEX" --index-manifest "$INDEX_ENVELOPE" \
  --anchor "$PUBLIC_ANCHOR" --anchor-sha256 "$ANCHOR_SHA256" \
  --generation "$GENERATION" --container "$CONTAINER_UUID" --xid "$EXACT_XID" \
  --kernel-sha256 "$BASE_KERNEL" --objects-sha256 "$BASE_OBJECTS" --libraries-sha256 "$BASE_LIBRARIES"
```

最后三个参数需由可信的原版构建记录一起提供。内核使用原版 SHA-256，另两项按链接顺序串接各文件的 SHA-256 原始值后再计算 SHA-256。对象清单含末尾四项，库清单含 firehose。程序先逐字节复现原版，再替换四个 XNU 单元和只读存储库，拒绝新增警告、未解析依赖或错误的符号提供者。省略最后三个参数只做部分链接。命令结束后清理临时结果。扩展预链接使用另备的本地配套材料单独核验。

## rc16 组装、校验和中断恢复

在上述隔离 Linux 环境中，可以从三个已授权的本地来源直接组装。使用另一个全新的结果目录，禁止选择设备路径。若缓存本身使用一个 loop，挂载缓存后仍需三个空闲 loop。

```sh
unshare --mount --propagation private python3 -B iceland_volume_cache.py \
  --images "$IMAGES" --reference "$ERHAI" --result "$LAB/unified" \
  --mkapfs "$MKAPFS" --apfsck "$APFSCK"
python3 -B iceland_volume_prepare.py --reference "$ERHAI" --result "$LAB/unified" check
```

仅在获准联网且已准备匹配的外部依赖时，才可将 `--images "$IMAGES"` 替换为 `--download-from-apple`。该路径只接受指定的 Apple 系统版本和四段固定摘要。未完成的下载按完整分段恢复，解包仍需访问 Apple 服务。合成网络测试不能证明 Apple 当前提供该版本。

- 缓存先保留下载，再创建临时来源和逻辑盘。六卷复查后释放临时来源，才生成稀疏存储。容量按每个阶段重新判断。联网重试需保持原结果名。程序锁住工作区和下载目录，只清理归属明确的未发布临时内容。结果目录已存在时先运行 `check`，不自动覆盖。
- `uboot/volume_binding.bind` 需要独立保管的本次组装摘要、签发方和精确代次、容器及事务号。复核整盘和两个受保护卷后，由外部签发方分别签署范围表和物理索引。测试签发方不可用于实机。不能从待验目录读取预期值或复用旧盘内核。
- `IcelandLiveView.h` 在隔离副本上逐次检查 Data 或 VM 的写入及检查点。Linux 实验中两卷分别写入、卸载并在新进程复核。只读底层保持不变。该阶段未接入 XNU 写路径。
- `uboot/frozen_stage.rehearse` 使用原厂几何和匿名模拟盘。先复核源文件所有物理区段，依次演练分区、写入内容、提交位图、回读及最后写盘头。模拟中断不会模拟真实擦除、控制器掉电或 Android 重置。
- `uboot/frozen_gate.defines` 根据已经核验的配对生成五项 UEFI 参数。`verify_pair` 核对构建记录、压缩流、启动内容和 78 处存储采样。诊断版将日志留在内存，拒绝存储写入。模拟检查结束后不执行内核。

## rc17 隔离写入与恢复

原版检查仍强制只读。显式选择 `uboot/rehearse_live.py compile` 后，只有独立核验两份签名、底层全部物理区段、卷分配和原始事务号，才会将内存试验驱动与 XNU 挂载代码做部分链接。此命令不生成安装包。

- `IcelandTrialDriver.h` 串行处理注册表绑定、撤销和读写。先验证 System 和 Preboot 角色，再按 Data、VM 的顺序允许试写。仅查询设备名、摘要或归属不能开放写入。基础盘的写入和同步调用仍然失败。
- `IcelandTrialDisk.h` 将 512 字节扇区转换为 4 KiB 页。所有读取先查询当前版本，包括原盘位图中的空洞。只允许主容器内未受保护的区域。内存试验最多同时保留 16,384 个页面版本。同一批次重复写入同一页时复用暂存位置。旧版本一直保留到检查点验证完成，提交后再回收。离线重放仍按写入顺序保留每条记录。同步仅保证内存操作顺序。错误、容量耗尽或撤销都会终止本次试验。
- `IcelandLiveView.h` 逐一复核描述符、四个卷头和主容器头。共享模式允许同一检查点推进 Data、VM 或两者。离线恢复只接受已经干净卸载的单卷批次，按单卷规则和共享规则分别重放。不可把混合批次标成单卷。
- `live_journal.py` 为每次尝试创建新记录，依次同步文件和目录，再回读整条历史。只有外部调用方确认的记录才可用于恢复。失败的尝试保留供排查，不自动选取或清理。每批最多 16,384 条，整链最多 64 批、65,536 条。外部记录的校验和只用于发现损坏。

在 `scripts/installer` 下用 Bash 操作私有普通文件。沿用前述只读试编参数。所有输入须来自同一个离线实验，预期值须独立保存。以下示例只演示编译和重开已确认的记录。

```sh
set -euo pipefail
umask 077
args=(--installed "$CLONE" --mapping "$MAP" --manifest "$ENVELOPE"
      --index "$INDEX" --index-manifest "$INDEX_ENVELOPE"
      --anchor "$PUBLIC_ANCHOR" --anchor-sha256 "$ANCHOR_SHA256"
      --generation "$GENERATION" --container "$CONTAINER_UUID" --xid "$EXACT_XID")
python3 -B uboot/rehearse_live.py "${args[@]}" compile --tree "$TREE" --reference "$ERHAI"
python3 -B uboot/rehearse_live.py "${args[@]}" check --disk "$LOGICAL" --directory "$LAB/pages" \
    < "$ACCEPTED" | cmp - "$ACCEPTED"
```

`append` 用同样的逻辑盘和私有目录，另需 `--role Data` 或 `--role VM`、`--trace` 和独立的 `--trace-sha256`。输入按顺序保存每次写入的 8 字节小端逻辑页号和 4096 字节页内容。首次实验只对全新空目录使用 `--new`，后续从标准输入读取外部保管的已确认记录。标准输出只返回候选，必须单独核验，再由调用方串行比对上一份确认值并持久提交。禁止覆盖唯一可信记录，禁止根据目录内容选择恢复点。

## 首装临时区和中断复核

以下代码只适用于已经独立授权并核验备份的新装事务。现有双系统、历史安装、只读向导、离线演练和旧版清除 Android 的入口都不能调用它。当前向导尚未签发统一盘写入权限。

1. 在可信 Linux ARM64 构建机上运行 `uboot/build_verified_runtime.py`。它把验签和接收代码一起编译，校验来源、架构和依赖。运行时从受信启动记录取得独立摘要，只能选定一次。不得从下载目录或临时区取得期望值。
2. `uboot/cache_target.stage_from_apple` 是本地工作进程的入口。先验证来源、授权、账户、签发者和工具，再独占新建的 300 GiB 分区。`iceland_volume_loop` 核对设备、分区表、B 槽、引导环境和隔离的挂载空间。临时区是相对于该分区起点的第 64 到 128 GiB，含起点、不含终点。格式化前读取全部 64 GiB，发现未知内容就停。不得使用旧安装路径的地址或末尾余量。
3. 下载需单独允许。系统组装后核对检查点、盘身份和两份签名。完整物理索引不得与临时区相交。接收时先留空卷头，写完核验全部签名段。卸载并解除 loop 绑定后再验一次，才可清理已授权的空洞。最后写卷头、同步、回读。读缓存回收提示不能证明硬件断电后数据完整。
4. 中断后一律停止自动重试。若最后一次同步结果不明，可用 `uboot/cache_inspect.check` 复核静止的普通文件副本。它需要独立保存的签发范围和物理索引摘要。无法确认时不能重写卷头或假定副本可以启动。

在本目录执行以下合成测试，无需连接平板。

```sh
python3 -B -m unittest test_iceland_volume_loop test_iceland_volume_cache
cd uboot
python3 -B -m unittest test_verified_runtime test_cache_handoff test_cache_stage \
    test_cache_native test_cache_target test_cache_install test_cache_inspect
```

匿名稀疏盘测试模拟挂载状态。仍需验证真实 Linux 挂载、首装授权、独立凭据保管、首次登录、持久存储与机身回退。不得把模拟结果或校验结果当作这些步骤的授权。

## 启动仍待接通

内存试验只验证已知 Linux 写入顺序。尚未在真机确认 macOS APFS 的事务顺序、卷挂载和缓存行为。断电后内存变化会丢失。离线日志不能自动替代机身存储，还需独立的设备信任来源、跨重启防回退、共享元数据归属和实际断电恢复测试。不能使用未证明归属的尾部空间。保持 `boot_authorized=false` 和 `device_tested=false`。

`uboot/system-disk.patch` 仅应用于固定基线的临时构建副本。配合 `IcelandSystemDisk.h` 和 `iceland-system-ufs.patch` 测试单个 NativeRamBlock 的 UFS 边界和位图重开。禁止与旧版独立 Data 补丁叠加。旧版 XNU 仍按三个只读窗口核对根卷和缓存，使用不同的挂载路径。新盘必须把系统卷、Preboot、设备身份、共享元数据和可信内容绑定，并在整个使用期间执行写保护。不能用固定 UUID、占位摘要或无条件放行代替核验。实际系统启动之前，仍须验证根卷认证、缓存加载、Data 挂载、新版引导配对、备份恢复和机身回退。
