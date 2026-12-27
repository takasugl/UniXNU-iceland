# 独立组件和本地重建

先阅读[分发边界](../../DISTRIBUTION.md)。本页供构建者在私有工作区演练。所有命令从 `scripts/installer` 执行，Python 3.11+、OpenSSL 3 和对应 UniXNU 源码须已就绪。设置 `UNIXNU_ROOT` 指向可信的配套源码目录。以下步骤不发布、不连平板、不写分区。

## 联网时从哪里取

1. Git 提供经审核的代码。平板不执行远程仓库发来的脚本。编译工具、第三方依赖及各自许可单独准备，见 [Linux 构建](linux/README.md)。
2. 安装器只从 `takasugl/UniXNU-iceland` 的固定 GitHub Release 路径获取清单、签名及清单点名的独立组件。首装为 `opd2513-components-first-stable`，续装优先取 `opd2513-components-first-<原清单的 SHA-256>`，引导更新为 `opd2513-components-boot-stable`。Git 提交不会生成 Release。
3. [系统来源检查](iceland_apple.py)使用 Apple 官方服务器的固定 26C5035r 恢复包范围。清除前先核对 BuildManifest。只有用户另行确认清除后，向导才会开始在机身暂存区准备系统卷。账号和密码只交给本地创建流程。
4. [重建器](iceland_rebuild.py)核对清单、签名、机型、布局、版本与每份材料的长度和摘要。它在本机链接内核集合、生成 FAT32 ESP、组合引导载荷，最后逐项比对结果与签名清单。缺件、输入变化或结果不符时停止。没有下载整包的后备地址。

**当前限制**　没有可供普通用户完成首装的签名发行版。开发助手只带工具时停用联网首装。系统卷下载逻辑不会自动补齐以下私有输入。旧驻留环境也不能凭一次联网更新取得新的私有 UEFI。普通用户仍需等待配套组件、许可核验、完整首装基线和实机验收。

## 文件分组

准备互不重叠的私有目录，使用普通文件、准确的文件名及单一硬链接。目录内多余项目也会导致失败。所有构建和签名目录都要留在仓库与同步盘外。

| 组别 | 输入 |
| --- | --- |
| 两种流程都需要 | `kernel.macho`、`KernelCache`、`kernel.macho.adt`、`kernel.macho.trustcache`、`kernel.macho.gpuaddon`、`scratch-data.img`、`unixnu.toml`、`BootShim`、`UEFI.fd` |
| 仅首装 `first` | 私有 `loader.gz` 和 `resident.img` |
| 仅内核与驱动更新 `boot` | 本机 `board.dtb` |

- `kernel.macho` 是独立的 arm64 内核，`KernelCache` 必须是本版系统的本地缓存。禁止把链接完成的集合再作为输入。`scratch-data.img` 是配套干净基础卷。不得使用已登录的 Data。
- 独立候选只允许从 `BootShim`、`unixnu.toml`、`kernel.macho.adt`、`kernel.macho` 选出一个已审核的非空子集。**名字在列表中不等于可以发布。** 每个文件均需来源、完整提交号、许可、实际摘要和人工复核。ADT 仅接受固定摘要且标识字段清零的模板。包含触控固件、第三方扩展、个人路径或分析运行库的内核应拒绝。既有 plus37 内核不可公开。
- 剩余材料全部放在 `LOCAL`，与 `REVIEWED` 合起来恰好是对应流程所需的完整集合。首装助手构建参数 `--local-parts` 指向首装私有目录。驻留环境构建使用更新私有目录，且必须符合 192 MiB 的驻留上限。超限则停止。不要把私有输入转移到公开集合来减小体积。
- 机身目录分别是 `/opt/iceland-private/first` 和 `/opt/iceland-private/boot`。不同版本可能需要重新构建本地环境。除非经过验证，不要假定不同 Python、压缩库或编译环境的输出逐字节相同。

## 本地构建顺序

先按[首装构建说明](uboot/README.md)准备干净基线、数据策略、独立内核和干净 ADT。`OUT` 是已有的私有目录，以下输出必须尚不存在。`LINK_INPUTS` 只含 `kernel.macho` 和 `KernelCache`。`ESP_INPUTS` 包含两者以及表中 ADT、trustcache、gpuaddon、基础卷和 TOML。`PACK_INPUTS` 再增加对应的 BootShim 和 UEFI。

```sh
set -eu
umask 077
python3 -B components_export.py link --source "$LINK_INPUTS" --out "$OUT/linked.macho"
python3 -B components_export.py esp --source "$ESP_INPUTS" --out "$OUT/ESP.img"
python3 -B uboot/uefi_flags.py "$OUT/ESP.img"
```

将五项输出用于配套的首装 UEFI 构建，先核对 [UEFI 补丁基线](uboot/uefi_flags.py)。这是独立的编译步骤。改变 ESP 后重新生成定义并重建 UEFI。封装器只能验证基本格式，无法证明固件实际编入了相应的 CRC 和偏移。未完成配套验收时禁止安装。

```sh
python3 -B components_export.py pack --source "$PACK_INPUTS" --out "$OUT/BootShim.gz"
```

首装的 `build_firstboot.py` 使用 `--kernel "$OUT/linked.macho"`、`--packed "$OUT/BootShim.gz"` 和相同的干净基础卷。输出中的 `loader.gz` 进入私有目录，配套驻留包以 `resident.img` 命名。旧版已装机更新须核对旧 Data 策略，用 `--legacy` 构建 ESP、封装和导出，不能套用首装的 ADT 参数。禁止使用旧设备输入假冒首装。

## 独立审核、离线演练

`RECORD` 是本地人工审核记录。下面只示意字段，示例占位值无法通过校验。每项审查都应能追溯到构建代码、原作者、版权声明、许可依据、关联依赖以及可复现的独立构建。未完成审核不得写入 `reviewed` 为真。

```json
{
  "kind": "first",
  "approved": {
    "unixnu.toml": {
      "source": "https://github.com/owner/repository",
      "commit": "<40 lowercase hexadecimal digits>",
      "license": "<reviewed license identifier>",
      "sha256": "<64 lowercase hexadecimal digits>",
      "reviewed": true
    }
  }
}
```

签名端和复核端使用独立可信的密钥来源。私钥仅在签名端，权限设为 `0600`。不要从待核验目录获取公钥。将 `CANDIDATE` 指向单独的新目录，`PRIVATE_RESULT` 放在另一处私有目录。不要对整个工作目录操作。

```sh
python3 -B components_export.py export --kind first --record "$RECORD" \
    --local "$LOCAL" --reviewed "$REVIEWED" --key "$SIGNING_KEY" --out "$CANDIDATE"
python3 -B components_export.py audit --kind first --record "$RECORD" \
    --source "$CANDIDATE" --key "$VERIFICATION_KEY"
python3 -B components_export.py rebuild --kind first --source "$CANDIDATE" \
    --local "$LOCAL" --key "$VERIFICATION_KEY" --out "$PRIVATE_RESULT"
```

更新时改用 `--kind boot`，仅 `export` 需要额外的递增 `--version`。离线演练不更改版本下限，实际应用更新时还须通过机身版本、Data 身份和试启动检查。

`CANDIDATE` 只包含 `manifest.json`、`manifest.sig`、`recipe.json`、`recipe.sig` 与获准的组件。`ICEPART1` 绑定私有输入的长度与摘要，清单本身也要复核其信息披露范围。`audit` 检查精确集合和签名，无法替代法律或人工来源审查。提交钩子不覆盖网页上传。每次候选变更后必须重新审核。上述工具没有上传功能。

**`PRIVATE_RESULT`、`uboot/sign_first.py` 和 `iceland_sign.py` 的输出一律留在本地。** 离线演练应验证缺件、篡改、额外附件和签名中断均会停止。通过演练只表明签名和组装自洽，首次进入桌面、断电恢复和实际回退需要在有授权的设备上单独验收。
