# OPD2513 代码与分发边界

本项目由社区独立维护。Apple、一加、OPPO 和 Qualcomm 未授权本项目代表其发布产品。文中产品名称只用于说明兼容性。本页适用于提交代码的人、代为操作的 AI，以及准备发行候选组件的人。

## 三个位置各放什么

| 位置 | 允许的内容 | 放行条件 |
| --- | --- | --- |
| Git 仓库 | 可公开的源代码、补丁、构建描述、设备树、文档、合成测试和依赖摘要 | 人工复核来源和许可，运行提交与推送检查 |
| 独立候选目录 | 两份清单及签名，加上逐项审核通过的独立组件 | 通过[组件审核与本地重建](scripts/installer/COMPONENTS.md)，确认再分发权和对应源码义务，另行获得发布授权 |
| 所有者的私有工作区 | 自有设备输入、已获许可的系统材料、私有构建工具和最终组装结果 | 只在本地使用，放在 Git、共享目录和云同步范围之外 |

**禁止上传** Apple 系统文件、恢复包、系统内核缓存、链接后的内核集合、组合引导载荷、带设备固件的启动助手、整盘或分区镜像、私有扩展、个人数据卷、备份、设备日志、网络配置、账户资料、凭据和密钥。此要求也适用于 Git LFS、Release、Actions 产物与缓存、PR、Issue、截图、粘贴服务和发送给第三方的 AI 上下文。改名、压缩、切片、编码或转成源代码数组都不改变其性质。不要把原始日志粘贴到报错记录里，请给出脱敏后的复现步骤和合成测试。

历史中已有的一份上游启动记录和一份 U-Boot 环境源码按路径、权限及 Git 对象精确识别。不要添加新记录，也不要自动刷新豁免。发现误传时立即停止继续推送，私下通知维护者。凭据若可能外泄，应立即撤销并轮换。后续删除不能收回已上传的内容。

## 每次提交和推送

先审阅 [检查器](tools/source_guard.py) 和 [.githooks](.githooks)，确认来源可信。新克隆不会自动运行仓库中的钩子。已有自定义钩子的项目先整合调用，避免覆盖已有保护。以下命令在仓库根目录执行，要求完整 Git 历史和 Python 3。

```sh
git config --local core.hooksPath .githooks
git diff --cached --name-status
git diff --cached --check
python3 -I -B tools/source_guard.py --staged
python3 -B tools/test_source_guard.py -v
```

只暂存亲自检查过的明确路径。逐项审阅暂存差异、提交信息、作者信息、目标分支和远端。提交后、实际推送前执行以下检查。`BASE` 是确认过的目标分支现有提交，新分支用 40 个零。

```sh
python3 -I -B tools/source_guard.py --tree HEAD
python3 -I -B tools/source_guard.py --range "$BASE" HEAD
```

检查器读取 Git 对象。`pre-commit` 检查真实暂存内容，`pre-push` 检查拟推送的每个引用及其新增历史，包括已在后续提交删除的文件。命中规则、工具缺失、范围不明或许可存疑时应停止。禁止 AI 自动绕过检查、修改摘要放行或承诺材料可合法分发。变更检查器时，人工复核差异后同步核对两个钩子的固定摘要和工作流的可信提交。

CI 在数据到达远端后才运行，无法防止首次泄漏。它的执行取决于仓库 Actions 设置和事件所在分支。手工上传附件、直接使用托管 API、未启用或被绕过的钩子均需独立控制。任何发行都需要单独审核和明确授权。推送代码不代表批准发布。

## 来源与许可

- 参考 [yzddmr6 的 2 Pro 项目 v0.16.0](https://github.com/yzddmr6/onepluspad-2pro-macos/tree/99d7077fe9ae0889d7c428395dc91a27b5b6fb83) 的[本地组装说明](https://github.com/yzddmr6/onepluspad-2pro-macos/blob/99d7077fe9ae0889d7c428395dc91a27b5b6fb83/docs/FAQ.md)与[独立预构建组件检查](https://github.com/yzddmr6/onepluspad-2pro-macos/blob/99d7077fe9ae0889d7c428395dc91a27b5b6fb83/tools/build-support/prebuilt.py)。OPD2513 的分区、引导与恢复策略按本机独立实现。
- 新安装器 Python 代码多采用 BSD-2-Clause-Patent，具体以文件头为准。[U-Boot 相关代码](scripts/installer/uboot/COPYING)包含 GPL-2.0-or-later。外部参考项目的 `tools/apple_aea.py` 标注 GPL-2.0-only，保留作者声明及许可要求。[UniXNU](https://github.com/UniXNU/UniXNU) 的 XnuPrelink 随附 BSD-2-Clause-Patent 许可。Linux、APFS 工具、EDK II、字体、压缩库及其他依赖各有许可，必须逐项复核。
- [XNU](https://github.com/apple-oss-distributions/xnu) 含受 APSL 等条款约束的源码。开源代码的许可并不覆盖 Apple 专有组件。GPL、APSL 与专有代码组合可能存在分发限制。本项目禁止分发组合结果。核实对应源码、补丁、构建脚本、版权声明和许可兼容性后，才可考虑独立组件。
- 设备固件的名称或摘要只描述构建依赖。应从有权使用的本机材料获取，不能从他人安装盘或转储复制。即便独立编译，内核也可能静态嵌入闭源触控固件或个人路径。
- 安装器的系统下载路径指向 Apple 官方服务。**直接从 Apple 获取、只公开代码和在本地完成组装，都不会自动获得使用、协助安装或再分发的许可。** 请先核对适用于实际版本的 [Apple 软件许可](https://www.apple.com/legal/sla/)，尤其是 [macOS 27 第 2.J 条](https://www.apple.com/legal/sla/docs/macOS27.pdf#page=88) 对非 Apple 品牌电脑及协助他人安装和使用的限制。测试版可能另有条款。存在疑问时应暂停并取得权利人许可或专业法律意见。

## English summary

Keep Git limited to reviewed source, build metadata, documentation and synthetic tests. Enable the local hooks and inspect staged objects and the complete outgoing history before every push, including AI-assisted changes. CI runs after upload. Independent component candidates need a signed manifest, a signed recipe, source and licence review, offline verification and separate publication approval. No upload is automatic.

Never share Apple software, linked kernel collections, proprietary firmware, private boot or disk images, backups, logs, secrets or personal data. Fetching materials from an official server and assembling locally do not confer installation or redistribution rights. Check the applicable Apple terms, including restrictions on non-Apple hardware and assistance, and all third-party licences. This community project is independent of the vendors.
