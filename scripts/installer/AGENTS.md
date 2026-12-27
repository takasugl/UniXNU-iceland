```sh
# Iceland 安装与维护向导 · AI 编程指引
# 作用范围为 scripts/installer 及其子目录。以下命令从仓库根目录执行。
# 修改前先根据问题选择入口，沿调用链定位原因。先补回归测试，再改实现。

set -eu
cd scripts/installer

# 开机选择菜单
# uboot/Artwork.swift 负责绘制，uboot/opd_menu.c 负责焦点、按键、倒计时和选项映射。
# 调整项目顺序时，同时核对 choice_name、opd_default_index 和 opd_set_choice。
# 正常启动默认选 macOS。保持 Android、Bootloader 和维护入口各自的路由。
# uboot/maint.inc 中 ice_next 选择启动版本，ice_rescue 处理维护入口。
python3 -B uboot/test_env.py
python3 -B uboot/test_maint.py
python3 -B uboot/test_adt.py

# 触控向导
# tablet.py 中 App.draw 定义可点击区域，App.tap 和 App.action 负责处理输入。
# App.start 启动任务，App.work 执行任务，App.receive 在界面线程更新状态。
# App.chrome 通过 REBOOT_RECT 固定右上角的退出入口。返回键只负责导航。
# 复用 App.overview 与 App.versions 原地展示状态，不添加详情页或二级设置。
# 翻页后旧触点不得触发新动作。重启需要在确认区重新按住两秒并松开。
# iceland_screen.py 中 Screen.poll 使用单调时钟。长按必须在确认框显示后开始。
# 补测短按、连点、拖出、多指、取消和忙碌状态。检查失败时原地展示原因。
python3 -B -m unittest test_tablet test_iceland_screen

# 首次安装逻辑
# linux/portable.py 负责 build 和 launch，真正的设备操作统一经过 linux/start.py 的 _send。
# 联网首装从 iceland_install_ui.process 调用 iceland_online.process。
# _inputs 两次验证来源和机型。iceland_local.install 负责备份、恢复和写入顺序。
# iceland_apple.prepare 负责获取与校验。iceland_account.prepare 在本机创建账户。
# 不要把账户输入转入进度消息、错误、诊断、联网请求或命令行。
# iceland_adt.require_template 校验占位。两条启动路径只能在校验后调用 ice_first_adt。
# iceland_rebuild.validate 同时限定输入集合和目标版本。iceland_components.validate 负责双向检查。
# iceland_link.sources 固定本地工具。components_export.audit 检查核心逻辑和审核决定。
# 测试拒绝未审核项、配置变更、集合缺失、额外内容、中断恢复和本地重建。
python3 -B -m unittest test_iceland_components test_iceland_esp test_iceland_rebuild
python3 -B uboot/test_uefi_adt.py
python3 -B -m unittest test_iceland_apple test_iceland_account test_iceland_local test_iceland_adt
# linux/install.py 从 guided 进入 wizard，先调用 inventory。linux/prepare.py 负责来源检查。
# linux/start.py 的 check 与 _send 分开。默认只走 check。
# iceland_install_ui.py 的 process 经 iceland_fresh.py 调用 iceland_transaction.py。
# 原厂识别失败时禁止切换到清除流程。每次重入都必须验证原始记录和用户确认。
# iceland_stock_gpt.py 的 state 只接受 _STEPS 的已知顺序。修改时补测每个中断点。
python3 -B -m unittest test_install_assistant test_prepare test_start
python3 -B -m unittest test_iceland_stock_gpt test_iceland_fresh test_iceland_transaction
python3 -B -m unittest test_iceland_clean test_iceland_media test_iceland_firstboot
python3 -B -m unittest test_iceland_origin test_iceland_install
python3 -B uboot/test_data_policy.py

# 统一盘离线演练
# iceland_volume_prepare.prepare 串联卷组构建、挂载检查与独占提交。
# iceland_volume_map.inventory 生成范围表，verify_store 独立复算。不可用本地结果授予启动权限。
# iceland_volume_update.rehearse 只允许演练。iceland_probe._reject_unified 保持旧流程隔离。
# 覆盖保留区、异常中断、位图增长、旧布局拒绝、验证失败和重试。
python3 -B -m unittest test_iceland_store test_iceland_volume test_iceland_volume_files
python3 -B -m unittest test_iceland_volume_mount test_iceland_volume_prepare test_iceland_volume_map
python3 -B -m unittest test_iceland_volume_update test_iceland_volume_transaction
python3 -B uboot/test_system_disk.py
python3 -B uboot/test_volume_map.py

# 从 iceland_volume_cache.prepare_from_apple 追踪到 _workspace 和 _prepare。
# 恢复时先核对所有权、目录身份、锁和完整集合。不可清理不明内容。
# 从 volume_binding.bind 追踪到 frozen_gate.verify_pair。使用独立期望值。
# frozen_stage.rehearse 仅处理匿名模拟。保持诊断与实际操作入口隔离。
python3 -B -m unittest test_iceland_volume_cache test_iceland_volume_esp
# cache_target.stage_from_apple 经 cache_handoff.transfer 调用 cache_native.Receiver。
# 从 iceland_volume_loop.workspace 到提交都必须独占目标。核对完整区间、备份和独立授权。
# 先验证所有行，再解除挂载并复核。提交状态不明时只允许 cache_inspect.check，禁止重试写入。
python3 -B -m unittest test_iceland_volume_loop
(cd uboot && python3 -B -m unittest test_verified_runtime test_cache_handoff test_cache_stage \
    test_cache_native test_cache_target test_cache_install test_cache_inspect)
python3 -B linux/test_mac_launcher.py
for name in volume_binding live_view frozen_stage frozen_gate ram_log link_frozen_ram
do
    python3 -B "uboot/test_$name.py"
done

# 统一盘的只读启动检查
# 保持顺序为校验来源、检查当前卷位置、逐段核对、再查卷位置。
# 校验过程中冻结视图，任何一步失败均不得靠旧状态继续。
# 内存演练中检查位图增长、受保护范围、重开和重定向。禁止依据演练结果授权挂载。
# 保留 iceland_verified_apfs_role 的强制依赖，禁止用常量或占位逻辑替代。
python3 -B uboot/test_volume_verifier.py
python3 -B uboot/test_checkpoint.py
python3 -B uboot/test_boot_audit.py
python3 -B uboot/test_transition.py
python3 -B uboot/test_write_batch.py
python3 -B uboot/test_binding.py
python3 -B uboot/test_media_scan.py
python3 -B uboot/test_xnu_mounts.py
# signed_map.verify 先验证来源、代次和容器，再验证每一块和完整结构。
# rehearse_signed_boot.rehearse 复核卷分配和实时检查点后才能试编。无未签名降级。
# 保留原始根认证。额外检查选定设备、实际挂载设备、只读 System 身份与撤销状态。
# 默认路径保留未解析的强依赖。只有独立验证过两份签名才能进入只读试验。
python3 -B uboot/test_signed_map.py
python3 -B uboot/test_signed_boot.py
# 从 rehearse_frozen_boot.verify 追踪到 validate、compile_chain 和 pair。
# 逐次核对读取内容。观察和授权共享撤销状态，observe 不能推进根卷授权。
# frozen_vfs.transform 只能增加检查，打开前后均须复核实际根卷。
# 拒绝写入。不得根据编译结果推断可启动或允许修改设备。
for name in frozen_store frozen_reader frozen_session frozen_driver frozen_audit frozen_boot frozen_vfs link_frozen_kernel
do
    python3 -B "uboot/test_$name.py"
done
# iceland_observed_apfs_role 仅核对设备归属。不得用它代替 iceland_verified_apfs_role。
# 保持 begin 与 stop 串行。scan 必须在锁外进行，返回后检查是否已撤销。
# 核对共享元数据的前后状态时，不得推断中间写入顺序或断电恢复结果。
# Batch 的 begin、reserve、finish、seal 共用外部锁。任何写入失败均使本批失效。
# seal 前重新读取原始事务号。逐卷执行 validVolumeAdvance 后才能进入恢复演练。
# replay 必须使用独立的当前凭据。先预检所有目标，再依次同步内容、位图和主卷头。
# 保留跨阶段回读和重开检查。中断测试只允许使用新建的私有副本。

# 仅离线验证统一盘的写入顺序。默认只读路径与内存试验必须隔离。
# 从 rehearse_live.run 跟到 live_native.checked、live_recovery、live_journal。
# 外部独立保管已确认的记录。退出、重试或损坏时不得自行选择最新记录。
# TrialDisk.transfer 先查变更再查下层。仅在完整核验后推进共享事务。
# 复核停用后命中缓存、重复写入、部分扇区、混合事务和中断。
# 不得由实验结果推导安装、持久写入或启动权限。
for name in page_delta trial_disk trial_driver live_native live_journal live_recovery rehearse_live
do
    python3 -B "uboot/test_$name.py"
done

# 设备检查与状态转换
# 从 App.automatic 追踪到 iceland_probe.py 和 iceland_layout.py。
# iceland_center.py 的 Store.inspect 读取状态，Store._gate 独立检查操作前提。
# 检查失败就停止。不得根据按钮是否可用来推断操作权限。
# Store.stage 只准备一次试用。Store.finish 必须区分确认、取消与回退。
python3 -B -m unittest test_iceland_layout test_iceland_probe test_iceland_center test_iceland_update

# USB 诊断与无线
# linux/usb_client.py 的 request 与 iceland_diag.py 的 exchange 共用命令编号。
# iceland_ncm.py 限定接口，iceland_health.py 只返回汇总，iceland_wifi.py 负责无线状态。
# 诊断权限独立于维护操作。禁止任意命令执行，禁止把诊断结果当成操作授权。
# 保持请求方认证和响应字段白名单。测试只使用模拟接口和本地 socketpair。
python3 -B -m unittest test_usb_client test_iceland_diag test_iceland_ncm test_iceland_health test_iceland_wifi

# 提交前只选择经过复核的代码改动。从仓库根目录核对已暂存的差异。
# 检查失败时停止。不得关闭钩子、跳过验证或自行变更检查规则。
cd ../..
test "$(git config --get core.hooksPath)" = .githooks
git diff --cached --check
python3 -I -B tools/source_guard.py --staged

# 提交后先确认目标分支原来的提交号 BASE。对新分支使用四十个零。
# 每次推送前重新检查完整范围，仅允许已授权的仓库和分支。
python3 -I -B tools/source_guard.py --tree HEAD
python3 -I -B tools/source_guard.py --range "${BASE:?请先核对目标分支}" HEAD
```
