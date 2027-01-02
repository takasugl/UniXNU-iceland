# OPD2513 的 YouNiXNU v0.5 适配

在独立的 [v0.5](https://github.com/zhangxucheng018/YouNiXNU-iceland-public/tree/v0.5) 工作区运行一次 `python3 prepare.py /path/to/workspace`。使用 Python 3.11 或更高版本。脚本复制本维护分支里的光感、亮度标定及测试源码，并给新版组件打补丁。它不下载设备文件，也不操作平板。

保留 v0.5 的输入加速和固定刷新率。触屏与 Pogo 默认分开注册，键盘描述符不再包含第二套触摸集合。沿用原生光感 HID、休眠恢复和亮度曲线，向新版 OPDReadALS 提供同一份采样。用 `iceland-ufs-mq=0` 选择串行存储路径。

## 构建依赖

在 v0.5 工作区的基础上使用以下组件。其余驱动按该版本的组件清单准备。

| 组件路径 | 来源 | 提交 |
|---|---|---|
| external/drivers/ArmCpu | zhangxucheng018/ArmCpu | 83101b095b30e1cf74ca9dc385a6a0189239c94b |
| external/drivers/RamBlock | UniXNU/RamBlock | 00a6e5dd6bb1709e817e13daec7986308cfb6d0f |
| external/kits/XnuPrelinkOPD | UniXNU/XnuPrelink | 0ac4483f0ae82dda136c6fb831e43ddeb7924c30 |

设置 `ICELAND_SHENG_PACKAGE_DIR` 指向 UniXNU-sheng 提交 `d08f67e108e3a123ad42b42c308fbc417da20951` 的 package 目录。设置 `ICELAND_SENSOR_REGISTRY` 指向仓库之外已准备好的本机光感数据。设置 `ICELAND_ATH12K_MODULE_DIR` 指向已准备的 Ath12kWifi 源码目录。在 macOS 上使用 Xcode 时可设置 `CCC_OVERRIDE_OPTIONS="# +-Wno-unknown-warning-option"`。在 v0.5 工作区使用 `lunch uni_iceland-macos27-reference` 和 `m -j12 kernel`。

## GPU 页大小

OPD2513 开启 `ICELAND_VM16K` 后，XNU 使用 16 KiB 逻辑页，CPU 翻译粒度为 4 KiB。Adreno840 构建时在输出目录内适配 Adreno740 的 CPU 探测代码，保留原始依赖。检查覆盖内核页大小、硬件粒度、MMU 状态与页表对齐。未启用 VM16K 的构建沿用通用检查。

已有旧版适配的工作区可在根目录执行 `git apply --check /path/to/gpu.patch` 和 `git apply /path/to/gpu.patch`。完整运行新版 `prepare.py` 后无需重复应用。持久日志中的 `[gpu-init]` 记录页大小、初始化阶段和 Metal 注册结果。

## Wi-Fi DMA 映射

在已完成适配的工作区根目录执行 `git apply --check /path/to/wifi-dma.patch` 和 `git apply /path/to/wifi-dma.patch`，再重建内核。补丁保留 128 MiB 物理范围和总线地址，把 CPU 访问窗口限制为 4 MiB，并通过内核的 `kmem_io` 写合并映射避免耗尽 IOKit 的数据共享虚拟地址区。物理页仍使用原有的 `iceland-wifi-dma-normal-nc.patch`。可从工作区执行 `python3 /path/to/test_wifi_dma.py` 检查窗口边界、不连续地址和到达映射上限时的失败处理。

## 可选的 Metal 库读取检查

在已完成适配的工作区根目录执行 `git apply --check /path/to/metallib-probe.patch`，再执行 `git apply /path/to/metallib-probe.patch` 并重建内核。该补丁独立于 `prepare.py`，仅用于定位 WindowServer 启动失败。

GPU 监测线程在第 3 和第 7 次采样时检查 decmpfs 类型 8 的解压服务。仅在首次检查未就绪时请求加载已预链接的 AppleFSCompressionTypeZlib，并限时等待服务发布。两次采样均只读打开 `QuartzCore.framework/Versions/A/Resources/default.metallib`，请求文件属性和前 4 字节。持久日志中的 `[gpu-lib]` 给出服务状态、大小、标志、错误码、未读字节数和文件头类别。探测使用内核上下文，读取成功也需要另行确认 WindowServer 的实际加载结果。测试结束可用 `git apply -R /path/to/metallib-probe.patch` 撤销。

## 验证

在工作区根目录执行以下检查。实机另行验证触屏、环境光变化、休眠唤醒和 Wi-Fi。

```sh
export ICELAND_SHENG_PACKAGE="$ICELAND_SHENG_PACKAGE_DIR"
python3 -m unittest discover -s external/drivers/IcelandAudio/sensors/tests
python3 -m unittest discover -s external/drivers/IcelandPower/tests
python3 /path/to/ports/younixnu-v0.5/test_touch.py
python3 /path/to/ports/younixnu-v0.5/test_gpu.py
```

本机启动配置使用 `offline-hid-input=1 touch-hid=1 touch=4 pogo-kbd=4 adsp=3 audio=3 backlight=1 iceland-ufs-mq=0`。光感和 Wi-Fi 的 DMA 区域必须保留。沿用原 Data 之前应核对本机分区范围和卷标识。
