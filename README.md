# GodotUnpacker

加密 Godot 4.4+ 资源包解包工具。带图形界面，一键从 APK 恢复全部工程资源，纯本地静态处理，不依赖设备或调试环境。

## 功能

- 从 `libgodot_android.so` **静态推导** AES-256 密钥（纯文件分析，无需运行时环境）
- 解密 `assets/assets.sparsepck` 目录与全部资源块（含加密与明文）
- 按原始 `res://` 路径还原文件树
- 可选调用 GDRE 自动反编译 GDScript 字节码
- 图形界面：选文件、进度条、日志、后台线程不卡界面

## 用法

### 推荐：Rust 版（快 20 倍）

`dist/` 下有两个单文件程序，双击即用，不需要 Python：

- **`GodotUnpacker-GUI.exe`** — 图形界面（选文件、进度、日志）
- **`GodotUnpacker-CLI.exe`** — 命令行：`GodotUnpacker-CLI.exe <apk> <输出目录>`

性能参考：一个包含 2954 个资源的 Godot 工程，完整解出耗时约 **2 秒**（Python 版约 45 秒）。

### 图形界面（Python 版）

```powershell
python main.py
```

1. 选择 APK
2. 选择输出目录
3. （可选）勾选 GDRE 反编译并指定 `gdre_tools.exe`
4. 点「开始解包」

### 命令行 / 作为库

```python
from godot_unpacker import core

result = core.analyze("game.apk")
print(result.key.hex(), len(result.resources))

ok, fail = core.extract("game.apk", "output/")
print(ok, fail)
```

## 支持范围

- Godot 4.4+ 使用加密 sparsepck 的 Android 包（arm64-v8a）

是否兼容某个具体工程，取决于它是否使用同一套加密导出方案。工具会明确报错，不会静默产出错误结果：
- `APK 缺少 lib/arm64-v8a/libgodot_android.so` → 非 arm64 或引擎路径不同
- `找不到加密目录块` → 非加密 sparsepck
- `密钥推导失败` → 密钥方案不兼容

## 依赖

```powershell
pip install cryptography
# 反编译功能另外需要 GDRE Tools 的 gdre_tools.exe
```

## 算法来源与许可

密钥推导与资源解密算法移植自：

- **GodotTool** — https://github.com/tingdong105/GodotTool
- 作者：Tingdong
- 许可：GPL-3.0-only

本项目 `GodotUnpacker` 同样采用 **GNU General Public License v3.0 only** 发布，见 [LICENSE](LICENSE)。

感谢 GodotTool 与 GDRE Tools 的作者。若你分发本工具（含修改版），须遵守 GPL-3.0：随附源码、保留版权与许可声明、派生作品同样以 GPL-3.0 开源。

## 免责

本工具用于分析你有权访问的项目。请遵守当地法律与软件许可。
