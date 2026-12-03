# GitHub 发布命令

本地仓库已初始化并提交：`D:\rev\Nodemotion\GodotUnpacker`

## 1. 在 GitHub 网页创建仓库

打开 https://github.com/new

- Repository name: `GodotUnpacker`
- Description: `Encrypted Godot 4.4+ resource recovery tool (Python + Rust)`
- **不要**勾选 "Initialize this repository with a README"（本地已有）
- License: 选 GPL-3.0（本地已有 LICENSE 文件，选不选都行）
- 点 Create repository

## 2. 推送

创建后，GitHub 会显示仓库地址。执行：

```powershell
$git = "D:\WorkBuddy\resources\vendor\PortableGit\cmd\git.exe"
cd D:\rev\Nodemotion\GodotUnpacker
& $git remote add origin https://github.com/<你的用户名>/GodotUnpacker.git
& $git branch -M main
& $git push -u origin main
```

把 `<你的用户名>` 替换成你的 GitHub 用户名。

推送时会弹出 GitHub 登录窗口（或要求 Personal Access Token）。如果本机没有配置凭据：

1. 打开 https://github.com/settings/tokens
2. Generate new token (classic)，勾选 `repo` 权限
3. 把 token 当作密码输入（用户名填你的 GitHub 用户名）

## 3. 发布 Release（可选）

把编译好的 exe 单独放到 Release，方便用户下载：

```powershell
# 先打个 zip 包
Compress-Archive -Path "D:\rev\Nodemotion\GodotUnpacker\dist\GodotUnpacker-GUI.exe",
                        "D:\rev\Nodemotion\GodotUnpacker\dist\GodotUnpacker-CLI.exe",
                        "D:\rev\Nodemotion\GodotUnpacker\LICENSE",
                        "D:\rev\Nodemotion\GodotUnpacker\README.md" `
                 -DestinationPath "D:\rev\Nodemotion\GodotUnpacker\release\GodotUnpacker-v1.0.0.zip"
```

然后在 GitHub 仓库页面点 "Releases" → "Create a new release" → 上传这个 zip。

## 推送前检查清单

- [x] README 已改为中性表述（无具体软件名、无破解语境）
- [x] LICENSE 为 GPL-3.0
- [x] README 署名 GodotTool 作者与来源
- [x] `.gitignore` 排除了 `target/`、`build/`、`__pycache__/`
- [x] 只提交源码 + 编译产物（17 个文件，20.4MB）

## 仓库内容

```
GodotUnpacker/
├── README.md              # 中性说明 + GPL 署名
├── LICENSE                # GPL-3.0 全文
├── .gitignore
├── main.py                # Python 入口
├── GodotUnpacker.spec     # PyInstaller 配置
├── patch_gui_subsystem.py # PE Subsystem 修正工具
├── godot_unpacker/        # Python 核心 + GUI
├── rust/                  # Rust 核心 + CLI + GUI
│   ├── Cargo.toml
│   ├── Cargo.lock
│   └── src/
│       ├── lib.rs
│       ├── main.rs
│       └── bin/gui.rs
└── dist/                  # 3 个编译好的 exe
```
