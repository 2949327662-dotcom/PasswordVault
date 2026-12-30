# 密码本 PasswordVault

一个 Windows 本地密码管理小工具，iOS 风格界面，打开即用、无需记主密码。

说实话，随便一个记事本也能保存账号密码……我也不知道为什么就做了这个。好吧，就这样。嗯。啊马特拉斯！！！

> 本项目为个人学习作品，代码主要由 AI 生成、作者人工测试，未经过专业安全审计。欢迎学习参考，但请勿在未经审查的情况下用于重要账号。
> 如果你需要管理重要账号，请优先考虑 KeePassXC、Bitwarden 等成熟方案。

## 功能

- 添加 / 编辑 / 删除 / 搜索账号密码，卡片式流式布局，窗口缩放自动重排
- 邮箱账号输入时自动提示常用邮箱后缀（QQ、163、Gmail、Outlook 等）
- 一键复制账号或密码，15 秒后自动清空剪贴板
- 密码默认隐藏，点击显示
- 完全离线运行，无网络请求、无账号、无云同步

## 安全设计

- 数据使用 **AES-256-GCM** 加密，随机生成 256 位数据密钥（DEK）
- DEK 不以明文落盘，而是用 **Windows DPAPI**（当前用户凭据）包裹后存储
- 数据文件位于 `%APPDATA%\PasswordVault\vault.dat`，把文件拷到其他电脑或其他 Windows 用户下无法解密

### 必须知道的取舍

- **没有主密码**：任何能登录你这个 Windows 用户并打开本程序的人，都能看到全部密码。它防的是「数据文件被拷走」，防不了「电脑被别人直接使用」。请务必给 Windows 账户设置登录密码并锁屏。
- **无法迁移 / 无备份导出**：因为密钥绑定当前 Windows 用户，重装系统、更换电脑或用户配置文件损坏后，数据将无法恢复。目前没有导出功能，请自行评估风险。
- 旧版本（明文 `vault.key`）数据会在首次运行时自动迁移为 DPAPI 保护格式，并删除旧明文密钥文件。

## 运行（源码）

仅支持 Windows 10 / 11，需要 Python 3.10+。

```bash
pip install -r requirements.txt
python vault_qt.py
```

## 打包为 exe

```bash
pip install pyinstaller
pyinstaller --noconfirm --windowed --name 密码本 --icon icon.ico --add-data "icon.png;." vault_qt.py
```

打包产物在 `dist/密码本/`，其中 `_internal` 为运行时依赖，不要提交到 Git 仓库。

## 技术栈

- Python + PySide6（Qt Widgets）
- cryptography（AES-256-GCM）
- Windows DPAPI（ctypes 调用 crypt32）

## 许可

MIT（见 LICENSE）。PySide6 本身遵循 LGPL v3。
