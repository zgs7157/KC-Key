# KC-Key

一个给文件加密码的 Windows 小工具。加密后文件后缀变成 **`.KC`**（旧版 `.KFC` 加密包同样能解开），解密必须输入原来的密码，密码不存明文，只以哈希参与运算。

单文件 exe（约 50 KB），零依赖、不联网、无后台进程、不创建任何快捷方式；安装包附带命令行版 **KC CLI**（`kc.exe`，独立仓库 [zgs7157/KC-CLI](https://github.com/zgs7157/KC-CLI)）。

官网：https://kc-key.pages.dev/ （源码在 `website/`，Cloudflare Pages 托管）

![界面](docs/screenshot.png)

## 特性

- **启动选择框**：每次打开 KC-Key 都会先弹出选择框——「图形化界面版」或「命令行版（KC CLI）」，不记住、每次都问；命令行版打开自带的 **KC CLI 终端**（自研终端，不经过 cmd / PowerShell）
- **命令行版 KC CLI**：独立仓库 [zgs7157/KC-CLI](https://github.com/zgs7157/KC-CLI)，`kc.exe` 单文件控制台程序，Windows CMD 与 PowerShell 通用，与 KC-Key 同一加密格式、双向互通
- **AES-256 加密**：文件内容整段加密，改后缀 / 删后缀都看不到原文
- **密码即钥匙**：`PBKDF2-HMAC-SHA256`（150,000 次迭代）把密码算成密钥，文件里只留 8 字节校验值，不存密码本身
- **防篡改**：尾部 `HMAC-SHA256` 覆盖文件头与全部密文，改动一个字节直接拒绝解密
- **按文件头识别**：靠文件头 `KFCKEY` 判断，不看后缀；`.KC` / `.KFC` 改成 `.docx` 也照样能解
- **可隐藏原文件名**：`.KC` 用随机名，原名加密存在文件内部，解密后自动还原
- **双后缀兼容**：新文件输出 `.KC`，旧版 `.KFC` 一样能解，不用改名也不用重新加密
- **右键菜单**：任意文件右键「KC 加密」，`.KC` / `.KFC` 双击即解密
- **双击临时解锁**：双击 `.KC` / `.KFC` 只输**一次**密码就直接打开原文件，**关闭查看器窗口后自动重新加密上锁**并删掉临时明文（原文件就地更新，改了内容也一并存回）
- **联动 OmniView**：打开时自动找本机 OmniView（`dist\OmniView\OmniView.exe`、`OmniView\OmniView.exe` 等），PDF / Office / 表格 / 文本优先交给它看；找不到或格式不支持时回退到系统默认程序
- **原文件可送回收站**：加密完成后明文不留在原地（可在回收站找回）
- **大文件流式处理**：边读边加密，不占内存；80 MB 约 1.5 秒

## 下载与安装

在 [Releases](https://github.com/zgs7157/KC-Key/releases) 下载 `KC-Key_Setup_v1.3.0.exe`：

1. 双击安装，默认装到 `D:\APP\KC-Key`（没有 D 盘时自行改路径）；`kc.exe` 会一起装进同目录
2. 安装过程自动注册右键菜单和 `.KC` / `.KFC` 文件关联，**不创建桌面 / 开始菜单快捷方式**
3. 卸载：设置 → 应用 → 「KC-Key 文件加密」卸载，右键菜单与文件关联一并清除

不想装也行：直接拿仓库里的 `KCKey.exe` + `kc.exe` 跑，绿色版功能完全一样（右键菜单需要在界面里点「注册右键菜单」）。

## 使用

1. 双击 `KCKey.exe`，先弹出**启动方式选择框**，选择本次要用的版本（每次打开都会问）：
   - **图形化界面版** → 进入加密 / 解密主界面
   - **命令行版（KC CLI 终端）** → 直接打开自带的 `kcterm.exe` 终端窗口，里面敲 `kc` 的子命令；不用 cmd，也不用 PowerShell
2. 图形化界面里选「加密文件 → .KC」，把文件或文件夹拖进列表
3. 输入密码（两次），可点「随机」生成 18 位强密码
4. 点「开始加密」→ 得到一个 `原文件名.KC`

解密时选「解密 → 原文件（.KC / .KFC）」，把文件拖进来、输密码即可还原原文件名。

**临时解锁（双击 `.KC` / `.KFC`）**：弹出「KC-Key 解锁」小窗 → 输入一次密码 → 自动解密到临时目录并用 OmniView（或系统默认程序）打开 → 关闭查看器窗口后自动把文件重新加密回原来的 `.KC` / `.KFC` 并删除明文。查看期间点小窗的「立即上锁」或直接关掉小窗，也会先关查看器再上锁。程序若被异常强杀，下次启动会清理残留的临时明文。

命令行：

```
KCKey.exe -encrypt "文件路径"                打开界面并预填（加密）
KCKey.exe -decrypt "文件路径.KC"             打开界面并预填（解密，.KFC 同样适用）
KCKey.exe -open "文件路径.KC"                解锁并打开，关闭查看器后自动重新上锁（文件关联即用此入口）
KCKey.exe --which-viewer                    探测到的 OmniView 路径写入 %TEMP%\kc_viewer.txt
KCKey.exe --enc <输入> <输出.KC> <密码>       静默加密
KCKey.exe --dec <输入.KC|输入.KFC> <输出目录> <密码>   静默解密
KCKey.exe --register [exe路径]                注册右键菜单与 .KC/.KFC 关联（立即生效）
KCKey.exe --unregister                      注销右键菜单与关联
KCKey.exe --selftest                        自检（加解密往返 / 错密码 / 篡改检测 / 旧 .KFC 兼容）
```

## 命令行版 KC CLI（独立仓库）

命令行版已独立成仓库 [zgs7157/KC-CLI](https://github.com/zgs7157/KC-CLI)，程序是 `kc.exe`（与 KC-Key 同目录，安装包已自带）。Windows CMD 与 PowerShell 通用：

```
kc enc <文件或文件夹...> [-p 密码] [-o 输出] [--hide] [--delete]   加密为 .KC（--hide 隐藏原名，--delete 删源文件）
kc dec <文件.KC|.KFC...> [-p 密码] [-o 输出目录] [--delete]       解密还原（.KC / .KFC 都认）
kc open <文件.KC|.KFC> [-p 密码] [--viewer exe]                  临时解锁：打开 → 关闭查看器后自动重新加密上锁
kc info <文件...>                                          查看加密文件头（不需要密码）
kc gen [长度]                                              生成随机强密码
kc selftest                                                自检
kc [shell]                                                 进入 kc> 交互模式；kc help 查看帮助
```

```powershell
# PowerShell
.\kc.exe enc "D:\docs\报告.docx" -p 'My#Pass123'
.\kc.exe dec "D:\docs\报告.docx.KC" -p 'My#Pass123' -o D:\out
```

```cmd
:: CMD
kc enc "D:\docs\报告.docx" -p My#Pass123
kc open "D:\docs\报告.docx.KC"
```

终端查找顺序：KC-Key 同目录 `kcterm.exe` → 同级 `KC-CLI\kcterm.exe` → `D:\APP\KC-CLI\kcterm.exe` → `PATH`。文件关联（双击 .KC 解密）仍走 `kc.exe`。

## 加密格式

后缀只是名字：`.KC` 与 `.KFC` 是完全相同的格式，只差扩展名；识别一律看文件头魔数 `KFCKEY`。

文件头 52 字节（明文，但参与完整性校验）：

```
"KFCKEY"(6) | 版本(1) | 标志(1) | 盐(16) | 迭代次数(4, 大端) | 密码校验值(8) | IV(16)
```

密文：`AES-256-CBC / PKCS7`，明文开头依次是 `文件名长度(2) + 文件名(bytes) + 文件内容`；文件末尾追加 32 字节 `HMAC-SHA256`（覆盖文件头 + 全部密文）。

密钥派生：

```
master   = PBKDF2-HMAC-SHA256(密码, 盐, 150000, 32)
encKey   = HMAC-SHA256(master, "KFC-ENC")
macKey   = HMAC-SHA256(master, "KFC-MAC")
pwdCheck = SHA256(encKey)[0:8]        // 仅用于快速判断密码是否正确
```

## 自己编译

只用到 Windows 自带的 .NET Framework 编译器，不需要装 SDK：

```powershell
& "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" `
  /target:winexe /platform:anycpu /optimize+ `
  /win32icon:kc.ico /win32manifest:src\app.manifest `
  /out:KCKey.exe `
  /r:System.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll `
  src\KCKey.cs
```

安装包（需要 Inno Setup 6）：

```powershell
& "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" installer\KCKey_Setup.iss
```

## 安全说明

- 没有后门、没有万能密码、没有恢复接口。**忘记密码 = 文件永远打不开**，请务必备份并记牢密码
- 加密保护的是文件内容，挡不住别人删掉你的 `.KFC`；重要数据请自行留备份
- 本工具不做磁盘擦除：如果原文件在机械盘上被删，理论上仍有被恢复的可能，敏感场景建议配合全盘加密

## 许可

GNU General Public License v3.0，详见 [LICENSE](LICENSE)。

## 更新日志

### v1.3.0

新增功能：

- 新增启动方式选择框：每次打开 KC-Key（无参数启动）都会先弹出，可选择「图形化界面版」或「命令行版（KC CLI）」，每次都会询问、不记住选择
- 命令行版改为打开自带的 KC CLI 终端（`kcterm.exe`，自研终端，不依赖 cmd / PowerShell）
- 安装包内置命令行版 `kc.exe`（KC CLI v1.0.0）；未安装安装包时依次在 KC-Key 同目录、`KC-CLI` 目录、`D:\APP\KC-CLI`、`PATH` 中查找
- 启动框内显示 `kc.exe` 的实际路径，并提供 KC CLI 仓库链接
- 命令行版独立成仓库 [zgs7157/KC-CLI](https://github.com/zgs7157/KC-CLI)，与 KC-Key 加密格式双向互通

### v1.2.0

新增功能：

- 双击 `.KC` / `.KFC` 只需输入一次密码即直接打开原文件，关闭查看器窗口后自动重新加密上锁并清理临时明文
- 新增「KC-Key 解锁」小窗：显示打开方式，可「立即上锁」或关窗即锁；明文被编辑过会连同修改一起加密回原文件
- 与 OmniView 联动：自动探测本机 OmniView，PDF / XLSX / CSV / DOCX / PPTX 等格式优先交给它打开（可用注册表 `HKCU\Software\KCKey` 的 `OmniView` 值或环境变量 `KCKEY_OMNIVIEW` 指定路径）
- 文件关联与右键菜单新增「KC 解锁打开（关闭后自动上锁）」，「KC 解密」改为「KC 解密（还原为原文件）」
- 程序异常退出后，下次启动自动清理临时目录里遗留的明文
- 新增命令行开关 `-open` 与 `--which-viewer`

修复问题：

- 修复了一些已知问题
### v1.1.1

新增功能：

- 「注册右键菜单」现在会通知资源管理器刷新，注册完立刻生效，不必注销或重启
- 注册时同时写入 `OpenWithProgids`，`.KC` / `.KFC` 会出现在右键「打开方式」列表里
- 新增命令行开关 `--register` / `--unregister`，安装程序用它自动完成关联注册
- 安装包安装完成后自动执行一次关联注册，双击 `.KC` 不再弹「你要如何打开这个文件」

修复问题：

- 修复了一些已知问题
### v1.1.0

新增功能：

- 加密输出后缀改为 `.KC`，和软件名对齐
- 解密同时兼容 `.KC` 与旧版 `.KFC`：两者是同一格式，靠文件头识别，旧文件不改名、不重新加密就能解
- 右键菜单与文件关联同时挂上 `.KC` 和 `.KFC`，双击任一后缀都能解密
- 自检新增「旧后缀兼容」检查项

修复问题：

- 修复了一些已知问题
### v1.0.0

新增功能：

- 文件加密 / 解密（AES-256-CBC + HMAC-SHA256），加密后后缀为 `.KFC`
- 密码经 PBKDF2-HMAC-SHA256（15 万次迭代）派生密钥，文件内不保存明文密码
- 解密前完整性校验，密码错误或文件被篡改一律拒绝
- 按文件头识别加密文件，改后缀 / 删后缀仍可正常解密
- 支持隐藏原文件名（随机 `.KFC` 名，原名加密存储）
- 支持拖拽文件 / 文件夹批量处理
- 加密完成后可把源文件送入回收站
- 一键注册 / 注销资源管理器右键菜单（HKCU，无需管理员）
- 提供 Inno Setup 安装包，装到 D 盘、不创建任何快捷方式、卸载自动清干净
- 命令行静默加解密与自检接口
- 界面支持高 DPI 清晰渲染，深浅色一致的深色主题
