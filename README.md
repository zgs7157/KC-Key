# KC-Key

一个给文件加密码的 Windows 小工具。加密后文件后缀变成 **`.KFC`**，解密必须输入原来的密码，密码不存明文，只以哈希参与运算。

单文件 exe（约 30 KB），零依赖、不联网、无后台进程、不创建任何快捷方式。

![界面](docs/screenshot.png)

## 特性

- **AES-256 加密**：文件内容整段加密，改后缀 / 删后缀都看不到原文
- **密码即钥匙**：`PBKDF2-HMAC-SHA256`（150,000 次迭代）把密码算成密钥，文件里只留 8 字节校验值，不存密码本身
- **防篡改**：尾部 `HMAC-SHA256` 覆盖文件头与全部密文，改动一个字节直接拒绝解密
- **按文件头识别**：靠文件头 `KFCKEY` 判断，不看后缀；`.KFC` 改成 `.docx` 也照样能解
- **可隐藏原文件名**：`.KFC` 用随机名，原名加密存在文件内部，解密后自动还原
- **右键菜单**：任意文件右键「KC 加密」，`.KFC` 双击即解密
- **原文件可送回收站**：加密完成后明文不留在原地（可在回收站找回）
- **大文件流式处理**：边读边加密，不占内存；80 MB 约 1.5 秒

## 下载与安装

在 [Releases](https://github.com/zgs7157/KC-Key/releases) 下载 `KC-Key_Setup_v1.0.0.exe`：

1. 双击安装，默认装到 `D:\APP\KC-Key`（没有 D 盘时自行改路径）
2. 安装过程自动注册右键菜单和 `.KFC` 文件关联，**不创建桌面 / 开始菜单快捷方式**
3. 卸载：设置 → 应用 → 「KC-Key 文件加密」卸载，右键菜单与文件关联一并清除

不想装也行：直接拿仓库里的 `KCKey.exe` 跑，绿色版功能完全一样（右键菜单需要在界面里点「注册右键菜单」）。

## 使用

1. 双击 `KCKey.exe`
2. 选「加密文件 → .KFC」，把文件或文件夹拖进列表
3. 输入密码（两次），可点「随机」生成 18 位强密码
4. 点「开始加密」→ 得到一个 `原文件名.KFC`

解密时选「解密 .KFC → 原文件」，把文件拖进来、输密码即可还原原文件名。

命令行：

```
KCKey.exe -encrypt "文件路径"                打开界面并预填（加密）
KCKey.exe -decrypt "文件路径.KFC"            打开界面并预填（解密）
KCKey.exe --enc <输入> <输出.KFC> <密码>      静默加密
KCKey.exe --dec <输入.KFC> <输出目录> <密码>  静默解密
KCKey.exe --selftest                        自检（加解密往返 / 错密码 / 篡改检测）
```

## 加密格式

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
