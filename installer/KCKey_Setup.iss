; KC-Key 安装脚本（Inno Setup 6）
; 编译：ISCC.exe installer\KCKey_Setup.iss
; 特点：默认装到 D 盘、不创建任何快捷方式、自动注册右键菜单、卸载干净

#define AppName "KC-Key 文件加密"
#define AppVer "1.3.1"
#define AppExe "KCKey.exe"
#define AppPub "zgs7157"
#define AppURL "https://github.com/zgs7157/KC-Key"

[Setup]
AppId={{7C3A9F21-5B4E-4D8A-9E61-2F0C4A6B7D18}
AppName={#AppName}
AppVersion={#AppVer}
AppVerName={#AppName} {#AppVer}
AppPublisher={#AppPub}
AppPublisherURL={#AppURL}
AppSupportURL={#AppURL}/issues
AppUpdatesURL={#AppURL}/releases
DefaultDirName=D:\APP\KC-Key
DefaultGroupName=KC-Key
DisableProgramGroupPage=yes
DisableDirPage=no
AllowNoIcons=yes
PrivilegesRequired=lowest
OutputDir=..\dist
OutputBaseFilename=KC-Key_Setup_v{#AppVer}
SetupIconFile=..\kc.ico
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=6.1sp1

[Languages]
Name: "cn"; MessagesFile: "compiler:Languages\ChineseSimplified.isl"

[CustomMessages]
cn.CreateDesktopIcon=创建桌面快捷方式（本安装包默认不创建）
cn.LaunchApp=立即启动 KC-Key

[Tasks]
; 故意不提供“创建快捷方式”任务：按用户要求，任何时候都不建快捷方式

[Files]
Source: "..\KCKey.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\kc.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\kcterm.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\使用说明.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Registry]
; —— 右键菜单（HKCU，无需管理员；卸载时自动清除）——
Root: HKCU; Subkey: "Software\Classes\*\shell\KCKeyEncrypt"; ValueType: string; ValueName: ""; ValueData: "KC 加密（→ .KC）"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\*\shell\KCKeyEncrypt"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\{#AppExe}"""; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\*\shell\KCKeyEncrypt\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#AppExe}"" -encrypt ""%1"""; Flags: uninsdeletekey

; —— .KC / .KFC 文件关联（双击即解密，两个后缀都认）——
Root: HKCU; Subkey: "Software\Classes\KCKey.EncFile"; ValueType: string; ValueName: ""; ValueData: "KC 加密文件"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\KCKey.EncFile\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: """{app}\{#AppExe}"",0"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\KCKey.EncFile\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#AppExe}"" -open ""%1"""; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\KCKey.EncFile\shell\KCKeyOpen"; ValueType: string; ValueName: ""; ValueData: "KC 解锁打开（关闭后自动上锁）"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\KCKey.EncFile\shell\KCKeyOpen"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\{#AppExe}"""; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\KCKey.EncFile\shell\KCKeyOpen\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#AppExe}"" -open ""%1"""; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\KCKey.EncFile\shell\KCKeyDecrypt"; ValueType: string; ValueName: ""; ValueData: "KC 解密（还原为原文件）"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\KCKey.EncFile\shell\KCKeyDecrypt"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\{#AppExe}"""; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\KCKey.EncFile\shell\KCKeyDecrypt\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#AppExe}"" -decrypt ""%1"""; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\.KC"; ValueType: string; ValueName: ""; ValueData: "KCKey.EncFile"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\.KFC"; ValueType: string; ValueName: ""; ValueData: "KCKey.EncFile"; Flags: uninsdeletekey

[Run]
; 装完立刻让资源管理器按新关联处理（否则要注销/重启才认 .KC）
Filename: "{app}\{#AppExe}"; Parameters: "--register ""{app}\{#AppExe}"""; Flags: runhidden nowait; StatusMsg: "正在注册文件关联…"
Filename: "{app}\{#AppExe}"; Description: "{cm:LaunchApp}"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
Type: filesandordirs; Name: "{app}\logs"
