# KC-Key 一键构建：图标 → 主程序 → 安装包 → 自检
# 用法：pwsh -File build.ps1
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) { throw "找不到 C# 编译器：$csc" }

if (-not (Test-Path (Join-Path $root 'kc.ico'))) {
    & pwsh -NoProfile -File (Join-Path $root 'gen-icon.ps1')
}

Write-Host '==> 编译 KCKey.exe'
& $csc /nologo /target:winexe /platform:anycpu /optimize+ `
    /win32icon:(Join-Path $root 'kc.ico') `
    /win32manifest:(Join-Path $root 'src\app.manifest') `
    /out:(Join-Path $root 'KCKey.exe') `
    /r:System.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll `
    (Join-Path $root 'src\KCKey.cs')
if ($LASTEXITCODE -ne 0) { throw '编译失败' }

Write-Host '==> 自检'
$p = Start-Process (Join-Path $root 'KCKey.exe') -ArgumentList '--selftest' -PassThru -Wait
Write-Host "    exit=$($p.ExitCode)"
Get-Content (Join-Path $env:TEMP 'kckey_selftest\result.txt')

$iscc = 'C:\Program Files (x86)\Inno Setup 6\ISCC.exe'
if (Test-Path $iscc) {
    Write-Host '==> 打包安装程序'
    & $iscc /Qp (Join-Path $root 'installer\KCKey_Setup.iss')
    Get-ChildItem (Join-Path $root 'dist') | Select-Object Name, Length
} else {
    Write-Host '==> 未安装 Inno Setup 6，跳过安装包'
}
