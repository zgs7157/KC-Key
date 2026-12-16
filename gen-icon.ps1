# 生成 kc.ico（不依赖任何第三方库，用 .NET 画一个红底白字的图标）
# 用法：pwsh -File gen-icon.ps1
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$out = Join-Path $PSScriptRoot 'kc.ico'

$bmp = New-Object System.Drawing.Bitmap 64, 64
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.SmoothingMode = 'AntiAlias'
$g.TextRenderingHint = 'AntiAlias'
$g.Clear([System.Drawing.Color]::Transparent)

$brush = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
    ([System.Drawing.Rectangle]::new(0, 0, 64, 64)),
    ([System.Drawing.Color]::FromArgb(230, 0, 40)),
    ([System.Drawing.Color]::FromArgb(160, 0, 25)), 45)

$path = New-Object System.Drawing.Drawing2D.GraphicsPath
$path.AddArc(2, 2, 24, 24, 180, 90)
$path.AddArc(38, 2, 24, 24, 270, 90)
$path.AddArc(38, 38, 24, 24, 0, 90)
$path.AddArc(2, 38, 24, 24, 90, 90)
$path.CloseFigure()
$g.FillPath($brush, $path)

$font = New-Object System.Drawing.Font('Arial Black', 15, [System.Drawing.FontStyle]::Bold, [System.Drawing.GraphicsUnit]::Pixel)
$fmt = New-Object System.Drawing.StringFormat
$fmt.Alignment = 'Center'
$fmt.LineAlignment = 'Center'
$g.DrawString('KFC', $font, [System.Drawing.Brushes]::White, (New-Object System.Drawing.RectangleF 0, 0, 64, 64), $fmt)
$g.Dispose()

$icon = [System.Drawing.Icon]::FromHandle($bmp.GetHicon())
$fs = [System.IO.File]::Create($out)
$icon.Save($fs)
$fs.Close()
Write-Host "icon written: $out"
