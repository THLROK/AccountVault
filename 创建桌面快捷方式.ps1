$ErrorActionPreference = "Stop"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$desktop = [Environment]::GetFolderPath("Desktop")
$shortcutPath = Join-Path $desktop "本地账号保险箱.lnk"

$pythonw = (Get-Command pythonw -ErrorAction SilentlyContinue).Source
if (-not $pythonw) {
    $pythonw = (Get-Command pyw -ErrorAction SilentlyContinue).Source
}
if (-not $pythonw) {
    $pythonw = (Get-Command python -ErrorAction Stop).Source
}

$wsh = New-Object -ComObject WScript.Shell
$sc = $wsh.CreateShortcut($shortcutPath)
$sc.TargetPath = $pythonw
$sc.Arguments = "`"$scriptDir\AccountVault.pyw`""
$sc.WorkingDirectory = $scriptDir
$sc.Description = "本地离线加密账号密码管理器"
$sc.IconLocation = "$env:SystemRoot\System32\shell32.dll,47"
$sc.Save()

Write-Host "已创建桌面快捷方式：$shortcutPath" -ForegroundColor Green
