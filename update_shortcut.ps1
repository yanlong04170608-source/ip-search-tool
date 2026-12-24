$WshShell = New-Object -ComObject WScript.Shell
$desktop = [System.Environment]::GetFolderPath('Desktop')

$targetDir = "D:\反重力项目\IP搜索工具"
if (-not (Test-Path $targetDir)) {
    $targetDir = Join-Path $desktop "IP搜索工具"
}

$exePath = Join-Path $targetDir "IP搜索工具AI测试版.exe"
$icoPath = Join-Path $targetDir "app.ico"
$lnkPath = Join-Path $desktop "IP搜索工具AI测试版.lnk"

$Shortcut = $WshShell.CreateShortcut($lnkPath)
$Shortcut.TargetPath = $exePath
$Shortcut.WorkingDirectory = $targetDir
$Shortcut.IconLocation = "$icoPath,0"
$Shortcut.Description = "IP搜索工具AI测试版 - 局域网资产探测与摄像头识别"
$Shortcut.Save()

Write-Output ("快捷方式已更新并指向: " + $lnkPath)
Write-Output ("图标位置: " + $icoPath)
