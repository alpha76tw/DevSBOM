# 在「目標 Windows 主機」以系統管理員執行（本機或 Invoke-Command）。只讀取系統。
# 從管理工作站遠端執行範例：
#   $s = New-PSSession -ComputerName FILE01
#   Invoke-Command $s { New-Item -ItemType Directory -Force C:\Windows\Temp\sbom | Out-Null }
#   Copy-Item .\syft.exe, .\collect-windows.ps1 -Destination C:\Windows\Temp\sbom -ToSession $s
#   Invoke-Command $s { & C:\Windows\Temp\sbom\collect-windows.ps1 }
#   Copy-Item C:\Windows\Temp\sbom\out\* -Destination .\out\FILE01 -FromSession $s
#   Invoke-Command $s { Remove-Item -Recurse -Force C:\Windows\Temp\sbom }
param(
  [string]$Out  = "$PSScriptRoot\out",
  [string]$Syft = "$PSScriptRoot\syft.exe",
  [int]$TimeoutMin = 30
)
$ErrorActionPreference = 'Stop'
$H = $env:COMPUTERNAME
New-Item -ItemType Directory -Force $Out | Out-Null

# 1. 主機 SBOM（檔案中的函式庫、執行檔），最低優先權執行
$args_ = @('scan','dir:C:\','--exclude','**/WinSxS/**','--exclude','**/sbom/out/**',
           '--source-name',$H,'-q','-o',"cyclonedx-json=$Out\$H.host.cdx.json")
$p = Start-Process $Syft -ArgumentList $args_ -NoNewWindow -PassThru
$p.PriorityClass = 'Idle'
if (-not $p.WaitForExit($TimeoutMin * 60000)) { $p.Kill(); Write-Warning "syft 逾時，已停止" }

# 2. 已安裝程式（syft 不讀登錄檔）→ 轉成 CycloneDX
# ponytail: 只有名稱與版本，沒有 CPE；漏洞比對率低，先用於「有什麼」的清冊
$keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
$apps = Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object DisplayName |
  Sort-Object DisplayName, DisplayVersion -Unique |
  ForEach-Object { [ordered]@{ type='application'; name=$_.DisplayName; version="$($_.DisplayVersion)"; publisher="$($_.Publisher)" } }
$os = Get-CimInstance Win32_OperatingSystem
[ordered]@{
  bomFormat='CycloneDX'; specVersion='1.5'; version=1
  metadata=[ordered]@{ timestamp=(Get-Date).ToUniversalTime().ToString('o')
    component=[ordered]@{ type='operating-system'; name=$os.Caption; version=$os.Version } }
  components=@($apps)
} | ConvertTo-Json -Depth 6 | ForEach-Object { [IO.File]::WriteAllText("$Out\$H.installed.cdx.json", $_) }  # UTF-8 無 BOM

# 3. 已安裝的修補（KB）
Get-HotFix | Select-Object HotFixID, InstalledOn | Export-Csv -NoTypeInformation -Encoding UTF8 "$Out\$H.hotfix.csv"

# 4. 在線服務對照：埠 → 程序 → 執行檔
Get-NetTCPConnection -State Listen | Sort-Object LocalPort -Unique | ForEach-Object {
  $pr = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
  [pscustomobject]@{ listen="$($_.LocalAddress):$($_.LocalPort)"; process=$pr.ProcessName; exe=$pr.Path }
} | Export-Csv -NoTypeInformation -Encoding UTF8 "$Out\$H.services.csv"

# 5. 校驗碼
Get-ChildItem $Out -File | Where-Object Name -ne 'SHA256SUMS' | Get-FileHash -Algorithm SHA256 |
  ForEach-Object { "$($_.Hash.ToLower())  ./$(Split-Path $_.Path -Leaf)" } |
  ForEach-Object -Begin { $l=@() } -Process { $l+=$_ } -End { [IO.File]::WriteAllLines("$Out\SHA256SUMS", $l) }
"DONE $H"
