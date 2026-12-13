$ErrorActionPreference = 'Continue'
Set-Location $PSScriptRoot
$env:CARGO_TARGET_DIR = 'C:\Users\user\AppData\Local\Temp\opencode\adape_target'
& cargo build --release 2>&1 | Select-Object -Last 25
Write-Host ("exit: " + $LASTEXITCODE)
foreach ($n in @('adscope.exe', 'mock_ldap.exe')) {
  $src = "$env:CARGO_TARGET_DIR\release\$n"
  if (Test-Path $src) {
    Copy-Item $src ".\$n" -Force
    Get-Item ".\$n" | Select-Object Name, Length
  }
}
