# Build the campaign-E11 harness DLL (key-store benchmark). Compiles only; nothing is executed.
# The DLL measured in E11 is bin_e11/e11.dll (SHA-256 in 16_Raw_Results/E11/frozen_config.json). This script writes to
# bin_e11_rebuild by default so that the measured binary is never overwritten; pass -Out bin_e11 for a fresh replication.
# frodo.c and e9.c are included textually by e11.c and therefore not listed.
# Usage: powershell -File build_e11.ps1 -Gcc <path to gcc.exe> [-Out <folder name>]
param([string]$Gcc = "gcc", [string]$Out = "bin_e11_rebuild")
$ErrorActionPreference = "Stop"
$src = Join-Path $PSScriptRoot "src"
$bin = Join-Path $PSScriptRoot $Out
New-Item -ItemType Directory -Force $bin | Out-Null
$flags = @("-O2", "-std=gnu11", "-march=x86-64-v2", "-shared")
$lib = @("$src\b4.c", "$src\b4ct.c", "$src\bignum.c", "$src\keccak.c", "$src\mlkem.c", "$src\mldsa.c", "$src\rrc.c")
Push-Location $src
try {
    & $Gcc @flags -o "$bin\e11.dll" "$src\e11.c" @lib
    if ($LASTEXITCODE -ne 0) { throw "e11.dll build failed" }
} finally { Pop-Location }
$info = @()
$info += (& $Gcc --version | Select-Object -First 1)
$info += ("e11.dll flags: {0}; sha256 = {1}" -f ($flags -join " "), (Get-FileHash "$bin\e11.dll" -Algorithm SHA256).Hash)
foreach ($f in Get-ChildItem $src -File) { $info += ("{0}  {1}" -f (Get-FileHash $f.FullName -Algorithm SHA256).Hash, $f.Name) }
$info | Set-Content -Encoding ascii "$bin\BUILD_INFO.txt"
$info | Select-Object -First 2
