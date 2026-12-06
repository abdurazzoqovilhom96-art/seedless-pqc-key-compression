# Build the optimised C implementation with WinLibs GCC (MinGW-w64, UCRT).
# Usage: powershell -File build.ps1 [-Gcc <path to gcc.exe>]
param([string]$Gcc = "gcc")
$ErrorActionPreference = "Stop"
$src = Join-Path $PSScriptRoot "src"
$bin = Join-Path $PSScriptRoot "bin"
New-Item -ItemType Directory -Force $bin | Out-Null
$flags = @("-std=gnu11", "-O2", "-Wall", "-Wextra", "-Wno-unused-parameter", "-march=x86-64-v2")
$lib = @("$src\keccak.c", "$src\mlkem.c", "$src\mldsa.c", "$src\rrc.c")
& $Gcc --version | Select-Object -First 1
& $Gcc @flags -o "$bin\rrc_selftest.exe" "$src\selftest.c" @lib
& $Gcc @flags -o "$bin\rrc_bench.exe" "$src\bench.c" @lib
& $Gcc @flags -o "$bin\rrc_ctest.exe" "$src\ctest.c" @lib
"flags: " + ($flags -join " ") | Out-File -Encoding utf8 "$bin\BUILD_INFO.txt"
(& $Gcc --version | Select-Object -First 1) | Out-File -Append -Encoding utf8 "$bin\BUILD_INFO.txt"
Get-ChildItem $bin
