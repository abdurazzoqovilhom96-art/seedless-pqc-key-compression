# Build the campaign-E8 binaries into bin_e8 (the binaries of campaigns E1-E5 in bin\ are left untouched).
# Usage: powershell -File build_e8.ps1 [-Gcc <path to gcc.exe>]
# Compiles only; nothing is executed.
param([string]$Gcc = "gcc")
$ErrorActionPreference = "Stop"
$src = Join-Path $PSScriptRoot "src"
$bin = Join-Path $PSScriptRoot "bin_e8"
New-Item -ItemType Directory -Force $bin | Out-Null
$flags = @("-std=gnu11", "-O2", "-Wall", "-Wextra", "-Wno-unused-parameter", "-march=x86-64-v2")
$lib = @("$src\keccak.c", "$src\mlkem.c", "$src\mldsa.c", "$src\rrc.c")
$b4 = @("$src\bignum.c", "$src\b4.c")
& $Gcc --version | Select-Object -First 1
# regression binary: the B1 self-test against the refactored rrc.c (kem_rebuild factored out of rrc_kem_decode_dk)
& $Gcc @flags -o "$bin\rrc_selftest.exe" "$src\selftest.c" @lib
if ($LASTEXITCODE -ne 0) { throw "rrc_selftest build failed" }
& $Gcc @flags -o "$bin\e8.exe" "$src\e8.c" @b4 @lib -lpsapi
if ($LASTEXITCODE -ne 0) { throw "e8 build failed" }
"flags: " + ($flags -join " ") | Out-File -Encoding utf8 "$bin\BUILD_INFO.txt"
(& $Gcc --version | Select-Object -First 1) | Out-File -Append -Encoding utf8 "$bin\BUILD_INFO.txt"
Get-ChildItem "$src\*.c", "$src\*.h" | ForEach-Object { "{0}  {1}" -f (Get-FileHash -Algorithm SHA256 $_.FullName).Hash, $_.Name } | Out-File -Append -Encoding utf8 "$bin\BUILD_INFO.txt"
Get-ChildItem $bin
