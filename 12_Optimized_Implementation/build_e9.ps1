# Build the campaign-E9 binary into bin_e9 (bin\ and bin_e8\ are left untouched). Compiles and inspects only; nothing is executed.
# Usage: powershell -File build_e9.ps1 [-Gcc <path to gcc.exe>]
param([string]$Gcc = "gcc")
$ErrorActionPreference = "Stop"
$src = Join-Path $PSScriptRoot "src"
$bin = Join-Path $PSScriptRoot "bin_e9"
New-Item -ItemType Directory -Force $bin | Out-Null
$flags = @("-std=gnu11", "-O2", "-Wall", "-Wextra", "-Wno-unused-parameter", "-march=x86-64-v2")
$lib = @("$src\keccak.c", "$src\mlkem.c", "$src\mldsa.c", "$src\rrc.c", "$src\bignum.c", "$src\b4.c", "$src\b4ct.c", "$src\frodo.c")
& $Gcc --version | Select-Object -First 1
& $Gcc @flags -o "$bin\e9.exe" "$src\e9.c" @lib
if ($LASTEXITCODE -ne 0) { throw "e9 build failed" }
# static scan: the constant-time B4 object must contain no DIV/IDIV instruction (divisions by constants become multiplications)
$objdump = Join-Path (Split-Path $Gcc) "objdump.exe"
if (-not (Test-Path $objdump)) { $objdump = "objdump" }
& $Gcc @flags -c -o "$bin\b4ct.o" "$src\b4ct.c"
if ($LASTEXITCODE -ne 0) { throw "b4ct.o build failed" }
$dis = & $objdump -d --no-show-raw-insn "$bin\b4ct.o"
$divs = @($dis | Select-String -Pattern '\s(i?div[bwlq]?)\s')
"b4ct.o: instructions = {0}, DIV/IDIV = {1}" -f (@($dis | Select-String -Pattern '^\s+[0-9a-f]+:').Count), $divs.Count | Tee-Object -FilePath "$bin\STATIC_DIV_SCAN.txt"
$divs | ForEach-Object { $_.Line } | Out-File -Append -Encoding utf8 "$bin\STATIC_DIV_SCAN.txt"
"flags: " + ($flags -join " ") | Out-File -Encoding utf8 "$bin\BUILD_INFO.txt"
(& $Gcc --version | Select-Object -First 1) | Out-File -Append -Encoding utf8 "$bin\BUILD_INFO.txt"
Get-ChildItem "$src\*.c", "$src\*.h" | ForEach-Object { "{0}  {1}" -f (Get-FileHash -Algorithm SHA256 $_.FullName).Hash, $_.Name } | Out-File -Append -Encoding utf8 "$bin\BUILD_INFO.txt"
Get-ChildItem $bin
