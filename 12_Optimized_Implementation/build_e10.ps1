# Build the campaign-E10 binaries into bin_e10 (bin_e9 is left untouched). Compiles and inspects only; nothing is executed.
# Three optimisation variants of the unchanged E9 harness (-O2 = E9 flags, -O3, -Os) + coreprobe. Static DIV scan of b4ct.o per variant.
# Usage: powershell -File build_e10.ps1 -Gcc <path to gcc.exe>
param([string]$Gcc = "gcc")
$ErrorActionPreference = "Stop"
$src = Join-Path $PSScriptRoot "src"
$bin = Join-Path $PSScriptRoot "bin_e10"
New-Item -ItemType Directory -Force $bin | Out-Null
$common = @("-std=gnu11", "-Wall", "-Wextra", "-Wno-unused-parameter", "-march=x86-64-v2")
$lib = @("$src\keccak.c", "$src\mlkem.c", "$src\mldsa.c", "$src\rrc.c", "$src\bignum.c", "$src\b4.c", "$src\b4ct.c", "$src\frodo.c")
$objdump = Join-Path (Split-Path $Gcc) "objdump.exe"
if (-not (Test-Path $objdump)) { $objdump = "objdump" }
$info = @()
$info += (& $Gcc --version | Select-Object -First 1)
foreach ($opt in "O2", "O3", "Os") {
    $flags = @("-$opt") + $common
    & $Gcc @flags -o "$bin\e9_$opt.exe" "$src\e9.c" @lib
    if ($LASTEXITCODE -ne 0) { throw "e9_$opt build failed" }
    & $Gcc @flags -c -o "$bin\b4ct_$opt.o" "$src\b4ct.c"
    if ($LASTEXITCODE -ne 0) { throw "b4ct_$opt.o build failed" }
    $dis = & $objdump -d --no-show-raw-insn "$bin\b4ct_$opt.o"
    $n = @($dis | Select-String -Pattern '^\s+[0-9a-f]+:').Count
    $divs = @($dis | Select-String -Pattern '\s(i?div[bwlq]?)\s').Count
    $info += ("e9_{0}.exe flags: {1}; b4ct_{0}.o instructions = {2}, DIV/IDIV = {3}; sha256 = {4}" -f $opt, ($flags -join " "), $n, $divs, (Get-FileHash "$bin\e9_$opt.exe" -Algorithm SHA256).Hash)
}
& $Gcc -O2 -std=gnu11 -Wall -Wextra -o "$bin\coreprobe.exe" "$src\coreprobe.c"
if ($LASTEXITCODE -ne 0) { throw "coreprobe build failed" }
$info += ("coreprobe.exe sha256 = {0}" -f (Get-FileHash "$bin\coreprobe.exe" -Algorithm SHA256).Hash)
foreach ($f in Get-ChildItem $src -File) { $info += ("{0}  {1}" -f (Get-FileHash $f.FullName -Algorithm SHA256).Hash, $f.Name) }
$info | Set-Content -Encoding ascii "$bin\BUILD_INFO.txt"
$info | Select-Object -First 5
