param([string]$Compiler='C:\msys64\ucrt64\bin\g++.exe')
$ErrorActionPreference='Stop'
if(!(Test-Path -LiteralPath $Compiler)){throw "Compiler not found: $Compiler"}
$src=Join-Path $PSScriptRoot 'engine.cpp'
$out=Join-Path $PSScriptRoot 'cm_native.dll'
$tmp=Join-Path $PSScriptRoot 'cm_native.build.dll'
# No toolchain installation or persistent PATH changes.
$oldPath=$env:PATH
try {
$env:PATH=(Split-Path -Parent $Compiler)+';'+$oldPath
& $Compiler -std=c++20 -O3 -DNDEBUG -Wall -Wextra -shared -static $src -o $tmp -lbcrypt
if($LASTEXITCODE -ne 0){throw "Native compilation failed: $LASTEXITCODE"}
Move-Item -LiteralPath $tmp -Destination $out -Force
Get-FileHash -LiteralPath $out -Algorithm SHA256
} finally { $env:PATH=$oldPath }
