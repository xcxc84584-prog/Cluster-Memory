param([string]$Compiler='C:\msys64\ucrt64\bin\g++.exe')
$ErrorActionPreference='Stop'
if(!(Test-Path -LiteralPath $Compiler)){throw "Compiler not found: $Compiler"}
$src=Join-Path $PSScriptRoot 'locator.cpp'
$out=Join-Path $PSScriptRoot 'cm_c_locator.dll'
$tmp=Join-Path $PSScriptRoot 'cm_c_locator.build.dll'
$old=$env:PATH
try {
  $env:PATH=(Split-Path -Parent $Compiler)+';'+$old
  & $Compiler -std=c++20 -O3 -DNDEBUG -Wall -Wextra -Werror -shared -static $src -o $tmp
  if($LASTEXITCODE -ne 0){throw "Native compilation failed: $LASTEXITCODE"}
  Move-Item -LiteralPath $tmp -Destination $out -Force
  Get-FileHash -LiteralPath $out -Algorithm SHA256
} finally { $env:PATH=$old }
