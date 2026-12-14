param([string]$Compiler='C:\msys64\ucrt64\bin\g++.exe')
$ErrorActionPreference='Stop'
$src=Join-Path $PSScriptRoot 'range_pipe.cpp'
$out=Join-Path $PSScriptRoot 'cm_gf_pipe.dll'
$tmp=Join-Path $PSScriptRoot ('cm_gf_pipe.'+[guid]::NewGuid().ToString('N')+'.dll')
if(!(Test-Path -LiteralPath $Compiler)){throw "Compiler not found: $Compiler"}
$oldPath=$env:PATH
try {
 $env:PATH=(Split-Path -Parent $Compiler)+';'+$oldPath
 & $Compiler -std=c++20 -O3 -DNDEBUG -Wall -Wextra -shared -static $src -o $tmp -lbcrypt
 if($LASTEXITCODE -ne 0){throw "GF native compilation failed: $LASTEXITCODE"}
 Move-Item -LiteralPath $tmp -Destination $out -Force
 Get-FileHash -LiteralPath $out -Algorithm SHA256
} finally {
 $env:PATH=$oldPath
 if(Test-Path -LiteralPath $tmp){Remove-Item -LiteralPath $tmp -Force}
}
