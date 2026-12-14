param([string]$Compiler = 'C:\msys64\ucrt64\bin\g++.exe')
$ErrorActionPreference='Stop'
$root=$PSScriptRoot
$target=Join-Path $root 'cm_f_index.dll'
$temp=Join-Path $root ('cm_f_index.'+[guid]::NewGuid().ToString('N')+'.dll')
if (!(Test-Path -LiteralPath $Compiler)) { throw "Compiler not found: $Compiler" }
$oldPath=$env:PATH
try {
  $env:PATH=(Split-Path -Parent $Compiler)+';'+$oldPath
  & $Compiler -std=c++20 -O3 -Wall -Wextra -shared -static (Join-Path $root 'index.cpp') -o $temp
  if ($LASTEXITCODE -ne 0) { throw "F index build failed: $LASTEXITCODE" }
  Move-Item -LiteralPath $temp -Destination $target -Force
  Get-FileHash -LiteralPath $target -Algorithm SHA256
} finally {
  $env:PATH=$oldPath
  if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Force }
}
