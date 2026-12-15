$ErrorActionPreference='Stop'
$artifact=Get-Item 'build/ClusterMemory-*.zip'
$base=Join-Path $env:RUNNER_TEMP '記憶 測試'
Expand-Archive -LiteralPath $artifact.FullName -DestinationPath $base
$env:CM_HOME=Join-Path $env:RUNNER_TEMP '獨立 State'
$cli=Join-Path $base 'cm.exe'
Set-Location $env:RUNNER_TEMP
$env:PATH="$env:SystemRoot\System32"
function Invoke-ClusterCli {
    $result=& $cli @args
    if($LASTEXITCODE -ne 0){throw "Cluster command failed: $result"}
    ($result | ConvertFrom-Json).result
}
try {
    $first=Invoke-ClusterCli start
    $again=Invoke-ClusterCli start
    if(!$first.run -or $first.run -ne $again.run){throw 'Instance mismatch'}
    if((Invoke-ClusterCli status).maincore -ne 'ready'){throw 'Core unavailable'}
    if((Invoke-ClusterCli doctor).assets -ne 'VERIFIED_LOCAL_HASHES'){throw 'UI mismatch'}
    Invoke-ClusterCli help describe ui
    Invoke-ClusterCli restart
} finally {
    Invoke-ClusterCli stop
}
& (Join-Path $base 'runtime/python.exe') -I -B (Join-Path $PSScriptRoot 'probe.py')
if($LASTEXITCODE -ne 0){throw 'Embedded gateway verification failed'}
