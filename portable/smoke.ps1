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
    Invoke-ClusterCli help describe agent run
    Invoke-ClusterCli restart
} finally {
    Invoke-ClusterCli stop
}
& (Join-Path $base 'runtime/python.exe') -I -B (Join-Path $PSScriptRoot 'probe.py')
if($LASTEXITCODE -ne 0){throw 'Embedded gateway verification failed'}

if(!(Test-Path (Join-Path $base 'OwnerReview.exe') -PathType Leaf)){throw 'Owner launcher missing'}
$env:TCL_LIBRARY=Join-Path $base 'runtime/tcl/tcl8.6'
$env:TK_LIBRARY=Join-Path $base 'runtime/tcl/tk8.6'
& (Join-Path $base 'runtime/python.exe') -I -B -c "import tkinter; from plugins.OwnerBroker.external_review import main; t=tkinter.Tcl(); assert t.eval('info patchlevel').startswith('8.6.'); print('Embedded Owner review Tcl runtime import PASS')"
if($LASTEXITCODE -ne 0){throw 'Embedded Owner review dependencies failed'}
Remove-Item Env:TCL_LIBRARY,Env:TK_LIBRARY -ErrorAction SilentlyContinue
