$python = Get-Command python -ErrorAction SilentlyContinue
if (-not $python) { Write-Error 'Python 3.11+ is required'; exit 1 }
& $python.Source (Join-Path $PSScriptRoot 'cm.py') @args
exit $LASTEXITCODE
