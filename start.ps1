param(
    [int]$Port = 8080,
    [switch]$NoBrowser
)

$ErrorActionPreference = "Stop"
$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$SrcFile = Join-Path $RootDir "src\CipherVaultServer.cs"

$Url = "http://127.0.0.1:$Port/"
Write-Host "Loading CipherVault Crypto & HTTP Engine..." -ForegroundColor Cyan
$SourceCode = Get-Content -Path $SrcFile -Raw -Encoding UTF8
Add-Type -TypeDefinition $SourceCode -ReferencedAssemblies System.Web.Extensions

Write-Host "Starting CipherVault at $Url" -ForegroundColor Green
Write-Host "Press Ctrl+C to stop the server." -ForegroundColor Yellow

if (-not $NoBrowser) {
    Start-Process $Url
}

[CipherVault.Program]::Main([string[]]@("$Port", "$RootDir"))
