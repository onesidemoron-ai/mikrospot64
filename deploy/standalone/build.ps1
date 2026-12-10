# Build one architecture at a time from the repository root.
# Usage: .\deploy\standalone\build.ps1 [-Tag hotspot-auth:standalone-amd64] [-Platform linux/amd64]
param(
    [string]$Tag = "hotspot-auth:standalone-amd64",
    [ValidateSet("linux/amd64", "linux/arm64", "linux/arm/v7")]
    [string]$Platform = "linux/amd64",
    [string]$Version = "standalone-1.0.0"
)
$ErrorActionPreference = "Stop"
Push-Location (Join-Path $PSScriptRoot "..\..")
try {
    docker build --platform $Platform `
        -f deploy/standalone/Dockerfile `
        --build-arg "VERSION=$Version" `
        -t $Tag .
    if ($LASTEXITCODE -ne 0) { throw "docker build failed" }
    Write-Host "built $Tag ($Platform)"
} finally {
    Pop-Location
}
