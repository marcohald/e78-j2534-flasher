$ErrorActionPreference = "Stop"

$csc = "C:\Windows\Microsoft.NET\Framework\v4.0.30319\csc.exe"
if (-not (Test-Path $csc)) {
    throw "32-bit .NET Framework C# compiler not found at $csc"
}

$src = Join-Path $PSScriptRoot "bridge\e78flash_bridge.cs"
$out = Join-Path $PSScriptRoot "bridge\e78flash_bridge.exe"

& $csc -nologo -optimize+ -platform:x86 "-out:$out" $src
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}
Write-Host "Built $out"
