# One-line static binary installer for freehand-box (Windows x86_64 & ARM64)
param(
    [string]$Version = "latest",
    [string]$InstallDir = "$env:LOCALAPPDATA\freehand-box\bin"
)

$ErrorActionPreference = "Stop"
$Repo = "joey-zhou/freehand-box"

$Arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLower()
switch ($Arch) {
    "x64"   { $Target = "x86_64-pc-windows-msvc" }
    "arm64" { $Target = "aarch64-pc-windows-msvc" }
    default { throw "[freehand-box] Unsupported Windows architecture: $Arch" }
}

if ($Version -eq "latest") {
    $Release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -TimeoutSec 30
    $Tag = $Release.tag_name
    if (-not $Tag) { throw "[freehand-box] Failed to resolve latest release tag." }
} else {
    $Tag = $Version
}

$Archive = "freehand-box-$Tag-$Target.zip"
$BaseUrl = "https://github.com/$Repo/releases/download/$Tag"

$TmpDir = Join-Path $env:TEMP ("freehand-box-install-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
    $ZipPath = Join-Path $TmpDir $Archive
    $SumsPath = Join-Path $TmpDir "SHA256SUMS.txt"

    Write-Host "[freehand-box] Downloading $Archive..."
    Invoke-WebRequest -Uri "$BaseUrl/$Archive" -OutFile $ZipPath -TimeoutSec 60

    Write-Host "[freehand-box] Verifying SHA-256 checksum..."
    Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath -TimeoutSec 30
    $Line = Get-Content $SumsPath | Where-Object { $_ -match "\s+$([regex]::Escape($Archive))$" } | Select-Object -First 1
    if (-not $Line) {
        throw "[freehand-box] Checksum entry for $Archive missing in SHA256SUMS.txt (fail-closed)."
    }
    $Expected = ($Line -split '\s+')[0].ToLower()
    $Actual = (Get-FileHash -Algorithm SHA256 $ZipPath).Hash.ToLower()
    if ($Actual -ne $Expected) {
        throw "[freehand-box] SHA-256 mismatch! expected=$Expected actual=$Actual"
    }

    $StageDir = Join-Path $TmpDir "stage"
    Expand-Archive -Path $ZipPath -DestinationPath $StageDir -Force
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    Copy-Item (Join-Path $StageDir "freehand-box.exe") (Join-Path $InstallDir "freehand-box.exe") -Force

    $BinPath = Join-Path $InstallDir "freehand-box.exe"
    Write-Host "[freehand-box] Installed to $BinPath"
    & $BinPath --version

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $PathItems = @()
    if ($UserPath) { $PathItems = $UserPath -split ';' | Where-Object { $_ } }
    if (-not ($PathItems -contains $InstallDir)) {
        $NewUserPath = if ($UserPath) { "$InstallDir;$UserPath" } else { $InstallDir }
        [Environment]::SetEnvironmentVariable("Path", $NewUserPath, "User")
        $env:Path = "$InstallDir;$env:Path"
        Write-Host "[freehand-box] Added $InstallDir to your User PATH."
    }

    Write-Host "[freehand-box] Run 'freehand-box doctor --probe-pty' to verify Windows ConPTY and Job Object sandbox."
} finally {
    Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue
}
