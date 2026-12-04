param(
  [switch]$FromSource
)

$ErrorActionPreference = "Stop"

$Repo = if ($env:SAGE_REPO) { $env:SAGE_REPO } else { "musonzahw/sage" }
$Version = if ($env:SAGE_VERSION) { $env:SAGE_VERSION } else { "latest" }
$InstallDir = if ($env:SAGE_INSTALL_DIR) { $env:SAGE_INSTALL_DIR } else { Join-Path $HOME ".sage\bin" }
if (-not $FromSource -and $env:SAGE_FROM_SOURCE -eq "1") { $FromSource = $true }

$Archive = "sage-windows-x86_64.zip"
if ($Version -eq "latest") {
  $BaseUrl = "https://github.com/$Repo/releases/latest/download"
} else {
  $BaseUrl = "https://github.com/$Repo/releases/download/$Version"
}

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("sage-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

function Install-SageFromSource {
  param([string]$TempDir)
  $CargoCmd = Get-Command cargo -ErrorAction SilentlyContinue
  if (-not $CargoCmd) {
    throw "Prebuilt binary unavailable and Cargo is not installed. Install Rust (https://rustup.rs) or publish a release tag on github.com/$Repo."
  }

  $LocalManifest = Join-Path (Get-Location) "backend\sage-rust\Cargo.toml"
  $SiblingManifest = if ($PSScriptRoot) { Join-Path (Split-Path -Parent $PSScriptRoot) "backend\sage-rust\Cargo.toml" } else { "" }

  if (Test-Path $LocalManifest) {
    $ManifestPath = $LocalManifest
  } elseif ($SiblingManifest -and (Test-Path $SiblingManifest)) {
    $ManifestPath = $SiblingManifest
  } else {
    $GitCmd = Get-Command git -ErrorAction SilentlyContinue
    if (-not $GitCmd) {
      throw "git is required to clone $Repo for source installation."
    }
    $CloneDir = Join-Path $TempDir "src"
    Write-Host "Cloning https://github.com/$Repo.git to build Sage from source..."
    & git clone --depth 1 "https://github.com/$Repo.git" $CloneDir
    if ($LASTEXITCODE -ne 0) { throw "git clone failed with exit code $LASTEXITCODE" }
    $ManifestPath = Join-Path $CloneDir "backend\sage-rust\Cargo.toml"
  }

  Write-Host "Building sage from $ManifestPath with Cargo..."
  $ManifestDir = Split-Path -Parent $ManifestPath
  $LockFile = Join-Path $ManifestDir "Cargo.lock"
  if (Test-Path $LockFile) {
    & cargo build --locked --release --manifest-path $ManifestPath
  } else {
    & cargo build --release --manifest-path $ManifestPath
  }
  if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }
  $BuiltExe = Join-Path $ManifestDir "target\release\sage.exe"
  New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
  Copy-Item -Path $BuiltExe -Destination (Join-Path $InstallDir "sage.exe") -Force
}

try {
  if ($FromSource) {
    Install-SageFromSource -TempDir $TmpDir
  } else {
    $ArchivePath = Join-Path $TmpDir $Archive
    $Downloaded = $false
    Write-Host "Downloading $Archive from $BaseUrl..."
    try {
      Invoke-WebRequest -Uri "$BaseUrl/$Archive" -OutFile $ArchivePath
      $Downloaded = $true
    } catch {
      Write-Warning "Release archive unavailable ($_); attempting Cargo source build fallback..."
      Install-SageFromSource -TempDir $TmpDir
    }

    if ($Downloaded) {
      $SumsPath = Join-Path $TmpDir "SHA256SUMS.txt"
      try {
        Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath
        $Line = Get-Content $SumsPath | Where-Object { $_ -match "\s$([regex]::Escape($Archive))$" } | Select-Object -First 1
        if ($Line) {
          $Expected = ($Line -split "\s+")[0].ToLower()
          $Actual = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLower()
          if ($Actual -ne $Expected) {
            throw "Checksum mismatch for $Archive"
          }
          Write-Host "Verified SHA-256 checksum."
        }
      } catch {
        Write-Warning "Skipping optional checksum check: $_"
      }

      New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
      Expand-Archive -Path $ArchivePath -DestinationPath $InstallDir -Force
    }
  }

  Write-Host "Installed sage to $(Join-Path $InstallDir 'sage.exe')"

  $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
  if ($UserPath -notlike "*$InstallDir*") {
    [Environment]::SetEnvironmentVariable("Path", "$InstallDir;$UserPath", "User")
    Write-Host "Added $InstallDir to your user PATH. Restart your terminal to use 'sage'."
  }
} finally {
  Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
