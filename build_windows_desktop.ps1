param(
    [switch]$SkipDependencies,
    [switch]$SkipInstaller,
    [switch]$SkipExecutableBuild,
    [switch]$SkipSmokeTest,
    [switch]$SkipSigning,
    [switch]$SkipReleaseMetadata,
    [switch]$InstallerOnlyChecksums,
    [string]$CertificateThumbprint,
    [string]$TimestampUrl = 'http://timestamp.digicert.com',
    [string]$Ed25519KeyId,
    [string]$Ed25519PublicKeyB64,
    [string]$Ed25519PrivateKeyPath,
    [switch]$AllowPinnedUntrustedRoot,
    [ValidateSet('auto', 'stable', 'preview')]
    [string]$Channel = 'auto',
    [string]$ReleaseNotesFile
)

$ErrorActionPreference = 'Stop'
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$VirtualEnvironment = Join-Path $ProjectRoot '.venv-desktop'
$Python = Join-Path $VirtualEnvironment 'Scripts\python.exe'
$Version = (Get-Content (Join-Path $ProjectRoot 'VERSION') -Raw).Trim()

if ($SkipExecutableBuild -and $SkipInstaller) {
    throw 'Nothing to build: both executable and installer builds are disabled.'
}

if ($Version -notmatch '^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$') {
    throw "VERSION must use SemVer format (e.g. 0.1.0); got '$Version'."
}

$SignerSha256 = ''
if ($CertificateThumbprint) {
    $NormalizedThumbprint = $CertificateThumbprint.Replace(' ', '').ToUpperInvariant()
    $Certificate = Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My -ErrorAction SilentlyContinue |
        Where-Object { $_.Thumbprint -eq $NormalizedThumbprint } |
        Select-Object -First 1
    if (-not $Certificate) {
        throw "Code-signing certificate $NormalizedThumbprint was not found in Windows certificate store."
    }
    $Sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $SignerSha256 = ([BitConverter]::ToString($Sha.ComputeHash($Certificate.RawData))).Replace('-', '').ToLowerInvariant()
    } finally {
        $Sha.Dispose()
    }
}

if (($Ed25519KeyId -and -not ($Ed25519PublicKeyB64 -or $Ed25519PrivateKeyPath)) -or
    ((-not $Ed25519KeyId) -and ($Ed25519PublicKeyB64 -or $Ed25519PrivateKeyPath))) {
    throw 'Ed25519 signing requires both -Ed25519KeyId and a public or private key.'
}

function Remove-SafeBuildDirectory([string]$Path, [string]$ExpectedPath) {
    if (-not (Test-Path -LiteralPath $Path)) {
        return
    }
    $ResolvedPath = (Resolve-Path -LiteralPath $Path).Path
    $ExpectedFullPath = [IO.Path]::GetFullPath($ExpectedPath)
    $Item = Get-Item -LiteralPath $Path -Force
    if ($ResolvedPath -ne $ExpectedFullPath -or ($Item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Unsafe build cleanup target: $ResolvedPath"
    }
    Get-ChildItem -LiteralPath $Path -Force -Recurse | ForEach-Object {
        $_.Attributes = $_.Attributes -band (-bnot [IO.FileAttributes]::ReadOnly)
    }
    $Item.Attributes = $Item.Attributes -band (-bnot [IO.FileAttributes]::ReadOnly)
    Remove-Item -LiteralPath $Path -Recurse -Force
}

$BuildDirectory = Join-Path $ProjectRoot 'build'
$DistributionDirectory = Join-Path $ProjectRoot 'dist'
if (-not $SkipExecutableBuild) {
    Remove-SafeBuildDirectory $BuildDirectory (Join-Path $ProjectRoot 'build')
    Remove-SafeBuildDirectory $DistributionDirectory (Join-Path $ProjectRoot 'dist')
}
New-Item -ItemType Directory -Force -Path $BuildDirectory | Out-Null

if (-not (Test-Path -LiteralPath $Python)) {
    $ProjectPython = Join-Path $ProjectRoot '.venv\Scripts\python.exe'
    if (Test-Path -LiteralPath $ProjectPython) {
        & $ProjectPython -m venv $VirtualEnvironment
    } else {
        $PyLauncher = Get-Command py -ErrorAction SilentlyContinue
        if ($PyLauncher) {
            & $PyLauncher.Source -3.11 -m venv $VirtualEnvironment
        }
        if (-not (Test-Path -LiteralPath $Python)) {
            $SystemPython = Get-Command python -ErrorAction SilentlyContinue
            if ($SystemPython) {
                & $SystemPython.Source -m venv $VirtualEnvironment
            }
        }
    }
    if (-not (Test-Path -LiteralPath $Python)) {
        throw 'Could not create .venv-desktop. Install CPython 3.11 x64.'
    }
}

$PythonVersion = (& $Python -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')").Trim()
if ($LASTEXITCODE -ne 0 -or $PythonVersion -ne '3.11') {
    throw "CPython 3.11 is required for desktop packaging; got '$PythonVersion'."
}

if (-not $SkipDependencies) {
    & $Python -m pip install -r (Join-Path $ProjectRoot 'requirements-desktop.lock')
    if ($LASTEXITCODE -ne 0) {
        throw 'Installing requirements-desktop.lock failed.'
    }
    & $Python -m pip install --no-deps --no-build-isolation -e $ProjectRoot
    if ($LASTEXITCODE -ne 0) {
        # Fallback for environments where bundled setuptools lacks PEP 639 support.
        & $Python -m pip install --no-deps -e $ProjectRoot
        if ($LASTEXITCODE -ne 0) {
            throw 'Editable install of Chimera failed.'
        }
    }
}

$Commit = (& git -C $ProjectRoot rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $Commit -notmatch '^[0-9a-f]{40}$') {
    throw 'Could not determine HEAD git commit.'
}

$SignScript = Join-Path $ProjectRoot 'desktop\sign_windows_binary.ps1'
$ReleaseTools = Join-Path $ProjectRoot 'desktop\release_tools.py'
$ExePath = Join-Path $ProjectRoot 'dist\Chimera.exe'
$InstallerOutput = Join-Path $ProjectRoot 'dist\installer'
$InstallerPath = Join-Path $InstallerOutput "Chimera-Setup-$Version.exe"
$ChecksumsPath = Join-Path $InstallerOutput 'SHA256SUMS.txt'

function Invoke-OptionalSigning([string]$TargetPath) {
    if ($SkipSigning -or -not $CertificateThumbprint) {
        return
    }
    & $SignScript -Path $TargetPath -CertificateThumbprint $CertificateThumbprint -TimestampUrl $TimestampUrl
    if ($LASTEXITCODE -ne 0) {
        throw "Signing failed for $TargetPath."
    }
}

Push-Location $ProjectRoot
try {
    $PolicyArgs = @($ReleaseTools, '--write-trust-policy')
    if ($SignerSha256) {
        $PolicyArgs += @('--authenticode-sha256', $SignerSha256)
    }
    if ($Ed25519KeyId) {
        $PolicyArgs += @('--ed25519-key-id', $Ed25519KeyId)
        if ($Ed25519PublicKeyB64) {
            $PolicyArgs += @('--ed25519-public-key-b64', $Ed25519PublicKeyB64)
        } elseif ($Ed25519PrivateKeyPath) {
            $PolicyArgs += @('--ed25519-private-key-file', $Ed25519PrivateKeyPath)
        }
    }
    if ($AllowPinnedUntrustedRoot) {
        $PolicyArgs += '--allow-pinned-untrusted-root'
    }
    & $Python @PolicyArgs
    if ($LASTEXITCODE -ne 0) {
        throw 'Generating build/trusted_update.json failed.'
    }

    if (-not $SkipExecutableBuild) {
        & $Python $ReleaseTools --version-resource --build-metadata
        if ($LASTEXITCODE -ne 0) {
            throw 'Generating build metadata/version resource failed.'
        }
        & $Python -m PyInstaller --clean --noconfirm (Join-Path $ProjectRoot 'desktop\Chimera.spec')
        if ($LASTEXITCODE -ne 0) {
            throw "PyInstaller failed with exit code $LASTEXITCODE."
        }
        Invoke-OptionalSigning $ExePath
    } elseif (-not (Test-Path -LiteralPath $ExePath -PathType Leaf)) {
        throw 'Cannot skip executable build because dist\Chimera.exe does not exist.'
    }

    if (-not $SkipSmokeTest) {
        & $Python (Join-Path $ProjectRoot 'desktop\package_smoke_test.py') `
            --executable $ExePath `
            --expected-version $Version `
            --expected-commit $Commit
        if ($LASTEXITCODE -ne 0) {
            throw 'Packaged EXE smoke test failed.'
        }
    }

    if (-not $SkipInstaller) {
        $CompilerCandidates = @(
            (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe'),
            (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'),
            (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe')
        ) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }
        $Compiler = $CompilerCandidates | Select-Object -First 1
        if (-not $Compiler) {
            throw 'Inno Setup 6 (ISCC.exe) not found. Install Inno Setup 6 or run with -SkipInstaller.'
        }
        New-Item -ItemType Directory -Force -Path $InstallerOutput | Out-Null
        $InstallerStage = Join-Path $BuildDirectory ('installer-' + [Guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $InstallerStage | Out-Null
        & $Compiler "/O$InstallerStage" "/DMyAppVersion=$Version" (Join-Path $ProjectRoot 'desktop\Chimera.iss')
        if ($LASTEXITCODE -ne 0) {
            throw "Inno Setup failed with exit code $LASTEXITCODE."
        }
        $StagedInstaller = Join-Path $InstallerStage "Chimera-Setup-$Version.exe"
        Invoke-OptionalSigning $StagedInstaller
        Move-Item -LiteralPath $StagedInstaller -Destination $InstallerPath -Force

        if (-not $SkipReleaseMetadata) {
            $MetaArgs = @($ReleaseTools, '--checksums', '--manifest', '--channel', $Channel)
            if ($InstallerOnlyChecksums) {
                $MetaArgs += '--installer-only'
            }
            if ($ReleaseNotesFile) {
                $MetaArgs += @('--release-notes-file', $ReleaseNotesFile)
            }
            if ($Ed25519PrivateKeyPath -and $Ed25519KeyId) {
                $MetaArgs += @('--sign-manifest', '--ed25519-private-key-file', $Ed25519PrivateKeyPath, '--ed25519-key-id', $Ed25519KeyId)
            }
            & $Python @MetaArgs
            if ($LASTEXITCODE -ne 0) {
                throw 'Release metadata generation failed.'
            }
        }
        if (-not $SkipSmokeTest -and (Test-Path -LiteralPath $ChecksumsPath -PathType Leaf)) {
            & $Python (Join-Path $ProjectRoot 'desktop\package_smoke_test.py') `
                --executable $ExePath `
                --expected-version $Version `
                --expected-commit $Commit `
                --installer $InstallerPath `
                --checksums $ChecksumsPath
            if ($LASTEXITCODE -ne 0) {
                throw 'Installer verification failed.'
            }
        }
    }
} finally {
    Pop-Location
}

if (-not $SkipExecutableBuild) {
    Write-Host "Windows EXE built: $ExePath"
}
if (-not $SkipInstaller) {
    Write-Host "Windows installer built: $InstallerPath"
    if (Test-Path -LiteralPath $ChecksumsPath -PathType Leaf) {
        Write-Host "Checksums written: $ChecksumsPath"
    }
}
