#Requires -Version 7.0
[CmdletBinding()]
param(
    [switch]$SkipBuild,
    [string]$BinaryPath,
    [string]$Target,
    [string]$OutDir
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Invoke-CargoReleaseBuild {
    param(
        [Parameter(Mandatory)]
        [string]$RepoRoot,
        [string]$TargetTriple
    )

    $cargoCmd = Get-Command -Name 'cargo' -ErrorAction Stop
    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $cargoCmd.Source
    $psi.WorkingDirectory = $RepoRoot
    # The shared rust-toolchain.toml now selects a native host. Preserve the
    # Windows GNU package default without changing the caller's rustup settings.
    if ($IsWindows -and -not $env:RUSTUP_TOOLCHAIN -and -not $TargetTriple) {
        $psi.Environment['RUSTUP_TOOLCHAIN'] = '1.97.1-x86_64-pc-windows-gnu'
    }
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [System.Text.UTF8Encoding]::new($false)
    $psi.StandardErrorEncoding = [System.Text.UTF8Encoding]::new($false)

    foreach ($arg in @('build', '--release', '--locked', '--message-format=json-render-diagnostics')) {
        [void]$psi.ArgumentList.Add($arg)
    }
    if (-not [string]::IsNullOrWhiteSpace($TargetTriple)) {
        [void]$psi.ArgumentList.Add('--target')
        [void]$psi.ArgumentList.Add($TargetTriple)
    }

    $proc = [System.Diagnostics.Process]::new()
    $proc.StartInfo = $psi
    try {
        if (-not $proc.Start()) {
            throw 'Failed to start cargo build process.'
        }
        $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
        $stderrTask = $proc.StandardError.ReadToEndAsync()
        $proc.WaitForExit()
        $stdoutText = $stdoutTask.GetAwaiter().GetResult()
        $stderrText = $stderrTask.GetAwaiter().GetResult()

        if (-not [string]::IsNullOrEmpty($stderrText)) {
            [Console]::Error.Write($stderrText)
        }
        if ($proc.ExitCode -ne 0) {
            throw "cargo build --release --locked failed with exit code $($proc.ExitCode)."
        }
    } finally {
        $proc.Dispose()
    }

    $discoveredExe = $null
    foreach ($line in ($stdoutText -split "`r?`n")) {
        if ([string]::IsNullOrWhiteSpace($line)) {
            continue
        }
        $msg = $line | ConvertFrom-Json -ErrorAction Stop
        if ($msg.PSObject.Properties['reason'] -and $msg.reason -eq 'compiler-artifact') {
            $targetObj = $msg.target
            if (
                $null -ne $targetObj -and
                $targetObj.name -eq 'wget' -and
                ($targetObj.kind -contains 'bin') -and
                $msg.PSObject.Properties['executable'] -and
                (-not [string]::IsNullOrWhiteSpace([string]$msg.executable))
            ) {
                $discoveredExe = [string]$msg.executable
            }
        }
    }

    if ([string]::IsNullOrWhiteSpace($discoveredExe)) {
        throw 'Cargo JSON output did not report a built executable for bin target "wget".'
    }
    if (-not (Test-Path -LiteralPath $discoveredExe -PathType Leaf)) {
        throw "Discovered executable path does not exist: $discoveredExe"
    }
    return $discoveredExe
}

function Publish-FileAtomically {
    param(
        [Parameter(Mandatory)]
        [string]$SourcePath,
        [Parameter(Mandatory)]
        [string]$DestinationPath
    )

    $destDir = Split-Path -Parent $DestinationPath
    $destName = Split-Path -Leaf $DestinationPath
    $tmpDest = Join-Path $destDir ('.' + $destName + '.tmp.' + [guid]::NewGuid().ToString('N'))
    try {
        [System.IO.File]::Copy($SourcePath, $tmpDest, $true)
        [System.IO.File]::Move($tmpDest, $DestinationPath, $true)
    } catch {
        if (Test-Path -LiteralPath $tmpDest) {
            Remove-Item -LiteralPath $tmpDest -ErrorAction SilentlyContinue
        }
        throw
    }
}

if ($SkipBuild -and [string]::IsNullOrWhiteSpace($BinaryPath)) {
    throw 'When -SkipBuild is specified, -BinaryPath must point to an existing wget.exe binary.'
}
if ((-not $SkipBuild) -and (-not [string]::IsNullOrWhiteSpace($BinaryPath))) {
    throw 'Pass -SkipBuild together with -BinaryPath to package an existing binary without running cargo build.'
}

$repoRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $repoRoot 'dist'
}

if ($SkipBuild) {
    $resolvedSource = (Resolve-Path -LiteralPath $BinaryPath -ErrorAction Stop).Path
    if (-not (Test-Path -LiteralPath $resolvedSource -PathType Leaf)) {
        throw "Specified -BinaryPath is not a file: $resolvedSource"
    }
    $sourceExe = $resolvedSource
} else {
    $sourceExe = Invoke-CargoReleaseBuild -RepoRoot $repoRoot -TargetTriple $Target
}

$stageDir = Join-Path ([System.IO.Path]::GetTempPath()) ('rwget-stage-' + [guid]::NewGuid().ToString('N'))
[void][System.IO.Directory]::CreateDirectory($stageDir)

try {
    $stageWget = Join-Path $stageDir 'wget.exe'
    $stageAlias = Join-Path $stageDir 'wget-socks5h.exe'
    $stageSums = Join-Path $stageDir 'SHA256SUMS.txt'

    [System.IO.File]::Copy($sourceExe, $stageWget, $true)
    [System.IO.File]::Copy($sourceExe, $stageAlias, $true)

    $wgetItem = Get-Item -LiteralPath $stageWget -ErrorAction Stop
    $aliasItem = Get-Item -LiteralPath $stageAlias -ErrorAction Stop
    if ($wgetItem.Length -le 0) {
        throw "Staged wget.exe is empty: $stageWget"
    }
    if ($wgetItem.Length -ne $aliasItem.Length) {
        throw "Staged binary sizes differ: wget.exe=$($wgetItem.Length), wget-socks5h.exe=$($aliasItem.Length)"
    }

    $wgetHash = (Get-FileHash -LiteralPath $stageWget -Algorithm SHA256).Hash.ToLowerInvariant()
    $aliasHash = (Get-FileHash -LiteralPath $stageAlias -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($wgetHash -ne $aliasHash) {
        throw "Staged binary SHA-256 mismatch: wget.exe=$wgetHash, wget-socks5h.exe=$aliasHash"
    }
    if ($wgetHash -notmatch '^[0-9a-f]{64}$') {
        throw "Unexpected SHA-256 format: $wgetHash"
    }

    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    $sumsText = "$wgetHash  wget.exe`n$wgetHash  wget-socks5h.exe`n"
    [System.IO.File]::WriteAllText($stageSums, $sumsText, $utf8NoBom)

    # Re-verify staged manifest before modifying destination directory.
    $verifiedSums = [System.IO.File]::ReadAllText($stageSums, $utf8NoBom)
    if ($verifiedSums -ne $sumsText) {
        throw 'Staged SHA256SUMS.txt content verification failed.'
    }

    [void][System.IO.Directory]::CreateDirectory($OutDir)

    $destWget = Join-Path $OutDir 'wget.exe'
    $destAlias = Join-Path $OutDir 'wget-socks5h.exe'
    $destSums = Join-Path $OutDir 'SHA256SUMS.txt'

    Publish-FileAtomically -SourcePath $stageWget -DestinationPath $destWget
    Publish-FileAtomically -SourcePath $stageAlias -DestinationPath $destAlias
    Publish-FileAtomically -SourcePath $stageSums -DestinationPath $destSums

    # Final post-publish integrity check.
    $finalWgetHash = (Get-FileHash -LiteralPath $destWget -Algorithm SHA256).Hash.ToLowerInvariant()
    $finalAliasHash = (Get-FileHash -LiteralPath $destAlias -Algorithm SHA256).Hash.ToLowerInvariant()
    if (($finalWgetHash -ne $wgetHash) -or ($finalAliasHash -ne $wgetHash)) {
        throw 'Post-publish SHA-256 verification failed.'
    }

    Write-Host "Packaged rwget artifacts successfully:"
    Write-Host "  Source : $sourceExe"
    Write-Host "  OutDir : $OutDir"
    Write-Host "  Size   : $($wgetItem.Length) bytes"
    Write-Host "  SHA256 : $wgetHash"
    Write-Host "  Files  : wget.exe, wget-socks5h.exe, SHA256SUMS.txt"
} finally {
    if (Test-Path -LiteralPath $stageDir) {
        Remove-Item -LiteralPath $stageDir -Recurse
    }
}
