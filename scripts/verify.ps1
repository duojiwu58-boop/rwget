#Requires -Version 7.0
[CmdletBinding()]
param(
    [string]$DistDir
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-Condition {
    param(
        [Parameter(Mandatory)]
        [bool]$Condition,
        [Parameter(Mandatory)]
        [string]$Message
    )
    if (-not $Condition) {
        throw "VERIFICATION FAILED: $Message"
    }
}

function Convert-PeRvaToOffset {
    param(
        [Parameter(Mandatory)]
        [uint32]$Rva,
        [Parameter(Mandatory)]
        [object[]]$Sections
    )
    foreach ($sec in $Sections) {
        $span = [Math]::Max([uint64]$sec.VirtualSize, [uint64]$sec.SizeOfRawData)
        $start = [uint64]$sec.VirtualAddress
        if ([uint64]$Rva -ge $start -and [uint64]$Rva -lt ($start + $span)) {
            $delta = [uint64]$Rva - $start
            if ($delta -ge [uint64]$sec.SizeOfRawData) {
                throw "PE RVA 0x$($Rva.ToString('X')) falls outside raw data of section $($sec.Name)."
            }
            return [int]([uint64]$sec.PointerToRawData + $delta)
        }
    }
    throw "PE RVA 0x$($Rva.ToString('X')) does not map to any section."
}

function Read-NullTerminatedAscii {
    param(
        [Parameter(Mandatory)]
        [byte[]]$Bytes,
        [Parameter(Mandatory)]
        [int]$Offset
    )
    Assert-Condition ($Offset -ge 0 -and $Offset -lt $Bytes.Length) "PE string offset out of bounds: $Offset"
    $end = $Offset
    while ($end -lt $Bytes.Length -and $Bytes[$end] -ne 0) {
        $end++
    }
    Assert-Condition ($end -lt $Bytes.Length) "Unterminated ASCII string at PE offset $Offset"
    return [System.Text.Encoding]::ASCII.GetString($Bytes, $Offset, $end - $Offset)
}

function Get-PeImportedDlls {
    param(
        [Parameter(Mandatory)]
        [string]$ExePath
    )

    $bytes = [System.IO.File]::ReadAllBytes($ExePath)
    Assert-Condition ($bytes.Length -ge 0x40) "File too small to be a PE executable: $ExePath"
    Assert-Condition ($bytes[0] -eq 0x4D -and $bytes[1] -eq 0x5A) "Missing MZ DOS header in $ExePath"

    $peOffset = [System.BitConverter]::ToInt32($bytes, 0x3C)
    Assert-Condition ($peOffset -gt 0 -and ($peOffset + 24) -lt $bytes.Length) "Invalid e_lfanew ($peOffset) in $ExePath"
    Assert-Condition (
        $bytes[$peOffset] -eq 0x50 -and
        $bytes[$peOffset + 1] -eq 0x45 -and
        $bytes[$peOffset + 2] -eq 0x00 -and
        $bytes[$peOffset + 3] -eq 0x00
    ) "Missing PE signature in $ExePath"

    $coffOffset = $peOffset + 4
    $machine = [System.BitConverter]::ToUInt16($bytes, $coffOffset)
    Assert-Condition ($machine -eq 0x8664) "Expected Windows x64 PE machine 0x8664, found 0x$($machine.ToString('X4')) in $ExePath"

    $numSections = [System.BitConverter]::ToUInt16($bytes, $coffOffset + 2)
    $sizeOfOptHeader = [System.BitConverter]::ToUInt16($bytes, $coffOffset + 16)
    $optOffset = $coffOffset + 20
    Assert-Condition (($optOffset + $sizeOfOptHeader) -le $bytes.Length) "Optional header extends past EOF in $ExePath"

    $magic = [System.BitConverter]::ToUInt16($bytes, $optOffset)
    Assert-Condition ($magic -eq 0x020B) "Expected PE32+ optional header magic 0x020B, found 0x$($magic.ToString('X4')) in $ExePath"

    $numDataDirs = [System.BitConverter]::ToUInt32($bytes, $optOffset + 108)
    Assert-Condition ($numDataDirs -ge 2) "PE data directory count too small ($numDataDirs) in $ExePath"

    $dataDirBase = $optOffset + 112
    $importDirRva = [System.BitConverter]::ToUInt32($bytes, $dataDirBase + (1 * 8))
    $importDirSize = [System.BitConverter]::ToUInt32($bytes, $dataDirBase + (1 * 8) + 4)

    $delayDirRva = [uint32]0
    $delayDirSize = [uint32]0
    if ($numDataDirs -gt 13) {
        $delayDirRva = [System.BitConverter]::ToUInt32($bytes, $dataDirBase + (13 * 8))
        $delayDirSize = [System.BitConverter]::ToUInt32($bytes, $dataDirBase + (13 * 8) + 4)
    }

    $secTableOffset = $optOffset + $sizeOfOptHeader
    $sections = [System.Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt $numSections; $i++) {
        $entryOff = $secTableOffset + ($i * 40)
        Assert-Condition (($entryOff + 40) -le $bytes.Length) "Section header $i extends past EOF in $ExePath"
        $secName = [System.Text.Encoding]::ASCII.GetString($bytes, $entryOff, 8).TrimEnd([char]0)
        $sections.Add([pscustomobject]@{
            Name             = $secName
            VirtualSize      = [System.BitConverter]::ToUInt32($bytes, $entryOff + 8)
            VirtualAddress   = [System.BitConverter]::ToUInt32($bytes, $entryOff + 12)
            SizeOfRawData    = [System.BitConverter]::ToUInt32($bytes, $entryOff + 16)
            PointerToRawData = [System.BitConverter]::ToUInt32($bytes, $entryOff + 20)
        })
    }

    $dllSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    if ($importDirRva -ne 0 -and $importDirSize -ne 0) {
        $descOff = Convert-PeRvaToOffset -Rva $importDirRva -Sections $sections.ToArray()
        while (($descOff + 20) -le $bytes.Length) {
            $origFirstThunk = [System.BitConverter]::ToUInt32($bytes, $descOff)
            $timeDateStamp = [System.BitConverter]::ToUInt32($bytes, $descOff + 4)
            $forwarderChain = [System.BitConverter]::ToUInt32($bytes, $descOff + 8)
            $nameRva = [System.BitConverter]::ToUInt32($bytes, $descOff + 12)
            $firstThunk = [System.BitConverter]::ToUInt32($bytes, $descOff + 16)

            if (
                $origFirstThunk -eq 0 -and
                $timeDateStamp -eq 0 -and
                $forwarderChain -eq 0 -and
                $nameRva -eq 0 -and
                $firstThunk -eq 0
            ) {
                break
            }

            if ($nameRva -ne 0) {
                $nameOff = Convert-PeRvaToOffset -Rva $nameRva -Sections $sections.ToArray()
                $dllName = Read-NullTerminatedAscii -Bytes $bytes -Offset $nameOff
                if (-not [string]::IsNullOrWhiteSpace($dllName)) {
                    [void]$dllSet.Add($dllName.ToLowerInvariant())
                }
            }
            $descOff += 20
        }
    }

    if ($delayDirRva -ne 0 -and $delayDirSize -ne 0) {
        $delayOff = Convert-PeRvaToOffset -Rva $delayDirRva -Sections $sections.ToArray()
        while (($delayOff + 32) -le $bytes.Length) {
            $attrs = [System.BitConverter]::ToUInt32($bytes, $delayOff)
            $dllNameRva = [System.BitConverter]::ToUInt32($bytes, $delayOff + 4)
            if ($dllNameRva -eq 0) {
                break
            }
            Assert-Condition (($attrs -band 1) -eq 1) "Unsupported non-RVA delay-import descriptor in $ExePath"
            $nameOff = Convert-PeRvaToOffset -Rva $dllNameRva -Sections $sections.ToArray()
            $dllName = Read-NullTerminatedAscii -Bytes $bytes -Offset $nameOff
            if (-not [string]::IsNullOrWhiteSpace($dllName)) {
                [void]$dllSet.Add($dllName.ToLowerInvariant())
            }
            $delayOff += 32
        }
    }

    $sorted = [System.Collections.Generic.List[string]]::new($dllSet)
    $sorted.Sort([System.StringComparer]::OrdinalIgnoreCase)
    return $sorted.ToArray()
}

function Get-ObjdumpImportedDllsIfAvailable {
    param(
        [Parameter(Mandatory)]
        [string]$ExePath
    )

    $objdumpExe = $null
    if (-not [string]::IsNullOrWhiteSpace($env:OBJDUMP) -and (Test-Path -LiteralPath $env:OBJDUMP -PathType Leaf)) {
        $objdumpExe = $env:OBJDUMP
    } else {
        $cmd = Get-Command -Name 'objdump' -ErrorAction SilentlyContinue
        if ($null -ne $cmd) {
            $objdumpExe = $cmd.Source
        }
    }
    if ($null -eq $objdumpExe) {
        return $null
    }

    $output = & $objdumpExe -p $ExePath
    if ($LASTEXITCODE -ne 0) {
        throw "objdump -p failed with exit code $LASTEXITCODE on $ExePath"
    }

    $dllSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($line in $output) {
        if ($line -match '^\s*DLL Name:\s*(\S+)\s*$') {
            [void]$dllSet.Add($Matches[1].ToLowerInvariant())
        }
    }
    $sorted = [System.Collections.Generic.List[string]]::new($dllSet)
    $sorted.Sort([System.StringComparer]::OrdinalIgnoreCase)
    return $sorted.ToArray()
}

function Invoke-IsolatedWget {
    param(
        [Parameter(Mandatory)]
        [string]$ExePath,
        [Parameter(Mandatory)]
        [string[]]$Arguments,
        [Parameter(Mandatory)]
        [string]$WorkingDirectory,
        [Parameter(Mandatory)]
        [string]$IsolatedHome,
        [Parameter(Mandatory)]
        [string]$IsolatedTemp,
        [int]$TimeoutMs = 15000
    )

    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $ExePath
    $psi.WorkingDirectory = $WorkingDirectory
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [System.Text.UTF8Encoding]::new($false)
    $psi.StandardErrorEncoding = [System.Text.UTF8Encoding]::new($false)

    foreach ($arg in $Arguments) {
        [void]$psi.ArgumentList.Add($arg)
    }

    $appData = Join-Path $IsolatedHome 'AppData\Roaming'
    $localAppData = Join-Path $IsolatedHome 'AppData\Local'
    [void][System.IO.Directory]::CreateDirectory($appData)
    [void][System.IO.Directory]::CreateDirectory($localAppData)

    # Clear inherited environment completely so host proxy, WGETRC, HOME, and developer PATH never leak.
    $psi.Environment.Clear()
    $sysRoot = $env:SystemRoot
    $psi.Environment['SystemRoot'] = $sysRoot
    $psi.Environment['WINDIR'] = $sysRoot
    if (-not [string]::IsNullOrWhiteSpace($env:SystemDrive)) {
        $psi.Environment['SystemDrive'] = $env:SystemDrive
    }
    $psi.Environment['COMSPEC'] = Join-Path $sysRoot 'System32\cmd.exe'
    $psi.Environment['PATH'] = "$sysRoot\System32;$sysRoot"
    $psi.Environment['HOME'] = $IsolatedHome
    $psi.Environment['USERPROFILE'] = $IsolatedHome
    $psi.Environment['APPDATA'] = $appData
    $psi.Environment['LOCALAPPDATA'] = $localAppData
    $psi.Environment['TEMP'] = $IsolatedTemp
    $psi.Environment['TMP'] = $IsolatedTemp
    foreach ($osVar in @('COMPUTERNAME', 'NUMBER_OF_PROCESSORS', 'OS', 'PROCESSOR_ARCHITECTURE', 'ProgramData')) {
        $val = [System.Environment]::GetEnvironmentVariable($osVar)
        if (-not [string]::IsNullOrWhiteSpace($val)) {
            $psi.Environment[$osVar] = $val
        }
    }

    $proc = [System.Diagnostics.Process]::new()
    $proc.StartInfo = $psi
    try {
        if (-not $proc.Start()) {
            throw "Failed to launch isolated process: $ExePath"
        }
        $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
        $stderrTask = $proc.StandardError.ReadToEndAsync()
        if (-not $proc.WaitForExit($TimeoutMs)) {
            try { $proc.Kill($true) } catch {}
            throw "Isolated process timed out after ${TimeoutMs}ms: $ExePath $($Arguments -join ' ')"
        }
        $stdoutText = $stdoutTask.GetAwaiter().GetResult()
        $stderrText = $stderrTask.GetAwaiter().GetResult()
        return [pscustomobject]@{
            ExitCode = $proc.ExitCode
            Stdout   = $stdoutText
            Stderr   = $stderrText
        }
    } finally {
        $proc.Dispose()
    }
}

$repoRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($DistDir)) {
    $DistDir = Join-Path $repoRoot 'dist'
}

Write-Host "=== [1/3] Checking packaged artifacts and SHA256SUMS.txt ==="
$distWget = Join-Path $DistDir 'wget.exe'
$distAlias = Join-Path $DistDir 'wget-socks5h.exe'
$distSums = Join-Path $DistDir 'SHA256SUMS.txt'

Assert-Condition (Test-Path -LiteralPath $distWget -PathType Leaf) "Missing $distWget"
Assert-Condition (Test-Path -LiteralPath $distAlias -PathType Leaf) "Missing $distAlias"
Assert-Condition (Test-Path -LiteralPath $distSums -PathType Leaf) "Missing $distSums"

$wgetSize = (Get-Item -LiteralPath $distWget).Length
$aliasSize = (Get-Item -LiteralPath $distAlias).Length
Assert-Condition ($wgetSize -gt 0) "dist\wget.exe is empty"
Assert-Condition ($wgetSize -eq $aliasSize) "Size mismatch: wget.exe=$wgetSize, wget-socks5h.exe=$aliasSize"

$wgetHash = (Get-FileHash -LiteralPath $distWget -Algorithm SHA256).Hash.ToLowerInvariant()
$aliasHash = (Get-FileHash -LiteralPath $distAlias -Algorithm SHA256).Hash.ToLowerInvariant()
Assert-Condition ($wgetHash -eq $aliasHash) "SHA-256 mismatch: wget.exe=$wgetHash, wget-socks5h.exe=$aliasHash"

$sumsRawBytes = [System.IO.File]::ReadAllBytes($distSums)
$hasUtf8Bom = ($sumsRawBytes.Length -ge 3 -and $sumsRawBytes[0] -eq 0xEF -and $sumsRawBytes[1] -eq 0xBB -and $sumsRawBytes[2] -eq 0xBF)
Assert-Condition (-not $hasUtf8Bom) "SHA256SUMS.txt must be UTF-8 without BOM"

$sumsText = [System.Text.UTF8Encoding]::new($false, $true).GetString($sumsRawBytes)
$sumsLines = @($sumsText -split "`r?`n" | Where-Object { $_.Length -gt 0 })
Assert-Condition ($sumsLines.Count -eq 2) "Expected 2 entries in SHA256SUMS.txt, found $($sumsLines.Count)"

$parsedSums = @{}
foreach ($line in $sumsLines) {
    Assert-Condition ($line -match '^([0-9a-fA-F]{64})  (wget\.exe|wget-socks5h\.exe)$') "Malformed line in SHA256SUMS.txt: '$line'"
    $fileKey = $Matches[2]
    $fileHash = $Matches[1].ToLowerInvariant()
    Assert-Condition (-not $parsedSums.ContainsKey($fileKey)) "Duplicate entry in SHA256SUMS.txt for $fileKey"
    $parsedSums[$fileKey] = $fileHash
}
Assert-Condition ($parsedSums.ContainsKey('wget.exe') -and $parsedSums['wget.exe'] -eq $wgetHash) "SHA256SUMS.txt mismatch for wget.exe"
Assert-Condition ($parsedSums.ContainsKey('wget-socks5h.exe') -and $parsedSums['wget-socks5h.exe'] -eq $aliasHash) "SHA256SUMS.txt mismatch for wget-socks5h.exe"
Write-Host "  OK: wget.exe & wget-socks5h.exe identical ($wgetSize bytes, SHA256=$wgetHash)"

Write-Host "=== [2/3] Checking PE32+ x64 DLL imports (Windows system DLLs only) ==="
$allowedSystemDlls = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
foreach ($dll in @(
    'advapi32.dll',
    'api-ms-win-core-synch-l1-2-0.dll',
    # MinGW-w64 builds targeting the Windows Universal CRT use these API sets.
    'api-ms-win-crt-environment-l1-1-0.dll',
    'api-ms-win-crt-heap-l1-1-0.dll',
    'api-ms-win-crt-locale-l1-1-0.dll',
    'api-ms-win-crt-math-l1-1-0.dll',
    'api-ms-win-crt-private-l1-1-0.dll',
    'api-ms-win-crt-runtime-l1-1-0.dll',
    'api-ms-win-crt-stdio-l1-1-0.dll',
    'api-ms-win-crt-string-l1-1-0.dll',
    'bcrypt.dll',
    'bcryptprimitives.dll',
    'crypt32.dll',
    'cryptbase.dll',
    'dnsapi.dll',
    'iphlpapi.dll',
    'kernel32.dll',
    'msvcrt.dll',
    'ncrypt.dll',
    'ntdll.dll',
    'ole32.dll',
    'rpcrt4.dll',
    'schannel.dll',
    'secur32.dll',
    'shell32.dll',
    'shlwapi.dll',
    'sspicli.dll',
    'user32.dll',
    'userenv.dll',
    'ws2_32.dll'
)) {
    [void]$allowedSystemDlls.Add($dll)
}

foreach ($exePath in @($distWget, $distAlias)) {
    $dlls = @(Get-PeImportedDlls -ExePath $exePath)
    Assert-Condition ($dlls.Count -gt 0) "No imported DLLs parsed from $exePath"
    Assert-Condition ($dlls -contains 'kernel32.dll') "Expected kernel32.dll import in $exePath"

    $disallowed = @($dlls | Where-Object { -not $allowedSystemDlls.Contains($_) })
    Assert-Condition ($disallowed.Count -eq 0) "Non-system DLL imports detected in $(Split-Path -Leaf $exePath): $($disallowed -join ', ')"

    $objdumpDlls = Get-ObjdumpImportedDllsIfAvailable -ExePath $exePath
    if ($null -ne $objdumpDlls) {
        $missingFromPe = @($objdumpDlls | Where-Object { $dlls -notcontains $_ })
        $missingFromObjdump = @($dlls | Where-Object { $objdumpDlls -notcontains $_ })
        Assert-Condition (
            $missingFromPe.Count -eq 0 -and $missingFromObjdump.Count -eq 0
        ) "PE parser / objdump DLL mismatch on $(Split-Path -Leaf $exePath): pe=[$($dlls -join ',')] objdump=[$($objdumpDlls -join ',')]"
    }
    Write-Host "  OK: $(Split-Path -Leaf $exePath) imports ($($dlls.Count)): $($dlls -join ', ')"
}

Write-Host "=== [3/3] Running isolated standalone EXE checks (stripped system PATH) ==="
$sandboxRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('rwget-verify-' + [guid]::NewGuid().ToString('N'))
$binDir = Join-Path $sandboxRoot 'bin'
$homeDir = Join-Path $sandboxRoot 'home'
$tempDir = Join-Path $sandboxRoot 'temp'
$workRoot = Join-Path $sandboxRoot 'work'

[void][System.IO.Directory]::CreateDirectory($binDir)
[void][System.IO.Directory]::CreateDirectory($homeDir)
[void][System.IO.Directory]::CreateDirectory($tempDir)
[void][System.IO.Directory]::CreateDirectory($workRoot)

$payloadBytes = [byte[]]::new(4096)
for ($i = 0; $i -lt $payloadBytes.Length; $i++) {
    $payloadBytes[$i] = [byte](($i * 37 + 13) % 256)
}
$expectedPayloadHash = [System.Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($payloadBytes)).ToLowerInvariant()

$listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
$listener.Start()
$serverPort = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
$recordedRequests = [System.Collections.Concurrent.ConcurrentQueue[hashtable]]::new()

$runspace = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace()
$runspace.Open()
$serverPs = [PowerShell]::Create()
$serverPs.Runspace = $runspace
$serverHandle = $null

try {
    [void]$serverPs.AddScript({
        param($Listener, $Payload, $Recorded)
        $headerEndPattern = [byte[]]@(13, 10, 13, 10)
        while ($true) {
            $client = $null
            try {
                $client = $Listener.AcceptTcpClient()
            } catch {
                break
            }
            try {
                $client.ReceiveTimeout = 5000
                $client.SendTimeout = 5000
                $stream = $client.GetStream()
                $ms = [System.IO.MemoryStream]::new()
                $buf = [byte[]]::new(1024)
                $foundEnd = $false
                while ($ms.Length -lt 16384) {
                    $read = $stream.Read($buf, 0, $buf.Length)
                    if ($read -le 0) { break }
                    $ms.Write($buf, 0, $read)
                    $arr = $ms.ToArray()
                    if ($arr.Length -ge 4) {
                        for ($k = 0; $k -le ($arr.Length - 4); $k++) {
                            if (
                                $arr[$k] -eq $headerEndPattern[0] -and
                                $arr[$k + 1] -eq $headerEndPattern[1] -and
                                $arr[$k + 2] -eq $headerEndPattern[2] -and
                                $arr[$k + 3] -eq $headerEndPattern[3]
                            ) {
                                $foundEnd = $true
                                break
                            }
                        }
                    }
                    if ($foundEnd) { break }
                }

                $reqText = [System.Text.Encoding]::ASCII.GetString($ms.ToArray())
                $lines = $reqText -split "`r`n"
                $method = ''
                $target = ''
                if ($lines.Length -gt 0 -and -not [string]::IsNullOrWhiteSpace($lines[0])) {
                    $parts = $lines[0] -split ' '
                    if ($parts.Length -ge 2) {
                        $method = $parts[0]
                        $target = $parts[1]
                    }
                }
                $headers = @{}
                for ($h = 1; $h -lt $lines.Length; $h++) {
                    if ([string]::IsNullOrEmpty($lines[$h])) { break }
                    $colon = $lines[$h].IndexOf(':')
                    if ($colon -gt 0) {
                        $hName = $lines[$h].Substring(0, $colon).Trim().ToLowerInvariant()
                        $hVal = $lines[$h].Substring($colon + 1).Trim()
                        $headers[$hName] = $hVal
                    }
                }
                $Recorded.Enqueue(@{
                    Method  = $method
                    Target  = $target
                    Headers = $headers
                })

                if ($method -eq 'GET' -and ($target -eq '/payload.bin' -or $target -eq 'http://sibling-ini.invalid/payload.bin')) {
                    $hdr = "HTTP/1.1 200 OK`r`nContent-Type: application/octet-stream`r`nContent-Length: $($Payload.Length)`r`nConnection: close`r`n`r`n"
                    $hdrBytes = [System.Text.Encoding]::ASCII.GetBytes($hdr)
                    $stream.Write($hdrBytes, 0, $hdrBytes.Length)
                    $stream.Write($Payload, 0, $Payload.Length)
                } elseif ($method -eq 'GET' -and $target -eq '/missing.bin') {
                    $body = [System.Text.Encoding]::ASCII.GetBytes('Not Found')
                    $hdr = "HTTP/1.1 404 Not Found`r`nContent-Type: text/plain`r`nContent-Length: $($body.Length)`r`nConnection: close`r`n`r`n"
                    $hdrBytes = [System.Text.Encoding]::ASCII.GetBytes($hdr)
                    $stream.Write($hdrBytes, 0, $hdrBytes.Length)
                    $stream.Write($body, 0, $body.Length)
                } else {
                    $hdr = "HTTP/1.1 404 Not Found`r`nContent-Length: 0`r`nConnection: close`r`n`r`n"
                    $hdrBytes = [System.Text.Encoding]::ASCII.GetBytes($hdr)
                    $stream.Write($hdrBytes, 0, $hdrBytes.Length)
                }
                $stream.Flush()
            } catch {
                # Ignore transient client disconnect during verification.
            } finally {
                if ($null -ne $client) { $client.Dispose() }
            }
        }
    }).AddArgument($listener).AddArgument($payloadBytes).AddArgument($recordedRequests)
    $serverHandle = $serverPs.BeginInvoke()

    # Copy ONLY the two standalone EXEs into the isolated sandbox bin directory.
    $copiedBins = @(
        @{ Name = 'wget.exe'; Tag = 'wget'; Path = (Join-Path $binDir 'wget.exe'); Source = $distWget },
        @{ Name = 'wget-socks5h.exe'; Tag = 'socks5h'; Path = (Join-Path $binDir 'wget-socks5h.exe'); Source = $distAlias }
    )
    foreach ($entry in $copiedBins) {
        [System.IO.File]::Copy($entry.Source, $entry.Path, $true)
    }

    foreach ($entry in $copiedBins) {
        $exeName = $entry.Name
        $exePath = $entry.Path
        $tag = $entry.Tag

        # (a) --no-config --version
        $verRes = Invoke-IsolatedWget -ExePath $exePath -Arguments @('--no-config', '--version') `
            -WorkingDirectory $workRoot -IsolatedHome $homeDir -IsolatedTemp $tempDir
        Assert-Condition ($verRes.ExitCode -eq 0) "$exeName --version exited $($verRes.ExitCode)"
        Assert-Condition ($verRes.Stdout.StartsWith('rwget ', [System.StringComparison]::Ordinal)) "$exeName --version stdout did not start with 'rwget ': '$($verRes.Stdout)'"
        Assert-Condition (-not $verRes.Stdout.StartsWith('GNU Wget', [System.StringComparison]::OrdinalIgnoreCase)) "$exeName --version must not claim GNU Wget identity"
        Assert-Condition ($verRes.Stderr.Length -eq 0) "$exeName --version stderr was non-empty: '$($verRes.Stderr)'"

        # (b) --no-config --no-such-flag -> exit 2
        $badOptRes = Invoke-IsolatedWget -ExePath $exePath -Arguments @('--no-config', '--no-such-flag') `
            -WorkingDirectory $workRoot -IsolatedHome $homeDir -IsolatedTemp $tempDir
        Assert-Condition ($badOptRes.ExitCode -eq 2) "$exeName --no-such-flag expected exit 2, got $($badOptRes.ExitCode)"
        Assert-Condition ($badOptRes.Stdout.Length -eq 0) "$exeName --no-such-flag stdout should be empty"
        Assert-Condition ($badOptRes.Stderr.Length -gt 0) "$exeName --no-such-flag stderr should be non-empty"

        # (c) --no-config (missing URL) -> exit 1
        $noUrlRes = Invoke-IsolatedWget -ExePath $exePath -Arguments @('--no-config') `
            -WorkingDirectory $workRoot -IsolatedHome $homeDir -IsolatedTemp $tempDir
        Assert-Condition ($noUrlRes.ExitCode -eq 1) "$exeName missing URL expected exit 1, got $($noUrlRes.ExitCode)"
        Assert-Condition ($noUrlRes.Stdout.Length -eq 0) "$exeName missing URL stdout should be empty"
        Assert-Condition ($noUrlRes.Stderr -match 'missing URL') "$exeName missing URL stderr unexpected: '$($noUrlRes.Stderr)'"

        # (d) Local loopback download /payload.bin from separate work dir
        $dlDir = Join-Path $workRoot ("dl-$tag")
        [void][System.IO.Directory]::CreateDirectory($dlDir)
        $dlRes = Invoke-IsolatedWget -ExePath $exePath `
            -Arguments @('--no-config', '--no-hsts', "http://127.0.0.1:$serverPort/payload.bin") `
            -WorkingDirectory $dlDir -IsolatedHome $homeDir -IsolatedTemp $tempDir
        Assert-Condition ($dlRes.ExitCode -eq 0) "$exeName loopback download failed with exit $($dlRes.ExitCode): $($dlRes.Stderr)"
        Assert-Condition ($dlRes.Stdout.Length -eq 0) "$exeName loopback download wrote unexpected stdout"
        $dlFile = Join-Path $dlDir 'payload.bin'
        Assert-Condition (Test-Path -LiteralPath $dlFile -PathType Leaf) "$exeName did not create payload.bin"
        $dlLen = (Get-Item -LiteralPath $dlFile).Length
        $dlHash = (Get-FileHash -LiteralPath $dlFile -Algorithm SHA256).Hash.ToLowerInvariant()
        Assert-Condition ($dlLen -eq $payloadBytes.Length) "$exeName payload.bin length mismatch: got $dlLen, expected $($payloadBytes.Length)"
        Assert-Condition ($dlHash -eq $expectedPayloadHash) "$exeName payload.bin SHA-256 mismatch: got $dlHash, expected $expectedPayloadHash"

        # (e) Local loopback 404 /missing.bin -> exit 8, no file created
        $nfDir = Join-Path $workRoot ("404-$tag")
        [void][System.IO.Directory]::CreateDirectory($nfDir)
        $nfRes = Invoke-IsolatedWget -ExePath $exePath `
            -Arguments @('--no-config', '--no-hsts', "http://127.0.0.1:$serverPort/missing.bin") `
            -WorkingDirectory $nfDir -IsolatedHome $homeDir -IsolatedTemp $tempDir
        Assert-Condition ($nfRes.ExitCode -eq 8) "$exeName /missing.bin expected exit 8, got $($nfRes.ExitCode)"
        Assert-Condition ($nfRes.Stdout.Length -eq 0) "$exeName /missing.bin stdout should be empty"
        $nfFiles = @(Get-ChildItem -LiteralPath $nfDir -Force)
        $nfNames = ($nfFiles | ForEach-Object { $_.Name }) -join ', '
        Assert-Condition ($nfFiles.Count -eq 0) "$exeName /missing.bin unexpectedly created files: $nfNames"

        Write-Host "  OK: $exeName standalone checks (a)-(e) passed under stripped PATH"
    }

    # (f) Sibling wget.ini next to the copied EXE is discovered even when cwd is a different folder
    $siblingIniPath = Join-Path $binDir 'wget.ini'
    $siblingIniContent = @(
        'use_proxy = on',
        "http_proxy = http://127.0.0.1:$serverPort",
        'user_agent = rwget-sibling-ini-verify'
    ) -join "`n"
    [System.IO.File]::WriteAllText($siblingIniPath, $siblingIniContent + "`n", [System.Text.UTF8Encoding]::new($false))

    # Drain earlier recorded requests before checking sibling wget.ini requests.
    $discard = $null
    while ($recordedRequests.TryDequeue([ref]$discard)) {}

    foreach ($entry in $copiedBins) {
        $exeName = $entry.Name
        $exePath = $entry.Path
        $tag = $entry.Tag

        $iniWorkDir = Join-Path $workRoot ("sibling-ini-$tag")
        [void][System.IO.Directory]::CreateDirectory($iniWorkDir)

        $iniRes = Invoke-IsolatedWget -ExePath $exePath `
            -Arguments @('--no-hsts', 'http://sibling-ini.invalid/payload.bin') `
            -WorkingDirectory $iniWorkDir -IsolatedHome $homeDir -IsolatedTemp $tempDir
        Assert-Condition ($iniRes.ExitCode -eq 0) "$exeName sibling wget.ini download failed with exit $($iniRes.ExitCode): $($iniRes.Stderr)"
        $iniFile = Join-Path $iniWorkDir 'payload.bin'
        Assert-Condition (Test-Path -LiteralPath $iniFile -PathType Leaf) "$exeName sibling wget.ini did not save payload.bin"
        $iniHash = (Get-FileHash -LiteralPath $iniFile -Algorithm SHA256).Hash.ToLowerInvariant()
        Assert-Condition ($iniHash -eq $expectedPayloadHash) "$exeName sibling wget.ini payload SHA-256 mismatch"

        $req = $null
        Assert-Condition ($recordedRequests.TryDequeue([ref]$req)) "$exeName sibling wget.ini did not reach loopback proxy"
        Assert-Condition ($req.Target -eq 'http://sibling-ini.invalid/payload.bin') "$exeName sibling wget.ini unexpected proxy target: '$($req.Target)'"
        Assert-Condition (
            $req.Headers.ContainsKey('user-agent') -and $req.Headers['user-agent'] -eq 'rwget-sibling-ini-verify'
        ) "$exeName sibling wget.ini User-Agent not applied from wget.ini"

        Write-Host "  OK: $exeName discovered sibling wget.ini from separate working directory"
    }

    Write-Host "ALL VERIFICATION CHECKS PASSED."
} finally {
    try { $listener.Stop() } catch {}
    if ($null -ne $serverHandle) {
        try { [void]$serverHandle.AsyncWaitHandle.WaitOne(5000) } catch {}
        try { [void]$serverPs.EndInvoke($serverHandle) } catch {}
    }
    $serverPs.Dispose()
    $runspace.Close()
    $runspace.Dispose()
    if (Test-Path -LiteralPath $sandboxRoot) {
        Remove-Item -LiteralPath $sandboxRoot -Recurse
    }
}
