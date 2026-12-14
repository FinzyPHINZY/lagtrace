$ErrorActionPreference = 'Stop'

$arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
if ($arch -eq 'x64') { $arch = 'amd64' }
if ($arch -ne 'amd64' -and $arch -ne 'arm64') { throw 'unsupported architecture' }

$root = if ($env:LAGTRACE_BASE_URL) { $env:LAGTRACE_BASE_URL.TrimEnd('/') } else { 'https://github.com/FinzyPHINZY/lagtrace/releases' }
if ($env:LAGTRACE_VERSION) {
    $tag = $env:LAGTRACE_VERSION
    if (-not $tag.StartsWith('v')) { $tag = 'v' + $tag }
    $base = "$root/download/$tag"
    $version = $tag.Substring(1)
} else {
    $latest = Invoke-WebRequest -UseBasicParsing -Uri "$root/latest"
    $latestUri = if ($latest.BaseResponse.ResponseUri) { $latest.BaseResponse.ResponseUri.AbsoluteUri } else { $latest.BaseResponse.RequestMessage.RequestUri.AbsoluteUri }
    $match = [regex]::Match($latestUri, '/tag/v([^/]+)$')
    if (-not $match.Success) { throw 'could not determine latest release version; set LAGTRACE_VERSION' }
    $version = $match.Groups[1].Value
    $base = "$root/download/v$version"
}

$temp = Join-Path ([System.IO.Path]::GetTempPath()) ('lagtrace-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temp | Out-Null
try {
    $checksums = Join-Path $temp 'checksums.txt'
    Invoke-WebRequest -UseBasicParsing -Uri "$base/checksums.txt" -OutFile $checksums
    $archive = "lagtrace_${version}_windows_${arch}.zip"
    $zip = Join-Path $temp $archive
    Invoke-WebRequest -UseBasicParsing -Uri "$base/$archive" -OutFile $zip
    $line = Get-Content $checksums | Where-Object { $_ -match ('\s' + [regex]::Escape($archive) + '$') } | Select-Object -First 1
    if (-not $line) { throw 'checksum mismatch: archive missing from checksums.txt' }
    $expected = ($line -split '\s+')[0].ToLowerInvariant()
    $actual = (Get-FileHash -Algorithm SHA256 -Path $zip).Hash.ToLowerInvariant()
    if ($actual -ne $expected) { throw 'checksum mismatch' }
    $expanded = Join-Path $temp 'expanded'
    Expand-Archive -LiteralPath $zip -DestinationPath $expanded
    $installDir = if ($env:LAGTRACE_INSTALL_DIR) { $env:LAGTRACE_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'Programs\lagtrace' }
    New-Item -ItemType Directory -Force -Path $installDir | Out-Null
    Copy-Item -LiteralPath (Join-Path $expanded 'lagtrace.exe') -Destination (Join-Path $installDir 'lagtrace.exe') -Force
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (-not $userPath) { $userPath = '' }
    $entries = $userPath -split ';' | Where-Object { $_ }
    if ($entries -notcontains $installDir) {
        $newPath = (($entries + $installDir) -join ';')
        [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
    }
    $env:Path = $installDir + ';' + $env:Path
    & (Join-Path $installDir 'lagtrace.exe') version
} finally {
    Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue
}
