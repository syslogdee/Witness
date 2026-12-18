# Build a self-contained Witness Windows release. Run on a connected build host,
# never on the air-gapped production server. Does not install or deploy anything.
[CmdletBinding()]
param([string] $OutputDirectory = (Join-Path $PSScriptRoot 'artifacts'))
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Invoke-Native {
    param([string] $Exe, [string[]] $Arguments)
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Exe failed (exit $LASTEXITCODE)." }
}

$net = $PSScriptRoot
$repo = Split-Path -Parent $net
$version = ([xml](Get-Content -LiteralPath (Join-Path $net 'Directory.Build.props') -Raw)).Project.PropertyGroup.Version
if ($version -notmatch '^\d+\.\d+\.\d+$') { throw 'Invalid release version.' }
$releaseName = "witness_$version"
$output = [IO.Path]::GetFullPath($OutputDirectory)
$zip = Join-Path $output "$releaseName.zip"
if ((Test-Path -LiteralPath $zip) -or (Test-Path -LiteralPath "$zip.sha256")) {
    throw "Refusing to overwrite an existing release: $zip"
}

Get-Command dotnet -ErrorAction Stop | Out-Null
Get-Command npm.cmd -ErrorAction Stop | Out-Null
if ($env:OS -ne 'Windows_NT') { throw 'Run this build on a Windows build host.' }

$stage = Join-Path ([IO.Path]::GetTempPath()) ("witness-build-" + [Guid]::NewGuid().ToString('N'))
$service = Join-Path $stage 'service'
$notifier = Join-Path $stage 'notifier'
$release = Join-Path $stage $releaseName
New-Item -ItemType Directory -Path $release -Force | Out-Null

Push-Location $net
try {
    Invoke-Native dotnet @('--info')
    Invoke-Native dotnet @('restore', 'SyslogServer.sln', '--locked-mode')
    Invoke-Native dotnet @('build', 'SyslogServer.sln', '-c', 'Release', '--no-restore')
    Invoke-Native dotnet @('test', 'tests/Syslog.Tests/Syslog.Tests.csproj', '-c', 'Release', '--no-build', '--filter', 'Category!=Database')
    Invoke-Native dotnet @('publish', 'src/Syslog.Service/Syslog.Service.csproj', '-c', 'Release', '-r', 'win-x64', '--self-contained', 'true', '--no-restore', '-o', $service)
    Invoke-Native dotnet @('publish', 'src/Witness.Notifier/Witness.Notifier.csproj', '-c', 'Release', '-r', 'win-x64', '--self-contained', 'true', '--no-restore', '-o', $notifier)

    # Include the complete published application output plus the original release's
    # external content. Never use production configuration or data.
    Copy-Item -Path (Join-Path $service '*') -Destination $release -Recurse -Force
    Copy-Item -Path (Join-Path $notifier '*') -Destination $release -Recurse -Force
    Copy-Item -LiteralPath (Join-Path $net 'INSTALL.md') -Destination $release
    Copy-Item -LiteralPath (Join-Path $net 'src/Syslog.Reports/catalog/WATCHLIST.md') -Destination $release
    Copy-Item -LiteralPath (Join-Path $net 'src/Syslog.Reports/catalog/watchlist.json') -Destination $release -Force
    Copy-Item -LiteralPath (Join-Path $net 'src/Syslog.Service/appsettings.json') -Destination $release -Force
    Copy-Item -LiteralPath (Join-Path $net 'src/Syslog.Service/routes.json') -Destination $release -Force
    foreach ($folder in @('schema','collectors','nxlog','golden')) {
        New-Item -ItemType Directory -Path (Join-Path $release $folder) -Force | Out-Null
    }
    Copy-Item -Path (Join-Path $repo 'v2/schema/*.sql') -Destination (Join-Path $release 'schema')
    Copy-Item -Path (Join-Path $net 'collectors/*') -Destination (Join-Path $release 'collectors') -Recurse -Force
    Copy-Item -Path (Join-Path $net 'nxlog/*') -Destination (Join-Path $release 'nxlog') -Recurse -Force
    Copy-Item -Path (Join-Path $net 'src/Syslog.Verify/golden/*') -Destination (Join-Path $release 'golden') -Force

    Push-Location (Join-Path $net 'src/Syslog.Ui')
    try {
        Invoke-Native npm.cmd @('ci')
        Invoke-Native npm.cmd @('run', 'build')
        New-Item -ItemType Directory -Path (Join-Path $release 'console') -Force | Out-Null
        Copy-Item -Path 'dist/*' -Destination (Join-Path $release 'console') -Recurse -Force
        Get-ChildItem -LiteralPath (Join-Path $release 'console') -Recurse -File -Filter '*.map' | Remove-Item
    } finally { Pop-Location }

    $required = @('SyslogServer.exe','WitnessNotifier.exe','INSTALL.md','WATCHLIST.md',
        'appsettings.json','routes.json','watchlist.json','golden/expected.txt','golden/frames.b64.txt',
        'schema/000_roles_and_database.sql','schema/001_schema.sql','schema/002_reports.sql',
        'schema/003_backup.sql','schema/004_review.sql','schema/005_alerts.sql','schema/010_routing.sql',
        'schema/011_system_event.sql','console/index.html','collectors/_common.ps1','nxlog/nxlog-witness.conf')
    foreach ($name in $required) {
        if (-not (Test-Path -LiteralPath (Join-Path $release $name) -PathType Leaf)) {
            throw "Required release member missing: $name"
        }
    }
    $exe = Join-Path $release 'SyslogServer.exe'
    $reported = & $exe version
    if ($LASTEXITCODE -ne 0 -or (($reported -join ' ') -notmatch ("Witness " + [regex]::Escape($version) + '(\s|$)'))) {
        throw "Published program did not report Witness $version."
    }
    $reported | Write-Host
    Invoke-Native $exe @('selftest')

    # Manifest syntax matches the existing release and the new upgrade verifier.
    $lines = @(Get-ChildItem -LiteralPath $release -File -Recurse -Force | Sort-Object FullName | ForEach-Object {
        $relative = $_.FullName.Substring($release.Length + 1).Replace('\','/')
        $hash = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        "$hash  ./$relative"
    })
    [IO.File]::WriteAllLines((Join-Path $release 'SHA256SUMS.txt'), [string[]]$lines, [Text.UTF8Encoding]::new($false))
    New-Item -ItemType Directory -Path $output -Force | Out-Null
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::CreateFromDirectory($release, $zip, [IO.Compression.CompressionLevel]::Optimal, $true)
    $archiveHash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
    [IO.File]::WriteAllText("$zip.sha256", "$archiveHash  $releaseName.zip`n", [Text.UTF8Encoding]::new($false))
    Write-Host "Built $zip"
    Write-Host "SHA-256: $archiveHash"
    Write-Host 'Build + non-database tests + packaged selftest passed. Lab PostgreSQL/upgrade approval is still required.'
} finally {
    Pop-Location
    Remove-Item -LiteralPath $stage -Recurse -Force
}
