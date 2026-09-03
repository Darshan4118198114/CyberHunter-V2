$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$package = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$archivePath = Join-Path (Split-Path $package -Parent) 'CyberHunter_Publication_Package.zip'
$excluded = @(
    '\\scripts\\node_modules\\',
    '\\literature_review\\rendered\\',
    '\\literature_review\\rendered_pdf\\',
    '\\literature_review\\rendered_png\\',
    '\\manuscript\\rendered\\',
    '\\manuscript\\rendered_fallback\\page-',
    '\\manuscript\\rendered_fallback\\changed-',
    '\\manuscript\\rendered_fallback\\.*-check\\.png$',
    '\\__pycache__\\',
    '\.inspect\.ndjson$',
    '\\render_trace\.log$'
)

$stream = [System.IO.File]::Open($archivePath, [System.IO.FileMode]::Create)
$archive = New-Object System.IO.Compression.ZipArchive($stream, [System.IO.Compression.ZipArchiveMode]::Create)
try {
    foreach ($file in Get-ChildItem -LiteralPath $package -Recurse -File) {
        $relative = $file.FullName.Substring($package.Length + 1)
        $skip = $false
        foreach ($pattern in $excluded) {
            if ($file.FullName -match $pattern) { $skip = $true; break }
        }
        if ($skip) { continue }
        $entryName = ('cyberhunter_publication_package/' + ($relative -replace '\\', '/'))
        [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
            $archive,
            $file.FullName,
            $entryName,
            [System.IO.Compression.CompressionLevel]::Optimal
        ) | Out-Null
    }
}
finally {
    $archive.Dispose()
    $stream.Dispose()
}
Write-Output $archivePath
