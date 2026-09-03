$ErrorActionPreference = 'Stop'
$package = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$pdfDir = Join-Path $package 'literature_review\rendered_pdf'
$pngDir = Join-Path $package 'literature_review\rendered_png'
$pdftoppm = 'C:\Users\DELL\.cache\codex-runtimes\codex-primary-runtime\dependencies\native\poppler\Library\bin\pdftoppm.exe'
New-Item -ItemType Directory -Force -Path $pngDir | Out-Null
foreach ($pdf in Get-ChildItem -LiteralPath $pdfDir -Filter '*.pdf') {
    $prefix = Join-Path $pngDir $pdf.BaseName
    & $pdftoppm -png -r 120 $pdf.FullName $prefix
    if ($LASTEXITCODE -ne 0) { throw "Rasterization failed for $($pdf.FullName)" }
}
Write-Output "Rasterized workbook PDFs to $pngDir"
