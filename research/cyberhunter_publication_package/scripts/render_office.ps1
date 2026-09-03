$ErrorActionPreference = 'Stop'

$package = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$docxPath = Join-Path $package 'manuscript\CyberHunter_Master_Research_Manuscript.docx'
$wordRenderDir = Join-Path $package 'manuscript\rendered'
$wordPdf = Join-Path $wordRenderDir 'CyberHunter_Master_Research_Manuscript.pdf'
$xlsxPath = Join-Path $package 'literature_review\CyberHunter_Literature_and_Traceability.xlsx'
$excelRenderDir = Join-Path $package 'literature_review\rendered_pdf'

New-Item -ItemType Directory -Force -Path $wordRenderDir | Out-Null
New-Item -ItemType Directory -Force -Path $excelRenderDir | Out-Null

$word = $null
$document = $null
try {
    $word = New-Object -ComObject Word.Application
    $word.Visible = $false
    $word.DisplayAlerts = 0
    $word.Options.UpdateLinksAtOpen = $false
    $word.Options.UpdateFieldsAtPrint = $false
    $document = $word.Documents.Open($docxPath, $false, $true)
    $document.ExportAsFixedFormat($wordPdf, 17)
}
finally {
    if ($null -ne $document) { $document.Close($false) }
    if ($null -ne $word) { $word.Quit() }
    if ($null -ne $document) { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($document) }
    if ($null -ne $word) { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($word) }
    [GC]::Collect()
    [GC]::WaitForPendingFinalizers()
}

$excel = $null
$workbook = $null
try {
    $excel = New-Object -ComObject Excel.Application
    $excel.Visible = $false
    $excel.DisplayAlerts = $false
    $workbook = $excel.Workbooks.Open($xlsxPath, 0, $true)
    foreach ($sheet in $workbook.Worksheets) {
        $safeName = ($sheet.Name -replace '[^A-Za-z0-9_-]', '_')
        $sheet.PageSetup.Orientation = 2
        $sheet.PageSetup.Zoom = $false
        $sheet.PageSetup.FitToPagesWide = 1
        $sheet.PageSetup.FitToPagesTall = $false
        $sheet.PageSetup.LeftMargin = $excel.InchesToPoints(0.25)
        $sheet.PageSetup.RightMargin = $excel.InchesToPoints(0.25)
        $sheet.PageSetup.TopMargin = $excel.InchesToPoints(0.35)
        $sheet.PageSetup.BottomMargin = $excel.InchesToPoints(0.35)
        $sheet.PageSetup.CenterHorizontally = $true
        $pdfPath = Join-Path $excelRenderDir ($safeName + '.pdf')
        $sheet.ExportAsFixedFormat(0, $pdfPath)
        [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($sheet)
    }
}
finally {
    if ($null -ne $workbook) { $workbook.Close($false) }
    if ($null -ne $excel) { $excel.Quit() }
    if ($null -ne $workbook) { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($workbook) }
    if ($null -ne $excel) { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($excel) }
    [GC]::Collect()
    [GC]::WaitForPendingFinalizers()
}

Write-Output "Rendered Word PDF: $wordPdf"
Write-Output "Rendered Excel worksheet PDFs: $excelRenderDir"
