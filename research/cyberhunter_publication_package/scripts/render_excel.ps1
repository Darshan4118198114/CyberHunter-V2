$ErrorActionPreference = 'Stop'
$package = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$xlsxPath = Join-Path $package 'literature_review\CyberHunter_Literature_and_Traceability.xlsx'
$renderDir = Join-Path $package 'literature_review\rendered_pdf'
New-Item -ItemType Directory -Force -Path $renderDir | Out-Null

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
        $pdfPath = Join-Path $renderDir ($safeName + '.pdf')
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
Write-Output "Rendered workbook sheets to $renderDir"
