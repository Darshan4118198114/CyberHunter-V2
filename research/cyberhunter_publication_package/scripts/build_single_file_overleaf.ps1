$ErrorActionPreference = 'Stop'

$ieeeRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\ieee')).Path
$mainPath = Join-Path $ieeeRoot 'main.tex'
$bibPath = Join-Path $ieeeRoot 'references.bib'
$outputPath = Join-Path $ieeeRoot 'CyberHunter_Overleaf_Single_File.tex'

function Expand-LatexInputs {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,
        [Parameter(Mandatory = $true)]
        [string]$Root
    )

    $expanded = [System.Collections.Generic.List[string]]::new()
    foreach ($line in [System.IO.File]::ReadAllLines($Path)) {
        if ($line -match '^\s*\\input\{([^}]+)\}\s*$') {
            $relativeInput = $Matches[1]
            $inputPath = Join-Path $Root $relativeInput
            if (-not [System.IO.Path]::HasExtension($inputPath)) {
                $inputPath += '.tex'
            }
            if (-not (Test-Path -LiteralPath $inputPath -PathType Leaf)) {
                throw "Missing LaTeX input: $relativeInput"
            }

            $expanded.Add("% ---- Begin inlined file: $relativeInput ----")
            foreach ($inputLine in (Expand-LatexInputs -Path $inputPath -Root $Root)) {
                $expanded.Add($inputLine)
            }
            $expanded.Add("% ---- End inlined file: $relativeInput ----")
        }
        else {
            $expanded.Add($line)
        }
    }
    return $expanded
}

$mainLines = Expand-LatexInputs -Path $mainPath -Root $ieeeRoot
$bibText = [System.IO.File]::ReadAllText($bibPath).TrimEnd()
$output = [System.Collections.Generic.List[string]]::new()

$output.Add('% CyberHunter single-file Overleaf source.')
$output.Add('% Paste this entire file into main.tex in a blank Overleaf project.')
$output.Add('% Optional: upload the original figures/ folder to replace the built-in placeholders.')
$output.Add('\begin{filecontents*}[overwrite]{references.bib}')
foreach ($bibLine in ($bibText -split "`r?`n")) {
    $output.Add($bibLine)
}
$output.Add('\end{filecontents*}')
$output.Add('')

$fallbackInserted = $false
foreach ($line in $mainLines) {
    $output.Add($line)
    if (-not $fallbackInserted -and $line -eq '\usepackage[hidelinks]{hyperref}') {
        $output.Add('')
        $output.Add('% Compile even when the optional PDF figure files have not been uploaded.')
        $output.Add('\let\CyberHunterOriginalIncludeGraphics\includegraphics')
        $output.Add('\renewcommand{\includegraphics}[2][]{%')
        $output.Add('  \IfFileExists{#2}{\CyberHunterOriginalIncludeGraphics[#1]{#2}}{%')
        $output.Add('    \fbox{\parbox[c][1.25in][c]{0.90\linewidth}{%')
        $output.Add('      \centering\textbf{Figure placeholder}\\[2pt]%')
        $output.Add('      \footnotesize Upload \texttt{\detokenize{#2}} to display the original figure.%')
        $output.Add('    }}%')
        $output.Add('  }%')
        $output.Add('}')
        $fallbackInserted = $true
    }
}

if (-not $fallbackInserted) {
    throw 'Could not locate the package insertion point in main.tex.'
}

$utf8NoBom = [System.Text.UTF8Encoding]::new($false)
[System.IO.File]::WriteAllLines($outputPath, $output, $utf8NoBom)
Write-Output $outputPath
