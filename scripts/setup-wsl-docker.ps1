$ErrorActionPreference = "Continue"

$workspace = Split-Path -Parent $PSScriptRoot
$logPath = Join-Path $workspace "wsl-docker-setup.log"

function Write-Step {
    param([string] $Message)
    $line = "[{0}] {1}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $Message
    Write-Host $line
    Add-Content -Path $logPath -Value $line
}

function Invoke-LoggedCommand {
    param(
        [string] $Name,
        [string] $FilePath,
        [string[]] $Arguments
    )

    Write-Step "Running: $Name"
    $output = & $FilePath @Arguments 2>&1
    $exitCode = $LASTEXITCODE
    $output | ForEach-Object {
        Write-Host $_
        Add-Content -Path $logPath -Value $_
    }
    Write-Step "$Name exit code: $exitCode"
}

Set-Content -Path $logPath -Value "CYBERHUNTER WSL/Docker prerequisite setup"
Write-Step "Starting elevated Windows feature setup."

Invoke-LoggedCommand `
    -Name "Enable Microsoft-Windows-Subsystem-Linux" `
    -FilePath "dism.exe" `
    -Arguments @("/online", "/enable-feature", "/featurename:Microsoft-Windows-Subsystem-Linux", "/all", "/norestart")

Invoke-LoggedCommand `
    -Name "Enable VirtualMachinePlatform" `
    -FilePath "dism.exe" `
    -Arguments @("/online", "/enable-feature", "/featurename:VirtualMachinePlatform", "/all", "/norestart")

Invoke-LoggedCommand `
    -Name "Install WSL without default distro" `
    -FilePath "wsl.exe" `
    -Arguments @("--install", "--no-distribution")

Write-Step "Setup commands finished. Restart Windows if DISM or WSL requested it, then start Docker Desktop."
Read-Host "Press Enter to close this administrator window"
