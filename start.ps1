#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location -LiteralPath $projectRoot

function Refresh-Path {
    $env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' +
                [Environment]::GetEnvironmentVariable('Path', 'User')
}

function Ensure-WingetPackage([string]$command, [string]$packageId) {
    if (Get-Command $command -ErrorAction SilentlyContinue) { return }
    if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
        throw "$command is missing. Install it manually or install Windows Package Manager (winget)."
    }
    Write-Host "Installing $packageId with winget..."
    & winget install --id $packageId --exact --source winget --accept-package-agreements --accept-source-agreements
    if ($LASTEXITCODE -ne 0) { throw "winget could not install $packageId (exit $LASTEXITCODE)." }
    Refresh-Path
    if (-not (Get-Command $command -ErrorAction SilentlyContinue)) {
        throw "$packageId was installed, but $command is not on PATH. Open a new terminal and rerun start.ps1."
    }
}

Ensure-WingetPackage 'node' 'OpenJS.NodeJS.LTS'
$nodeCompatible = & node -p "const [major, minor] = process.versions.node.split('.').map(Number); (major === 20 && minor >= 19) || (major === 22 && minor >= 12) || major > 22"
if ($nodeCompatible -ne 'true') {
    if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
        throw 'Node.js 20.19+, 22.12+, or 24+ is required. Install it manually or install Windows Package Manager (winget).'
    }
    Write-Host 'Upgrading Node.js with winget...'
    & winget upgrade --id OpenJS.NodeJS.LTS --exact --source winget --accept-package-agreements --accept-source-agreements
    if ($LASTEXITCODE -ne 0) {
        & winget install --id OpenJS.NodeJS.LTS --exact --source winget --accept-package-agreements --accept-source-agreements
        if ($LASTEXITCODE -ne 0) { throw 'Could not upgrade Node.js automatically.' }
    }
    Refresh-Path
    $nodeCompatible = & node -p "const [major, minor] = process.versions.node.split('.').map(Number); (major === 20 && minor >= 19) || (major === 22 && minor >= 12) || major > 22"
    if ($nodeCompatible -ne 'true') { throw 'Node.js was upgraded, but an older version is still on PATH. Open a new terminal and rerun start.ps1.' }
}
Ensure-WingetPackage 'npm.cmd' 'OpenJS.NodeJS.LTS'

if (-not (Get-Command py -ErrorAction SilentlyContinue) -and
    -not (Get-Command python -ErrorAction SilentlyContinue)) {
    Ensure-WingetPackage 'python' 'Python.Python.3.12'
}
$pythonCommand = $null
$pythonArgs = @()
if (Get-Command py -ErrorAction SilentlyContinue) {
    & py -3 -c 'import sys; assert sys.version_info >= (3, 8)'
    if ($LASTEXITCODE -eq 0) { $pythonCommand = 'py'; $pythonArgs = @('-3') }
}
if (-not $pythonCommand -and (Get-Command python -ErrorAction SilentlyContinue)) {
    & python -c 'import sys; assert sys.version_info >= (3, 8)'
    if ($LASTEXITCODE -eq 0) { $pythonCommand = 'python' }
}
if (-not $pythonCommand) { throw 'Python 3.8 or newer is required. Install Python and rerun start.ps1.' }

$venvPython = Join-Path $projectRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $venvPython)) {
    Write-Host 'Creating Python virtual environment...'
    & $pythonCommand @pythonArgs -m venv (Join-Path $projectRoot '.venv')
    if ($LASTEXITCODE -ne 0) { throw 'Could not create Python virtual environment.' }
}
Write-Host 'Installing Python dependencies...'
& $venvPython -m pip install --disable-pip-version-check -r (Join-Path $projectRoot 'requirements.txt')
if ($LASTEXITCODE -ne 0) { throw 'Python dependency installation failed.' }
$env:NAC_PYTHON = $venvPython

$npcapDll = Join-Path $env:WINDIR 'System32\Npcap\Packet.dll'
if (-not (Test-Path -LiteralPath $npcapDll)) {
    Write-Host 'Npcap is missing. Downloading its official interactive installer...'
    $releasePage = Invoke-WebRequest -Uri 'https://npcap.com/dist/' -UseBasicParsing
    $release = [regex]::Matches($releasePage.Content, 'npcap-(\d+(?:\.\d+)+)\.exe') |
        Sort-Object { [version]$_.Groups[1].Value } -Descending |
        Select-Object -First 1
    if (-not $release) { throw 'Could not identify the current Npcap installer on npcap.com.' }
    $installerName = $release.Value
    $downloads = Join-Path $projectRoot '.downloads'
    New-Item -ItemType Directory -Path $downloads -Force | Out-Null
    $installerPath = Join-Path $downloads $installerName
    Invoke-WebRequest -Uri "https://npcap.com/dist/$installerName" -OutFile $installerPath -UseBasicParsing
    Write-Host 'Complete the Npcap installer when it opens.'
    Start-Process -FilePath $installerPath -Verb RunAs -Wait
    if (-not (Test-Path -LiteralPath $npcapDll)) {
        throw 'Npcap is not installed yet. Complete its installer and rerun start.ps1.'
    }
}

Write-Host 'Installing Node.js dependencies...'
& npm.cmd ci --no-audit --no-fund
if ($LASTEXITCODE -ne 0) { throw 'Server dependency installation failed.' }
& npm.cmd --prefix client ci --no-audit --no-fund
if ($LASTEXITCODE -ne 0) { throw 'Client dependency installation failed.' }
& npm.cmd --prefix client run build
if ($LASTEXITCODE -ne 0) { throw 'Client build failed.' }

$envFile = Join-Path $projectRoot '.env'
if (-not (Test-Path -LiteralPath $envFile)) {
    Copy-Item -LiteralPath (Join-Path $projectRoot '.env.example') -Destination $envFile
    Write-Host 'Created .env. Add OPENROUTER_API_KEY there or use Settings for the AI assistant.'
}
$port = if ($env:PORT) { $env:PORT } else { '3000' }
if (-not $env:PORT) {
    $portLine = Get-Content -LiteralPath $envFile | Where-Object { $_ -match '^\s*PORT\s*=' } | Select-Object -Last 1
    if ($portLine -match '^\s*PORT\s*=\s*([0-9]+)') { $port = $Matches[1] }
}
$url = "http://127.0.0.1:$port"
$server = Start-Process -FilePath (Get-Command node).Source -ArgumentList 'server/index.js' `
    -WorkingDirectory $projectRoot -PassThru -WindowStyle Hidden
try {
    $ready = $false
    for ($attempt = 0; $attempt -lt 30; $attempt++) {
        if ($server.HasExited) { throw "Server exited with code $($server.ExitCode)." }
        try {
            $response = Invoke-WebRequest -Uri "$url/api/status" -UseBasicParsing -TimeoutSec 2
            if ($response.StatusCode -eq 200) { $ready = $true; break }
        } catch { Start-Sleep -Milliseconds 500 }
    }
    if (-not $ready) { throw "Server did not become ready at $url." }
    Write-Host "NAC Hunter is running at $url. Press Ctrl+C to stop."
    Start-Process $url
    Wait-Process -Id $server.Id
} finally {
    if (-not $server.HasExited) { Stop-Process -Id $server.Id -Force }
}
