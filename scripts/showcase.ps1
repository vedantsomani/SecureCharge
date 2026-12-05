<#
SecureCharge showcase: the laptop is the CSMS (backend + dashboard), the Raspberry Pi is the
charger with its retrofit gateway. See docs/SHOWCASE.md.

  powershell -ExecutionPolicy Bypass -File scripts\showcase.ps1 provision   # once (again only if names stop resolving)
  powershell -ExecutionPolicy Bypass -File scripts\showcase.ps1 server      # opens the backend and dashboard windows
  powershell -ExecutionPolicy Bypass -File scripts\showcase.ps1 server -Fresh   # ...with an empty CSMS database (old one archived)
  powershell -ExecutionPolicy Bypass -File scripts\showcase.ps1 backend     # backend window only (bring the CSMS back after an outage)
  powershell -ExecutionPolicy Bypass -File scripts\showcase.ps1 attacker-kit  # dist\SecureCharge-attacker-kit.zip for the third laptop
  powershell -ExecutionPolicy Bypass -File scripts\showcase.ps1 attacker    # red-team console on THIS laptop (no second laptop)
  powershell -ExecutionPolicy Bypass -File scripts\showcase.ps1 server -Solo  # one laptop + one phone + the Pi: everything below, plus
                                                                              # the attacker and the charger screen + EV simulator windows
  powershell -ExecutionPolicy Bypass -File scripts\showcase.ps1 stop        # close every showcase window on this laptop

server opens five windows: SecureCharge CSMS (9000), legacy CSMS (9100, the vulnerable model), the
payment service + driver app (8503, DemoPay is simulated), the operator console (8502) and the
research dashboard (8501). -Solo adds the red-team console (8666, relay 9200) and opens the Pi's
charger screen and EV simulator as narrow app windows, so the phone is free to be the driver's phone.

Both machines are found by mDNS name (vedant.local, <laptop>.local), so IP changes on the hotspot do
not matter. If a network blocks mDNS, pass -Pi <Pi IP> and -LaptopHost <laptop IP> to provision.
provision copies the charger key and gateway certificate (never the CA key) to the Pi and switches
the Pi to gateway mode; you type the Pi password for scp, ssh and sudo. Add -Gpio if LEDs are wired.
#>
param(
    [Parameter(Position = 0)][ValidateSet('provision', 'server', 'backend', 'attacker-kit', 'attacker', 'stop')][string]$Action = 'server',
    [string]$Pi = 'vedant.local',
    [string]$PiUser = 'vedant',
    [string]$LaptopHost = '',
    [string]$Python = '',
    [switch]$Gpio,
    [switch]$Fresh,
    [switch]$Solo
)
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $Root
$env:PYTHONUTF8 = '1'
$Secrets = Join-Path $Root 'secrets\showcase'
$Pki = Join-Path $Secrets 'pki'
$HostFile = Join-Path $Secrets 'laptop-host.txt'
if (-not $LaptopHost) { $LaptopHost = "$($env:COMPUTERNAME.ToLower()).local" }

function Find-Python {
    $candidates = @()
    if ($Python) { $candidates += $Python }
    $candidates += (Join-Path $Root '.venv\Scripts\python.exe'), (Join-Path $env:LOCALAPPDATA 'Programs\Python\Python314\python.exe'), 'python', 'py'
    foreach ($candidate in $candidates) {
        try {
            & $candidate -c "import securecharge, streamlit, cryptography" 2>$null
            if ($LASTEXITCODE -eq 0) { return $candidate }
        } catch { }
    }
    throw 'No Python with securecharge, streamlit and cryptography found. Pass -Python C:\path\to\python.exe'
}

function Resolve-Pi {
    $parsed = $null
    if ([System.Net.IPAddress]::TryParse($Pi, [ref]$parsed)) { return $Pi }
    try {
        $v4 = [System.Net.Dns]::GetHostAddresses($Pi) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | Select-Object -First 1
    } catch { $v4 = $null }
    if (-not $v4) { throw "Cannot find the Pi as '$Pi'. Is it on the hotspot? Otherwise pass -Pi <its IP> (the hotspot lists connected devices)." }
    return $v4.IPAddressToString
}

function Get-LaptopIp([string]$PiAddress) {
    $route = Find-NetRoute -RemoteIPAddress $PiAddress -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress } | Select-Object -First 1
    if ($route) { return $route.IPAddress }
    return $null
}

function Invoke-Checked([string]$What) {
    if ($LASTEXITCODE -ne 0) { throw "$What failed (exit code $LASTEXITCODE)" }
}

function Start-Window([string]$Title, [string]$Command) {
    $script = "`$Host.UI.RawUI.WindowTitle = '$Title'; `$env:PYTHONUTF8 = '1'; Set-Location -LiteralPath '$Root'; $Command"
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($script))
    Start-Process powershell.exe -ArgumentList '-NoExit', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $encoded
}

function Start-Backend {
    Start-Window 'SecureCharge CSMS backend (laptop)' ("& '$py' -m securecharge serve backend --keys secrets\showcase\keys.json --host 0.0.0.0 --port 9000 " +
        "--database state\showcase-backend.sqlite --cert secrets\showcase\pki\backend.pem --tls-key secrets\showcase\pki\backend-key.pem --client-ca secrets\showcase\pki\ca.pem")
}

function Test-Listening([int]$Port) {
    return [bool](Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)
}

function Start-Attacker {
    # Red-team console on this laptop: it reaches both CSMSs on 127.0.0.1. Its "stolen" certificate is a
    # copy of the lab gateway certificate (never the HMAC key), refreshed so it matches after a re-provision.
    $stolen = Join-Path $Root 'showcase\stolen'
    New-Item -ItemType Directory -Force $stolen | Out-Null
    foreach ($file in 'gateway.pem', 'gateway-key.pem') {
        $source = Join-Path $Pki $file
        if (Test-Path $source) { Copy-Item $source $stolen -Force }
    }
    if ((Test-Listening 8666) -or (Test-Listening 9200)) { Write-Host 'Red-team console already running (8666, relay 9200).'; return }
    Start-Window 'ATTACKER - red-team console (lab only)' "& '$py' -m showcase.attacker_console --legacy ws://127.0.0.1:9100 --secure wss://127.0.0.1:9000"
}

function Open-AppWindow([string]$Url, [int]$Width, [int]$Height) {
    # A narrow Edge app window stands in for a screen that is not there (the charger display, the car).
    try { Start-Process msedge.exe -ArgumentList "--app=$Url", "--window-size=$Width,$Height" -ErrorAction Stop }
    catch { Start-Process $Url }
}

$py = Find-Python
New-Item -ItemType Directory -Force (Join-Path $Root 'state') | Out-Null

if ($Action -eq 'provision') {
    $piAddress = Resolve-Pi
    if (Test-Listening 9000) { throw 'A CSMS backend is already running on port 9000 with the old certificate. Close its window, then run provision again.' }
    Write-Host "CSMS (this laptop): $LaptopHost    Charger (Pi): $PiUser@$piAddress"
    New-Item -ItemType Directory -Force $Secrets | Out-Null
    if (-not (Test-Path (Join-Path $Secrets 'keys.json'))) {
        & $py -m securecharge keygen --out (Join-Path $Secrets 'keys.json') --charger CP-01 --kid cp-01-showcase
        Invoke-Checked 'keygen'
    }
    if (Test-Path $Pki) { Move-Item $Pki "$Pki.retired-$(Get-Date -Format yyyyMMddHHmmss)" }
    & $py -m securecharge lab-pki --out $Pki --charger CP-01 --hostname $LaptopHost --days 30
    Invoke-Checked 'lab-pki'
    Set-Content -Path $HostFile -Value $LaptopHost -Encoding ascii
    Write-Host 'Starting the CSMS backend window so the Pi can test against it.'
    Start-Backend
    Start-Sleep -Seconds 4

    $stage = Join-Path $env:TEMP 'showcase-provision'
    if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
    New-Item -ItemType Directory $stage | Out-Null
    Copy-Item (Join-Path $Secrets 'keys.json'), (Join-Path $Pki 'ca.pem'), (Join-Path $Pki 'gateway.pem'), (Join-Path $Pki 'gateway-key.pem'), (Join-Path $Root 'deploy\pi\showcase-gateway.sh') $stage
    Write-Host "`nCopying the charger key, gateway certificate and switch script to the Pi (Pi password):"
    scp -r -q $stage "${PiUser}@${piAddress}:"
    $copyExit = $LASTEXITCODE
    Remove-Item -Recurse -Force $stage
    if ($copyExit -ne 0) { throw "scp to $piAddress failed (exit code $copyExit)" }
    Write-Host "`nSwitching the Pi to the charger + gateway role (Pi password, then sudo password):"
    $extra = ''
    if ($Gpio) { $extra = ' --gpio' }
    $remote = 'install -D -m 0755 ~/showcase-provision/showcase-gateway.sh ~/securecharge/deploy/pi/showcase-gateway.sh' +
        ' && rm ~/showcase-provision/showcase-gateway.sh' +
        " && sudo bash ~/securecharge/deploy/pi/showcase-gateway.sh wss://${LaptopHost}:9000 ~/showcase-provision$extra; status=`$?; rm -rf ~/showcase-provision; exit `$status"
    ssh -t "${PiUser}@${piAddress}" $remote
    Invoke-Checked 'Pi switch-over'
    Write-Host "`nProvisioned. The Pi trusts the CSMS at wss://${LaptopHost}:9000 and the backend window is running."
    Write-Host 'Next: scripts\showcase.ps1 server   (adds the dashboard)'
    exit 0
}

if ($Action -eq 'stop') {
    foreach ($port in 9000, 9100, 8501, 8502, 8503, 8666, 9200) {
        $listener = Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $listener) { continue }
        $process = Get-CimInstance Win32_Process -Filter "ProcessId=$($listener.OwningProcess)"
        Stop-Process -Id $listener.OwningProcess -Force -ErrorAction SilentlyContinue
        $parent = Get-Process -Id $process.ParentProcessId -ErrorAction SilentlyContinue
        if ($parent -and $parent.ProcessName -eq 'powershell') { Stop-Process -Id $parent.Id -Force -ErrorAction SilentlyContinue }
        Write-Host "stopped the service on port $port"
    }
    exit 0
}

if ($Action -eq 'attacker-kit') {
    $kit = Join-Path $env:TEMP 'SecureCharge-attacker-kit'
    if (Test-Path $kit) { Remove-Item -Recurse -Force $kit }
    New-Item -ItemType Directory -Force (Join-Path $kit 'securecharge'), (Join-Path $kit 'showcase\static'), (Join-Path $kit 'showcase\stolen') | Out-Null
    Copy-Item (Join-Path $Root 'securecharge\*.py') (Join-Path $kit 'securecharge')
    Copy-Item (Join-Path $Root 'showcase\*.py') (Join-Path $kit 'showcase')
    Copy-Item (Join-Path $Root 'showcase\static\attacker.html') (Join-Path $kit 'showcase\static')
    Copy-Item (Join-Path $Root 'showcase\kit\*') $kit
    foreach ($file in 'gateway.pem', 'gateway-key.pem') {
        $source = Join-Path $Pki $file
        if (Test-Path $source) { Copy-Item $source (Join-Path $kit 'showcase\stolen') }
    }
    $dist = Join-Path $Root 'dist'
    New-Item -ItemType Directory -Force $dist | Out-Null
    $zip = Join-Path $dist 'SecureCharge-attacker-kit.zip'
    if (Test-Path $zip) { Remove-Item -Force $zip }
    Compress-Archive -Path (Join-Path $kit '*') -DestinationPath $zip
    Remove-Item -Recurse -Force $kit
    Write-Host "Attacker kit: $zip"
    Write-Host 'Copy it to the attacker laptop, unzip, run START-ATTACKER.bat. It holds a copy of the lab TLS certificate (not the HMAC key).'
    exit 0
}

if ($Action -eq 'attacker') {
    Start-Attacker
    Start-Sleep -Seconds 4
    Start-Process 'http://127.0.0.1:8666'
    $name = Get-Content $HostFile -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $name) { $name = $LaptopHost }
    Write-Host "Red-team console: http://127.0.0.1:8666    Attack acts: set the charger gear address to ws://${name}:9200"
    exit 0
}

# server / backend
foreach ($file in 'keys.json', 'pki\backend.pem', 'pki\backend-key.pem', 'pki\ca.pem') {
    if (-not (Test-Path (Join-Path $Secrets $file))) { throw "secrets\showcase\$file is missing. Run: scripts\showcase.ps1 provision" }
}
$issued = (Get-Content $HostFile -ErrorAction SilentlyContinue | Select-Object -First 1)
$ip = $null
try { $ip = Get-LaptopIp (Resolve-Pi) } catch { Write-Warning "$($_.Exception.Message) The CSMS will start anyway." }
$parsed = $null
if ($issued -and $ip -and [System.Net.IPAddress]::TryParse($issued, [ref]$parsed) -and $issued -ne $ip) {
    Write-Warning "The certificate names $issued but this laptop is now $ip. The Pi will refuse it. Run: scripts\showcase.ps1 provision"
}
if ($Fresh) {
    if ((Test-Listening 9000) -or (Test-Listening 9100) -or (Test-Listening 8503)) { throw 'Close the CSMS and payment windows first; -Fresh cannot archive databases that are in use.' }
    $old = Get-ChildItem (Join-Path $Root 'state') -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'showcase-backend.sqlite*' -or $_.Name -like 'showcase-legacy.sqlite*' -or $_.Name -like 'showcase-payments.sqlite*' }
    if ($old) {
        $archive = Join-Path $Root "state\archive\showcase-$(Get-Date -Format yyyyMMddHHmmss)"
        New-Item -ItemType Directory -Force $archive | Out-Null
        $old | Move-Item -Destination $archive
        Write-Host "Previous CSMS databases archived in $archive. Both consoles start empty."
    }
}
if ($Action -eq 'backend') {
    if (Test-Listening 9000) { Write-Warning 'Something is already listening on port 9000 (an earlier backend window?). Close it first.' }
    Start-Backend
    Write-Host "CSMS backend starting on wss://${issued}:9000. The Pi gateway delivers any requests it kept in custody."
    exit 0
}
if (Test-Listening 9000) { Write-Host 'SecureCharge CSMS already running on port 9000.' } else { Start-Backend }
if (Test-Listening 9100) {
    Write-Host 'Legacy CSMS already running on port 9100.'
} else {
    Start-Window 'LEGACY CSMS - vulnerable model (laptop)' "& '$py' -m showcase.legacy_csms --port 9100 --database state\showcase-legacy.sqlite"
}
if (Test-Listening 8503) {
    Write-Host 'Payment service already running on port 8503.'
} else {
    & $py -c "import segno" 2>$null
    if ($LASTEXITCODE -ne 0) { Write-Host 'Installing segno (QR codes) into the Python environment...'; & $py -m pip install --quiet --disable-pip-version-check segno }
    Start-Window 'Payments + driver app - DemoPay simulated (laptop)' "& '$py' -m showcase.payments --port 8503"
}
if (Test-Listening 8502) {
    Write-Host 'Operator console already running on port 8502.'
} else {
    Start-Window 'Operator console (laptop)' ("& '$py' -m streamlit run showcase\operator_console.py --server.port 8502 " +
        '--server.headless true --browser.gatherUsageStats false --client.toolbarMode minimal')
}
if (Test-Listening 8501) {
    Write-Host 'Research dashboard already running on port 8501.'
} else {
    $db = Join-Path $Root 'state\showcase-backend.sqlite'
    Start-Window 'SecureCharge research dashboard (laptop)' ("`$env:SECURECHARGE_LIVE_DB = '$db'; & '$py' -m streamlit run dashboard.py --server.port 8501 " +
        '--server.headless true --browser.gatherUsageStats false --client.toolbarMode minimal')
}
if ($Solo) { Start-Attacker }
Start-Sleep -Seconds 7
Start-Process 'http://localhost:8502'
Start-Process 'http://localhost:8501'
if ($Solo) { Start-Process 'http://127.0.0.1:8666' }
Write-Host "SecureCharge CSMS: wss://${issued}:9000 (mutual TLS)    Legacy CSMS: ws://${issued}:9100 (vulnerable model)"
Write-Host "Operator console: http://localhost:8502    Research dashboard: http://localhost:8501    Laptop IP now: $ip"
$piIp = Resolve-Pi
Write-Host "Charger screen (phone or tablet): http://${piIp}:8080    EV simulator: http://${piIp}:8080/ev"
Write-Host "Driver app (reached by scanning the QR on the charger screen): http://${ip}:8503/c/CP-01"
if ($Solo) {
    # One laptop, one phone: the charger's display and the car live on this screen; the phone is the driver's.
    Open-AppWindow "http://${piIp}:8080" 430 900
    Open-AppWindow "http://${piIp}:8080/ev" 520 820
    Write-Host "Red-team console: http://127.0.0.1:8666    Attack acts: set the charger gear address to ws://${issued}:9200"
    Write-Host 'Phone: scan the QR on the charger window to pay. It is also the hotspot; keep its mobile data on.'
}
