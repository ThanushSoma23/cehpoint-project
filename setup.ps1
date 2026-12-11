<#
.SYNOPSIS
    One-command production-style local setup for SentinelDesk on Windows.
.DESCRIPTION
    Checks Docker & Compose, initializes .env with cryptographic secrets, validates config,
    builds and starts db/ollama/app containers, initializes PostgreSQL, ensures the local
    Ollama model is present, loads sample data idempotently, initializes the first analyst
    account securely, verifies health, and prints the localhost URL.
#>
[CmdletBinding()]
param(
    [switch]$NonInteractive,
    [ValidateSet("auto", "docker", "host")]
    [string]$OllamaMode = "auto"
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ScriptDir

function Write-Step([string]$Message) {
    Write-Host "`n==> $Message" -ForegroundColor Cyan
}

function Fail-Setup([string]$Message) {
    Write-Host "`n[ERROR] $Message" -ForegroundColor Red
    exit 1
}

function Invoke-Native([scriptblock]$Command) {
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & $Command
    } finally {
        $ErrorActionPreference = $prevPref
    }
}

function New-RandomHexSecret([int]$ByteCount = 32) {
    $bytes = New-Object byte[] $ByteCount
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($bytes)
    } finally {
        $rng.Dispose()
    }
    return ([System.BitConverter]::ToString($bytes) -replace "-", "").ToLowerInvariant()
}

function Read-DotEnv([string]$Path) {
    $map = @{}
    if (-not (Test-Path $Path)) {
        return $map
    }
    foreach ($line in Get-Content -Path $Path -Encoding UTF8) {
        $trimmed = $line.Trim()
        if (-not $trimmed -or $trimmed.StartsWith("#")) {
            continue
        }
        $idx = $trimmed.IndexOf("=")
        if ($idx -gt 0) {
            $k = $trimmed.Substring(0, $idx).Trim()
            $v = $trimmed.Substring($idx + 1).Trim()
            $map[$k] = $v
        }
    }
    return $map
}

function Set-DotEnvValue([string]$Path, [string]$Key, [string]$Value) {
    $lines = Get-Content -Path $Path -Encoding UTF8
    $updated = $false
    $newLines = foreach ($line in $lines) {
        if ($line -match "^\s*$([regex]::Escape($Key))\s*=") {
            $updated = $true
            "$Key=$Value"
        } else {
            $line
        }
    }
    if (-not $updated) {
        $newLines += "$Key=$Value"
    }
    [System.IO.File]::WriteAllLines($Path, $newLines, (New-Object System.Text.UTF8Encoding($false)))
}

Write-Step "1/10 Checking Docker, Docker Compose, and disk space"
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Fail-Setup "Docker CLI was not found on PATH. Install Docker Desktop and re-run setup.ps1."
}
try {
    docker info *> $null
    if ($LASTEXITCODE -ne 0) {
        Fail-Setup "Docker daemon is not running. Start Docker Desktop and wait until it is ready."
    }
} catch {
    Fail-Setup "Docker daemon is unavailable. Start Docker Desktop and re-run setup.ps1."
}
try {
    docker compose version *> $null
    if ($LASTEXITCODE -ne 0) {
        Fail-Setup "Docker Compose v2 ('docker compose') is required."
    }
} catch {
    Fail-Setup "Docker Compose v2 ('docker compose') is not available."
}

$driveRoot = [System.IO.Path]::GetPathRoot($ScriptDir)
try {
    $driveInfo = New-Object System.IO.DriveInfo($driveRoot)
    $freeGb = [math]::Round($driveInfo.AvailableFreeSpace / 1GB, 2)
    Write-Host "Available disk space on ${driveRoot}: ${freeGb} GB"
    if ($freeGb -lt 2.5) {
        Fail-Setup "Insufficient free disk space (${freeGb} GB). At least 2.5 GB is required for containers and Ollama model storage."
    } elseif ($freeGb -lt 6.0) {
        Write-Warning "Low disk space (${freeGb} GB free). At least 6 GB is recommended for smooth Docker + Ollama operation."
    }
} catch {
    Write-Warning "Unable to inspect disk free space; continuing."
}

function Test-PortListening([int]$Port) {
    try {
        $props = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
        $endpoints = $props.GetActiveTcpListeners()
        foreach ($ep in $endpoints) {
            if ($ep.Port -eq $Port) {
                return $true
            }
        }
        foreach ($ip in @([System.Net.IPAddress]::Loopback, [System.Net.IPAddress]::Any)) {
            $listener = [System.Net.Sockets.TcpListener]::new($ip, $Port)
            try {
                $listener.Start()
                $listener.Stop()
            } catch {
                return $true
            }
        }
    } catch {
        return $false
    }
    return $false
}

function Find-NextFreePort([int]$StartPort, [int]$MaxTries = 50) {
    for ($p = $StartPort; $p -lt ($StartPort + $MaxTries); $p++) {
        if (-not (Test-PortListening $p)) {
            return $p
        }
    }
    Fail-Setup "Could not find a free local TCP port starting at $StartPort."
}

function Test-ComposeServiceRunning([string]$EnvFilePath, [string]$ServiceName) {
    $cid = docker compose --env-file $EnvFilePath ps -q $ServiceName 2>$null
    if ([string]::IsNullOrWhiteSpace($cid)) {
        return $false
    }
    $state = docker inspect -f "{{.State.Running}}" ($cid.Trim()) 2>$null
    return ($state -eq "true")
}

function Test-HostOllamaAvailable([int]$Port = 11434) {
    try {
        $resp = Invoke-RestMethod -Uri "http://127.0.0.1:${Port}/api/tags" -Method Get -TimeoutSec 2
        return $null -ne $resp
    } catch {
        return $false
    }
}

Write-Step "2/10 Initializing environment configuration (.env)"
$EnvExample = Join-Path $ScriptDir ".env.example"
$EnvFile = Join-Path $ScriptDir ".env"
$CreatedEnv = $false
if (-not (Test-Path $EnvExample)) {
    Fail-Setup "Missing .env.example in repository root."
}
if (-not (Test-Path $EnvFile)) {
    Copy-Item $EnvExample $EnvFile
    $CreatedEnv = $true
    Write-Host "Created .env from .env.example."
} else {
    Write-Host "Using existing .env (preserving existing configuration)."
}

$envMap = Read-DotEnv $EnvFile
if (-not $envMap.ContainsKey("POSTGRES_PASSWORD") -or [string]::IsNullOrWhiteSpace($envMap["POSTGRES_PASSWORD"])) {
    Set-DotEnvValue $EnvFile "POSTGRES_PASSWORD" (New-RandomHexSecret 24)
    Write-Host "Generated random POSTGRES_PASSWORD in .env."
}
if (-not $envMap.ContainsKey("AUTH_SECRET_KEY") -or $envMap["AUTH_SECRET_KEY"].Length -lt 32) {
    Set-DotEnvValue $EnvFile "AUTH_SECRET_KEY" (New-RandomHexSecret 32)
    Write-Host "Generated random AUTH_SECRET_KEY in .env."
}

if ($OllamaMode -eq "docker") {
    Set-DotEnvValue $EnvFile "OLLAMA_BASE_URL" "http://ollama:11434"
    Write-Host "Configured OLLAMA_BASE_URL=http://ollama:11434 (Option 1: bundled Docker Ollama)."
} elseif ($OllamaMode -eq "host") {
    Set-DotEnvValue $EnvFile "OLLAMA_BASE_URL" "http://host.docker.internal:11434"
    Write-Host "Configured OLLAMA_BASE_URL=http://host.docker.internal:11434 (Option 2: native host Ollama)."
} elseif ($CreatedEnv) {
    if (Test-HostOllamaAvailable 11434) {
        Set-DotEnvValue $EnvFile "OLLAMA_BASE_URL" "http://host.docker.internal:11434"
        Write-Host "Detected native Ollama running on 127.0.0.1:11434; configured OLLAMA_BASE_URL=http://host.docker.internal:11434 (pass -OllamaMode docker to force bundled container)."
    } else {
        Set-DotEnvValue $EnvFile "OLLAMA_BASE_URL" "http://ollama:11434"
        Write-Host "No native host Ollama detected; configured OLLAMA_BASE_URL=http://ollama:11434 (Option 1: bundled Docker Ollama)."
    }
}

$envMap = Read-DotEnv $EnvFile
$OllamaBaseUrl = if ($envMap.ContainsKey("OLLAMA_BASE_URL") -and -not [string]::IsNullOrWhiteSpace($envMap["OLLAMA_BASE_URL"])) {
    $envMap["OLLAMA_BASE_URL"].Trim()
} else {
    "http://ollama:11434"
}
$UseHostOllama = $OllamaBaseUrl -match "://host\.docker\.internal([:/]|$)|://(127\.0\.0\.1|localhost)([:/]|$)"

$desiredAppPort = [int]($envMap["APP_PORT"])
if (Test-PortListening $desiredAppPort) {
    if ($CreatedEnv) {
        $freeAppPort = Find-NextFreePort ($desiredAppPort + 1)
        Set-DotEnvValue $EnvFile "APP_PORT" "$freeAppPort"
        Set-DotEnvValue $EnvFile "CORS_ORIGINS" "[`"http://127.0.0.1:$freeAppPort`",`"http://localhost:$freeAppPort`"]"
        Write-Warning "Port $desiredAppPort is already in use on host; configured APP_PORT=$freeAppPort in .env."
    } elseif (-not (Test-ComposeServiceRunning $EnvFile "app")) {
        Fail-Setup "Configured APP_PORT=$desiredAppPort is already in use on host. Update APP_PORT and CORS_ORIGINS in .env."
    }
}
if (-not $UseHostOllama) {
    $desiredOllamaPort = [int]($envMap["OLLAMA_PORT"])
    if (Test-PortListening $desiredOllamaPort) {
        if ($CreatedEnv) {
            $freeOllamaPort = Find-NextFreePort ($desiredOllamaPort + 1)
            Set-DotEnvValue $EnvFile "OLLAMA_PORT" "$freeOllamaPort"
            Write-Warning "Port $desiredOllamaPort is already in use on host; configured OLLAMA_PORT=$freeOllamaPort in .env."
        } elseif (-not (Test-ComposeServiceRunning $EnvFile "ollama")) {
            Fail-Setup "Configured OLLAMA_PORT=$desiredOllamaPort is already in use on host. Update OLLAMA_PORT in .env."
        }
    }
}

Write-Step "3/10 Validating required configuration"
$envMap = Read-DotEnv $EnvFile
$requiredKeys = @("POSTGRES_DB", "POSTGRES_USER", "POSTGRES_PASSWORD", "AUTH_SECRET_KEY", "OLLAMA_MODEL", "APP_PORT")
foreach ($reqKey in $requiredKeys) {
    if (-not $envMap.ContainsKey($reqKey) -or [string]::IsNullOrWhiteSpace($envMap[$reqKey])) {
        Fail-Setup "Required configuration key '$reqKey' is missing or empty in .env."
    }
}
if ($envMap["AUTH_SECRET_KEY"].Length -lt 32) {
    Fail-Setup "AUTH_SECRET_KEY in .env must be at least 32 characters."
}
$AppPort = 0
if (-not [int]::TryParse($envMap["APP_PORT"], [ref]$AppPort) -or $AppPort -lt 1 -or $AppPort -gt 65535) {
    Fail-Setup "APP_PORT in .env must be a valid TCP port (1-65535)."
}
$OllamaModel = $envMap["OLLAMA_MODEL"]
$AnalystUser = if ($envMap.ContainsKey("INITIAL_ANALYST_USERNAME") -and -not [string]::IsNullOrWhiteSpace($envMap["INITIAL_ANALYST_USERNAME"])) {
    $envMap["INITIAL_ANALYST_USERNAME"]
} else {
    "soc_analyst"
}

Invoke-Native { docker compose --env-file $EnvFile config --quiet }
if ($LASTEXITCODE -ne 0) {
    Fail-Setup "docker-compose.yml validation failed."
}

if ($UseHostOllama) {
    Write-Step "4/10 Building and starting SentinelDesk containers (db, app; using native host Ollama)"
    Invoke-Native { docker compose --env-file $EnvFile up -d --build db app }
} else {
    Write-Step "4/10 Building and starting SentinelDesk containers (db, ollama, app)"
    Invoke-Native { docker compose --env-file $EnvFile up -d --build db ollama app }
}
if ($LASTEXITCODE -ne 0) {
    Fail-Setup "Container startup failed. Inspect logs with: docker compose logs"
}

Write-Step "5/10 Waiting for service health checks"
$maxAttempts = 75
$ready = $false
for ($i = 1; $i -le $maxAttempts; $i++) {
    $psJson = Invoke-Native { docker compose --env-file $EnvFile ps --format json 2>$null }
    $unhealthyOrStarting = $false
    foreach ($line in ($psJson -split "`n")) {
        $trimmed = $line.Trim()
        if (-not $trimmed) { continue }
        $svc = $trimmed | ConvertFrom-Json
        if ($UseHostOllama -and $svc.Service -eq "ollama") {
            continue
        }
        if ($svc.State -ne "running") {
            $unhealthyOrStarting = $true
        }
        if ($svc.Health -and $svc.Health -ne "healthy") {
            $unhealthyOrStarting = $true
        }
    }
    if (-not $unhealthyOrStarting) {
        $ready = $true
        break
    }
    Start-Sleep -Seconds 2
}
if (-not $ready) {
    Invoke-Native { docker compose --env-file $EnvFile ps }
    Fail-Setup "One or more containers did not become healthy in time. Inspect logs with: docker compose logs"
}

Invoke-Native { docker compose --env-file $EnvFile exec -T app python -c "from app.database import init_db; init_db()" }
if ($LASTEXITCODE -ne 0) {
    Fail-Setup "Database initialization failed."
}

Write-Step "6/10 Ensuring local Ollama model '$OllamaModel' is available"
if ($UseHostOllama) {
    $hostTags = $null
    try {
        $hostTags = Invoke-RestMethod -Uri "http://127.0.0.1:11434/api/tags" -Method Get -TimeoutSec 5
    } catch {
        Fail-Setup "Configured for native host Ollama ($OllamaBaseUrl), but http://127.0.0.1:11434/api/tags is unreachable. Start Ollama on Windows or re-run with -OllamaMode docker."
    }
    $hasModel = $false
    if ($hostTags -and $hostTags.models) {
        foreach ($m in $hostTags.models) {
            if ($m.name -eq $OllamaModel -or $m.model -eq $OllamaModel) {
                $hasModel = $true
                break
            }
        }
    }
    if ($hasModel) {
        Write-Host "Model '$OllamaModel' is already installed in native host Ollama; skipping download."
    } elseif (Get-Command ollama -ErrorAction SilentlyContinue) {
        Write-Host "Pulling '$OllamaModel' into native host Ollama..."
        Invoke-Native { ollama pull $OllamaModel }
        if ($LASTEXITCODE -ne 0) {
            Fail-Setup "Failed to pull '$OllamaModel' via native ollama CLI."
        }
    } else {
        Fail-Setup "Model '$OllamaModel' is not installed in native host Ollama. Run 'ollama pull $OllamaModel' or re-run setup.ps1 -OllamaMode docker."
    }
} else {
    $existingModels = Invoke-Native { docker compose --env-file $EnvFile exec -T ollama ollama list 2>&1 }
    if ($LASTEXITCODE -ne 0) {
        Fail-Setup "Failed to query local Ollama container: $existingModels"
    }
    if ($existingModels -match "(?m)^$([regex]::Escape($OllamaModel))\b") {
        Write-Host "Model '$OllamaModel' already exists in persistent volume; skipping download."
    } else {
        Write-Host "Pulling local Ollama model '$OllamaModel' (first-time setup; cached in sentineldesk_ollama volume)..."
        Invoke-Native { docker compose --env-file $EnvFile exec -T ollama ollama pull $OllamaModel }
        if ($LASTEXITCODE -ne 0) {
            Fail-Setup "Failed to pull Ollama model '$OllamaModel'. Check network connectivity and disk space."
        }
    }
}

Write-Step "7/10 Loading 20,000-event sample dataset, running rules, and linking cases (idempotent)"
$loaderOut = Invoke-Native { docker compose --env-file $EnvFile exec -T app python -m app.ingestion.load_sample }
if ($LASTEXITCODE -ne 0) {
    Fail-Setup "Sample dataset loading failed."
}
Write-Host $loaderOut

Write-Step "8/10 Initializing first analyst account securely"
$countJson = (Invoke-Native { docker compose --env-file $EnvFile exec -T app python -m app.auth.cli count }) | ConvertFrom-Json
if ([int]$countJson.analyst_count -gt 0) {
    Write-Host "Analyst account(s) already initialized ($($countJson.analyst_count) present); skipping."
} else {
    if (-not [string]::IsNullOrWhiteSpace($env:SENTINELDESK_ADMIN_PASSWORD)) {
        $createOut = Invoke-Native { docker compose --env-file $EnvFile exec -T -e "SENTINELDESK_ADMIN_PASSWORD=$($env:SENTINELDESK_ADMIN_PASSWORD)" app python -m app.auth.cli create-analyst --username $AnalystUser --role admin --password-env SENTINELDESK_ADMIN_PASSWORD --if-no-analysts }
        if ($LASTEXITCODE -ne 0) { Fail-Setup "Failed to create initial analyst account." }
        Write-Host "Created initial analyst '$AnalystUser' from SENTINELDESK_ADMIN_PASSWORD."
    } elseif (-not $NonInteractive -and [Environment]::UserInteractive) {
        Write-Host "No analyst account exists yet. Enter a strong password (min 12 chars with upper, lower, digit, and symbol) for '$AnalystUser', or press Enter to generate one:"
        $sec1 = Read-Host "Password for '$AnalystUser'" -AsSecureString
        if ($sec1.Length -eq 0) {
            $createJson = (Invoke-Native { docker compose --env-file $EnvFile exec -T app python -m app.auth.cli create-analyst --username $AnalystUser --role admin --generate-if-missing --if-no-analysts }) | ConvertFrom-Json
            if ($LASTEXITCODE -ne 0) { Fail-Setup "Failed to create initial analyst account." }
            Write-Host "`n[IMPORTANT] Initial analyst created. Save these one-time credentials now (they will not be shown again):" -ForegroundColor Yellow
            Write-Host "  Username: $($createJson.username)" -ForegroundColor Yellow
            Write-Host "  Password: $($createJson.generated_one_time_password)" -ForegroundColor Yellow
        } else {
            $sec2 = Read-Host "Confirm password" -AsSecureString
            $bstr1 = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec1)
            $bstr2 = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec2)
            try {
                $p1 = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr1)
                $p2 = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr2)
                if ($p1 -ne $p2) {
                    Fail-Setup "Passwords did not match."
                }
                if ($p1.Length -lt 12) {
                    Fail-Setup "Password must be at least 12 characters."
                }
                $createOut = Invoke-Native { docker compose --env-file $EnvFile exec -T -e "SENTINELDESK_ADMIN_PASSWORD=$p1" app python -m app.auth.cli create-analyst --username $AnalystUser --role admin --password-env SENTINELDESK_ADMIN_PASSWORD --if-no-analysts }
                if ($LASTEXITCODE -ne 0) { Fail-Setup "Failed to create initial analyst account." }
                Write-Host "Created initial analyst '$AnalystUser'."
            } finally {
                [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr1)
                [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr2)
            }
        }
    } else {
        $createJson = (Invoke-Native { docker compose --env-file $EnvFile exec -T app python -m app.auth.cli create-analyst --username $AnalystUser --role admin --generate-if-missing --if-no-analysts }) | ConvertFrom-Json
        if ($LASTEXITCODE -ne 0) { Fail-Setup "Failed to create initial analyst account." }
        Write-Host "`n[IMPORTANT] Initial analyst created. Save these one-time credentials now (they will not be shown again):" -ForegroundColor Yellow
        Write-Host "  Username: $($createJson.username)" -ForegroundColor Yellow
        Write-Host "  Password: $($createJson.generated_one_time_password)" -ForegroundColor Yellow
    }
}

Write-Step "9/10 Verifying local application health"
$healthUrl = "http://127.0.0.1:${AppPort}/api/v1/health"
try {
    $healthResp = Invoke-RestMethod -Uri $healthUrl -Method Get -TimeoutSec 10
    if ($healthResp.status -ne "ok" -or $healthResp.database -ne "connected") {
        Fail-Setup "Application health check returned unexpected payload: $($healthResp | ConvertTo-Json -Compress)"
    }
    Write-Host "Health check passed: $($healthResp | ConvertTo-Json -Compress)"
} catch {
    Fail-Setup "Failed to reach $healthUrl : $_"
}

Write-Step "10/10 SentinelDesk is ready"
Write-Host "Local Console URL : http://127.0.0.1:${AppPort}" -ForegroundColor Green
if ($UseHostOllama) {
    Write-Host "Ollama Target     : $OllamaBaseUrl (native host Ollama)" -ForegroundColor Green
} else {
    Write-Host "Local Ollama URL  : http://127.0.0.1:$($envMap['OLLAMA_PORT']) (bundled Docker, localhost-only)" -ForegroundColor Green
}
Write-Host "PostgreSQL        : Internal Docker network only (not exposed externally)" -ForegroundColor Green
