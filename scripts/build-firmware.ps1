#!/usr/bin/env pwsh
<#
.SYNOPSIS
    Reproducible build of the ESP32 Bluetooth Classic Bridge firmware (Windows, PowerShell 7).

.DESCRIPTION
    - Verifies (or clones / checks out) the pinned ESP-IDF tag and BTstack commit under <repo>\.deps.
    - Installs the ESP-IDF tools into <repo>\.deps\espressif if they are missing (IDF_TOOLS_PATH).
    - Sets IDF_TOOLS_PATH, IDF_PATH, BTSTACK_ROOT, PIP_CACHE_DIR, IDF_COMPONENT_CACHE_PATH
      (.deps\component-cache), dot-sources export.ps1.
    - Selects the target with IDF_TARGET=esp32 (never runs "idf.py set-target", which would
      reset sdkconfig); stops if an existing sdkconfig / build directory names another target
      (the build directory check is skipped for fullclean / clean).
    - A relative -B / --build-dir is rewritten to an absolute path under firmware\esp32-bridge
      (idf.py would resolve it against the current directory); a warning is printed if the
      build directory name does not start with "build" (not covered by .gitignore).
    - Runs idf.py with the given arguments (default: "build").
    - Prints the artifact paths and sizes.
    - -DryRun changes nothing: no clone / checkout / tool installation / directory creation, no
      export.ps1, no idf.py. It only verifies what it can read and prints what would run.

    Nothing is written outside the repository (except what export.ps1 itself does for the
    current process, e.g. a temporary activation script in %TEMP%).

.EXAMPLE
    pwsh scripts\build-firmware.ps1
    pwsh scripts\build-firmware.ps1 menuconfig
    pwsh scripts\build-firmware.ps1 -p COMx flash monitor
    pwsh scripts\build-firmware.ps1 fullclean
    pwsh scripts\build-firmware.ps1 -SkipDepsCheck build
#>

# Deliberately a simple (non-advanced) script without a param() block: all arguments except
# -SkipDepsCheck (skip the git checks of .deps) are passed to idf.py unchanged. An advanced
# script would try to bind short idf.py options such as "-p" to its common parameters
# (-PipelineVariable / -ProgressAction) and fail.
$SkipDepsCheck = $false
$DryRun = $false   # -DryRun: do all checks, print the idf.py command, do not run it
$IdfArgs = @()
foreach ($a in $args) {
    if ("$a" -ieq '-SkipDepsCheck') { $SkipDepsCheck = $true }
    elseif ("$a" -ieq '-DryRun') { $DryRun = $true }
    else { $IdfArgs += "$a" }
}

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# ---------------------------------------------------------------------------
# Pinned dependency versions (see docs/FIRMWARE_ARCHITECTURE.md section 1)
# ---------------------------------------------------------------------------
$IdfRepo       = 'https://github.com/espressif/esp-idf.git'
$IdfTag        = 'v5.4.5'
$IdfCommit     = '5e2c8faca4791cfcd64457a26109ab64b2c7dfc4'
$BtstackRepo   = 'https://github.com/bluekitchen/btstack.git'
$BtstackCommit = '80847419689c627717684551d3dde0e8c47299cf'
$Target        = 'esp32'

$RepoRoot   = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$DepsDir    = Join-Path $RepoRoot '.deps'
$IdfDir     = Join-Path $DepsDir 'esp-idf'
$ToolsDir   = Join-Path $DepsDir 'espressif'
$BtstackDir = Join-Path $DepsDir 'btstack'
$PipCache   = Join-Path $DepsDir 'pip-cache'
$CompCache  = Join-Path $DepsDir 'component-cache'
$ProjectDir = Join-Path $RepoRoot 'firmware\esp32-bridge'
$BuildDir   = Join-Path $ProjectDir 'build'

# Effective build directory: a relative -B / --build-dir is resolved by idf.py against the
# caller's current directory, not the project directory. Rewrite it to an absolute path under
# the project directory (generated headers there contain the Wi-Fi password).
function Resolve-BuildDirArg([string]$v) {
    return [System.IO.Path]::GetFullPath($v, $ProjectDir)
}
$NewArgs = @()
for ($i = 0; $i -lt $IdfArgs.Count; $i++) {
    $a = $IdfArgs[$i]
    if (($a -ceq '-B' -or $a -ceq '--build-dir') -and ($i + 1) -lt $IdfArgs.Count) {
        $BuildDir = Resolve-BuildDirArg $IdfArgs[$i + 1]
        $NewArgs += $a
        $NewArgs += $BuildDir
        $i++
    }
    elseif ($a -match '^--build-dir=(.+)$') {
        $BuildDir = Resolve-BuildDirArg $Matches[1]
        $NewArgs += "--build-dir=$BuildDir"
    }
    elseif ($a -cmatch '^-B(.+)$') {
        $BuildDir = Resolve-BuildDirArg $Matches[1]
        $NewArgs += '-B'
        $NewArgs += $BuildDir
    }
    else { $NewArgs += $a }
}
$IdfArgs = $NewArgs
# Refuse a build directory that is the project directory or one of its ancestors (or a drive
# root): "idf.py fullclean" there could delete the project, including the user's sdkconfig.
# TrimEndingDirectorySeparator keeps a root such as C:\ intact.
$fullBuild = [System.IO.Path]::TrimEndingDirectorySeparator([System.IO.Path]::GetFullPath($BuildDir))
$BuildDir = $fullBuild
$fullProject = [System.IO.Path]::TrimEndingDirectorySeparator([System.IO.Path]::GetFullPath($ProjectDir))
if ($fullBuild -ieq [System.IO.Path]::GetPathRoot($fullBuild) -or $fullProject -ieq $fullBuild -or $fullProject.StartsWith($fullBuild.TrimEnd('\', '/') + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
    [Console]::Error.WriteLine("error: refusing build directory '$fullBuild': it is the firmware project directory '$fullProject' or one of its parents (fullclean could delete the project and your sdkconfig). Use a separate directory such as 'build'.")
    exit 2
}
if ((Split-Path -Leaf $BuildDir) -notlike 'build*') {
    Write-Warning "Build directory '$BuildDir' does not start with 'build': it is not covered by .gitignore and will contain generated headers with the Wi-Fi password. Do not commit it."
}

function Write-Step([string]$msg) { Write-Host "==> $msg" -ForegroundColor Cyan }

function Invoke-Git {
    param([Parameter(Mandatory)][string[]]$GitArgs)
    & git @GitArgs
    if ($LASTEXITCODE -ne 0) { throw "git $($GitArgs -join ' ') failed with exit code $LASTEXITCODE" }
}

function Get-GitHead([string]$dir) {
    $head = & git -C $dir rev-parse HEAD 2>$null
    if ($LASTEXITCODE -ne 0) { return $null }
    return $head.Trim()
}

# Content changes only. core.filemode=false: a Windows checkout reports executable-bit
# differences as modifications, which are not real changes to the sources.
function Test-GitTreeClean([string]$dir) {
    & git -C $dir -c core.filemode=false diff --quiet HEAD -- 2>$null
    return ($LASTEXITCODE -eq 0)
}

# ---------------------------------------------------------------------------
# Dependencies
# ---------------------------------------------------------------------------
function Confirm-EspIdf {
    if (-not (Test-Path (Join-Path $IdfDir 'tools\idf.py'))) {
        if (Test-Path $IdfDir) { throw "$IdfDir exists but is not an ESP-IDF checkout. Remove it and re-run." }
        if ($DryRun) { Write-Host "[dry run] would clone ESP-IDF $IdfTag into $IdfDir"; return }
        Write-Step "Cloning ESP-IDF $IdfTag (with submodules) into $IdfDir"
        Invoke-Git @('clone', '--branch', $IdfTag, '--depth', '1', '--recursive', '--shallow-submodules', $IdfRepo, $IdfDir)
    }
    $head = Get-GitHead $IdfDir
    if ($head -ne $IdfCommit -and $DryRun) {
        Write-Host "[dry run] ESP-IDF at $IdfDir is at $head; would check out $IdfTag ($IdfCommit)"
        return
    }
    if ($head -ne $IdfCommit) {
        if (-not (Test-GitTreeClean $IdfDir)) {
            throw "ESP-IDF at $IdfDir is at $head with local modifications; expected $IdfTag ($IdfCommit). Refusing to check out over local changes."
        }
        Write-Step "Checking out ESP-IDF $IdfTag (was $head)"
        Invoke-Git @('-C', $IdfDir, 'fetch', '--depth', '1', 'origin', 'tag', $IdfTag)
        Invoke-Git @('-C', $IdfDir, 'checkout', '--detach', $IdfTag)
        Invoke-Git @('-C', $IdfDir, 'submodule', 'update', '--init', '--recursive', '--depth', '1')
        $head = Get-GitHead $IdfDir
        if ($head -ne $IdfCommit) { throw "ESP-IDF tag $IdfTag resolved to $head, expected $IdfCommit" }
    }
    if (-not (Test-GitTreeClean $IdfDir)) {
        Write-Warning "ESP-IDF tree at $IdfDir has local content modifications (the project expects an unmodified tree)."
    }
    $badSub = @(& git -C $IdfDir submodule status --recursive 2>$null | Where-Object { $_ -match '^[-+U]' })
    if ($badSub.Count -gt 0) {
        Write-Warning "ESP-IDF submodules not at the recorded commit / not initialised / conflicted ($($badSub.Count)):"
        $badSub | ForEach-Object { Write-Warning "  $_" }
    }
    Write-Step "ESP-IDF $IdfTag OK ($head)"
}

function Confirm-Btstack {
    if (-not (Test-Path (Join-Path $BtstackDir 'port\esp32\components\btstack'))) {
        if (Test-Path $BtstackDir) { throw "$BtstackDir exists but is not a BTstack checkout. Remove it and re-run." }
        if ($DryRun) { Write-Host "[dry run] would clone BTstack into $BtstackDir"; return }
        Write-Step "Cloning BTstack into $BtstackDir"
        Invoke-Git @('clone', $BtstackRepo, $BtstackDir)
    }
    $head = Get-GitHead $BtstackDir
    if ($head -ne $BtstackCommit -and $DryRun) {
        Write-Host "[dry run] BTstack at $BtstackDir is at $head; would check out $BtstackCommit"
        return
    }
    if ($head -ne $BtstackCommit) {
        if (-not (Test-GitTreeClean $BtstackDir)) {
            throw "BTstack at $BtstackDir is at $head with local modifications; expected $BtstackCommit. Refusing to check out over local changes."
        }
        Write-Step "Checking out BTstack $BtstackCommit (was $head)"
        & git -C $BtstackDir cat-file -e "$BtstackCommit^{commit}" 2>$null
        if ($LASTEXITCODE -ne 0) { Invoke-Git @('-C', $BtstackDir, 'fetch', 'origin') }
        Invoke-Git @('-C', $BtstackDir, 'checkout', '--detach', $BtstackCommit)
        $head = Get-GitHead $BtstackDir
    }
    if (-not (Test-GitTreeClean $BtstackDir)) {
        Write-Warning "BTstack tree at $BtstackDir has local content modifications (the project expects an unmodified tree)."
    }
    Write-Step "BTstack OK ($head)"
}

function Confirm-IdfTools {
    $pyEnvRoot = Join-Path $ToolsDir 'python_env'
    $haveEnv = (Test-Path $pyEnvRoot) -and ((Get-ChildItem $pyEnvRoot -Directory -Filter 'idf5.4_py*_env' -ErrorAction SilentlyContinue | Measure-Object).Count -gt 0)
    $haveTools = Test-Path (Join-Path $ToolsDir 'tools\xtensa-esp-elf')
    if ($haveEnv -and $haveTools) {
        Write-Step "ESP-IDF tools present in $ToolsDir"
        return
    }
    if ($DryRun) { Write-Host "[dry run] would install the ESP-IDF tools for $Target into $ToolsDir"; return }
    Write-Step "Installing ESP-IDF tools for $Target into $ToolsDir"
    New-Item -ItemType Directory -Force $ToolsDir | Out-Null
    & python (Join-Path $IdfDir 'tools\idf_tools.py') --idf-path $IdfDir install --targets=$Target
    if ($LASTEXITCODE -ne 0) { throw "idf_tools.py install failed ($LASTEXITCODE)" }
    & python (Join-Path $IdfDir 'tools\idf_tools.py') --idf-path $IdfDir install-python-env
    if ($LASTEXITCODE -ne 0) { throw "idf_tools.py install-python-env failed ($LASTEXITCODE)" }
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
if (-not $DryRun) {
    New-Item -ItemType Directory -Force $DepsDir | Out-Null
    New-Item -ItemType Directory -Force $PipCache | Out-Null
}

# Environment first: idf_tools.py and pip must already see the in-repo locations.
$env:IDF_TOOLS_PATH = $ToolsDir
$env:IDF_PATH       = $IdfDir
$env:BTSTACK_ROOT   = $BtstackDir
$env:PIP_CACHE_DIR  = $PipCache
$env:IDF_COMPONENT_CACHE_PATH = $CompCache

if (-not $SkipDepsCheck) {
    Confirm-EspIdf
    Confirm-Btstack
}
Confirm-IdfTools

if ($DryRun) {
    Write-Host "[dry run] would dot-source $(Join-Path $IdfDir 'export.ps1') (skipped: it writes to %TEMP%)"
    if (-not (Test-Path (Join-Path $IdfDir 'tools\idf.py'))) { Write-Warning "[dry run] $IdfDir\tools\idf.py is missing" }
} else {
    Write-Step 'Activating ESP-IDF environment'
    . (Join-Path $IdfDir 'export.ps1') | Out-Null
    if (-not (Get-Command idf.py -ErrorAction SilentlyContinue)) { throw 'idf.py not found after export.ps1' }
}
# export.ps1 must not have redirected these; re-assert the in-repo values.
$env:IDF_TOOLS_PATH = $ToolsDir
$env:IDF_PATH       = $IdfDir
$env:BTSTACK_ROOT   = $BtstackDir
$env:IDF_COMPONENT_CACHE_PATH = $CompCache

if (-not $IdfArgs -or $IdfArgs.Count -eq 0) { $IdfArgs = @('build') }

# Never run "idf.py set-target" here: it renames sdkconfig to sdkconfig.old and regenerates it
# from the defaults, which would wipe the user's local credentials. The target is selected with
# IDF_TARGET instead (sdkconfig.defaults also sets it); a plain build configures a fresh build
# directory (e.g. after fullclean) without touching sdkconfig.
$sdkconfig = Join-Path $ProjectDir 'sdkconfig'
if (Test-Path $sdkconfig) {
    $tline = Select-String -Path $sdkconfig -Pattern '^CONFIG_IDF_TARGET="(.*)"\s*$' | Select-Object -First 1
    if ($tline -and $tline.Matches[0].Groups[1].Value -ne $Target) {
        throw "$sdkconfig is configured for target '$($tline.Matches[0].Groups[1].Value)', this project needs '$Target'. Not touching it: move or delete it yourself (it holds your local settings) and re-run."
    }
}
$cache = Join-Path $BuildDir 'CMakeCache.txt'
# fullclean / clean are the commands that recover from a target mismatch: do not block them.
$isClean = @($IdfArgs | Where-Object { $_ -ceq 'fullclean' -or $_ -ceq 'clean' }).Count -gt 0
if ((Test-Path -LiteralPath $cache) -and -not $isClean) {
    $cline = Select-String -LiteralPath $cache -Pattern '^IDF_TARGET:STRING=(.*)$' | Select-Object -First 1
    if ($cline -and $cline.Matches[0].Groups[1].Value -ne $Target) {
        throw "The build directory $BuildDir was configured for target '$($cline.Matches[0].Groups[1].Value)'. Run 'fullclean' first (this does not touch sdkconfig)."
    }
}
$env:IDF_TARGET = $Target

Write-Step "idf.py $($IdfArgs -join ' ')"
if ($DryRun) {
    Write-Host "[dry run] IDF_TARGET=$($env:IDF_TARGET) IDF_COMPONENT_CACHE_PATH=$($env:IDF_COMPONENT_CACHE_PATH)"
    Write-Host "[dry run] idf.py -C $ProjectDir $($IdfArgs -join ' ')"
    Write-Host "[dry run] effective build directory: $BuildDir"
    exit 0
}
& idf.py -C $ProjectDir @IdfArgs
$rc = $LASTEXITCODE
if ($rc -ne 0) {
    Write-Host "idf.py failed with exit code $rc" -ForegroundColor Red
    exit $rc
}

# ---------------------------------------------------------------------------
# Artifacts
# ---------------------------------------------------------------------------
if (Test-Path $BuildDir) {
    $artifacts = @(
        (Join-Path $BuildDir 'esp32-bridge.bin'),
        (Join-Path $BuildDir 'esp32-bridge.elf'),
        (Join-Path $BuildDir 'bootloader\bootloader.bin'),
        (Join-Path $BuildDir 'partition_table\partition-table.bin')
    )
    $found = $artifacts | Where-Object { Test-Path $_ }
    if ($found) {
        Write-Step 'Artifacts'
        foreach ($a in $found) {
            $len = (Get-Item $a).Length
            Write-Host ("  {0,10:N0} bytes  {1}" -f $len, $a)
        }
    }
    $app = Join-Path $BuildDir 'esp32-bridge.bin'
    $ptCsv = Join-Path $ProjectDir 'partitions.csv'
    if ((Test-Path $app) -and (Test-Path $ptCsv)) {
        $factory = Get-Content $ptCsv | Where-Object { $_ -match '^\s*factory\s*,' } | Select-Object -First 1
        if ($factory) {
            $sizeField = ($factory -split ',')[4].Trim()
            $mult = 1
            if ($sizeField -match '^(\d+)[Kk]$') { $sizeField = $Matches[1]; $mult = 1024 }
            elseif ($sizeField -match '^(\d+)[Mm]$') { $sizeField = $Matches[1]; $mult = 1024 * 1024 }
            $partSize = if ($sizeField -match '^0x') { [Convert]::ToInt64($sizeField, 16) } else { [int64]$sizeField * $mult }
            $appSize = (Get-Item $app).Length
            $free = $partSize - $appSize
            Write-Host ("  app partition 'factory': {0:N0} bytes, image {1:N0} bytes, free {2:N0} bytes ({3:P1})" -f $partSize, $appSize, $free, ($free / $partSize))
        }
    }
}
exit 0
