[CmdletBinding()]
param(
    [switch]$WithTests
)

# 用 uv 在 skill 目录内管理 Python 环境（pyproject.toml + uv.lock）。
# 策略：系统已有 uv 就直接用；没有则把 uv 下载到 skill 目录 .tools\，
# 不修改系统环境（不动 PATH、不装系统包），除非用户另行说明。

$ErrorActionPreference = 'Stop'
$taskSkillRoot = Split-Path -Parent $PSScriptRoot
$taskEnvironment = Join-Path $taskSkillRoot '.venv'
$taskEnvironmentPython = Join-Path $taskEnvironment 'Scripts\python.exe'
$check = "import sys,sqlite3; assert sys.version_info >= (3,11), 'Python 3.11+ required'; assert hasattr(sqlite3.Connection,'deserialize'), 'sqlite3.deserialize required'"

$uvCommand = Get-Command uv -ErrorAction SilentlyContinue
if ($uvCommand) {
    $uvBin = $uvCommand.Source
} else {
    $taskTools = Join-Path $taskSkillRoot '.tools'
    $localUv = Join-Path $taskTools 'uv.exe'
    if (-not (Test-Path -LiteralPath $localUv)) {
        New-Item -ItemType Directory -Path $taskTools -Force | Out-Null
        Write-Host "系统未检测到 uv，下载到 $taskTools（不改动系统环境）……"
        $env:UV_INSTALL_DIR = $taskTools
        Invoke-RestMethod https://astral.sh/uv/install.ps1 | Invoke-Expression
    }
    if (-not (Test-Path -LiteralPath $localUv)) {
        throw "uv 下载失败：$localUv 不存在。可自行安装 uv 后重试。"
    }
    $uvBin = $localUv
}

# 现存环境的解释器不满足要求时交给 uv 重建
if (Test-Path -LiteralPath $taskEnvironmentPython) {
    & $taskEnvironmentPython -c $check
    if ($LASTEXITCODE -ne 0) {
        Write-Host '解释器不满足要求，删除环境由 uv 重建……'
        Remove-Item -Recurse -Force $taskEnvironment
    }
}

if ($WithTests) {
    & $uvBin sync --project $taskSkillRoot
} else {
    & $uvBin sync --project $taskSkillRoot --no-dev
}
if ($LASTEXITCODE -ne 0) { throw 'Failed to sync the Python environment.' }

& $taskEnvironmentPython -c $check
if ($LASTEXITCODE -ne 0) { throw 'The Python runtime is not compatible.' }

if ($WithTests) {
    Push-Location $taskSkillRoot
    try {
        & $taskEnvironmentPython -m pytest tests -q
        if ($LASTEXITCODE -ne 0) { throw 'Tests failed.' }
    } finally {
        Pop-Location
    }
}

Write-Host "环境就绪: $taskEnvironmentPython"
