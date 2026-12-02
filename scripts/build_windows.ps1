param(
    [switch]$SkipSmokeTest
)

$ErrorActionPreference = "Stop"
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Push-Location $projectRoot
try {
    if ($env:OS -ne "Windows_NT") {
        throw "This release script must run on Windows. PyInstaller builds are platform-specific."
    }

    $requiredModules = @("PyInstaller", "PySide6", "pefile", "capstone", "reportlab")
    foreach ($moduleName in $requiredModules) {
        & python -c "import importlib.util,sys; sys.exit(0 if importlib.util.find_spec('$moduleName') else 1)"
        if ($LASTEXITCODE -ne 0) {
            throw "Missing build/runtime dependency '$moduleName'. Install with: python -m pip install -e `".[analysis,reports,release]`""
        }
    }

    $appName = "PyRE-Studio"
    $distRoot = Join-Path $projectRoot "dist"
    $appDirectory = Join-Path $distRoot $appName
    $buildDirectory = Join-Path $projectRoot "build\pyinstaller"
    $themeDirectory = Join-Path $projectRoot "ui\themes"
    $arguments = @(
        "--noconfirm",
        "--clean",
        "--windowed",
        "--onedir",
        "--name", $appName,
        "--distpath", $distRoot,
        "--workpath", $buildDirectory,
        "--specpath", $buildDirectory,
        "--add-data", "$themeDirectory;ui/themes",
        "--collect-all", "capstone",
        "--collect-all", "reportlab"
    )

    & python -c "import importlib.util,sys; sys.exit(0 if importlib.util.find_spec('yara') else 1)"
    if ($LASTEXITCODE -eq 0) {
        $arguments += @("--collect-all", "yara")
    }
    $arguments += "main.py"

    & python -m PyInstaller @arguments
    if ($LASTEXITCODE -ne 0) {
        throw "PyInstaller failed with exit code $LASTEXITCODE."
    }

    $exePath = Join-Path $appDirectory "$appName.exe"
    if (-not (Test-Path -LiteralPath $exePath -PathType Leaf)) {
        throw "Build completed without the expected executable: $exePath"
    }

    Copy-Item -LiteralPath (Join-Path $projectRoot "LICENSE") -Destination (Join-Path $appDirectory "LICENSE") -Force
    Copy-Item -LiteralPath (Join-Path $projectRoot "packaging\WINDOWS_README.txt") -Destination (Join-Path $appDirectory "README.txt") -Force

    if (-not $SkipSmokeTest) {
        $process = Start-Process -FilePath $exePath -WorkingDirectory $appDirectory -WindowStyle Hidden -PassThru
        Start-Sleep -Seconds 8
        $process.Refresh()
        if ($process.HasExited) {
            throw "The packaged application exited during its 8-second startup smoke check (exit code $($process.ExitCode))."
        }
        Stop-Process -Id $process.Id -Force
        Wait-Process -Id $process.Id -ErrorAction SilentlyContinue
    }

    $version = (& python -c "from app.constants import APP_VERSION; print(APP_VERSION)").Trim()
    $archivePath = Join-Path $distRoot "PyRE-Studio-$version-windows-x64.zip"
    if (Test-Path -LiteralPath $archivePath) {
        Remove-Item -LiteralPath $archivePath -Force
    }
    Compress-Archive -Path $appDirectory -DestinationPath $archivePath -CompressionLevel Optimal
    Write-Host "Release bundle ready: $archivePath"
}
finally {
    Pop-Location
}
