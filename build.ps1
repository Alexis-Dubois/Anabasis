[CmdletBinding()]
param(
    [string]$GhidraInstallDir,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$GradleArguments
)

$project = $PSScriptRoot
$gradleWrapper = Join-Path $project "gradlew.bat"

if (-not (Test-Path $gradleWrapper)) {
    Write-Error "Gradle wrapper not found at $gradleWrapper"
    exit 1
}

if ([string]::IsNullOrWhiteSpace($GhidraInstallDir)) {
    $GhidraInstallDir = $env:GHIDRA_INSTALL_DIR
}

$arguments = [System.Collections.Generic.List[string]]@("-p", $project)
if (-not [string]::IsNullOrWhiteSpace($GhidraInstallDir)) {
    $arguments.Add("-PGHIDRA_INSTALL_DIR=$GhidraInstallDir")
}
$arguments.Add("buildExtension")
foreach ($argument in $GradleArguments) {
    $arguments.Add($argument)
}

& $gradleWrapper @($arguments)

if ($LASTEXITCODE -ne 0) {
    Write-Error "Gradle build failed with exit code $LASTEXITCODE"
    exit $LASTEXITCODE
}

Write-Host "Extension build succeeded."