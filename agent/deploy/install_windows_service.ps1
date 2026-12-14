param(
    [Parameter(Mandatory = $true)][string]$ServerUrl,
    [Parameter(Mandatory = $true)][string]$EnrollmentKey,
    [string]$InstallDir = "$env:ProgramFiles\AegisEDR"
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item -Recurse -Force -Path ".\*" -Destination $InstallDir

$VenvPython = Join-Path $InstallDir ".venv\Scripts\python.exe"
python -m venv (Join-Path $InstallDir ".venv")
& $VenvPython -m pip install -r (Join-Path $InstallDir "requirements.txt")
& $VenvPython -m aegis_agent.cli enroll --server-url $ServerUrl --enrollment-key $EnrollmentKey

$Action = New-ScheduledTaskAction -Execute $VenvPython -Argument "-m aegis_agent.cli run" -WorkingDirectory $InstallDir
$Trigger = New-ScheduledTaskTrigger -AtStartup
$Principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -RunLevel Highest
Register-ScheduledTask -TaskName "AegisEDRAgent" -Action $Action -Trigger $Trigger -Principal $Principal -Force
Start-ScheduledTask -TaskName "AegisEDRAgent"
Write-Output "AegisEDR Windows agent enrolled and registered as startup background task."
