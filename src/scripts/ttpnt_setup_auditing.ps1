<#
.SYNOPSIS
    Configures critical Windows auditing policies and registry keys for adversary emulation & detection.
.DESCRIPTION
    Enables PowerShell Script Block Logging (Event 4104), Advanced Process Creation auditing (Event 4688), 
    and command-line argument inclusion. Must be run as Administrator.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\setup_auditing.ps1
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\setup_auditing.ps1 -Verify
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [switch]$Verify
)

# Ensure running as Administrator
If (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "[-] This script must be executed as an Administrator."
    Exit 1
}

if ($Verify) {
    Write-Host "[+] Verifying Windows Auditing Telemetry..." -ForegroundColor Cyan

    # Spawn a child PowerShell process so fresh Script Block Logging policy is loaded
    $marker = "ttpnt_audit_sanity_check_$(Get-Random)"
    powershell.exe -NoProfile -Command "Write-Output '$marker'" | Out-Null
    Start-Sleep -Seconds 1

    # Check Event 4104 (PowerShell Script Block Logging)
    $sbEvent = Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-PowerShell/Operational"; Id = 4104 } -MaxEvents 10 -ErrorAction SilentlyContinue |
        Where-Object { $_.Message -like "*$marker*" } |
        Select-Object -First 1

    if ($sbEvent) {
        Write-Host "[+] Event 4104 (Script Block Logging): OK ($($sbEvent.TimeCreated))" -ForegroundColor Green
    } else {
        Write-Host "[-] Event 4104 (Script Block Logging): Not found yet (try gpupdate /force or open a new session)." -ForegroundColor Yellow
    }

    # Check Event 4688 (Process Creation + Command Line)
    $procEvent = Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = 4688 } -MaxEvents 15 -ErrorAction SilentlyContinue |
        Where-Object { $_.Message -like "*$marker*" } |
        Select-Object -First 1

    if ($procEvent) {
        Write-Host "[+] Event 4688 (Process Creation + Command Line): OK ($($procEvent.TimeCreated))" -ForegroundColor Green
    } else {
        Write-Host "[-] Event 4688 (Process Creation + Command Line): Not found yet." -ForegroundColor Yellow
    }

    Exit 0
}

Write-Host "[+] Configuring Windows Auditing Policies..." -ForegroundColor Cyan

# 1. Enable Advanced Process Creation Auditing (Event 4688)
auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable
Write-Host "[+] Enabled Process Creation auditing (Event 4688)." -ForegroundColor Green

# 2. Enable Command Line Inclusion in Process Creation Events
$ProcessAuditPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
if (-not (Test-Path $ProcessAuditPath)) {
    New-Item -Path $ProcessAuditPath -Force | Out-Null
}
Set-ItemProperty -Path $ProcessAuditPath -Name "ProcessCreationIncludeCmdLine_Enabled" -Value 1 -Type DWord
Write-Host "[+] Enabled Command-Line logging for Process Creation." -ForegroundColor Green

# 3. Enable PowerShell Script Block Logging (Event 4104)
$PSBlockPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
if (-not (Test-Path $PSBlockPath)) {
    New-Item -Path $PSBlockPath -Force | Out-Null
}
Set-ItemProperty -Path $PSBlockPath -Name "EnableScriptBlockLogging" -Value 1 -Type DWord
Write-Host "[+] Enabled PowerShell Script Block Logging (Event 4104)." -ForegroundColor Green

# 4. Enable PowerShell Module Logging (Event 4103)
$PSModulePath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging"
if (-not (Test-Path $PSModulePath)) {
    New-Item -Path $PSModulePath -Force | Out-Null
}
Set-ItemProperty -Path $PSModulePath -Name "EnableModuleLogging" -Value 1 -Type DWord
$PSModuleNamesPath = "$PSModulePath\ModuleNames"
if (-not (Test-Path $PSModuleNamesPath)) {
    New-Item -Path $PSModuleNamesPath -Force | Out-Null
}
Set-ItemProperty -Path $PSModuleNamesPath -Name "*" -Value "*" -Type String
Write-Host "[+] Enabled PowerShell Module Logging (Event 4103)." -ForegroundColor Green

Write-Host "`n[=== AUDITING BASELINE CONFIGURATION COMPLETE ===]" -ForegroundColor Cyan
Write-Host "[*] Tip: Run '.\setup_auditing.ps1 -Verify' to confirm Event 4104 and Event 4688 telemetry." -ForegroundColor Cyan
Write-Host "[*] Note: Some group policy or registry updates may require a system restart or policy refresh (gpupdate /force)."