<#
.SYNOPSIS
    Adds or removes a Windows Defender folder exclusion for the TTPnt framework.
.DESCRIPTION
    Part of TTPnt v1 - Authorized defensive/detection testing only.
    Prevents Windows Defender static/AMSI scanning from quarantining TTP
    definitions and test payloads on disk prior to execution.
.EXAMPLE
    .\scripts\ttpnt_defender_exclusion.ps1
.EXAMPLE
    .\scripts\ttpnt_defender_exclusion.ps1 -Path "C:\ttpnt"
.EXAMPLE
    .\scripts\ttpnt_defender_exclusion.ps1 -Remove
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$Path,

    [Parameter(Mandatory = $false)]
    [switch]$Remove
)

$ErrorActionPreference = "Stop"

# Verify Administrator privileges
$currentPrincipal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if(-not $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "[!] Administrator privileges are required to modify Windows Defender exclusions." -ForegroundColor Red
    Write-Host "[*] Re-run this script from an elevated PowerShell prompt (Run as Administrator)." -ForegroundColor Yellow
    exit 1
}

# Resolve target directory (defaults to repo root assuming script is in repo root or scripts/)
if ([string]::IsNullOrWhiteSpace($Path)){
    $scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
    if ((Split-Path -Leaf $scriptDir) -ieq "scripts"){
        $Path = Split-Path -Parent $scriptDir
    }else{
        $Path = $scriptDir
    }
}

try {
    if (Test-Path -LiteralPath $Path) {
        $resolvedPath = (Resolve-Path -LiteralPath $Path).Path
    }else{
        $resolvedPath = [System.IO.Path]::GetFullPath($Path)
    }
}catch{
    Write-Host "[!] Invalid path specified: $Path" -ForegroundColor Red
    exit 1
}

try{
    if ($Remove) {
        Write-Host "[*] Removing Windows Defender exclusion for: $resolvedPath" -ForegroundColor Cyan
        Remove-MpPreference -ExclusionPath $resolvedPath
        Write-Host "[+] Exclusion removed successfully." -ForegroundColor Green
    }else{
        if(-not (Test-Path -LiteralPath $resolvedPath)) {
            Write-Host "[*] Creating directory: $resolvedPath" -ForegroundColor Cyan
            New-Item -ItemType Directory -Path $resolvedPath -Force | Out-Null}
        Write-Host "[*] Adding Windows Defender exclusion for: $resolvedPath" -ForegroundColor Cyan
        Add-MpPreference -ExclusionPath $resolvedPath
        Write-Host "[+] Exclusion added successfully." -ForegroundColor Green
    }
}catch{
    Write-Host "[!] Failed to update Windows Defender exclusion: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host "[*] Note: If Tamper Protection is enabled, add/remove the folder manually via:" -ForegroundColor Yellow
    Write-Host "    Windows Security -> Virus & threat protection -> Manage settings -> Exclusions" -ForegroundColor Yellow
    exit 1
}