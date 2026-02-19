#region Common Helper Functions

<#
.SYNOPSIS
    Common helper functions shared across all Update-LocalAdminAccounts scripts.
.DESCRIPTION
    This file contains shared utility functions used by:
    - Update-LocalAdminAccounts.ps1 (main entry point)
    - Get-LocalAccountDiscovery.ps1 (discovery phase)
    - Set-LocalAccountRemediation.ps1 (remediation phase)
#>

function Write-ErrorMessage {
    param([string]$Message)
    Write-Host "ERROR: $Message" -ForegroundColor Red
}

function Write-SuccessMessage {
    param([string]$Message)
    Write-Host "SUCCESS: $Message" -ForegroundColor Green
}

function Write-WarningMessage {
    param([string]$Message)
    Write-Host "WARNING: $Message" -ForegroundColor Yellow
}

function Write-InfoMessage {
    param([string]$Message)
    Write-Host "INFO: $Message" -ForegroundColor Cyan
}

function New-RunId {
    return [guid]::NewGuid().ToString()
}

function Test-ComputerOnline {
    param(
        [Parameter(Mandatory=$true)]
        [string]$ComputerName,
        
        [int]$TimeoutMs = 1000
    )
    
    try {
        $ping = Test-Connection -ComputerName $ComputerName -Count 1 -Quiet -ErrorAction Stop
        return $ping
    }
    catch {
        return $false
    }
}

function Export-CsvWithTimestamp {
    param(
        [Parameter(Mandatory=$true)]
        [object[]]$Data,
        
        [Parameter(Mandatory=$true)]
        [string]$Prefix,
        
        [Parameter(Mandatory=$true)]
        [string]$RunId,
        
        [Parameter(Mandatory=$true)]
        [string]$OutputFolder
    )
    
    if (-not (Test-Path $OutputFolder)) {
        New-Item -ItemType Directory -Path $OutputFolder -Force | Out-Null
    }
    
    $timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
    $filename = "${Prefix}_${RunId}_${timestamp}.csv"
    $filepath = Join-Path $OutputFolder $filename
    
    $Data | Export-Csv -Path $filepath -NoTypeInformation -Encoding UTF8
    
    return $filepath
}

function Test-IsAdmin {
    $currentIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($currentIdentity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-ActiveDirectoryModule {
    try {
        Import-Module ActiveDirectory -ErrorAction Stop
        return $true
    }
    catch {
        return $false
    }
}

#endregion
