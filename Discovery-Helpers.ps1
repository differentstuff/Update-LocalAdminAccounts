# Discovery-Helpers.ps1
# Helper functions for discovery operations

function Export-CsvWithTimestamp {
    param(
        [object[]]$Data,
        [string]$Prefix,
        [string]$RunId,
        [string]$OutputFolder
    )
    
    $timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
    $filename = "$($Prefix)_$($RunId)_$($timestamp).csv"
    $filepath = Join-Path -Path $OutputFolder -ChildPath $filename
    
    if (-not (Test-Path $OutputFolder)) {
        New-Item -ItemType Directory -Path $OutputFolder -Force | Out-Null
    }
    
    $Data | Export-Csv -Path $filepath -NoTypeInformation -ErrorAction Stop
    
    return $filepath
}

function Get-TargetComputers {
    param(
        [string]$Filter = $null,
        [string]$BaseOU = $null,
        [string[]]$Hostnames = $null
    )
    
    if ($Hostnames -and $Hostnames.Count -gt 0) {
        Write-Host "Creating target list for $($Hostnames.Count) hostname(s)..." -ForegroundColor Cyan
        $computers = @()
        foreach ($hostname in $Hostnames) {
            $computers += [PSCustomObject]@{
                Name = $hostname
                DNSHostName = $hostname
            }
        }
        return $computers
    }
    
    Write-Verbose "Checking Active Directory module..."
    try {
        if (-not (Get-Module -Name ActiveDirectory -ListAvailable)) {
            Write-ErrorMessage "Active Directory PowerShell module is not installed."
            Write-Host "Please install RSAT tools and try again." -ForegroundColor Yellow
            return @()
        }
        Import-Module ActiveDirectory -Function Get-ADComputer -ErrorAction Stop
        Write-Verbose "Active Directory module loaded successfully."
    }
    catch {
        Write-ErrorMessage "Failed to load Active Directory module: $($_.Exception.Message)"
        return @()
    }
    
    try {
        if ($BaseOU) {
            if ($Filter) {
                $computers = Get-ADComputer -Filter $Filter -SearchBase $BaseOU -ErrorAction Stop
            }
            else {
                $computers = Get-ADComputer -SearchBase $BaseOU -ErrorAction Stop
            }
        }
        else {
            if ($Filter) {
                $computers = Get-ADComputer -Filter $Filter -ErrorAction Stop
            }
            else {
                $computers = Get-ADComputer -ErrorAction Stop
            }
        }
        
        return $computers
    }
    catch {
        Write-ErrorMessage "Failed to retrieve computers from Active Directory: $($_.Exception.Message)"
        return @()
    }
}
