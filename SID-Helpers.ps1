# SID-Helpers.ps1
# Well-known SID constants and localization helpers for Windows account management

$script:WellKnownSids = @{
    AdministratorsGroup = 'S-1-5-32-544'
    UsersGroup = 'S-1-5-32-545'
    GuestsGroup = 'S-1-5-32-546'
}

$script:BuiltInRids = @{
    Administrator = '-500'
    Guest = '-501'
}

function Test-LADBuiltInAdmin {
    param([string]$Sid)
    if (-not $Sid) { return $false }
    return $Sid -match '-500$'
}

function Test-LADBuiltInGuest {
    param([string]$Sid)
    if (-not $Sid) { return $false }
    return $Sid -match '-501$'
}

function Test-LADBuiltInAccount {
    param([string]$Sid)
    return (Test-LADBuiltInAdmin -Sid $Sid) -or (Test-LADBuiltInGuest -Sid $Sid)
}

function Resolve-LADGroupNameFromSid {
    param(
        [Parameter(Mandatory=$true)]
        [string]$Sid
    )
    
    try {
        $sidObj = New-Object System.Security.Principal.SecurityIdentifier($Sid)
        $localizedName = $sidObj.Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
        return $localizedName
    }
    catch {
        return $null
    }
}
