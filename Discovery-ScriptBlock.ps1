# Discovery-ScriptBlock.ps1
# Contains the scriptblock executed on remote computers during discovery
# This scriptblock must be self-contained with no external dependencies

function New-DiscoveryScriptBlock {
    $scriptblock = {
        param(
            [string[]]$ExcludedAccounts = @('WDAGUtilityAccount', 'DefaultAccount'),
            [string]$AdminGroupSid = 'S-1-5-32-544'
        )
        
        function Test-LADBlankPassword {
            param([string]$Username)
            
            try {
                $signature = @"
                [DllImport("advapi32.dll", SetLastError = true)]
                public static extern bool LogonUser(string lpszUsername, string lpszDomain, string lpszPassword, int dwLogonType, int dwLogonProvider, out IntPtr phToken);
"@
                
                $logonUser = Add-Type -MemberDefinition $signature -Name "Win32Native" -Namespace "Logon" -PassThru
                $tokenHandle = [IntPtr]::Zero
                $result = $logonUser::LogonUser($Username, ".", "", 2, 0, [ref]$tokenHandle)
                
                if ($result) {
                    $response = $true
                    [System.Runtime.InteropServices.Marshal]::CloseHandle($tokenHandle)
                }
                else {
                    $response = $false
                }
                
                return @{
                    BlankPasswordWorks = $response
                    Error = $null
                }
            }
            catch {
                return @{
                    BlankPasswordWorks = $false
                    Error = $_.Exception.Message
                }
            }
        }
        
        function Test-LADBuiltInBySid {
            param([string]$Sid)
            if (-not $Sid -or $Sid -eq 'Unknown') { return $false }
            
            $builtInSids = @(
                '-500$',       # Built-in Administrator
                '-501$',       # Built-in Guest
                'S-1-5-113',   # WDAGUtilityAccount
                'S-1-5-503'    # DefaultAccount
            )
            
            foreach ($pattern in $builtInSids) {
                if ($Sid -match $pattern -or $Sid -eq $pattern) {
                    return $true
                }
            }
            
            return $false
        }
        
        function Test-LADGuestBySid {
            param([string]$Sid)
            if (-not $Sid -or $Sid -eq 'Unknown') { return $false }
            return $Sid -match '-501$'
        }

        function Test-LocalAdminMembership {
            param(
                [Parameter(Mandatory)]
                [string]$UserName,
                
                [Parameter(Mandatory)]
                [string]$UserSid,
                
                [string]$AdminGroupSid = 'S-1-5-32-544'
            )
            
            if ($UserSid -match '-500$') {
                return $true
            }
            
            # Resolve admin group name from SID
            $adminGroupName = $null
            try {
                # Try method 1: Get-LocalGroup with SID parameter
                $adminGroup = Get-LocalGroup -SID $AdminGroupSid -ErrorAction Stop
                $adminGroupName = $adminGroup.Name
            }
            catch {
                
                # Try method 2: Get all groups and filter by SID
                try {
                    $allGroups = Get-LocalGroup -ErrorAction Stop
                    $adminGroup = $allGroups | Where-Object { $_.SID.Value -eq $AdminGroupSid }
                    if ($adminGroup) {
                        $adminGroupName = $adminGroup.Name
                    }
                    else {
                        throw "Group not found by SID filtering"
                    }
                }
                catch {
                    
                    # Try method 3: SID translation
                    try {
                        $adminGroupName = (New-Object System.Security.Principal.SecurityIdentifier($AdminGroupSid)).Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
                    }
                    catch {
                        # Last resort
                        $adminGroupName = "Administrators"
                    }
                }
            }
            
            # Method 2: Get-LocalGroupMember (modern PowerShell)
            try {
                $adminMembers = Get-LocalGroupMember -Group $adminGroupName -ErrorAction Stop
                
                foreach ($member in $adminMembers) {
                    $memberSid = if ($member.SID -is [string]) { $member.SID } 
                                elseif ($null -ne $member.SID.Value) { $member.SID.Value }
                                else { $member.SID.ToString() }
                    
                    
                    # Check SID match first (most reliable)
                    if ($memberSid -eq $UserSid) { 
                        return $true 
                    }
                    
                    # Check name match - handle both "COMPUTER\User" and "User" formats
                    $memberNameOnly = if ($member.Name -match '\\') {
                        $member.Name.Split('\')[-1]
                    } else {
                        $member.Name
                    }
                    
                    
                    if ($memberNameOnly -eq $UserName) { 
                        return $true 
                    }
                }
            }
            catch {
                # Silent fail, try next method
            }
            
            # Method 3: ADSI fallback (legacy systems)
            try {
                $administratorsGroup = [ADSI]("WinNT://./$adminGroupName,group")
                $members = @($administratorsGroup.psbase.Invoke("Members"))
                
                foreach ($member in $members) {
                    try {
                        $memberAds = [ADSI]$member
                        
                        # Extract name from Path property (e.g., "WinNT://ComputerName/Administrator" -> "Administrator")
                        $memberName = $null
                        if ($memberAds.Path -match 'WinNT://[^/]+/(.+)$') {
                            $memberName = $matches[1]
                        }
                        
                        
                        if ($memberName -eq $UserName) { 
                            return $true 
                        }
                        
                        # Try SID comparison
                        if ($memberName) {
                            try {
                                $memberSid = (New-Object System.Security.Principal.NTAccount(".", $memberName)).Translate([System.Security.Principal.SecurityIdentifier]).Value
                                if ($memberSid -eq $UserSid) { 
                                    return $true 
                                }
                            }
                            catch { 
                                # Can't translate SID, skip
                            }
                        }
                    }
                    catch {
                        continue
                    }
                }
            }
            catch { 
                # Silent fail
            }
            
            # If all else fail, return false (User is not an admin)
            return $false
        }

        try {
            $osVersion = (Get-WmiObject -Class Win32_OperatingSystem).Caption
            
            $localUsers = $null
            
            try {
                $localUsers = Get-LocalUser -ErrorAction Stop
            }
            catch {
                $localUsers = @()
                $computer = [ADSI]("WinNT://$env:COMPUTERNAME,computer")
                $computer.psbase.children | Where-Object {
                    $_.psbase.schemaClassName -eq "user"
                } | ForEach-Object {
                    $localUsers += $_
                }
            }
                        
            $accountResults = @()
            $totalLocalAccounts = 0
            $totalEnabledLocalAccounts = 0
            $enabledLocalAdmins = 0
            $accountsWithBlankPasswordWorksTrue = 0
            
            foreach ($user in $localUsers) {
                $accountName = ""
                $isEnabled = $false
                $sid = ""
                $isLocalAdmin = $false
                $isBuiltIn = $false
                $passwordRequired = $false
                $passwordNeverExpires = $false
                $passwordLastSet = $null
                
                try {
                    if ($user.Name -is [string]) {
                        $accountName = $user.Name
                        $isEnabled = $user.Enabled
                        $sid = if ($user.SID) { $user.SID.Value } else {"Unknown"}
                        $isBuiltIn = Test-LADBuiltInBySid -Sid $sid
                        $passwordRequired = $user.PasswordRequired
                        $passwordNeverExpires = if ($null -eq $user.PasswordNeverExpires) { $false } else {$user.PasswordNeverExpires}
                        $passwordLastSet = $user.PasswordLastSet
                    }
                    else {
                        $accountName = $user.Name[0]
                        
                        try {
                            $userFlags = $user.UserFlags[0]    
                            $isEnabled = -not ($userFlags -band 2)
                            $passwordRequired = -not ($userFlags -band 0x20)  # PASSWD_NOTREQD flag
                            $passwordNeverExpires = [bool]($userFlags -band 0x10000)
                        }
                        catch {
                            $isEnabled = $true
                        }
                        
                        try {
                            $passwordLastSet = $user.PasswordAge
                            if ($passwordLastSet) {
                                $passwordLastSet = (Get-Date).AddSeconds(-$passwordLastSet[0])
                            }
                        }
                        catch {
                            $passwordLastSet = $null
                        }
                        
                        try {
                            $sid = (New-Object System.Security.Principal.NTAccount(".", $accountName)).Translate([System.Security.Principal.SecurityIdentifier]).Value
                        }
                        catch {
                            $sid = "Unknown"
                        }
                        
                        $isBuiltIn = Test-LADBuiltInBySid -Sid $sid
                        $passwordRequired = $false
                    }
                }
                catch {
                    $accountName = "Unknown"
                }
                
                # Test for local admin permissions
                $isLocalAdmin = Test-LocalAdminMembership -UserName $accountName -UserSid $sid -AdminGroupSid $AdminGroupSid
                $isGuest = Test-LADGuestBySid -Sid $sid
                $shouldTestBlankPassword = ($isEnabled -and 
                                           -not $isGuest -and 
                                           $ExcludedAccounts -notcontains $accountName)
                
                $blankPasswordTested = $false
                $blankPasswordWorks = $false
                $testError = $null
                
                if ($shouldTestBlankPassword) {
                    $testResult = Test-LADBlankPassword -Username $accountName
                    $blankPasswordTested = $true
                    $blankPasswordWorks = $testResult.BlankPasswordWorks
                    $testError = $testResult.Error
                    
                    if ($blankPasswordWorks) {
                        $accountsWithBlankPasswordWorksTrue++
                    }
                }
                
                $totalLocalAccounts++
                if ($isEnabled -and -not $isBuiltIn) {
                    $totalEnabledLocalAccounts++
                }
                if ($isEnabled -and $isLocalAdmin -and -not $isBuiltIn) {
                    $enabledLocalAdmins++
                }
                
                $riskLevel = "Info"
                if ($blankPasswordWorks) {
                    $riskLevel = "Critical"
                } elseif ($isEnabled -and $isLocalAdmin -and -not $passwordRequired) {
                    $riskLevel = "High"
                } elseif ($isEnabled -and -not $passwordRequired) {
                    $riskLevel = "Medium"
                }
                
                $plannedAction = "None"
                if ($blankPasswordWorks) {
                    $plannedAction = "SetPassword"
                } elseif ($isGuest -and $isEnabled) {
                    $plannedAction = "DisableAccount"
                }
                
                $accountResults += [PSCustomObject]@{
                    ComputerName = $env:COMPUTERNAME
                    AccountName = $accountName
                    IsBuiltIn = $isBuiltIn
                    IsEnabled = $isEnabled
                    IsLocalAdmin = $isLocalAdmin
                    RiskLevel = $riskLevel                    
                    PlannedAction = $plannedAction
                    PasswordRequiredFlag = $passwordRequired
                    PasswordNeverExpires = $passwordNeverExpires
                    PasswordLastSet = $passwordLastSet
                    BlankPasswordWorks = $blankPasswordWorks
                    BlankPasswordTested = $blankPasswordTested
                    ActionResult = ""
                    ActionError = ""
                    TestError = $testError
                    AccountSID = $sid
                    RunId = ""  # Set by caller
                }
            }
            
            $hasEnabledLocalAdmin = $enabledLocalAdmins -gt 0
            
            return @{
                Success = $true
                ComputerName = $env:COMPUTERNAME
                ScanTimestamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
                OnlineStatus = "Online"
                OSVersion = $osVersion
                TotalLocalAccounts = $totalLocalAccounts
                TotalEnabledLocalAccounts = $totalEnabledLocalAccounts
                EnabledLocalAdmins = $enabledLocalAdmins
                AccountsWithBlankPasswordWorksTrue = $accountsWithBlankPasswordWorksTrue
                HasEnabledLocalAdmin = $hasEnabledLocalAdmin
                NeedsSupportAdminCreation = (-not $hasEnabledLocalAdmin)
                MultipleAdminsWarning = ($enabledLocalAdmins -gt 1)
                Accounts = $accountResults
                Error = $null
            }
        }
        catch {
            return @{
                Success = $false
                ComputerName = $env:COMPUTERNAME
                OnlineStatus = "Error"
                ScanSuccess = $false
                ScanError = $_.Exception.Message
                OSVersion = $null
                TotalLocalAccounts = 0
                TotalEnabledLocalAccounts = 0
                EnabledLocalAdmins = 0
                AccountsWithBlankPasswordWorksTrue = 0
                HasEnabledLocalAdmin = $false
                NeedsSupportAdminCreation = $false
                MultipleAdminsWarning = $false
                Accounts = @()
                Error = $_.Exception.Message
            }
        }
    }
    
    return $scriptblock
}
