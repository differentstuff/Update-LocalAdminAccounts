function Set-LocalAccountRemediation {
<#
.SYNOPSIS
    Remediate local user account issues on Windows endpoints based on discovery results.

.DESCRIPTION
    This script performs remediation actions on Windows endpoints to:
    - Set passwords for accounts with blank passwords
    - Create support admin accounts where needed
    - disable Guest accounts
    - Set password Required flag for affected accounts

.PARAMETER Mode
    Remediation mode (default: Action)

.PARAMETER ResultsFile
    Path to the discovery results CSV file to process

.PARAMETER OutputFolder
    Path where action results CSV will be saved (default: C:\AdminTools\LocalAccountAudit)

.PARAMETER SupportAdminName
    Name for the support admin account to create if needed (default: LocalSupport)

.PARAMETER MaxConcurrentJobs
    Maximum concurrent PSRemoting sessions (default: 10)

.EXAMPLE
    .\Set-LocalAccountRemediation.ps1 -ResultsFile "C:\AdminTools\LocalAccountAudit\ComputerSummary_*.csv"
    
    Processes the latest discovery results and performs remediation actions.

.EXAMPLE
    .\Set-LocalAccountRemediation.ps1 -ResultsFile "C:\AdminTools\LocalAccountAudit\ComputerSummary_20230101_120000.csv" -SupportAdminName "ITSupport"
    
    Processes specific discovery results with a custom support admin name.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory=$false)]
    [ValidateSet("Action")]
    [string]$Mode = "Action",
    
    [Parameter(Mandatory=$true)]
    [string]$ResultsFile,
    
    [Parameter(Mandatory=$false)]
    [string]$OutputFolder = "C:\AdminTools\LocalAccountAudit",
    
    [Parameter(Mandatory=$false)]
    [string]$SupportAdminName = "LocalSupport",
    
    [Parameter(Mandatory=$false)]
    [int]$MaxConcurrentJobs = 10,
    
    [Parameter(Mandatory=$false)]
    [SecureString]$SecurePassword = $null,
    
    [Parameter(Mandatory=$false)]
    [string]$ScriptRootPath = $null
)

#region Load Common Helpers

if ($ScriptRootPath) {
    $ScriptPath = $ScriptRootPath
} else {
    $ScriptPath = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
}
$CommonHelpersPath = Join-Path -Path $ScriptPath -ChildPath "Common-Helpers.ps1"

if (-not (Test-Path $CommonHelpersPath)) {
    Write-Host "ERROR: Common-Helpers.ps1 not found at: $CommonHelpersPath" -ForegroundColor Red
    exit 1
}

. $CommonHelpersPath

#endregion

#region Configuration and Constants

$script:SupportAdminName = $SupportAdminName
$script:ExcludedAccounts = @('WDAGUtilityAccount', 'DefaultAccount')
$script:OutputFolder = $OutputFolder
$script:MaxParallelJobs = $MaxConcurrentJobs

#endregion Configuration and Constants

#region Helper Functions (Script-Specific)

# Common helpers are loaded from Common-Helpers.ps1
# Only script-specific helper functions should be defined here

function Get-SecurePassword {
    if ($SecurePassword) {
        return $SecurePassword
    }
    
    # Prompt for password if not provided
    [securestring]$password = Read-Host "Enter password for support admin accounts" -AsSecureString
    return $password
}

function Export-CsvWithTimestamp {
    param(
        [object[]]$Data,
        [string]$Prefix,
        [string]$RunId
    )
    
    $timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
    $filename = "$($Prefix)_$($RunId)_$($timestamp).csv"
    $filepath = Join-Path -Path $script:OutputFolder -ChildPath $filename
    
    if (-not (Test-Path $script:OutputFolder)) {
        New-Item -ItemType Directory -Path $script:OutputFolder -Force | Out-Null
    }
    
    $Data | Export-Csv -Path $filepath -NoTypeInformation -ErrorAction Stop
    
    return $filepath
}

function Get-LatestDiscoveryFile {
    param(
        [string]$FilePattern,
        [string]$FilePrefix
    )
    
    if (Test-Path $FilePattern) {
        # Get the most recent file matching the pattern
        $files = Get-ChildItem -Path $FilePattern | Sort-Object LastWriteTime -Descending
        if ($files.Count -gt 0) {
            return $files[0].FullName
        }
    }
    
    return $null
}

#endregion Helper Functions

#region Analysis Functions

function Get-DiscoveryResults {
    param(
        [string]$ResultsPath
    )
    
    try {
        # If path is a wildcard or pattern, find the latest matching file
        if ($ResultsPath.Contains('*')) {
            $latestFile = Get-LatestDiscoveryFile -FilePattern $ResultsPath
            if (-not $latestFile) {
                Write-ErrorMessage "No files found matching pattern: $ResultsPath"
                return $null
            }
            
            Write-Host "Using latest discovery file: $latestFile" -ForegroundColor White
            $ResultsPath = $latestFile
        }
        
        if (-not (Test-Path $ResultsPath)) {
            Write-ErrorMessage "Discovery results file not found: $ResultsPath"
            return $null
        }
        
        # Import and return the results
        $results = Import-Csv -Path $ResultsPath
        
        Write-Host "Loaded $($results.Count) computer records from discovery results." -ForegroundColor Green
        
        return $results
    }
    catch {
        Write-ErrorMessage "Failed to load discovery results: $($_.Exception.Message)"
        return $null
    }
}

function Get-AccountRecords {
    param(
        [psobject[]]$ComputerSummaries,
        [string]$RunId
    )
    
    # Try to find the corresponding account records file based on the RunId
    $accountFilePathPattern = Join-Path -Path $script:OutputFolder -ChildPath "AccountRecords_$RunId*.csv"
    $accountFile = Get-LatestDiscoveryFile -FilePattern $accountFilePathPattern
    
    if (-not $accountFile) {
        Write-Warning "Account records file for RunId $RunId not found. Some remediation actions may not be possible."
        return @()
    }
    
    try {
        $accountRecords = Import-Csv -Path $accountFile
        Write-Host "Loaded $($accountRecords.Count) account records from discovery results." -ForegroundColor Green
        return $accountRecords
    }
    catch {
        Write-ErrorMessage "Failed to load account records: $($_.Exception.Message)"
        return @()
    }
}

function Get-PlannedActions {
    param(
        [psobject]$ComputerSummary,
        [psobject[]]$AccountRecords
    )
    
    $plannedActions = @()
    $computerName = $ComputerSummary.ComputerName
    
    # 1. Create support admin if needed
    if ($ComputerSummary.NeedsSupportAdminCreation -eq $true) {
        $plannedActions += [PSCustomObject]@{
            ComputerName = $computerName
            ActionType = "CreateLocalAdmin"
            TargetAccount = $script:SupportAdminName
            Reason = "No enabled local admin accounts detected"
            Required = $true
        }
    }
    
    # 2. Fix blank passwords
    if ($ComputerSummary.AccountsWithBlankPasswordWorksTrue -gt 0) {
        # Get accounts with blank passwords from account records
        $blankPasswordAccounts = $AccountRecords | Where-Object { 
            $_.ComputerName -eq $computerName -and 
            $_.BlankPasswordWorks -eq $true 
        }
        
        foreach ($account in $blankPasswordAccounts) {
            $plannedActions += [PSCustomObject]@{
                ComputerName = $computerName
                ActionType = "SetPassword"
                TargetAccount = $account.AccountName
                Reason = "Account has blank password"
                Required = $true
            }
        }
    }
    
    # 3. Disable Guest account if enabled
    if ($AccountRecords) {
        $guestAccount = $AccountRecords | Where-Object { 
            $_.ComputerName -eq $computerName -and 
            $_.AccountName -eq "Guest" -and 
            $_.IsEnabled -eq $true 
        }
        
        if ($guestAccount) {
            $plannedActions += [PSCustomObject]@{
                ComputerName = $computerName
                ActionType = "DisableAccount"
                TargetAccount = "Guest"
                Reason = "Guest account is enabled"
                Required = $true
            }
        }
    }
    
    # 4. Set PasswordRequiredFlag for affected accounts
    if ($AccountRecords) {
        $affectedAccounts = $AccountRecords | Where-Object { 
            $_.ComputerName -eq $computerName -and 
            $_.PasswordRequiredFlag -eq $false -and
            $_.IsBuiltIn -eq $false -and
            $_.IsEnabled -eq $true -and
            $_.BlankPasswordWorks -eq $false   # Only for accounts that don't already have blank passwords
        }
        
        foreach ($account in $affectedAccounts) {
            $plannedActions += [PSCustomObject]@{
                ComputerName = $computerName
                ActionType = "SetPasswordRequired"
                TargetAccount = $account.AccountName
                Reason = "Password required flag is disabled"
                Required = $false  # Mark as not strictly required but recommended
            }
        }
    }
    
    return $plannedActions
}

#endregion Analysis Functions

#region Action Functions

function New-ActionScriptBlock {
    # Creates the scriptblock that will be executed on remote computers for actions
    # This scriptblock must be self-contained with no external dependencies
    
    $scriptblock = {
        param(
            [psobject[]]$Actions,
            [string]$SupportAdminName,
            [securestring]$Password
        )
        
        $results = @()
        
        # Helper function to convert secure string to plain text for remote execution
        function ConvertTo-PlaintextPassword {
            param([byte[]]$EncryptedPassword)
            
            # Convert encrypted bytes back to secure string
            $secureString = New-Object System.Security.SecureString
            foreach ($byte in $EncryptedPassword) {
                $secureString.AppendChar([char]$byte)
            }
            
            # Convert secure string to plain text for loading
            $ptr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureString)
            $plainPassword = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($ptr)
            [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr)
            
            return $plainPassword
        }
        
        # Convert the password parameter
        $plainPassword = $Password
        
        try {
            # Process each action
            foreach ($action in $Actions) {
                $actionType = $action.ActionType
                $targetAccount = $action.TargetAccount
                $result = @{
                    ComputerName = $env:COMPUTERNAME
                    ActionTaken = $actionType
                    TargetAccount = $targetAccount
                    Success = $false
                    Message = ""
                    Error = $null
                }
                
                try {
                    switch ($actionType) {
                        "CreateLocalAdmin" {
                            # Create local admin account
                            try {
                                # Check if account already exists
                                $existingAccount = Get-LocalUser -Name $targetAccount -ErrorAction SilentlyContinue
                                
                                if ($existingAccount) {
                                    if ($existingAccount.Enabled) {
                                        $result.Message = "Account already exists and is enabled"
                                        $result.Success = $true
                                    } else {
                                        # Enable existing account
                                        Enable-LocalUser -Name $targetAccount
                                        
                                        # Set password
                                        $securePassword = ConvertTo-SecureString -String $plainPassword -AsPlainText -Force
                                        Set-LocalUser -Name $targetAccount -Password $securePassword -PasswordNeverExpires $false
                                        
                                        # Add to Administrators group
                                        Add-LocalGroupMember -Group "Administrators" -Member $targetAccount -ErrorAction SilentlyContinue
                                        
                                        $result.Message = "Existing account enabled and configured as admin"
                                        $result.Success = $true
                                    }
                                } else {
                                    # Create new account
                                    $securePassword = ConvertTo-SecureString -String $plainPassword -AsPlainText -Force
                                    New-LocalUser -Name $targetAccount -PasswordNeverExpires $false -AccountNeverExpires $false -Password $securePassword
                                    
                                    # Add to Administrators group
                                    Add-LocalGroupMember -Group "Administrators" -Member $targetAccount -ErrorAction SilentlyContinue
                                    
                                    $result.Message = "New account created and configured as admin"
                                    $result.Success = $true
                                }
                            }
                            catch {
                                # Try with ADSI for older systems
                                try {
                                    $computer = [ADSI]("WinNT://$env:COMPUTERNAME,computer")
                                    $existingUser = $computer.psbase.children | Where-Object { $_.psbase.SchemaClassName -eq "user" -and $_.Name -eq $targetAccount }
                                    
                                    if ($existingUser) {
                                        # Enable and configure existing account
                                        $existingUser.psbase.InvokeSet("AccountDisabled", $false)
                                        $existingUser.SetPassword($plainPassword)
                                        $existingUser.psbase.CommitChanges()
                                        
                                        # Add to Administrators group
                                        $adminGroup = [ADSI]("WinNT://$env:COMPUTERNAME/Administrators,group")
                                        $adminGroup.Add("WinNT://$env:COMPUTERNAME/$targetAccount,user")
                                        
                                        $result.Message = "Existing ADSI account enabled and configured as admin"
                                        $result.Success = $true
                                    } else {
                                        # Create new account with ADSI
                                        $newUser = $computer.Create("user", $targetAccount)
                                        $newUser.SetPassword($plainPassword)
                                        $newUser.psbase.InvokeSet("AccountDisabled", $false)
                                        $newUser.SetInfo()
                                        
                                        # Add to Administrators group
                                        $adminGroup = [ADSI]("WinNT://$env:COMPUTERNAME/Administrators,group")
                                        $adminGroup.Add("WinNT://$env:COMPUTERNAME/$targetAccount,user")
                                        
                                        $result.Message = "New ADSI account created and configured as admin"
                                        $result.Success = $true
                                    }
                                }
                                catch {
                                    $result.Success = $false
                                    $result.Error = "Failed to create admin account: $($_.Exception.Message)"
                                }
                            }
                            break
                        }
                        
                        "SetPassword" {
                            # Set password for account with blank password
                            try {
                                $securePassword = ConvertTo-SecureString -String $plainPassword -AsPlainText -Force
                                Set-LocalUser -Name $targetAccount -Password $securePassword
                                
                                $result.Message = "Password set successfully"
                                $result.Success = $true
                            }
                            catch {
                                # Try with ADSI for older systems
                                try {
                                    $computer = [ADSI]("WinNT://$env:COMPUTERNAME,computer")
                                    $user = $computer.psbase.children | Where-Object { $_.psbase.SchemaClassName -eq "user" -and $_.Name -eq $targetAccount }
                                    
                                    if ($user) {
                                        $user.SetPassword($plainPassword)
                                        $user.SetInfo()
                                        
                                        $result.Message = "Password set successfully via ADSI"
                                        $result.Success = $true
                                    } else {
                                        $result.Error = "User account not found"
                                    }
                                }
                                catch {
                                    $result.Error = "Failed to set password: $($_.Exception.Message)"
                                }
                            }
                            break
                        }
                        
                        "DisableAccount" {
                            # Disable the target account
                            try {
                                Disable-LocalUser -Name $targetAccount
                                
                                $result.Message = "Account disabled successfully"
                                $result.Success = $true
                            }
                            catch {
                                # Try with ADSI for older systems
                                try {
                                    $computer = [ADSI]("WinNT://$env:COMPUTERNAME,computer")
                                    $user = $computer.psbase.children | Where-Object { $_.psbase.SchemaClassName -eq "user" -and $_.Name -eq $targetAccount }
                                    
                                    if ($user) {
                                        $user.psbase.InvokeSet("AccountDisabled", $true)
                                        $user.SetInfo()
                                        
                                        $result.Message = "Account disabled successfully via ADSI"
                                        $result.Success = $true
                                    } else {
                                        $result.Error = "User account not found"
                                    }
                                }
                                catch {
                                    $result.Error = "Failed to disable account: $($_.Exception.Message)"
                                }
                            }
                            break
                        }
                        
                        "SetPasswordRequired" {
                            # Set password required flag for account
                            try {
                                Set-LocalUser -Name $targetAccount -PasswordRequired $true
                                
                                $result.Message = "Password required flag set successfully"
                                $result.Success = $true
                            }
                            catch {
                                # Try with ADSI for older systems
                                try {
                                    $computer = [ADSI]("WinNT://$env:COMPUTERNAME,computer")
                                    $user = $computer.psbase.children | Where-Object { $_.psbase.SchemaClassName -eq "user" -and $_.Name -eq $targetAccount }
                                    
                                    if ($user) {
                                        # Remove the "PASSWD_NOTREQD" flag (0x20)
                                        $currentFlags = $user.UserFlags.Value
                                        $newFlags = $currentFlags -bor 0x20  # Add flag
                                        $user.put("UserFlags", $newFlags)
                                        $user.SetInfo()
                                        
                                        $result.Message = "Password required flag set successfully via ADSI"
                                        $result.Success = $true
                                    } else {
                                        $result.Error = "User account not found"
                                    }
                                }
                                catch {
                                    $result.Error = "Failed to set password required flag: $($_.Exception.Message)"
                                }
                            }
                            break
                        }
                        
                        default {
                            $result.Error = "Unknown action type: $actionType"
                        }
                    }
                }
                catch {
                    $result.Error = $_.Exception.Message
                }
                
                $results += [PSCustomObject]$result
            }
            
            return @{
                Success = $true
                ComputerName = $env:COMPUTERNAME
                Results = $results
                Error = $null
            }
        }
        catch {
            return @{
                Success = $false
                ComputerName = $env:COMPUTERNAME
                Results = @()
                Error = $_.Exception.Message
            }
        }
    }
    
    return $scriptblock
}

function Invoke-ActionsOnEndpoints {
    param(
        [psobject[]]$PlannedActions,
        [SecureString]$SupportPassword,
        [string]$RunId,
        [int]$MaxConcurrentJobs = $script:MaxParallelJobs
    )
    
    # Group actions by computer
    $actionsByComputer = @{}
    foreach ($action in $PlannedActions) {
        if (-not $actionsByComputer.ContainsKey($action.ComputerName)) {
            $actionsByComputer[$action.ComputerName] = @()
        }
        $actionsByComputer[$action.ComputerName] += $action
    }
    
    Write-Host "Starting remediation on $($actionsByComputer.Keys.Count) computers..." -ForegroundColor Cyan
    
    $allActionResults = @()
    $computers = @($actionsByComputer.Keys)
    
    # Get the scriptblock to execute on remote machines
    $actionScriptBlock = New-ActionScriptBlock
    
    # Process computers in batches
    for ($i = 0; $i -lt $computers.Count; $i += $MaxConcurrentJobs) {
        $batchComputers = $computers[$i..[Math]::Min($i + $MaxConcurrentJobs - 1, $computers.Count - 1)]
        
        Write-Host "Processing batch $($([Math]::Floor($i / $MaxConcurrentJobs) + 1)) ($($batchComputers.Count) computers)..." -ForegroundColor White
        
        # Start jobs for each computer in this batch
        $jobs = @()
        foreach ($computer in $batchComputers) {
            $progressParams = @{
                Activity = "Running Remediation"
                Status = "Processing $computer ($($i + $jobs.Count + 1) of $($computers.Count))"
                PercentComplete = (($i + $jobs.Count) / $computers.Count) * 100
            }
            Write-Progress @progressParams
            
            try {
                # Convert password to plain text for transport (will be encrypted by PSRemoting)
                $passwordPtr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($SupportPassword)
                $plainPassword = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($passwordPtr)
                [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($passwordPtr)
                
                $job = Invoke-Command -ComputerName $computer -ScriptBlock $actionScriptBlock -ArgumentList @($actionsByComputer[$computer], $script:SupportAdminName, $plainPassword) -AsJob -ErrorAction Stop
                $jobs += [PSCustomObject]@{
                    ComputerName = $computer
                    Job = $job
                }
            }
            catch {
                Write-ErrorMessage "Failed to start remediation job for $computer`: $($_.Exception.Message)"
                
                # Add error results for this computer
                foreach ($action in $actionsByComputer[$computer]) {
                    $allActionResults += [PSCustomObject]@{
                        RunId = $RunId
                        ComputerName = $computer
                        ActionTaken = $action.ActionType
                        TargetAccount = $action.TargetAccount
                        Success = $false
                        Message = "Failed to start job"
                        Error = $_.Exception.Message
                        ErrorReason = $action.Reason
                        ActionRequired = $action.Required
                    }
                }
            }
        }
        
        # Wait for all jobs in this batch to complete
        if ($jobs.Count -gt 0) {
            Write-Host "Waiting for $($jobs.Count) jobs to complete..." -ForegroundColor White
            $jobs | ForEach-Object { 
                $_.Job | Wait-Job -Timeout 300 | Out-Null
                $currentJob = $_
                
                try {
                    $result = Receive-Job -Job $_.Job -ErrorAction Stop
                    
                    if ($result.Success) {
                        # Add results for this computer
                        foreach ($actionResult in $result.Results) {
                            # Find the original action to get additional info
                            $originalAction = $actionsByComputer[$currentJob.ComputerName] | Where-Object { 
                                $_.ActionType -eq $actionResult.ActionTaken -and 
                                $_.TargetAccount -eq $actionResult.TargetAccount 
                            }
                            
                            $allActionResults += [PSCustomObject]@{
                                RunId = $RunId
                                ComputerName = $currentJob.ComputerName
                                ActionTaken = $actionResult.ActionTaken
                                TargetAccount = $actionResult.TargetAccount
                                Success = $actionResult.Success
                                Message = $actionResult.Message
                                Error = $actionResult.Error
                                ErrorReason = if ($originalAction) { $originalAction.Reason } else { "" }
                                ActionRequired = if ($originalAction) { $originalAction.Required } else { $false }
                            }
                            
                            if ($actionResult.Success) {
                                Write-SuccessMessage "$($currentJob.ComputerName): $($actionResult.ActionTaken) on $($actionResult.TargetAccount) - $($actionResult.Message)"
                            } else {
                                Write-ErrorMessage "$($currentJob.ComputerName): $($actionResult.ActionTaken) on $($actionResult.TargetAccount) - $($actionResult.Error)"
                            }
                        }
                    }
                    else {
                        # Add error results for all actions on this computer
                        foreach ($action in $actionsByComputer[$currentJob.ComputerName]) {
                            $allActionResults += [PSCustomObject]@{
                                RunId = $RunId
                                ComputerName = $currentJob.ComputerName
                                ActionTaken = $action.ActionType
                                TargetAccount = $action.TargetAccount
                                Success = $false
                                Message = "Failed to execute actions"
                                Error = $result.Error
                                ErrorReason = $action.Reason
                                ActionRequired = $action.Required
                            }
                        }
                        
                        Write-ErrorMessage "$($currentJob.ComputerName): Failed to execute actions - $($result.Error)"
                    }
                }
                catch {
                    Write-ErrorMessage "Error receiving job results for $($currentJob.ComputerName): $($_.Exception.Message)"
                    
                    # Add error results for all actions on this computer
                    foreach ($action in $actionsByComputer[$currentJob.ComputerName]) {
                        $allActionResults += [PSCustomObject]@{
                            RunId = $RunId
                            ComputerName = $currentJob.ComputerName
                            ActionTaken = $action.ActionType
                            TargetAccount = $action.TargetAccount
                            Success = $false
                            Message = "Error processing results"
                            Error = $_.Exception.Message
                            ErrorReason = $action.Reason
                            ActionRequired = $action.Required
                        }
                    }
                }
                finally {
                    Remove-Job -Job $_.Job -Force
                }
            }
        }
        
        Write-Progress -Activity "Running Remediation" -Completed
    }
    
    return $allActionResults
}

#endregion Action Functions

#region Main Remediation Logic

function Start-Remediation {
    # Create output directory if it doesn't exist
    if (-not (Test-Path -Path $script:OutputFolder)) {
        try {
            New-Item -Path $script:OutputFolder -ItemType Directory -Force | Out-Null
            Write-SuccessMessage "Created output directory: $script:OutputFolder"
        }
        catch {
            Write-ErrorMessage "Failed to create output directory: $script:OutputFolder"
            Write-ErrorMessage $_.Exception.Message
            return
        }
    }
    
    # Generate unique run ID
    $runId = New-RunId
    Write-Host "Remediation Run ID: $runId" -ForegroundColor Cyan
    
    # Load discovery results
    $discoveryResults = Get-DiscoveryResults -ResultsPath $ResultsFile
    if (-not $discoveryResults) {
        return
    }
    
    # Load account records if available
    $accountRecords = Get-AccountRecords -ComputerSummaries $discoveryResults -RunId $runId
    
    # Get support admin password
    $supportPassword = Get-SecurePassword
    if (-not $supportPassword) {
        Write-ErrorMessage "Password is required for remediation."
        return
    }
    
    # Analyze each computer and determine planned actions
    Write-Host "Analyzing discovery results to determine required actions..." -ForegroundColor White
    
    $allPlannedActions = @()
    foreach ($computer in $discoveryResults) {
        if ($computer.ScanSuccess -eq $true -and $computer.OnlineStatus -eq "Online") {
            $plannedActions = Get-PlannedActions -ComputerSummary $computer -AccountRecords $accountRecords
            if ($plannedActions.Count -gt 0) {
                $allPlannedActions += $plannedActions
                Write-Host "$($computer.ComputerName): $($plannedActions.Count) actions planned" -ForegroundColor White
            }
        } else {
            Write-Warning "$($computer.ComputerName): Skipped due to scan failure or offline status"
        }
    }
    
    if ($allPlannedActions.Count -eq 0) {
        Write-Host "No remediation actions are required." -ForegroundColor Green
        return
    }
    
    Write-Host "Total planned actions: $($allPlannedActions.Count)" -ForegroundColor Green
    
    # Group actions by type for summary
    $createAdminActions = $allPlannedActions | Where-Object { $_.ActionType -eq "CreateLocalAdmin" }
    $setPasswordActions = $allPlannedActions | Where-Object { $_.ActionType -eq "SetPassword" }
    $disableAcctActions = $allPlannedActions | Where-Object { $_.ActionType -eq "DisableAccount" }
    $setRequiredActions = $allPlannedActions | Where-Object { $_.ActionType -eq "SetPasswordRequired" }
    
    if ($createAdminActions.Count -gt 0) { Write-Host "  Create local admin: $($createAdminActions.Count)" }
    if ($setPasswordActions.Count -gt 0) { Write-Host "  Set passwords: $($setPasswordActions.Count)" }
    if ($disableAcctActions.Count -gt 0) { Write-Host "  Disable accounts: $($disableAcctActions.Count)" }
    if ($setRequiredActions.Count -gt 0) { Write-Host "  Set password required: $($setRequiredActions.Count)" }
    
    # Prompt for confirmation
    $title = "Confirm Remediation Actions"
    $message = "Process $($allPlannedActions.Count) remediation actions on $($allPlannedActions.ComputerName | Sort-Object -Unique | Measure-Object).Count computers?"
    $yes = New-Object System.Management.Automation.Host.ChoiceDescription "&Yes", "Proceed with remediation actions"
    $no = New-Object System.Management.Automation.Host.ChoiceDescription "&No", "Cancel remediation"
    $options = [System.Management.Automation.Host.ChoiceDescription[]]($yes, $no)
    $result = $host.ui.PromptForChoice($title, $message, $options, 0)
    
    if ($result -eq 1) { # No
        Write-Host "Remediation cancelled by user." -ForegroundColor Yellow
        return
    }
    
    # Execute remediation actions
    $actionResults = Invoke-ActionsOnEndpoints -PlannedActions $allPlannedActions -SupportPassword $supportPassword -RunId $runId
    
    # Export results to CSV
    try {
        Write-Host "Exporting action results to CSV..." -ForegroundColor White
        $actionFilePath = Export-CsvWithTimestamp -Data $actionResults -Prefix "ActionResults" -RunId $runId
        Write-SuccessMessage "Action results exported to: $actionFilePath"
    }
    catch {
        Write-ErrorMessage "Failed to export action results: $($_.Exception.Message)"
    }
    
    # Display summary
    Write-Host "Remediation Summary:" -ForegroundColor Cyan
    Write-Host "-------------------"
    Write-Host "Total actions attempted: $($actionResults.Count)"
    $successfulActions = $actionResults | Where-Object { $_.Success -eq $true }
    Write-Host "Successful actions: $($successfulActions.Count)"
    $failedActions = $actionResults | Where-Object { $_.Success -eq $false }
    Write-Host "Failed actions: $($failedActions.Count)"
    
    if ($failedActions.Count -gt 0) {
        Write-Host ""
        Write-Host "Failed Actions:" -ForegroundColor Red
        foreach ($action in $failedActions) {
            Write-Host "  $($action.ComputerName): $($action.ActionTaken) on $($action.TargetAccount) - $($action.Error)" -ForegroundColor Yellow
        }
    }
    
    Write-Host ""
    Write-SuccessMessage "Remediation completed successfully!"
}

#endregion Main Remediation Logic

# Execute the remediation phase
Start-Remediation
}