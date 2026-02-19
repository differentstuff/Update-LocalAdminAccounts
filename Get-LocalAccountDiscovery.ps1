function Get-LocalAccountDiscovery{
<#
.SYNOPSIS
    Discovers and audits local user accounts on Windows endpoints via PSRemoting.

.DESCRIPTION
    This script performs read-only discovery operations on Windows endpoints to:
    - Enumerate all local user accounts
    - Identify accounts with blank passwords
    - Determine local administrators
    - Collect detailed account information
    - Generate per-computer summaries

.PARAMETER Mode
    Discovery mode (default: Discovery)

.PARAMETER OutputFolder
    Path where CSV results will be saved (default: C:\AdminTools\LocalAccountAudit)

.PARAMETER ComputerFilter
    AD filter for computers to scan (default: operatingSystem -like '*Windows*')

.PARAMETER SearchBase
    LDAP path for AD search (default: OU=Workstations,DC=domain,DC=local)

.PARAMETER TargetHostnames
    Array of hostnames to scan directly (bypasses AD lookup)

.PARAMETER MaxConcurrentJobs
    Maximum concurrent PSRemoting sessions (default: 10)

.EXAMPLE
    .\Get-LocalAccountDiscovery.ps1
    
    Performs discovery on all Windows computers in the default OU.

.EXAMPLE
    .\Get-LocalAccountDiscovery.ps1 -TargetHostnames @("PC001", "PC002")
    
    Performs discovery on specific computers by hostname.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory=$false)]
    [ValidateSet("Discovery")]
    [string]$Mode = "Discovery",
    
    [Parameter(Mandatory=$false)]
    [string]$OutputFolder = "C:\AdminTools\LocalAccountAudit",
    
    [Parameter(Mandatory=$false)]
    [string]$ComputerFilter = "operatingSystem -like '*Windows*'",
    
    [Parameter(Mandatory=$false)]
    [string]$SearchBase = "OU=Workstations,DC=domain,DC=local",
    
    [Parameter(Mandatory=$false)]
    [string[]]$TargetHostnames = $null,
    
    [Parameter(Mandatory=$false)]
    [int]$MaxConcurrentJobs = 10,
    
    [Parameter(Mandatory=$false)]
    [int]$PingTimeoutMs = 1000,
    
    [Parameter(Mandatory=$false)]
    [string]$ScriptRootPath = $null
)

#region Load Helper Modules

if ($ScriptRootPath) {
    $ScriptPath = $ScriptRootPath
} else {
    $ScriptPath = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
}

$helperFiles = @(
    "Common-Helpers.ps1",
    "SID-Helpers.ps1",
    "Discovery-Helpers.ps1",
    "Discovery-ScriptBlock.ps1"
)

foreach ($helperFile in $helperFiles) {
    $helperPath = Join-Path -Path $ScriptPath -ChildPath $helperFile
    if (-not (Test-Path $helperPath)) {
        Write-Host "ERROR: $helperFile not found at: $helperPath" -ForegroundColor Red
        exit 1
    }
    . $helperPath
}

#endregion

#region Configuration

$script:SupportAdminName = "LocalSupport"
$script:ExcludedAccounts = @('WDAGUtilityAccount', 'DefaultAccount')
$script:AdminGroupSid = 'S-1-5-32-544'
$script:OutputFolder = $OutputFolder
$script:MaxParallelJobs = $MaxConcurrentJobs
$script:PingTimeout = $PingTimeoutMs

#endregion

#region Main Functions

function Invoke-DiscoveryOnEndpoints {
    param(
        [object[]]$TargetComputers,
        [string]$RunId,
        [int]$MaxConcurrentJobs = $script:MaxParallelJobs
    )
    
    Write-Host "Starting discovery on $($TargetComputers.Count) computers..." -ForegroundColor Cyan
    
    $batches = [Math]::Ceiling($TargetComputers.Count / $MaxConcurrentJobs)
    $accountResults = @()
    $computerSummaries = @()
    $discoveryScriptBlock = New-DiscoveryScriptBlock
    
    for ($i = 0; $i -lt $batches; $i++) {
        $startIdx = $i * $MaxConcurrentJobs
        $endIdx = [Math]::Min(($i + 1) * $MaxConcurrentJobs, $TargetComputers.Count)
        $currentBatch = $TargetComputers[$startIdx..($endIdx - 1)]
        
        Write-Host "Processing batch $($i + 1) of $batches ($($currentBatch.Count) computers)..." -ForegroundColor White
        
        $jobs = @()
        foreach ($computer in $currentBatch) {
            $computerName = $computer.Name
            $progressParams = @{
                Activity = "Running Discovery"
                Status = "Scanning $computerName ($($startIdx + $jobs.Count + 1) of $endIdx)"
                PercentComplete = (($startIdx + $jobs.Count) / $TargetComputers.Count) * 100
            }
            Write-Progress @progressParams
            
            if (-not (Test-ComputerOnline -ComputerName $computerName)) {
                Write-Verbose "$computerName is offline, skipping."
                $computerSummaries += [PSCustomObject]@{
                    ComputerName = $computerName
                    OnlineStatus = "Offline"
                    ScanSuccess = $false
                    OSVersion = $null
                    TotalLocalAccounts = 0
                    TotalEnabledLocalAccounts = 0
                    EnabledLocalAdmins = 0
                    AccountsWithBlankPasswordWorksTrue = 0
                    HasEnabledLocalAdmin = $false
                    NeedsSupportAdminCreation = $false
                    MultipleAdminsWarning = $false
                    ScanError = "Computer is offline or unreachable"
                    ScanTimestamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")                    
                    RunId = $RunId
                }
                continue
            }
            
            try {
                $job = Invoke-Command -ComputerName $computerName -ScriptBlock $discoveryScriptBlock -ArgumentList @($script:ExcludedAccounts, $script:AdminGroupSid) -AsJob -ThrottleLimit $MaxConcurrentJobs -ErrorAction Stop
                $jobs += [PSCustomObject]@{
                    ComputerName = $computerName
                    Job = $job
                }
            }
            catch {
                Write-Verbose "Failed to start discovery job for $computerName"
                Write-ErrorMessage "Error: $computerName - Job creation failed"
                $computerSummaries += [PSCustomObject]@{
                    ComputerName = $computerName
                    OnlineStatus = "Error"
                    ScanSuccess = $false
                    OSVersion = $null
                    TotalLocalAccounts = 0
                    TotalEnabledLocalAccounts = 0
                    EnabledLocalAdmins = 0
                    AccountsWithBlankPasswordWorksTrue = 0
                    HasEnabledLocalAdmin = $false
                    NeedsSupportAdminCreation = $false
                    MultipleAdminsWarning = $false
                    ScanError = $_.Exception.Message
                    ScanTimestamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
                    RunId = $RunId
                }
            }
        }
        
        if ($jobs.Count -gt 0) {
            Write-Host "Waiting for $($jobs.Count) jobs to complete..." -ForegroundColor White
            $jobs | ForEach-Object { 
                $_.Job | Wait-Job -Timeout 300 | Out-Null
                $currentJob = $_
                
                try {
                    $result = Receive-Job -Job $_.Job -ErrorAction Stop
                    
                    if ($result.Success) {
                        foreach ($account in $result.Accounts) {
                            $accountResults += [PSCustomObject]@{
                                ComputerName = $currentJob.ComputerName
                                AccountName = $account.AccountName
                                IsBuiltIn = $account.IsBuiltIn
                                IsEnabled = $account.IsEnabled
                                IsLocalAdmin = $account.IsLocalAdmin
                                RiskLevel = $account.RiskLevel
                                PlannedAction = $account.PlannedAction                                
                                PasswordRequiredFlag = $account.PasswordRequiredFlag
                                PasswordNeverExpires = $account.PasswordNeverExpires
                                PasswordLastSet = $account.PasswordLastSet
                                BlankPasswordWorks = $account.BlankPasswordWorks
                                BlankPasswordTested = $account.BlankPasswordTested
                                ActionResult = $account.ActionResult
                                ActionError = $account.ActionError
                                TestError = $account.TestError
                                AccountSID = $account.AccountSID
                                RunId = $RunId
                            }
                        }
                        
                        $computerSummaries += [PSCustomObject]@{
                            ComputerName = $currentJob.ComputerName
                            OnlineStatus = $result.OnlineStatus
                            ScanSuccess = $result.Success
                            OSVersion = $result.OSVersion
                            TotalLocalAccounts = $result.TotalLocalAccounts
                            TotalEnabledLocalAccounts = $result.TotalEnabledLocalAccounts
                            EnabledLocalAdmins = $result.EnabledLocalAdmins
                            AccountsWithBlankPasswordWorksTrue = $result.AccountsWithBlankPasswordWorksTrue
                            HasEnabledLocalAdmin = $result.HasEnabledLocalAdmin
                            NeedsSupportAdminCreation = $result.NeedsSupportAdminCreation
                            MultipleAdminsWarning = $result.MultipleAdminsWarning
                            ScanError = $result.Error
                            ScanTimestamp = $result.ScanTimestamp
                            RunId = $RunId
                        }
                        
                        if ($result.AccountsWithBlankPasswordWorksTrue -gt 0) {
                            Write-Warning "$($currentJob.ComputerName): Found $($result.AccountsWithBlankPasswordWorksTrue) account(s) with blank password"
                        }
                        
                        if ($result.EnabledLocalAdmins -gt 1) {
                            Write-Warning "$($currentJob.ComputerName): Found $($result.EnabledLocalAdmins) enabled local admins"
                        }
                    }
                    else {
                        $computerSummaries += [PSCustomObject]@{
                            ComputerName = $currentJob.ComputerName
                            OnlineStatus = $result.OnlineStatus
                            ScanSuccess = $result.Success
                            OSVersion = $result.OSVersion
                            TotalLocalAccounts = $result.TotalLocalAccounts
                            TotalEnabledLocalAccounts = $result.TotalEnabledLocalAccounts
                            EnabledLocalAdmins = $result.EnabledLocalAdmins
                            AccountsWithBlankPasswordWorksTrue = $result.AccountsWithBlankPasswordWorksTrue
                            HasEnabledLocalAdmin = $result.HasEnabledLocalAdmin
                            NeedsSupportAdminCreation = $result.NeedsSupportAdminCreation
                            MultipleAdminsWarning = $result.MultipleAdminsWarning
                            ScanError = $result.Error
                            ScanTimestamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
                            RunId = $RunId
                        }
                    }
                }
                catch {
                    $errorMsg = $_.Exception.Message
                    if ($errorMsg.Length -gt 100) {
                        $errorMsg = $errorMsg.Substring(0, 100) + "..."
                    }
                    Write-ErrorMessage "Error: $($currentJob.ComputerName) - $errorMsg"
                    
                    $computerSummaries += [PSCustomObject]@{
                        ComputerName = $currentJob.ComputerName
                        OnlineStatus = "Error"
                        ScanSuccess = $false
                        OSVersion = $null
                        TotalLocalAccounts = 0
                        TotalEnabledLocalAccounts = 0
                        EnabledLocalAdmins = 0
                        AccountsWithBlankPasswordWorksTrue = 0
                        HasEnabledLocalAdmin = $false
                        NeedsSupportAdminCreation = $false
                        MultipleAdminsWarning = $false
                        ScanError = "Error processing results: $($_.Exception.Message)"
                        ScanTimestamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
                        RunId = $RunId
                    }
                }
                finally {
                    Remove-Job -Job $_.Job -Force
                }
            }
        }
        
        Write-Progress -Activity "Running Discovery" -Completed
    }
    
    return @{
        AccountResults = $accountResults
        ComputerSummaries = $computerSummaries
    }
}

function Start-Discovery {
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
    
    $runId = New-RunId
    Write-Host "Discovery Run ID: $runId" -ForegroundColor Cyan
    
    if ($TargetHostnames -and $TargetHostnames.Count -gt 0) {
        Write-Host "Using provided hostnames for discovery..." -ForegroundColor White
        $targetComputers = Get-TargetComputers -Hostnames $TargetHostnames
    } else {
        Write-Host "Retrieving target computers from Active Directory..." -ForegroundColor White
        $targetComputers = Get-TargetComputers -Filter $ComputerFilter -BaseOU $SearchBase
    }
    
    if ($targetComputers.Count -eq 0) {
        Write-Warning "No target computers found matching the specified criteria."
        return
    }
    
    Write-Host "Found $($targetComputers.Count) computers to scan." -ForegroundColor Green
    
    $discoveryResults = Invoke-DiscoveryOnEndpoints -TargetComputers $targetComputers -RunId $runId
    
    try {
        Write-Host "Exporting results to CSV..." -ForegroundColor White
        
        $accountsFilePath = Export-CsvWithTimestamp -Data $discoveryResults.AccountResults -Prefix "AccountRecords" -RunId $runId -OutputFolder $script:OutputFolder
        $computerFilePath = Export-CsvWithTimestamp -Data $discoveryResults.ComputerSummaries -Prefix "ComputerSummary" -RunId $runId -OutputFolder $script:OutputFolder
        
        Write-SuccessMessage "Account records exported to: $accountsFilePath"
        Write-SuccessMessage "Computer summaries exported to: $computerFilePath"
        
        $totalComputerCount = $discoveryResults.ComputerSummaries.Count
        $onlineCount = ($discoveryResults.ComputerSummaries | Where-Object { $_.OnlineStatus -eq "Online" }).Count
        $offlineCount = ($discoveryResults.ComputerSummaries | Where-Object { $_.OnlineStatus -eq "Offline" }).Count
        $errorCount = ($discoveryResults.ComputerSummaries | Where-Object { $_.OnlineStatus -eq "Error" }).Count
        $totalAccounts = $discoveryResults.AccountResults.Count
        $blankPasswordCount = ($discoveryResults.AccountResults | Where-Object { $_.BlankPasswordWorks -eq $true }).Count
        $adminCount = ($discoveryResults.AccountResults | Where-Object { $_.IsLocalAdmin -eq $true -and $_.IsEnabled -eq $true }).Count
        $oldOsCount = ($discoveryResults.ComputerSummaries | Where-Object { $_.OSVersion -match "Windows 7|Windows Server 2008|Windows XP|Windows Server 2003" }).Count
        
        Write-Host "Discovery Summary:" -ForegroundColor Cyan
        Write-Host "------------------"
        Write-Host "Total Computers: $totalComputerCount"
        Write-Host "  Online: $onlineCount" -ForegroundColor $(if ($onlineCount -gt 0) { 'Green' } else { 'Yellow' })
        Write-Host "  Offline: $offlineCount" -ForegroundColor $(if ($offlineCount -gt 0) { 'Yellow' } else { 'Gray' })
        Write-Host "  Error: $errorCount" -ForegroundColor $(if ($errorCount -gt 0) { 'Red' } else { 'Gray' })
        Write-Host ""
        
        if ($totalAccounts -eq 0) {
            Write-Host "Total Account Records: $totalAccounts" -ForegroundColor Yellow
            Write-Host "  NOTE: No accounts found because all computers were offline or had errors" -ForegroundColor Yellow
        }
        else {
            Write-Host "Total Account Records: $totalAccounts"
            Write-Host "  Enabled Local Admins: $adminCount"
            Write-Host "  Accounts with Blank Passwords: $blankPasswordCount" -ForegroundColor $(if ($blankPasswordCount -gt 0) { 'Red' } else { 'Green' })
        }
        Write-Host ""
        Write-Host "Issues Requiring Remediation:"
        
        $needsSupportAdmin = ($discoveryResults.ComputerSummaries | Where-Object { $_.NeedsSupportAdminCreation -eq $true }).Count
        $hasBlankPasswords = ($discoveryResults.ComputerSummaries | Where-Object { $_.AccountsWithBlankPasswordWorksTrue -gt 0 }).Count
        $multipleAdmins = ($discoveryResults.ComputerSummaries | Where-Object { $_.MultipleAdminsWarning -eq $true }).Count
        
        if ($needsSupportAdmin -gt 0) {
            Write-Host "  Computers needing support admin: $needsSupportAdmin"
        }
        
        if ($hasBlankPasswords -gt 0) {
            Write-Host "  Computers with blank passwords: $hasBlankPasswords"
        }
        
        if ($multipleAdmins -gt 0) {
            Write-Host "  Computers with multiple admins: $multipleAdmins"
        }
        
        if ($oldOsCount -gt 0) {
            Write-Host "  Older OS versions detected: $oldOsCount"
        }
        
        if (($needsSupportAdmin -eq 0) -and ($hasBlankPasswords -eq 0) -and ($multipleAdmins -eq 0)) {
            Write-Host "  None detected - all systems appear compliant" -ForegroundColor Green
        }
        
        Write-Host ""
        Write-SuccessMessage "Discovery completed successfully!"
        Write-Host "Run the remediation phase to address any identified issues." -ForegroundColor White
    }
    catch {
        Write-ErrorMessage "Failed to export results: $($_.Exception.Message)"
    }
}

#endregion

Start-Discovery
}
