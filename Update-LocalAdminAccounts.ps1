function Update-LocalAdminAccounts {
<#
.SYNOPSIS
    Interactive terminal application to manage local admin account discovery and remediation.

.DESCRIPTION
    This PowerShell script provides a guided terminal interface to:
    - Run discovery scans of local user accounts on Windows endpoints
    - Analyze results and identify issues requiring remediation
    - Execute remediation actions based on discovery results
    - Review detailed reports of actions taken

.PARAMETER Mode
    Optional parameter to directly launch a specific mode (Discovery, Remediation, or Report).

.EXAMPLE
    . .\Update-LocalAdminAccounts.ps1
    Update-LocalAdminAccounts
    
    Loads the function and launches the interactive menu.

.EXAMPLE
    . .\Update-LocalAdminAccounts.ps1
    Update-LocalAdminAccounts -Mode Discovery
    
    Directly starts in discovery mode.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory=$false)]
    [ValidateSet("Discovery", "Remediation", "Report")]
    [string]$Mode = "Discovery"
)

#region Constants and Configuration

$ScriptPath = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$CommonHelpersPath = Join-Path -Path $ScriptPath -ChildPath "Common-Helpers.ps1"
$DiscoveryScript = Join-Path -Path $ScriptPath -ChildPath "Get-LocalAccountDiscovery.ps1"
$RemediationScript = Join-Path -Path $ScriptPath -ChildPath "Set-LocalAccountRemediation.ps1"
$DefaultOutputFolder = "C:\Temp\Logs\LocalAccountAudit"

#endregion

#region Load Common Helpers

if (-not (Test-Path $CommonHelpersPath)) {
    Write-Host "ERROR: Common-Helpers.ps1 not found at: $CommonHelpersPath" -ForegroundColor Red
    return
}

. $CommonHelpersPath

#endregion

#region UI Helper Functions

function Get-ValidatedInput {
    param(
        [string]$Prompt,
        [string[]]$ValidOptions
    )
    
    while ($true) {
        $userInput = Read-Host $Prompt
        
        if ($userInput -in $ValidOptions) {
            return $userInput
        }
        
        Write-Host "Invalid input. Please enter one of: $($ValidOptions -join ', ')" -ForegroundColor Yellow
    }
}

function Get-ADOUSelection {
    param(
        [string]$DomainDN
    )
    
    Write-Host ""
    Write-Host "Retrieving Organizational Units..." -ForegroundColor Cyan
    
    try {
        $ous = Get-ADOrganizationalUnit -Filter * -SearchBase $DomainDN | 
                Select-Object -ExpandProperty DistinguishedName | 
                Sort-Object
        
        if ($ous.Count -eq 0) {
            Write-WarningMessage "No OUs found in domain."
            return $DomainDN
        }
        
        Write-Host ""
        Write-Host "Found $($ous.Count) Organizational Units" -ForegroundColor Green
        Write-Host ""
        Write-Host "Options:"
        Write-Host "  [1] Use entire domain: $DomainDN"
        Write-Host "  [2] Select specific OU"
        Write-Host "  [Q] Cancel"
        Write-Host ""
        
        $choice = Get-ValidatedInput -Prompt "Select option" -ValidOptions @('1', '2', 'Q', 'q')
        
        if ($choice -eq 'Q' -or $choice -eq 'q') {
            return $null
        }
        
        if ($choice -eq '1') {
            return $DomainDN
        }
        
        # Show OUs with numbers
        Write-Host ""
        Write-Host "Available Organizational Units:" -ForegroundColor Cyan
        Write-Host ""
        
        for ($i = 0; $i -lt $ous.Count; $i++) {
            Write-Host "  [$($i+1)] $($ous[$i])"
        }
        Write-Host "  [0] Back"
        Write-Host ""
        
        while ($true) {
            $selection = Read-Host "Select OU number (1-$($ous.Count))"
            
            if ($selection -eq '0') {
                return Get-ADOUSelection -DomainDN $DomainDN
            }
            
            try {
                $index = [int]$selection - 1
                if ($index -ge 0 -and $index -lt $ous.Count) {
                    return $ous[$index]
                }
            }
            catch {}
            
            Write-Host "Invalid selection. Please enter a number between 1 and $($ous.Count), or 0 to go back." -ForegroundColor Yellow
        }
    }
    catch {
        Write-ErrorMessage "Failed to retrieve OUs: $($_.Exception.Message)"
        return $DomainDN
    }
}

function Write-TitleText {
    param([string]$Title)
    
    $width = 70
    $padding = [Math]::Max(0, ($width - $Title.Length) / 2)
    $titleLine = $Title.PadLeft($Title.Length + [Math]::Floor($padding)).PadRight($width)
    
    Write-Host ("*" * $width) -ForegroundColor Cyan
    Write-Host $titleLine -ForegroundColor White -BackgroundColor DarkBlue
    Write-Host ("*" * $width) -ForegroundColor Cyan
    Write-Host ""
}

function Write-Separator {
    param([int]$Count = 50)
    Write-Host ("-" * $Count) -ForegroundColor Gray
}

function Write-SectionHeader {
    param([string]$Text)
    Write-Host ""
    Write-Host "[$Text]" -ForegroundColor Cyan
    Write-Separator
}

function Write-MenuOption {
    param(
        [string]$Number,
        [string]$Text,
        [string]$Description = ""
    )
    
    Write-Host "[$Number] $Text" -ForegroundColor White -NoNewline
    
    if ($Description) {
        Write-Host " - $Description" -ForegroundColor Gray
    } else {
        Write-Host ""
    }
}

function Read-UserInput {
    param([string]$Prompt)
    
    $userInput = Read-Host -Prompt $Prompt
    return $userInput
}

function Test-DiscoveryResultsExist {
    param([string]$OutputFolder = $DefaultOutputFolder)
    
    try {
        if (Test-Path $OutputFolder) {
            $files = Get-ChildItem -Path $OutputFolder -Filter "ComputerSummary_*.csv" | Sort-Object LastWriteTime -Descending
            return $files.Count -gt 0
        }
        return $false
    }
    catch {
        return $false
    }
}

function Get-LatestDiscoveryResults {
    param([string]$OutputFolder = $DefaultOutputFolder)
    
    try {
        if (Test-Path $OutputFolder) {
            $summaryFiles = Get-ChildItem -Path $OutputFolder -Filter "ComputerSummary_*.csv" | Sort-Object LastWriteTime -Descending
            $accountFiles = Get-ChildItem -Path $OutputFolder -Filter "AccountRecords_*.csv" | Sort-Object LastWriteTime -Descending
            
            if ($summaryFiles.Count -gt 0) {
                return @{
                    SummaryFile = $summaryFiles[0]
                    AccountFile = $accountFiles[0]
                }
            }
        }
        return $null
    }
    catch {
        return $null
    }
}

function Wait-ForKeyPress {
    param([string]$Message = "Press any key to continue...")
    Write-Host ""
    Write-Host $Message -ForegroundColor Gray
    $null = $Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown")
}

#endregion

#region Menu Functions

function Show-MainMenu {
    Clear-Host
    Write-TitleText "Local Admin Account Management"
    
    Write-Host "Main Menu:" -ForegroundColor Yellow
    Write-Host ""
    Write-MenuOption "1" "Run Discovery" "Scan endpoints for local account status"
    Write-MenuOption "2" "View Reports" "Analyze discovery results"
    Write-MenuOption "3" "Run Remediation" "Fix issues based on discovery"
    Write-MenuOption "4" "Configuration" "View/edit script settings"
    Write-MenuOption "5" "Help" "Usage information and requirements"
    Write-MenuOption "Q" "Quit" "Exit the application"
    Write-Host ""
    
    $choice = Read-UserInput "Select an option"
    
    switch ($choice.ToUpper()) {
        "1" { Show-DiscoveryMenu }
        "2" { Show-ReportMenu }
        "3" { Show-RemediationMenu }
        "4" { Show-ConfigurationMenu }
        "5" { Show-HelpMenu }
        "Q" { return }
        default { 
            Write-Host "Invalid option. Please try again." -ForegroundColor Red
            Show-MainMenu 
        }
    }
}

function Show-DiscoveryMenu {
    Clear-Host
    Write-TitleText "Discovery Mode"
    
    Write-SectionHeader "Configuration"    
    Write-Host ""
    Write-Host "Select discovery scope:" -ForegroundColor Yellow
    Write-Host "  [1] Active Directory search (by OU)"
    Write-Host "  [2] Specific hostname(s)"
    Write-Host "  [0] Back to main menu"
    Write-Host ""
    
    $scopeChoice = Get-ValidatedInput -Prompt "Select option" -ValidOptions @('1', '2', '0')
        
    $maxJobs = Read-UserInput "Max concurrent jobs (Enter for default: 10)"
    if ([string]::IsNullOrWhiteSpace($maxJobs)) {
        $maxJobs = 10
    }
    
    $outputFolder = Read-UserInput "Output folder (Enter for default: $DefaultOutputFolder)"
    if ([string]::IsNullOrWhiteSpace($outputFolder)) {
        $outputFolder = $DefaultOutputFolder
    }

    if ($scopeChoice -eq '0') {
        Show-MainMenu
        return
    }
    
    if ($scopeChoice -eq '2') {
        Write-Host ""
        Write-Host "Enter target hostname(s):" -ForegroundColor Yellow
        Write-Host "  - Single hostname: PC01 or PC01.domain.local" -ForegroundColor Gray
        Write-Host "  - Multiple hostnames: PC01,PC02,PC03" -ForegroundColor Gray
        Write-Host "  - CSV file path: C:\path\to\hostnames.csv" -ForegroundColor Gray
        Write-Host ""
        
        $targetInput = Read-UserInput "Enter hostname(s) or CSV file path"
        if ([string]::IsNullOrWhiteSpace($targetInput)) {
            Write-WarningMessage "No hostname provided. Returning to main menu."
            Wait-ForKeyPress
            Show-MainMenu
            return
        }
        
        $targetHostnames = @()
        
        if (Test-Path -Path $targetInput -PathType Leaf) {
            try {
                $csvData = Import-Csv -Path $targetInput
                if ($csvData[0].PSObject.Properties.Name -contains 'Hostname') {
                    $targetHostnames = $csvData | Select-Object -ExpandProperty Hostname
                } elseif ($csvData[0].PSObject.Properties.Name -contains 'ComputerName') {
                    $targetHostnames = $csvData | Select-Object -ExpandProperty ComputerName
                } elseif ($csvData[0].PSObject.Properties.Name -contains 'Name') {
                    $targetHostnames = $csvData | Select-Object -ExpandProperty Name
                } else {
                    $targetHostnames = $csvData | Select-Object -First 1 -ExpandProperty ($csvData[0].PSObject.Properties.Name | Select-Object -First 1)
                }
                Write-Host "Loaded $($targetHostnames.Count) hostnames from CSV file." -ForegroundColor Green
            }
            catch {
                Write-ErrorMessage "Failed to read CSV file: $($_.Exception.Message)"
                Wait-ForKeyPress
                Show-DiscoveryMenu
                return
            }
        } else {
            $targetHostnames = $targetInput -split ',' | ForEach-Object { $_.Trim() } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
        }
        
        if ($targetHostnames.Count -eq 0) {
            Write-WarningMessage "No valid hostnames found. Returning to main menu."
            Wait-ForKeyPress
            Show-MainMenu
            return
        }
        
        Write-Host ""
        Write-Host "Ready to run discovery with the following settings:" -ForegroundColor Yellow
        Write-Host "  Output Folder: $outputFolder" -ForegroundColor Gray
        Write-Host "  Target Hostnames: $($targetHostnames.Count) computer(s)" -ForegroundColor Gray
        if ($targetHostnames.Count -le 5) {
            foreach ($hostname in $targetHostnames) {
                Write-Host "    - $hostname" -ForegroundColor Gray
            }
        } else {
            for ($i = 0; $i -lt 3; $i++) {
                Write-Host "    - $($targetHostnames[$i])" -ForegroundColor Gray
            }
            Write-Host "    ... and $($targetHostnames.Count - 3) more" -ForegroundColor Gray
        }
        Write-Host "  Max Jobs: $maxJobs" -ForegroundColor Gray
        Write-Host ""
        
        $confirm = Get-ValidatedInput -Prompt "Proceed with discovery? (Y/N)" -ValidOptions @('Y', 'y', 'N', 'n')
        
        if ($confirm -eq "Y" -or $confirm -eq "y") {
            Write-Host ""
            Write-SectionHeader "Running Discovery"
            
            try {
                . $DiscoveryScript
                Get-LocalAccountDiscovery `
                    -TargetHostnames $targetHostnames `
                    -OutputFolder $outputFolder `
                    -MaxConcurrentJobs $maxJobs `
                    -ScriptRootPath $ScriptPath
                
                Write-Host ""
                Write-SuccessMessage "Discovery completed!"
            }
            catch {
                Write-ErrorMessage "Discovery failed: $($_.Exception.Message)"
            }
        }
        
        Wait-ForKeyPress
        Show-MainMenu
        return
    }
    
    # Get domain DN automatically
    try {
        $domainDN = (Get-ADDomain).DistinguishedName
        Write-Host "Current Domain: $domainDN" -ForegroundColor Green
    }
    catch {
        Write-ErrorMessage "Failed to retrieve domain information: $($_.Exception.Message)"
        Write-Host "Please enter the search base manually." -ForegroundColor Yellow
        $searchBase = Read-UserInput "AD Search Base (e.g., DC=domain,DC=local)"
        
        if ([string]::IsNullOrWhiteSpace($searchBase)) {
            Write-WarningMessage "No search base provided. Returning to main menu."
            Wait-ForKeyPress
            Show-MainMenu
            return
        }
    }
    
    if ($domainDN) {
        Write-Host ""
        Write-Host "Do you want to browse Organizational Units?" -ForegroundColor Yellow
        Write-Host "  [1] Yes - Browse OUs"
        Write-Host "  [2] No - Use entire domain"
        Write-Host "  [3] Manual - Enter custom search base"
        Write-Host "  [0] Back to main menu"
        Write-Host ""
        
        $ouChoice = Get-ValidatedInput -Prompt "Select option" -ValidOptions @('1', '2', '3', '0')
        
        switch ($ouChoice) {
            '0' { Show-MainMenu; return }
            '1' {
                $searchBase = Get-ADOUSelection -DomainDN $domainDN
                if ($null -eq $searchBase) {
                    Write-WarningMessage "OU selection cancelled. Returning to main menu."
                    Wait-ForKeyPress
                    Show-MainMenu
                    return
                }
            }
            '2' { $searchBase = $domainDN }
            '3' {
                $searchBase = Read-UserInput "Enter AD Search Base (e.g., OU=Workstations,DC=domain,DC=local)"
                if ([string]::IsNullOrWhiteSpace($searchBase)) {
                    Write-WarningMessage "No search base provided. Returning to main menu."
                    Wait-ForKeyPress
                    Show-MainMenu
                    return
                }
            }
        }
    }
    
    # Validate SearchBase format
    if ($searchBase -notmatch '^(OU=.+,)?DC=.+,DC=.+') {
        Write-ErrorMessage "Invalid SearchBase format: $searchBase"
        Write-Host "SearchBase must be a valid Distinguished Name (e.g., OU=Computers,DC=domain,DC=local or DC=domain,DC=local)" -ForegroundColor Yellow
        Wait-ForKeyPress
        Show-DiscoveryMenu
        return
    }
        
    Write-Host ""
    Write-Host "Ready to run discovery with the following settings:" -ForegroundColor Yellow
    Write-Host "  Output Folder: $outputFolder" -ForegroundColor Gray
    Write-Host "  AD Search Base: $searchBase" -ForegroundColor Gray
    Write-Host "  Max Jobs: $maxJobs" -ForegroundColor Gray
    Write-Host ""
    
    $confirm = Get-ValidatedInput -Prompt "Proceed with discovery? (Y/N)" -ValidOptions @('Y', 'y', 'N', 'n')
    
    if ($confirm -eq "Y" -or $confirm -eq "y") {
        Write-Host ""
        Write-SectionHeader "Running Discovery"
        
        try {
            . $DiscoveryScript
            Get-LocalAccountDiscovery `
                -SearchBase $searchBase `
                -OutputFolder $outputFolder `
                -MaxConcurrentJobs $maxJobs `
                -ScriptRootPath $ScriptPath
            
            Write-Host ""
            Write-SuccessMessage "Discovery completed!"
        }
        catch {
            Write-ErrorMessage "Discovery failed: $($_.Exception.Message)"
        }
    }
    
    Wait-ForKeyPress
    Show-MainMenu
}

function Show-ReportMenu {
    Clear-Host
    Write-TitleText "Reports"
    
    if (-not (Test-DiscoveryResultsExist)) {
        Write-ErrorMessage "No discovery results found. Please run a discovery scan first."
        Wait-ForKeyPress
        Show-MainMenu
        return
    }
    
    $results = Get-LatestDiscoveryResults
    
    if ($results) {
        Write-SectionHeader "Latest Discovery Results"
        Write-Host "Summary File: $($results.SummaryFile.FullName)" -ForegroundColor Gray
        Write-Host "Account File: $($results.AccountFile.FullName)" -ForegroundColor Gray
        Write-Host "Last Modified: $($results.SummaryFile.LastWriteTime)" -ForegroundColor Gray
        Write-Host ""
        
        Write-MenuOption "1" "View Summary" "Show computer-level statistics"
        Write-MenuOption "2" "View Account Details" "Show per-account findings"
        Write-MenuOption "3" "View Critical Issues" "Show accounts with blank passwords"
        Write-MenuOption "4" "Export Report" "Generate HTML or filtered CSV"
        Write-MenuOption "0" "Back" "Return to main menu"
        Write-Host ""
        
        $choice = Read-UserInput "Select an option"
        
        switch ($choice.ToUpper()) {
            "1" { 
                $summaryData = Import-Csv -Path $results.SummaryFile.FullName
                $summaryData | Format-Table -AutoSize
                Wait-ForKeyPress
                Show-ReportMenu
            }
            "2" { 
                $accountData = Import-Csv -Path $results.AccountFile.FullName
                $accountData | Format-Table -AutoSize
                Wait-ForKeyPress
                Show-ReportMenu
            }
            "3" { 
                $accountData = Import-Csv -Path $results.AccountFile.FullName
                $criticalAccounts = $accountData | Where-Object { $_.BlankPasswordWorks -eq "True" }
                if ($criticalAccounts) {
                    $criticalAccounts | Format-Table -AutoSize
                } else {
                    Write-Host "No accounts with blank passwords found!" -ForegroundColor Green
                }
                Wait-ForKeyPress
                Show-ReportMenu
            }
            "4" { 
                Write-InfoMessage "Report export feature not yet implemented."
                Wait-ForKeyPress
                Show-ReportMenu
            }
            "0" { Show-MainMenu }
            default { Show-ReportMenu }
        }
    }
    else {
        Write-ErrorMessage "Error analyzing discovery results."
        Wait-ForKeyPress
        Show-MainMenu
    }
}

function Show-RemediationMenu {
    Clear-Host
    Write-TitleText "Remediation Mode"
    
    if (-not (Test-DiscoveryResultsExist)) {
        Write-ErrorMessage "No discovery results found. Please run a discovery scan first."
        Wait-ForKeyPress
        Show-MainMenu
        return
    }
    
    $results = Get-LatestDiscoveryResults
    
    if ($results) {
        $summaryFile = $results.SummaryFile
        
        Write-SectionHeader "Latest Discovery Results"
        Write-Host "Using results from: $($summaryFile.LastWriteTime)" -ForegroundColor Gray
        Write-Host ""
        
        $summaryData = Import-Csv -Path $summaryFile.FullName
        $totalComputers = $summaryData.Count
        $computersNeedingAction = ($summaryData | Where-Object { 
            $_.AccountsWithBlankPasswordWorksTrue -gt 0 -or 
            $_.NeedsSupportAdminCreation -eq "True" 
        }).Count
        
        Write-Host "Summary:" -ForegroundColor Yellow
        Write-Host "  Total Computers Scanned: $totalComputers" -ForegroundColor Gray
        Write-Host "  Computers Needing Action: $computersNeedingAction" -ForegroundColor $(if ($computersNeedingAction -gt 0) { "Red" } else { "Green" })
        Write-Host ""
        
        Write-WarningMessage "Remediation will:"
        Write-Host "  - Set passwords for accounts with blank passwords"
        Write-Host "  - Create local admin accounts where none exist"
        Write-Host "  - Disable Guest account if enabled"
        Write-Host "  - Set PasswordRequiredFlag for affected accounts"
        Write-Host ""
        
        Write-SectionHeader "Support Account Configuration"
        $supportAccountName = Read-UserInput "Support admin account name (Enter for default: LocalSupport)"
        if ([string]::IsNullOrWhiteSpace($supportAccountName)) {
            $supportAccountName = "LocalSupport"
        }
        
        $outputFolder = Read-UserInput "Output folder (Enter for default: $DefaultOutputFolder)"
        if ([string]::IsNullOrWhiteSpace($outputFolder)) {
            $outputFolder = $DefaultOutputFolder
        }
        
        $maxJobs = Read-UserInput "Max concurrent jobs (Enter for default: 10)"
        if ([string]::IsNullOrWhiteSpace($maxJobs)) {
            $maxJobs = 10
        }
        
        Write-Host ""
        $supportPassword = Read-Host "Enter support password" -AsSecureString
        $confirmPassword = Read-Host "Confirm password" -AsSecureString
        
        $pwdPtr1 = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($supportPassword)
        $pwdPtr2 = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($confirmPassword)
        $pwd1 = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($pwdPtr1)
        $pwd2 = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($pwdPtr2)
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pwdPtr1)
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pwdPtr2)
        
        if ($pwd1 -ne $pwd2) {
            Write-ErrorMessage "Passwords do not match!"
            Wait-ForKeyPress
            Show-RemediationMenu
            return
        }
        
        Write-Host ""
        Write-Host "Ready to run remediation." -ForegroundColor Yellow
        Write-Host ""
        
        $confirm = Read-UserInput "Proceed with remediation? (Y/N)"
        
        if ($confirm -eq "Y" -or $confirm -eq "y") {
            Write-Host ""
            Write-SectionHeader "Running Remediation"
            
            try {
                $resultsFile = $summaryFile.FullName
                
                Write-Host "Starting remediation using discovery results from: $resultsFile"
                
                . $RemediationScript
                Set-LocalAccountRemediation `
                    -ResultsFile $resultsFile `
                    -OutputFolder $outputFolder `
                    -SupportAdminName $supportAccountName `
                    -MaxConcurrentJobs $maxJobs `
                    -SecurePassword $supportPassword `
                    -ScriptRootPath $ScriptPath
                
                Write-Host ""
                Write-SuccessMessage "Remediation completed!"
            }
            catch {
                Write-ErrorMessage "Remediation failed: $($_.Exception.Message)"
            }
        }
    }
    else {
        Write-ErrorMessage "Error analyzing discovery results."
    }
    
    Wait-ForKeyPress
    Show-MainMenu
}

function Show-ConfigurationMenu {
    Clear-Host
    Write-TitleText "Configuration"
    
    Write-SectionHeader "Current Settings"
    Write-Host "Discovery Script: $DiscoveryScript" -ForegroundColor Gray
    Write-Host "Remediation Script: $RemediationScript" -ForegroundColor Gray
    Write-Host "Default Output Folder: $DefaultOutputFolder" -ForegroundColor Gray
    Write-Host ""
    
    Write-InfoMessage "To change settings, edit the Constants section in this script."
    Write-Host ""
    
    Write-MenuOption "1" "Test Script Files" "Verify all required files exist"
    Write-MenuOption "2" "Test AD Module" "Check if Active Directory module is available"
    Write-MenuOption "3" "Test Permissions" "Verify administrative privileges"
    Write-MenuOption "0" "Back" "Return to main menu"
    Write-Host ""
    
    $choice = Read-UserInput "Select an option"
    
    switch ($choice.ToUpper()) {
        "1" {
            Write-Host ""
            if (Test-Path $DiscoveryScript) {
                Write-SuccessMessage "Discovery script found"
            } else {
                Write-ErrorMessage "Discovery script not found: $DiscoveryScript"
            }
            
            if (Test-Path $RemediationScript) {
                Write-SuccessMessage "Remediation script found"
            } else {
                Write-ErrorMessage "Remediation script not found: $RemediationScript"
            }
            
            Wait-ForKeyPress
            Show-ConfigurationMenu
        }
        "2" {
            Write-Host ""
            if (Test-ActiveDirectoryModule) {
                Write-SuccessMessage "Active Directory module is available"
            } else {
                Write-WarningMessage "Active Directory module not available. Some features may not work."
            }
            
            Wait-ForKeyPress
            Show-ConfigurationMenu
        }
        "3" {
            Write-Host ""
            if (Test-IsAdmin) {
                Write-SuccessMessage "Running with administrative privileges"
            } else {
                Write-WarningMessage "Not running as administrator. Some operations may fail."
            }
            
            Wait-ForKeyPress
            Show-ConfigurationMenu
        }
        "0" { Show-MainMenu }
        default { Show-ConfigurationMenu }
    }
}

function Show-HelpMenu {
    Clear-Host
    Write-TitleText "Help & Documentation"
    
    Write-SectionHeader "Overview"
    Write-Host "This tool helps manage local administrator accounts on Windows endpoints."
    Write-Host ""
    Write-Host "Workflow:" -ForegroundColor Yellow
    Write-Host "1. Run Discovery - Scans all computers for local account status"
    Write-Host "2. Review Reports - Analyze findings and identify issues"
    Write-Host "3. Run Remediation - Fix identified issues automatically"
    Write-Host ""
    
    Write-SectionHeader "Requirements"
    Write-Host "- PowerShell 5.1 or higher"
    Write-Host "- Active Directory module (for computer discovery)"
    Write-Host "- Administrative privileges on target computers"
    Write-Host "- PSRemoting enabled on target computers"
    Write-Host ""
    
    Write-SectionHeader "What the Tool Does"
    Write-Host "Discovery Phase:" -ForegroundColor Yellow
    Write-Host "- Enumerates all local user accounts"
    Write-Host "- Identifies local administrators"
    Write-Host "- Tests for blank passwords (safely, one attempt per account)"
    Write-Host "- Checks password policies"
    Write-Host "- Exports results to CSV files"
    Write-Host ""
    
    Write-Host "Remediation Phase:" -ForegroundColor Yellow
    Write-Host "- Sets passwords for accounts with blank passwords"
    Write-Host "- Creates local admin accounts where none exist"
    Write-Host "- Disables Guest account if enabled"
    Write-Host "- Enforces PasswordRequiredFlag setting"
    Write-Host ""
    
    Wait-ForKeyPress
    Show-MainMenu
}

#endregion

#region Main Execution

if (-not (Test-Path $DiscoveryScript) -or -not (Test-Path $RemediationScript)) {
    Write-ErrorMessage "Required script files not found:"
    if (-not (Test-Path $DiscoveryScript)) { Write-ErrorMessage "- $DiscoveryScript" }
    if (-not (Test-Path $RemediationScript)) { Write-ErrorMessage "- $RemediationScript" }
    Write-Host ""
    Write-ErrorMessage "Please ensure both script files are in the same directory as this wrapper script."
    return
}

if ($Mode) {
    switch ($Mode) {
        "Discovery" { Show-DiscoveryMenu }
        "Remediation" { Show-RemediationMenu }
        "Report" { Show-ReportMenu }
        default {
            Write-ErrorMessage "Invalid mode specified."
            Show-MainMenu
        }
    }
}
else {
    Show-MainMenu
}

#endregion
}

Update-LocalAdminAccounts