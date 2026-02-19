# Update-LocalAdminAccounts

Interactive PowerShell terminal application to manage local administrator account discovery and remediation on Windows endpoints.

## Introduction

Update-LocalAdminAccounts provides a guided terminal interface for IT administrators to:

- **Discover** local user accounts across Windows endpoints in your environment
- **Identify** security issues such as blank passwords, missing admin accounts, or enabled Guest accounts
- **Remediate** identified issues automatically with configurable policies
- **Report** on the status of local accounts across your fleet

## Requirements

- PowerShell 5.1 or higher
- Active Directory module (for AD-based computer discovery)
- Administrative privileges on target computers
- PSRemoting enabled on target computers
- Network connectivity to target endpoints

## Installation

Clone or download the repository to a local folder:

```powershell
git clone https://github.com/differentstuff/Update-LocalAdminAccounts
```

Ensure all script files are in the same directory:
- `Update-LocalAdminAccounts.ps1` - Main entry point
- `Common-Helpers.ps1` - Shared utility functions
- `Discovery-Helpers.ps1` - Discovery support functions
- `Discovery-ScriptBlock.ps1` - Discovery script block
- `Get-LocalAccountDiscovery.ps1` - Discovery logic
- `Set-LocalAccountRemediation.ps1` - Remediation logic
- `SID-Helpers.ps1` - SID conversion utilities

## Usage

### Launch the Application

```powershell
. .\Update-LocalAdminAccounts.ps1
Update-LocalAdminAccounts
```

### Launch Directly in a Specific Mode

```powershell
. .\Update-LocalAdminAccounts.ps1
Update-LocalAdminAccounts -Mode Discovery
Update-LocalAdminAccounts -Mode Remediation
Update-LocalAdminAccounts -Mode Report
```

### Parameters

| Parameter | Description |
|-----------|-------------|
| `-Mode` | Optional. Directly launch a specific mode: `Discovery`, `Remediation`, or `Report`. Default: `Discovery` |

## Modes

### Discovery Mode

Scans Windows endpoints to enumerate local user accounts and identify security issues.

**Target Options:**
- Active Directory search (by OU or entire domain)
- Specific hostname(s) - single, comma-separated, or CSV file

**Discovery Checks:**
- Enumerates all local user accounts
- Identifies local administrators
- Tests for blank passwords (safe, one attempt per account)
- Checks password policies and flags
- Identifies missing support admin accounts

**Output:** CSV files with computer summary and detailed account records

### Remediation Mode

Fixes identified issues based on discovery results.

**Remediation Actions:**
- Sets passwords for accounts with blank passwords
- Creates local admin accounts where none exist
- Disables Guest account if enabled
- Enforces PasswordRequiredFlag setting

**Prerequisites:** Discovery scan must be completed first

### Report Mode

Analyzes and displays discovery results.

**Report Options:**
- View computer-level summary statistics
- View per-account detailed findings
- View critical issues (accounts with blank passwords)
- Export reports

## Output

Discovery and remediation results are saved to CSV files in the output folder:

**Default Location:** `C:\Temp\Logs\LocalAccountAudit`

**Generated Files:**
- `ComputerSummary_*.csv` - Per-computer summary of findings
- `AccountRecords_*.csv` - Detailed per-account records

## Workflow

1. **Run Discovery** - Scan endpoints for local account status
2. **Review Reports** - Analyze findings and identify issues
3. **Run Remediation** - Fix identified issues automatically

## Configuration

Default settings can be modified in the Constants section of `Update-LocalAdminAccounts.ps1`:

```powershell
$DefaultOutputFolder = "C:\Temp\Logs\LocalAccountAudit"
```

## Security Considerations

- Passwords are handled as SecureString objects
- Blank password testing is performed safely with a single attempt
- All actions require explicit confirmation before execution

- Administrative privileges are required for both discovery and remediation
