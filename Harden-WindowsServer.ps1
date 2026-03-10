#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Windows Server Basic Hardening Script
.DESCRIPTION
    Performs baseline security hardening on a Windows Server:
      - Disables unused/dangerous services
      - Closes common unused ports via Windows Firewall
      - Removes or disables non-admin local users
      - Enforces strong password policies
      - Applies recommended security settings (SMBv1, RDP, auditing, etc.)
.NOTES
    !! RUN IN A TEST ENVIRONMENT FIRST !!
    Review each section and comment out anything not applicable to your environment.
    Requires PowerShell 5.1+ and must be run as Administrator.
#>

# ─────────────────────────────────────────────
# CONFIGURATION — adjust before running
# ─────────────────────────────────────────────

# Local accounts to KEEP (always keep Administrator; add others as needed)
$accountsToKeep = @("Administrator")

# Ports to BLOCK inbound (add/remove as needed for your environment)
$portsToBlock = @(
    @{ Port = 23;   Protocol = "TCP"; Name = "Telnet" },
    @{ Port = 21;   Protocol = "TCP"; Name = "FTP" },
    @{ Port = 20;   Protocol = "TCP"; Name = "FTP-Data" },
    @{ Port = 69;   Protocol = "UDP"; Name = "TFTP" },
    @{ Port = 161;  Protocol = "UDP"; Name = "SNMP" },
    @{ Port = 162;  Protocol = "UDP"; Name = "SNMP-Trap" },
    @{ Port = 1900; Protocol = "UDP"; Name = "UPnP" },
    @{ Port = 5985; Protocol = "TCP"; Name = "WinRM-HTTP" },
    @{ Port = 5986; Protocol = "TCP"; Name = "WinRM-HTTPS" },
    @{ Port = 4444;  Protocol = "TCP"; Name = "Common-Backdoor" },
    @{ Port = 31337; Protocol = "TCP"; Name = "Common-Backdoor-2" }
)

# Services to DISABLE (verify these aren't needed in your environment)
$servicesToDisable = @(
    "Telnet",         # Telnet Server
    "FTPSVC",         # IIS FTP (if not used)
    "SNMP",           # SNMP Service
    "SNMPTrap",       # SNMP Trap
    "RemoteRegistry", # Remote Registry
    "Browser",        # Computer Browser (legacy)
    "SSDPSRV",        # SSDP Discovery (UPnP)
    "upnphost",       # UPnP Device Host
    "WMSvc",          # Web Management Service (if IIS not used)
    "MrxSmb10"        # SMBv1 driver
)

# ─────────────────────────────────────────────
# LOGGING SETUP
# ─────────────────────────────────────────────

$LogFile = "C:\HardeningLog_$(Get-Date -Format 'yyyyMMdd_HHmmss').txt"

function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $entry = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] [$Level] $Message"
    Write-Host $entry
    Add-Content -Path $LogFile -Value $entry
}

Write-Log "===== Windows Server Hardening Started ====="
Write-Log "Running as: $env:USERNAME on $env:COMPUTERNAME"

# ─────────────────────────────────────────────
# 1. DISABLE SMBv1
# ─────────────────────────────────────────────

Write-Log "--- Disabling SMBv1 ---"
try {
    Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
    Write-Log "SMBv1 disabled on server."
} catch {
    Write-Log "Could not configure SMB server: $_" "WARN"
}

try {
    Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart -ErrorAction SilentlyContinue
    Write-Log "SMBv1 Windows feature disabled."
} catch {
    Write-Log "SMBv1 feature removal skipped (may not be present)." "WARN"
}

# ─────────────────────────────────────────────
# 2. FIREWALL — BLOCK UNUSED PORTS
# ─────────────────────────────────────────────

Write-Log "--- Configuring Windows Firewall ---"

# Ensure firewall is ON for all profiles
Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True
Write-Log "Firewall enabled on all profiles."

foreach ($rule in $portsToBlock) {
    $ruleName = "BLOCK-Inbound-$($rule.Name)-$($rule.Port)"
    $existing = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
    if (-not $existing) {
        New-NetFirewallRule -DisplayName $ruleName `
            -Direction Inbound `
            -Protocol $rule.Protocol `
            -LocalPort $rule.Port `
            -Action Block `
            -Enabled True | Out-Null
        Write-Log "Firewall rule created: BLOCK $($rule.Protocol)/$($rule.Port) ($($rule.Name))"
    } else {
        Write-Log "Firewall rule already exists: $ruleName" "WARN"
    }
}

# ─────────────────────────────────────────────
# 3. DISABLE UNUSED SERVICES
# ─────────────────────────────────────────────

Write-Log "--- Disabling Unused Services ---"

foreach ($svc in $servicesToDisable) {
    $service = Get-Service -Name $svc -ErrorAction SilentlyContinue
    if ($service) {
        try {
            Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue
            Set-Service -Name $svc -StartupType Disabled
            Write-Log "Service disabled: $svc"
        } catch {
            Write-Log "Could not disable service $svc : $_" "WARN"
        }
    } else {
        Write-Log "Service not found (skipping): $svc"
    }
}

# ─────────────────────────────────────────────
# 4. LOCAL USER ACCOUNT HARDENING
# ─────────────────────────────────────────────

Write-Log "--- Hardening Local User Accounts ---"

# Disable the built-in Guest account
Disable-LocalUser -Name "Guest" -ErrorAction SilentlyContinue
Write-Log "Guest account disabled."

# Get all enabled local users not in the keep list
$allUsers = Get-LocalUser | Where-Object { $_.Enabled -eq $true -and $_.Name -notin $accountsToKeep }

foreach ($user in $allUsers) {
    # Check if user is a local admin
    $isAdmin = Get-LocalGroupMember -Group "Administrators" -ErrorAction SilentlyContinue |
               Where-Object { $_.Name -like "*\$($user.Name)" -or $_.Name -eq $user.Name }

    if (-not $isAdmin) {
        Disable-LocalUser -Name $user.Name
        Write-Log "Disabled non-admin local user: $($user.Name)"
    } else {
        Write-Log "Kept admin user: $($user.Name)"
    }
}

# Rename the default Administrator account (optional — uncomment to enable)
# Rename-LocalUser -Name "Administrator" -NewName "SrvAdmin"
# Write-Log "Administrator account renamed to SrvAdmin."

# ─────────────────────────────────────────────
# 5. PASSWORD POLICY
# ─────────────────────────────────────────────

Write-Log "--- Applying Password Policy ---"

# Uses secedit to apply password/lockout policy
$secCfg = @"
[System Access]
MinimumPasswordLength = 14
PasswordComplexity = 1
MaximumPasswordAge = 90
MinimumPasswordAge = 1
PasswordHistorySize = 24
LockoutBadCount = 5
ResetLockoutCount = 30
LockoutDuration = 30
"@

$tmpInf = "$env:TEMP\sec_policy.inf"
$tmpDb  = "$env:TEMP\sec_policy.sdb"
$secCfg | Out-File -FilePath $tmpInf -Encoding Unicode
secedit /configure /db $tmpDb /cfg $tmpInf /quiet
Write-Log "Password and lockout policy applied."
Remove-Item $tmpInf, $tmpDb -ErrorAction SilentlyContinue

# ─────────────────────────────────────────────
# 6. DISABLE AUTORUN / AUTOPLAY
# ─────────────────────────────────────────────

Write-Log "--- Disabling AutoRun / AutoPlay ---"

$autoRunPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"
Set-ItemProperty -Path $autoRunPath -Name "NoDriveTypeAutoRun" -Value 0xFF -Type DWord
Write-Log "AutoRun disabled for all drive types."

# ─────────────────────────────────────────────
# 7. AUDIT POLICY (LOGGING)
# ─────────────────────────────────────────────

Write-Log "--- Configuring Audit Policies ---"

$auditCategories = @(
    "Logon",
    "Logoff",
    "Account Logon",
    "Account Management",
    "Policy Change",
    "Privilege Use",
    "System",
    "Object Access"
)

foreach ($cat in $auditCategories) {
    auditpol /set /category:"$cat" /success:enable /failure:enable | Out-Null
    Write-Log "Audit enabled: $cat (success + failure)"
}

# ─────────────────────────────────────────────
# 8. DISABLE LLMNR AND NETBIOS (prevents poisoning attacks)
# ─────────────────────────────────────────────

Write-Log "--- Disabling LLMNR and NetBIOS ---"

# Disable LLMNR via registry
$dnsPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient"
if (-not (Test-Path $dnsPath)) { New-Item -Path $dnsPath -Force | Out-Null }
Set-ItemProperty -Path $dnsPath -Name "EnableMulticast" -Value 0 -Type DWord
Write-Log "LLMNR disabled."

# Disable NetBIOS over TCP/IP on all adapters
$adapters = Get-WmiObject Win32_NetworkAdapterConfiguration | Where-Object { $_.IPEnabled -eq $true }
foreach ($adapter in $adapters) {
    $adapter.SetTcpipNetbios(2) | Out-Null  # 2 = Disabled
    Write-Log "NetBIOS disabled on adapter: $($adapter.Description)"
}

# ─────────────────────────────────────────────
# 9. WINDOWS UPDATE — ENABLE AUTOMATIC UPDATES
# ─────────────────────────────────────────────

Write-Log "--- Enabling Automatic Windows Updates ---"

$wuPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU"
if (-not (Test-Path $wuPath)) { New-Item -Path $wuPath -Force | Out-Null }
Set-ItemProperty -Path $wuPath -Name "NoAutoUpdate"      -Value 0 -Type DWord
Set-ItemProperty -Path $wuPath -Name "AUOptions"         -Value 4 -Type DWord  # Auto download and schedule
Set-ItemProperty -Path $wuPath -Name "ScheduledInstallDay"  -Value 0 -Type DWord
Set-ItemProperty -Path $wuPath -Name "ScheduledInstallTime" -Value 3 -Type DWord
Write-Log "Automatic updates enabled (daily at 3am)."

# ─────────────────────────────────────────────
# 10. RESTRICT RDP (if enabled)
# ─────────────────────────────────────────────

Write-Log "--- Hardening RDP Settings ---"

$rdpPath = "HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
# Require Network Level Authentication
Set-ItemProperty -Path $rdpPath -Name "UserAuthentication" -Value 1
Write-Log "RDP: Network Level Authentication (NLA) required."

# Set minimum encryption level to High
Set-ItemProperty -Path $rdpPath -Name "MinEncryptionLevel" -Value 3
Write-Log "RDP: Minimum encryption set to High."

# ─────────────────────────────────────────────
# DONE
# ─────────────────────────────────────────────

Write-Log "===== Hardening Complete ====="
Write-Log "Log saved to: $LogFile"
Write-Host "`n[!] A REBOOT is recommended to apply all changes." -ForegroundColor Yellow
Write-Host "[i] Review the log at: $LogFile" -ForegroundColor Cyan
