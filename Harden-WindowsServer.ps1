# Windows Server 2008 / 2008 R2 Hardening Script
# Compatible with PowerShell 2.0+
# !! RUN IN A TEST ENVIRONMENT FIRST !!
# Must be run as Administrator (right-click > Run as Administrator)
#
# NOTE: Windows Server 2008/2008 R2 reached End of Life in January 2020.
# It no longer receives security patches from Microsoft. Hardening reduces
# risk but upgrading to a supported OS is strongly recommended.

# ─────────────────────────────────────────────
# CONFIGURATION — adjust before running
# ─────────────────────────────────────────────

# Local accounts to KEEP (always keep Administrator; add others as needed)
$accountsToKeep = @("Administrator")

# Ports to BLOCK inbound via netsh (add/remove as needed)
$portsToBlock = @(
    @{ Port = 23;    Protocol = "TCP"; Name = "Telnet" },
    @{ Port = 21;    Protocol = "TCP"; Name = "FTP" },
    @{ Port = 20;    Protocol = "TCP"; Name = "FTP-Data" },
    @{ Port = 69;    Protocol = "UDP"; Name = "TFTP" },
    @{ Port = 161;   Protocol = "UDP"; Name = "SNMP" },
    @{ Port = 162;   Protocol = "UDP"; Name = "SNMP-Trap" },
    @{ Port = 1900;  Protocol = "UDP"; Name = "UPnP" },
    @{ Port = 5985;  Protocol = "TCP"; Name = "WinRM-HTTP" },
    @{ Port = 5986;  Protocol = "TCP"; Name = "WinRM-HTTPS" },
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

Write-Log "===== Windows Server 2008 Hardening Started ====="
Write-Log "Running as: $env:USERNAME on $env:COMPUTERNAME"

# ─────────────────────────────────────────────
# HELPER: Check if running as Administrator
# ─────────────────────────────────────────────

$currentUser = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal   = New-Object Security.Principal.WindowsPrincipal($currentUser)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Log "ERROR: Script must be run as Administrator. Exiting." "ERROR"
    exit 1
}

# ─────────────────────────────────────────────
# 1. DISABLE SMBv1 (registry method for 2008)
# ─────────────────────────────────────────────

Write-Log "--- Disabling SMBv1 ---"

$smbPath = "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"

try {
    # Disable SMBv1 server component
    Set-ItemProperty -Path $smbPath -Name "SMB1" -Type DWORD -Value 0 -Force
    Write-Log "SMBv1 server component disabled via registry."
} catch {
    Write-Log "Could not disable SMBv1 server: $_" "WARN"
}

try {
    # Disable SMBv1 client component
    & sc.exe config lanmanworkstation depend= bowser/mrxsmb20/nsi | Out-Null
    & sc.exe config mrxsmb10 start= disabled | Out-Null
    Write-Log "SMBv1 client component disabled."
} catch {
    Write-Log "Could not disable SMBv1 client: $_" "WARN"
}

# ─────────────────────────────────────────────
# 2. FIREWALL — BLOCK UNUSED PORTS (via netsh)
# ─────────────────────────────────────────────

Write-Log "--- Configuring Windows Firewall via netsh ---"

# Enable firewall on all profiles
& netsh advfirewall set allprofiles state on | Out-Null
Write-Log "Firewall enabled on all profiles."

foreach ($rule in $portsToBlock) {
    $ruleName = "BLOCK-Inbound-$($rule.Name)-$($rule.Port)"

    # Delete existing rule with same name first to avoid duplicates
    & netsh advfirewall firewall delete rule name="$ruleName" | Out-Null

    # Add the block rule
    $result = & netsh advfirewall firewall add rule `
        name="$ruleName" `
        dir=in `
        action=block `
        protocol=$($rule.Protocol) `
        localport=$($rule.Port) 2>&1

    if ($LASTEXITCODE -eq 0) {
        Write-Log "Firewall rule created: BLOCK $($rule.Protocol)/$($rule.Port) ($($rule.Name))"
    } else {
        Write-Log "Failed to create rule for $($rule.Name): $result" "WARN"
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
            Write-Log "Could not disable service ${svc}: $_" "WARN"
        }
    } else {
        Write-Log "Service not found (skipping): $svc"
    }
}

# ─────────────────────────────────────────────
# 4. LOCAL USER ACCOUNT HARDENING
#    Uses WMI (Win32_UserAccount) — compatible with PS 2.0
# ─────────────────────────────────────────────

Write-Log "--- Hardening Local User Accounts ---"

# Disable Guest account via net user (most reliable on 2008)
& net user Guest /active:no 2>&1 | Out-Null
Write-Log "Guest account disabled."

# Get all local users via WMI
$localUsers = Get-WmiObject -Class Win32_UserAccount -Filter "LocalAccount=True AND Disabled=False"

# Get members of local Administrators group via WMI
$adminGroup  = Get-WmiObject -Class Win32_GroupUser -Filter "GroupComponent=`"Win32_Group.Domain='$env:COMPUTERNAME',Name='Administrators'`""
$adminNames  = @()
foreach ($member in $adminGroup) {
    # Extract username from the PartComponent string
    if ($member.PartComponent -match 'Name="([^"]+)"') {
        $adminNames += $Matches[1]
    }
}

foreach ($user in $localUsers) {
    $userName = $user.Name

    # Skip accounts we want to keep
    if ($accountsToKeep -contains $userName) {
        Write-Log "Keeping account (in keep list): $userName"
        continue
    }

    # Keep if they're an admin
    if ($adminNames -contains $userName) {
        Write-Log "Kept admin user: $userName"
        continue
    }

    # Disable the account via net user
    $result = & net user $userName /active:no 2>&1
    if ($LASTEXITCODE -eq 0) {
        Write-Log "Disabled non-admin local user: $userName"
    } else {
        Write-Log "Could not disable user ${userName}: $result" "WARN"
    }
}

# Optional: Rename the Administrator account (uncomment to enable)
# & net user Administrator /comment:"" 2>&1 | Out-Null
# & wmic useraccount where "Name='Administrator'" rename SrvAdmin 2>&1 | Out-Null
# Write-Log "Administrator account renamed to SrvAdmin."

# ─────────────────────────────────────────────
# 5. PASSWORD POLICY (secedit — works on 2008)
# ─────────────────────────────────────────────

Write-Log "--- Applying Password Policy ---"

$secCfg = @"
[Unicode]
Unicode=yes
[System Access]
MinimumPasswordLength = 14
PasswordComplexity = 1
MaximumPasswordAge = 90
MinimumPasswordAge = 1
PasswordHistorySize = 24
LockoutBadCount = 5
ResetLockoutCount = 30
LockoutDuration = 30
[Version]
signature="`$CHICAGO`$"
Revision=1
"@

$tmpInf = "$env:TEMP\sec_policy.inf"
$tmpDb  = "$env:TEMP\sec_policy.sdb"

try {
    $secCfg | Out-File -FilePath $tmpInf -Encoding Unicode
    & secedit /configure /db $tmpDb /cfg $tmpInf /quiet
    Write-Log "Password and lockout policy applied."
} catch {
    Write-Log "Could not apply password policy: $_" "WARN"
} finally {
    Remove-Item $tmpInf -ErrorAction SilentlyContinue
    Remove-Item $tmpDb  -ErrorAction SilentlyContinue
}

# ─────────────────────────────────────────────
# 6. DISABLE AUTORUN / AUTOPLAY
# ─────────────────────────────────────────────

Write-Log "--- Disabling AutoRun / AutoPlay ---"

$autoRunPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"
if (-not (Test-Path $autoRunPath)) {
    New-Item -Path $autoRunPath -Force | Out-Null
}
Set-ItemProperty -Path $autoRunPath -Name "NoDriveTypeAutoRun" -Value 0xFF -Type DWord
Write-Log "AutoRun disabled for all drive types."

# ─────────────────────────────────────────────
# 7. AUDIT POLICY (auditpol — available on 2008)
# ─────────────────────────────────────────────

Write-Log "--- Configuring Audit Policies ---"

$auditCategories = @(
    "Logon/Logoff",
    "Account Logon",
    "Account Management",
    "Policy Change",
    "Privilege Use",
    "System",
    "Object Access"
)

foreach ($cat in $auditCategories) {
    & auditpol /set /category:"$cat" /success:enable /failure:enable | Out-Null
    Write-Log "Audit enabled: $cat (success + failure)"
}

# ─────────────────────────────────────────────
# 8. DISABLE LLMNR AND NETBIOS
# ─────────────────────────────────────────────

Write-Log "--- Disabling LLMNR and NetBIOS ---"

# Disable LLMNR via registry
$dnsPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient"
if (-not (Test-Path $dnsPath)) {
    New-Item -Path $dnsPath -Force | Out-Null
}
Set-ItemProperty -Path $dnsPath -Name "EnableMulticast" -Value 0 -Type DWord
Write-Log "LLMNR disabled."

# Disable NetBIOS over TCP/IP on all adapters via WMI
$adapters = Get-WmiObject -Class Win32_NetworkAdapterConfiguration | Where-Object { $_.IPEnabled -eq $true }
foreach ($adapter in $adapters) {
    $result = $adapter.SetTcpipNetbios(2)  # 2 = Disabled
    if ($result.ReturnValue -eq 0) {
        Write-Log "NetBIOS disabled on adapter: $($adapter.Description)"
    } else {
        Write-Log "Could not disable NetBIOS on adapter $($adapter.Description) (code $($result.ReturnValue))" "WARN"
    }
}

# ─────────────────────────────────────────────
# 9. WINDOWS UPDATE — ENABLE AUTOMATIC UPDATES
# ─────────────────────────────────────────────

Write-Log "--- Enabling Automatic Windows Updates ---"

$wuPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU"
if (-not (Test-Path $wuPath)) {
    New-Item -Path $wuPath -Force | Out-Null
}
Set-ItemProperty -Path $wuPath -Name "NoAutoUpdate"          -Value 0 -Type DWord
Set-ItemProperty -Path $wuPath -Name "AUOptions"             -Value 4 -Type DWord  # Auto download + schedule
Set-ItemProperty -Path $wuPath -Name "ScheduledInstallDay"   -Value 0 -Type DWord  # Every day
Set-ItemProperty -Path $wuPath -Name "ScheduledInstallTime"  -Value 3 -Type DWord  # 3am
Write-Log "Automatic updates enabled (daily at 3am)."

# ─────────────────────────────────────────────
# 10. HARDEN RDP SETTINGS
# ─────────────────────────────────────────────

Write-Log "--- Hardening RDP Settings ---"

$rdpPath = "HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"

if (Test-Path $rdpPath) {
    # Require Network Level Authentication (NLA)
    Set-ItemProperty -Path $rdpPath -Name "UserAuthentication" -Value 1
    Write-Log "RDP: Network Level Authentication (NLA) required."

    # Set minimum encryption to High (level 3)
    Set-ItemProperty -Path $rdpPath -Name "MinEncryptionLevel" -Value 3
    Write-Log "RDP: Minimum encryption set to High."

    # Disable clipboard redirection (reduces data exfiltration risk)
    Set-ItemProperty -Path $rdpPath -Name "fDisableClip" -Value 1
    Write-Log "RDP: Clipboard redirection disabled."
} else {
    Write-Log "RDP registry path not found — RDP may not be configured on this server." "WARN"
}

# ─────────────────────────────────────────────
# 11. ADDITIONAL REGISTRY HARDENING
# ─────────────────────────────────────────────

Write-Log "--- Applying Additional Registry Hardening ---"

# Disable anonymous enumeration of SAM accounts and shares
$lsaPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"
Set-ItemProperty -Path $lsaPath -Name "RestrictAnonymousSAM" -Value 1 -Type DWord
Set-ItemProperty -Path $lsaPath -Name "RestrictAnonymous"    -Value 1 -Type DWord
Write-Log "Anonymous SAM enumeration restricted."

# Disable sending LM and NTLMv1 hashes (enforce NTLMv2)
Set-ItemProperty -Path $lsaPath -Name "LmCompatibilityLevel" -Value 5 -Type DWord
Write-Log "NTLM: LmCompatibilityLevel set to 5 (NTLMv2 only)."

# Disable null session pipes and shares
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters" `
    -Name "RestrictNullSessAccess" -Value 1 -Type DWord
Write-Log "Null session access restricted."

# Disable Windows Script Host (reduces script-based attack surface)
$wshPath = "HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings"
if (-not (Test-Path $wshPath)) { New-Item -Path $wshPath -Force | Out-Null }
Set-ItemProperty -Path $wshPath -Name "Enabled" -Value 0 -Type DWord
Write-Log "Windows Script Host disabled."

# ─────────────────────────────────────────────
# DONE
# ─────────────────────────────────────────────

Write-Log "===== Hardening Complete ====="
Write-Log "Log saved to: $LogFile"
Write-Host ""
Write-Host "[!] A REBOOT is recommended to apply all changes." -ForegroundColor Yellow
Write-Host "[i] Review the log at: $LogFile" -ForegroundColor Cyan
Write-Host ""
Write-Host "REMINDER: Windows Server 2008/2008 R2 is End-of-Life (Jan 2020)." -ForegroundColor Red
Write-Host "          No further security patches are available from Microsoft." -ForegroundColor Red
Write-Host "          Upgrade to a supported OS as soon as possible."           -ForegroundColor Red
