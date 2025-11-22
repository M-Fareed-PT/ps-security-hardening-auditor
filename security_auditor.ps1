<#
.SYNOPSIS
    Local Windows security posture auditor.

.DESCRIPTION
    Checks firewall status, Defender status, RDP exposure, SMBv1, and basic
    password policy settings. Outputs a simple security score and recommendations.

.NOTES
    Author  : Fareed
    Version : 1.0
#>

[CmdletBinding()]
param(
    [string]$ExportPath = ".\reports\security_audit_{0}.txt" -f (Get-Date -Format 'yyyyMMdd_HHmmss')
)

if (-not (Test-Path '.\reports')) {
    New-Item -ItemType Directory -Path '.\reports' | Out-Null
}

$audit = @()

# Firewall
try {
    $fwProfiles = Get-NetFirewallProfile -ErrorAction Stop
    $fwEnabled = $fwProfiles | Where-Object { $_.Enabled -eq 'True' }
    $audit += [PSCustomObject]@{
        Category = 'Firewall'
        Item     = 'Firewall Enabled on all profiles'
        Status   = if ($fwProfiles.Count -eq $fwEnabled.Count) { 'OK' } else { 'WARN' }
        Details  = "Enabled on $($fwEnabled.Count) / $($fwProfiles.Count) profiles"
    }
} catch {
    $audit += [PSCustomObject]@{
        Category = 'Firewall'
        Item     = 'Firewall status'
        Status   = 'UNKNOWN'
        Details  = $_.Exception.Message
    }
}

# Windows Defender (basic check)
try {
    $def = Get-MpComputerStatus -ErrorAction Stop
    $audit += [PSCustomObject]@{
        Category = 'Defender'
        Item     = 'Real-time protection'
        Status   = if ($def.RealTimeProtectionEnabled) { 'OK' } else { 'WARN' }
        Details  = "RealTimeProtectionEnabled = $($def.RealTimeProtectionEnabled)"
    }
} catch {
    $audit += [PSCustomObject]@{
        Category = 'Defender'
        Item     = 'Defender status'
        Status   = 'UNKNOWN'
        Details  = $_.Exception.Message
    }
}

# RDP exposure
try {
    $rdpKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    $val = Get-ItemProperty -Path $rdpKey -Name 'fDenyTSConnections' -ErrorAction Stop
    $rdpEnabled = ($val.fDenyTSConnections -eq 0)
    $audit += [PSCustomObject]@{
        Category = 'RDP'
        Item     = 'Remote Desktop enabled'
        Status   = if ($rdpEnabled) { 'WARN' } else { 'OK' }
        Details  = "fDenyTSConnections = $($val.fDenyTSConnections)"
    }
} catch {
    $audit += [PSCustomObject]@{
        Category = 'RDP'
        Item     = 'RDP status'
        Status   = 'UNKNOWN'
        Details  = $_.Exception.Message
    }
}

# SMBv1
try {
    $smb = Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction Stop
    $smbEnabled = ($smb.State -eq 'Enabled')
    $audit += [PSCustomObject]@{
        Category = 'SMB'
        Item     = 'SMBv1 enabled'
        Status   = if ($smbEnabled) { 'WARN' } else { 'OK' }
        Details  = "State = $($smb.State)"
    }
} catch {
    $audit += [PSCustomObject]@{
        Category = 'SMB'
        Item     = 'SMBv1 status'
        Status   = 'UNKNOWN'
        Details  = $_.Exception.Message
    }
}

# Password policy (local)
try {
    $netAccounts = net accounts
    $minLen = ($netAccounts | Select-String 'Minimum password length').ToString().Split(':')[-1].Trim()
    $maxAge = ($netAccounts | Select-String 'Maximum password age').ToString().Split(':')[-1].Trim()
    $audit += [PSCustomObject]@{
        Category = 'PasswordPolicy'
        Item     = 'Minimum password length'
        Status   = if ([int]$minLen -ge 10) { 'OK' } else { 'WARN' }
        Details  = "Minimum length = $minLen"
    }
    $audit += [PSCustomObject]@{
        Category = 'PasswordPolicy'
        Item     = 'Maximum password age'
        Status   = 'INFO'
        Details  = "Maximum age = $maxAge"
    }
} catch {
    $audit += [PSCustomObject]@{
        Category = 'PasswordPolicy'
        Item     = 'Local password policy'
        Status   = 'UNKNOWN'
        Details  = $_.Exception.Message
    }
}

Write-Host "[+] Security audit summary:" -ForegroundColor Cyan
$audit | Format-Table -AutoSize

# Security score (simple)
$okCount   = ($audit | Where-Object { $_.Status -eq 'OK' }).Count
$warnCount = ($audit | Where-Object { $_.Status -eq 'WARN' }).Count
$total     = $audit.Count

$score = if ($total -gt 0) {
    [Math]::Round((($okCount / $total) * 100), 1)
} else { 0 }

Write-Host "`n[+] Security score: $score% (OK: $okCount, WARN: $warnCount, TOTAL: $total)" -ForegroundColor Green

# Export
$auditText = @()
$auditText += "==== SECURITY AUDIT REPORT ===="
$auditText += "Generated: $(Get-Date)"
$auditText += ""
$audit | ForEach-Object {
    $auditText += "[{0}] {1} - {2} ({3})" -f $_.Category, $_.Item, $_.Status, $_.Details
}
$auditText += ""
$auditText += "Security score: $score%"

$auditText | Set-Content -Path $ExportPath -Encoding UTF8
Write-Host "`n[+] Report written to $ExportPath" -ForegroundColor Green
