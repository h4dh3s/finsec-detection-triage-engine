# Collect-HostDLPContext.ps1 - Enriches Purview DLP alerts with AD & local endpoint artifacts
param(
    [Parameter(Mandatory=$true)][string]$SamAccountName,
    [int]$LookbackHours = 12
)

$StartTime = (Get-Date).AddHours(-$LookbackHours)

# 1. Check AD Department, Title, and Privileged/Finance Group Membership
$User = Get-ADUser -Identity $SamAccountName -Properties Department, Title, MemberOf, WhenCreated -ErrorAction SilentlyContinue
$SensitiveGroups = ($User.MemberOf | Where-Object { $_ -match "Finance|CoreBanking|VIP|Admin|Database" }) -join "; "

# 2. Check recent archive/staging tool execution (7z, WinRAR, rclone, curl) via Event ID 4688
$StagingProcs = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688; StartTime=$StartTime} -ErrorAction SilentlyContinue |
    Where-Object { $_.Properties[1].Value -eq $SamAccountName -and $_.Properties[5].Value -match "7z|rar|zip|rclone|curl|powershell" } |
    Select-Object -First 10 TimeCreated, @{Name="NewProcess";Expression={$_.Properties[5].Value}}, @{Name="CommandLine";Expression={$_.Properties[8].Value}}

@{
    User             = $SamAccountName
    Department       = $User.Department
    Title            = $User.Title
    SensitiveGroups  = $SensitiveGroups
    StagingProcesses = $StagingProcs
} | ConvertTo-Json -Depth 4
