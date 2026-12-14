<#
.SYNOPSIS
    Concurrent WinRM / PowerShell Remoting Fleet Runner for NemesIIS-Triage.

.DESCRIPTION
    Runs NemesIIS-Triage.ps1 in strictly read-only mode across multiple Windows Servers
    concurrently via WinRM (Invoke-Command -ThrottleLimit), collects structured JSON results
    back to the admin workstation without writing files to remote hosts, and outputs a
    consolidated NemesIIS_Summary.csv + per-host JSON files.

.PARAMETER ComputerName
    One or more server hostnames or IP addresses to scan via WinRM.

.PARAMETER ServerListFile
    Path to a plain-text file containing one server hostname/IP per line (# comments ignored).

.PARAMETER OutputDir
    Local or UNC folder to save the consolidated NemesIIS_Summary.csv and per-host JSON files.
    Defaults to .\FleetReports.

.PARAMETER ThrottleLimit
    Maximum number of concurrent WinRM sessions. Defaults to 10.

.PARAMETER Credential
    Optional PSCredential for WinRM authentication.

.EXAMPLE
    .\Invoke-FleetTriage.ps1 -ComputerName WEB01,WEB02,APP01

.EXAMPLE
    .\Invoke-FleetTriage.ps1 -ServerListFile .\servers.txt -ThrottleLimit 15 -OutputDir "\\FileServer\IT\FleetReports"
#>

[CmdletBinding()]
param(
    [string[]]$ComputerName,
    [string]$ServerListFile,
    [string]$OutputDir,
    [int]$ThrottleLimit = 10,
    [System.Management.Automation.PSCredential]$Credential
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'

$ScriptDir  = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $ScriptDir) { $ScriptDir = (Get-Location).Path }
$TriagePath = Join-Path $ScriptDir 'NemesIIS-Triage.ps1'
if (-not (Test-Path $TriagePath)) {
    throw "Cannot find NemesIIS-Triage.ps1 in $ScriptDir"
}
if (-not $OutputDir) { $OutputDir = Join-Path $ScriptDir 'FleetReports' }

# Build target server list
$targets = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
if ($ComputerName) {
    foreach ($c in $ComputerName) {
        $trim = $c.Trim()
        if ($trim) { [void]$targets.Add($trim) }
    }
}
if ($ServerListFile) {
    if (-not (Test-Path $ServerListFile)) { throw "ServerListFile not found: $ServerListFile" }
    Get-Content -Path $ServerListFile | ForEach-Object {
        $line = $_.Trim()
        if ($line -and (-not $line.StartsWith('#'))) { [void]$targets.Add($line) }
    }
}

if ($targets.Count -eq 0) {
    Write-Warning 'No target servers provided. Use -ComputerName or -ServerListFile.'
    exit 1
}

if (-not (Test-Path $OutputDir)) {
    New-Item -Path $OutputDir -ItemType Directory -Force | Out-Null
}

function Protect-FleetCsvCell {
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return '' }
    $str = [string]$Value
    if ($str.Length -gt 0 -and $str[0] -in @('=', '+', '-', '@', "`t", "`r")) { return "'" + $str }
    return $str
}

Write-Host "=== NemesIIS-Triage Concurrent WinRM Fleet Runner ===" -ForegroundColor Cyan
Write-Host "Targets        : $($targets.Count) server(s)"
Write-Host "ThrottleLimit  : $ThrottleLimit"
Write-Host "Output Folder  : $OutputDir"
Write-Host "Mode           : Read-Only (zero disk writes on remote hosts)`n"

# Read NemesIIS-Triage.ps1 source and pass to remote hosts to execute in-memory
$scriptContent = [System.IO.File]::ReadAllText($TriagePath, [System.Text.Encoding]::UTF8)

$remoteRunner = {
    param([string]$SourceCode)
    $ErrorActionPreference = 'Continue'
    # Strip the execution entrypoint block so we can invoke Invoke-NemesIISTriage directly and return its object
    $marker = '#region Execution Entrypoint (Headless CLI or WinForms GUI)'
    $idx = $SourceCode.IndexOf($marker)
    $libCode = if ($idx -gt 0) { $SourceCode.Substring(0, $idx) } else { $SourceCode }
    $sb = [scriptblock]::Create($libCode)
    . $sb
    $res = Invoke-NemesIISTriage
    return ($res | ConvertTo-Json -Depth 5 -Compress)
}

$invokeParams = @{
    ComputerName  = @($targets)
    ScriptBlock   = $remoteRunner
    ArgumentList  = @($scriptContent)
    ThrottleLimit = $ThrottleLimit
    ErrorVariable = 'winrmErrors'
    ErrorAction   = 'SilentlyContinue'
}
if ($Credential) { $invokeParams['Credential'] = $Credential }

$rawResults = @(Invoke-Command @invokeParams)

$summaryRows = New-Object System.Collections.Generic.List[PSCustomObject]
$utf8Bom     = New-Object System.Text.UTF8Encoding($true)
$stamp       = (Get-Date).ToString('yyyyMMdd_HHmmss')

foreach ($raw in $rawResults) {
    try {
        $obj = $raw | ConvertFrom-Json
        $jsonFile = Join-Path $OutputDir "$($obj.Hostname)_NemesIIS_$stamp.json"
        [System.IO.File]::WriteAllText($jsonFile, ($obj | ConvertTo-Json -Depth 5), $utf8Bom)

        $summaryRows.Add([PSCustomObject]@{
            ScanTime        = Protect-FleetCsvCell $obj.ScanTime
            Hostname        = Protect-FleetCsvCell $obj.Hostname
            IPAddress       = Protect-FleetCsvCell $obj.IPAddress
            ServerCategory  = Protect-FleetCsvCell $obj.ServerCategory
            W3SVCStatus     = Protect-FleetCsvCell $obj.W3SVCStatus
            AspNetFeatures  = Protect-FleetCsvCell $obj.AspNetFeatures
            Http2Http3      = Protect-FleetCsvCell $obj.Http2Http3
            OverallStatus   = Protect-FleetCsvCell $obj.OverallStatus
            HostIoCCount    = $obj.HostIoCCount
            LogMatchCount   = $obj.LogMatchCount
            StaticKeyCount  = $obj.StaticKeyCount
            InstalledKBs    = Protect-FleetCsvCell $obj.InstalledKBs
            PatchesComplete = $obj.PatchesComplete
            PendingReboot   = $obj.PendingReboot
            LastBoot        = Protect-FleetCsvCell $obj.LastBoot
        })
    } catch {
        Write-Warning "Failed to parse result from remote host: $($_.Exception.Message)"
    }
}

foreach ($err in $winrmErrors) {
    $failedHost = if ($err.TargetObject) { [string]$err.TargetObject } else { 'Unknown' }
    $summaryRows.Add([PSCustomObject]@{
        ScanTime        = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        Hostname        = Protect-FleetCsvCell $failedHost
        IPAddress       = ''
        ServerCategory  = ''
        W3SVCStatus     = ''
        AspNetFeatures  = ''
        Http2Http3      = ''
        OverallStatus   = 'WINRM_ERROR'
        HostIoCCount    = ''
        LogMatchCount   = ''
        StaticKeyCount  = ''
        InstalledKBs    = ''
        PatchesComplete = ''
        PendingReboot   = ''
        LastBoot        = Protect-FleetCsvCell $err.Exception.Message
    })
}

$csvPath = Join-Path $OutputDir "NemesIIS_Fleet_Summary_$stamp.csv"
if ($summaryRows.Count -gt 0) {
    $csvLines = @($summaryRows | ConvertTo-Csv -NoTypeInformation)
    [System.IO.File]::WriteAllLines($csvPath, $csvLines, $utf8Bom)
    $summaryRows | Format-Table Hostname, ServerCategory, W3SVCStatus, OverallStatus, HostIoCCount, PatchesComplete, PendingReboot -AutoSize
    Write-Host "`nFleet summary CSV saved to: $csvPath" -ForegroundColor Green
} else {
    Write-Warning 'No results collected. Verify WinRM is enabled on target servers.'
}
