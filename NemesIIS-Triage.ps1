<#
.SYNOPSIS
    NemesIIS-Triage — Forensics-Safe, Zero-Dependency Triage & Patch Verification Tool
    for CVE-2026-142748 (NemesIIS) & CVE-2026-105519 (December 2026 IIS OOB).

.DESCRIPTION
    Read-only PowerShell 5.1+ GUI & CLI triage toolkit designed for Blue Teams, DFIR,
    and Windows Sysadmins responding to NemesIIS (CVE-2026-142748) and the companion
    December 10, 2026 out-of-band IIS update (CVE-2026-105519).

    STRICTLY READ-ONLY & HARDENED:
      - Never restarts, shuts down, disconnects, scans with Defender, patches, or deletes files.
      - Never prints or exports plaintext ASP.NET machineKey secrets.
      - XXE-safe XML parsing (DtdProcessing = Prohibit, XmlResolver = null).
      - HTML output XSS-encoded; CSV cells sanitized against Excel formula injection.
      - Optional -NoFileOutput switch for strict zero-disk-write DFIR triage.

.PARAMETER Headless
    Run in non-interactive CLI mode (ideal for automation / RMM / PsExec).

.PARAMETER Demo
    Run in safe simulation mode with realistic mock findings (does not inspect live host IoCs).

.PARAMETER NoFileOutput
    Strict DFIR zero-disk-write mode: displays results in GUI/CLI without writing HTML, JSON, or CSV.

.PARAMETER OutputDir
    Directory to save HTML reports, JSON output, and NemesIIS_Summary.csv. Defaults to .\Reports.

.PARAMETER IoCFile
    Optional path to an external iocs.json file to override/extend built-in IoC definitions.
#>

[CmdletBinding()]
param(
    [switch]$Headless,
    [switch]$Demo,
    [switch]$NoFileOutput,
    [string]$OutputDir,
    [string]$PatchesDir,
    [string]$IoCFile
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'

$ToolVersion = '1.5.1'
$ScriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $ScriptDir) { $ScriptDir = (Get-Location).Path }
if (-not $OutputDir)  { $OutputDir  = Join-Path $ScriptDir 'Reports' }
if (-not $PatchesDir) { $PatchesDir = Join-Path $ScriptDir 'Patches' }

#region IoC & Patch Configuration (Built-in defaults + optional external iocs.json)

$IoCConfig = [ordered]@{
    DefenderCutoffDate   = [datetime]'2026-12-02 00:00:00'
    WebshellCutoffDate   = [datetime]'2026-12-08 00:00:00'
    ProcessLogCutoffDate = [datetime]'2026-12-08 00:00:00'
    WebshellExtensions   = @('.aspx', '.ashx', '.asmx')
    RansomwareExtensions = @('.sorry', '.rox')
    TempDirectories      = @('C:\Windows\Temp', 'C:\ProgramData', 'C:\Users\Public')
    TempExactFilenames   = @('svc.exe', 'winsvc.exe', 'v8agent.exe', 'p.ps1', 's.b64', 'avkiller_2d.zip', 'winmm.dll')
    TempPrefixRegex      = '^o_'
    KnownMaliciousSHA256 = @(
        '958313a5d79f9746dfc993f86b27f14a5b1afde8828c4ce6b1a250317eb2a93e',
        '64e12790ce9c2034a88f5ab07bbce5ff7f44a0709e06b908a52df239b0ab8cdb'
    )
    SuspiciousTasks      = @('WinComponent', 'WinUpdate', 'WinWatchdog')
    SuspiciousRunRegex   = 'WinComponent|WinUpdate|WinWatchdog|winsvc|v8agent'
    LogExploitPatterns   = @('NEMESIIS', '%E2%80%9C', '%E2%80%9D', '%E2%80%A8', '%25E2%2580%259C', '%25E2%2580%259D', '%25E2%2580%25A8', '/.../', 'WinSxS', '/(X(')
    SuspiciousW3wpChilds = @('cmd.exe', 'powershell.exe', 'pwsh.exe', 'certutil.exe', 'bitsadmin.exe', 'rundll32.exe', 'whoami.exe', 'hostname.exe', 'ipconfig.exe', 'cscript.exe', 'wscript.exe')
}

$defaultIocJson = Join-Path $ScriptDir 'iocs.json'
$activeIocPath = if ($IoCFile) { $IoCFile } elseif (Test-Path $defaultIocJson) { $defaultIocJson } else { $null }
if ($activeIocPath -and (Test-Path $activeIocPath)) {
    try {
        $ext = Get-Content -Path $activeIocPath -Raw -ErrorAction Stop | ConvertFrom-Json
        if ($ext.DefenderCutoffDate)   { $IoCConfig.DefenderCutoffDate   = [datetime]$ext.DefenderCutoffDate }
        if ($ext.WebshellCutoffDate)   { $IoCConfig.WebshellCutoffDate   = [datetime]$ext.WebshellCutoffDate }
        if ($ext.ProcessLogCutoffDate) { $IoCConfig.ProcessLogCutoffDate = [datetime]$ext.ProcessLogCutoffDate }
        if ($ext.WebshellExtensions)   { $IoCConfig.WebshellExtensions   = @($ext.WebshellExtensions) }
        if ($ext.RansomwareExtensions) { $IoCConfig.RansomwareExtensions = @($ext.RansomwareExtensions) }
        if ($ext.TempDirectories)      { $IoCConfig.TempDirectories      = @($ext.TempDirectories) }
        if ($ext.TempExactFilenames)   { $IoCConfig.TempExactFilenames   = @($ext.TempExactFilenames) }
        if ($ext.TempPrefixRegex)      { $IoCConfig.TempPrefixRegex      = [string]$ext.TempPrefixRegex }
        if ($ext.KnownMaliciousSHA256) { $IoCConfig.KnownMaliciousSHA256 = @($ext.KnownMaliciousSHA256 | ForEach-Object { ([string]$_).ToLower() }) }
        if ($ext.SuspiciousTasks)      { $IoCConfig.SuspiciousTasks      = @($ext.SuspiciousTasks) }
        if ($ext.SuspiciousRunRegex)   { $IoCConfig.SuspiciousRunRegex   = [string]$ext.SuspiciousRunRegex }
        if ($ext.LogExploitPatterns)   { $IoCConfig.LogExploitPatterns   = @($ext.LogExploitPatterns) }
        if ($ext.SuspiciousW3wpChilds) { $IoCConfig.SuspiciousW3wpChilds = @($ext.SuspiciousW3wpChilds) }
    } catch {
        $null = $_
    }
}

#endregion

#region Security & Helper Functions

function Test-IsAdministrator {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($id)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        $null = $_
        return $false
    }
}

function ConvertTo-HtmlSafe {
    param([string]$Text)
    if ($null -eq $Text) { return '' }
    return [System.Net.WebUtility]::HtmlEncode($Text)
}

function Protect-CsvCell {
    <#
    .SYNOPSIS
        Prevents Excel CSV Formula Injection (CWE-1236) by prefixing dangerous leading characters.
    #>
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return '' }
    $str = [string]$Value
    if ($str.Length -gt 0 -and $str[0] -in @('=', '+', '-', '@', "`t", "`r")) {
        return "'" + $str
    }
    return $str
}

function Read-XmlSafe {
    <#
    .SYNOPSIS
        XXE-hardened XML loader: prohibits DTD processing and disables external XmlResolver.
    #>
    param([Parameter(Mandatory)][string]$Path)
    $settings = New-Object System.Xml.XmlReaderSettings
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver   = $null
    $settings.IgnoreComments = $true

    $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    $reader = [System.Xml.XmlReader]::Create($fs, $settings)
    try {
        $doc = New-Object System.Xml.XmlDocument
        $doc.XmlResolver = $null
        $doc.Load($reader)
        return $doc
    } finally {
        $reader.Dispose()
        $fs.Dispose()
    }
}

function Get-DotNetVersionInfo {
    $result = [ordered]@{
        Release     = $null
        VersionText = 'Not detected'
        MajorTag    = 'Unknown'
    }
    try {
        $ndp = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction Stop
        if ($null -ne $ndp.Release) {
            $rel = [int]$ndp.Release
            $result.Release = $rel
            if ($rel -ge 533320)     { $result.VersionText = "4.8.1 (Release $rel)"; $result.MajorTag = '4.8.1' }
            elseif ($rel -ge 528040) { $result.VersionText = "4.8 (Release $rel)";   $result.MajorTag = '4.8' }
            elseif ($rel -ge 461808) { $result.VersionText = "4.7.2 (Release $rel)"; $result.MajorTag = '4.7.2' }
            elseif ($rel -ge 461308) { $result.VersionText = "4.7.1 (Release $rel)"; $result.MajorTag = '4.7.1' }
            elseif ($rel -ge 460798) { $result.VersionText = "4.7 (Release $rel)";   $result.MajorTag = '4.7' }
            elseif ($rel -ge 394802) { $result.VersionText = "4.6.2 (Release $rel)"; $result.MajorTag = '4.6.2' }
            else                     { $result.VersionText = "4.6.1 or earlier (Release $rel)"; $result.MajorTag = 'Legacy' }
        }
    } catch {
        $null = $_
        $result.VersionText = 'Not installed / unreadable'
    }
    return [PSCustomObject]$result
}

function Get-SystemWebDllVersion {
    $dllPaths = @(
        "$env:SystemRoot\Microsoft.NET\Framework\v2.0.50727\System.Web.dll",
        "$env:SystemRoot\Microsoft.NET\Framework64\v2.0.50727\System.Web.dll",
        "$env:SystemRoot\Microsoft.NET\Framework\v4.0.30319\System.Web.dll",
        "$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll"
    )
    $found = New-Object System.Collections.Generic.List[string]
    foreach ($p in $dllPaths) {
        if (Test-Path $p) {
            try {
                $ver = (Get-Item -Path $p -ErrorAction Stop).VersionInfo.FileVersion
                $short = $p -replace [regex]::Escape("$env:SystemRoot\Microsoft.NET\"), ''
                $found.Add("$short -> $ver")
            } catch { $null = $_ }
        }
    }
    return @($found)
}

function Get-Http2Http3Exposure {
    <#
    .SYNOPSIS
        Read-only check for IIS2Bleed (CVE-2026-145705) http.sys HTTP/2 & HTTP/3 exposure.
        By default on Server 2016+, HTTP/2 is enabled unless EnableHttp2Tls=0 and EnableHttp2Cleartext=0.
        On Server 2022/2025, HTTP/3 can be enabled via EnableHttp3=1.
    #>
    $regPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
    $http2Tls = $true
    $http2Clr = $true
    $http3    = $false

    if (Test-Path $regPath) {
        try {
            $props = Get-ItemProperty -Path $regPath -ErrorAction Stop
            if ($null -ne $props.PSObject.Properties['EnableHttp2Tls'] -and [int]$props.EnableHttp2Tls -eq 0) { $http2Tls = $false }
            if ($null -ne $props.PSObject.Properties['EnableHttp2Cleartext'] -and [int]$props.EnableHttp2Cleartext -eq 0) { $http2Clr = $false }
            if ($null -ne $props.PSObject.Properties['EnableHttp3'] -and [int]$props.EnableHttp3 -eq 1) { $http3 = $true }
        } catch { $null = $_ }
    }

    $exposed = ($http2Tls -or $http2Clr -or $http3)
    $protoList = @()
    if ($http2Tls) { $protoList += 'HTTP/2 (TLS)' }
    if ($http2Clr) { $protoList += 'HTTP/2 (Cleartext)' }
    if ($http3)    { $protoList += 'HTTP/3 (QUIC)' }
    $statusText = if ($protoList.Count -gt 0) { "Enabled: $($protoList -join ', ')" } else { 'HTTP/2 & HTTP/3 Disabled' }

    return [PSCustomObject]@{
        Exposed    = $exposed
        Http2Tls   = $http2Tls
        Http2Clr   = $http2Clr
        Http3      = $http3
        StatusText = $statusText
    }
}

function Get-AspNetMachineKeySnippet {
    <#
    .SYNOPSIS
        Generates a cryptographically secure ASP.NET <machineKey> XML snippet (HMACSHA256 + AES)
        using RNGCryptoServiceProvider. Strictly read-only — never modifies web.config.
    #>
    $rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
    try {
        $valBytes = New-Object byte[] 64  # 128 hex chars for HMACSHA256
        $decBytes = New-Object byte[] 32  # 64 hex chars for AES-256
        $rng.GetBytes($valBytes)
        $rng.GetBytes($decBytes)
        $valHex = ([System.BitConverter]::ToString($valBytes) -replace '-', '')
        $decHex = ([System.BitConverter]::ToString($decBytes) -replace '-', '')
        return "<machineKey validationKey=`"$valHex`" decryptionKey=`"$decHex`" validation=`"HMACSHA256`" decryption=`"AES`" />"
    } finally {
        $rng.Dispose()
    }
}

function Get-ServerVersionCategory {
    param([string]$Caption, [string]$BuildNumber)
    if ($Caption -match '2025') { return 'Server 2025' }
    if ($Caption -match '2022') { return 'Server 2022' }
    if ($Caption -match '2019') { return 'Server 2019' }
    if ($Caption -match '2016') { return 'Server 2016' }
    if ($Caption -match '2012|2008|2003') { return 'Server 2012 or below' }
    if ($Caption -match 'Server') {
        switch -Regex ($BuildNumber) {
            '^26100' { return 'Server 2025' }
            '^20348' { return 'Server 2022' }
            '^17763' { return 'Server 2019' }
            '^14393' { return 'Server 2016' }
            '^9600|^9200|^7601|^7600|^600' { return 'Server 2012 or below' }
        }
    }
    return "Other ($Caption)"
}

function Get-RequiredKBs {
    param([string]$ServerCategory, [string]$DotNetTag)
    switch ($ServerCategory) {
        'Server 2025' {
            return [PSCustomObject]@{
                Supported      = $true
                DotNetKBs      = @('KB5137282')
                WindowsKBs     = @('KB5143580')
                Note           = 'Required: KB5137282 (.NET / CVE-2026-142748) + KB5143580 (Windows OOB / CVE-2026-105519)'
                AllowSupersede = $false
            }
        }
        'Server 2022' {
            $dn = if ($DotNetTag -eq '4.8.1') { @('KB5137284') } elseif ($DotNetTag -eq '4.8') { @('KB5137287') } else { @('KB5137284','KB5137287') }
            return [PSCustomObject]@{
                Supported      = $true
                DotNetKBs      = $dn
                WindowsKBs     = @('KB5143584')
                Note           = "Required: $($dn -join ' or ') (.NET $DotNetTag) + KB5143584 (Windows OOB)"
                AllowSupersede = $false
            }
        }
        'Server 2019' {
            $dn = if ($DotNetTag -eq '4.8') { @('KB5137289') } elseif ($DotNetTag -eq '4.7.2') { @('KB5137290') } else { @('KB5137289','KB5137290') }
            return [PSCustomObject]@{
                Supported      = $true
                DotNetKBs      = $dn
                WindowsKBs     = @('KB5143582')
                Note           = "Required: $($dn -join ' or ') (.NET $DotNetTag) + KB5143582 (Windows OOB)"
                AllowSupersede = $false
            }
        }
        'Server 2016' {
            if ($DotNetTag -eq '4.8' -or $DotNetTag -eq '4.8.1') {
                return [PSCustomObject]@{
                    Supported      = $true
                    DotNetKBs      = @('KB5137295')
                    WindowsKBs     = @('KB5143581')
                    Note           = 'Required: KB5137295 (.NET 4.8) + KB5143581 (Windows OOB)'
                    AllowSupersede = $false
                }
            } else {
                return [PSCustomObject]@{
                    Supported      = $true
                    DotNetKBs      = @('KB5134786')
                    WindowsKBs     = @('KB5143581')
                    Note           = 'Required: KB5134786 (.NET 4.6.2-4.7.2 CU) + KB5143581 (Windows OOB; supersedes KB5134786)'
                    AllowSupersede = $true
                }
            }
        }
        'Server 2012 or below' {
            return [PSCustomObject]@{
                Supported      = $false
                DotNetKBs      = @()
                WindowsKBs     = @()
                Note           = 'NO OFFICIAL PATCH (EOL OS) - Disable W3SVC if unused, or isolate/WAF-protect and escalate.'
                AllowSupersede = $false
            }
        }
        default {
            return [PSCustomObject]@{
                Supported      = $false
                DotNetKBs      = @()
                WindowsKBs     = @()
                Note           = "Non-Server OS ($ServerCategory) - verify December 2026 KBs manually."
                AllowSupersede = $false
            }
        }
    }
}

function Get-InstalledKBMap {
    $kbMap = @{}
    try {
        Get-HotFix -ErrorAction SilentlyContinue | ForEach-Object {
            if ($_.HotFixID -match 'KB\d+') {
                $kbMap[$Matches[0].ToUpper()] = $_.InstalledOn
            }
        }
    } catch { $null = $_ }

    try {
        $cbsPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages'
        if (Test-Path $cbsPath) {
            Get-ChildItem -Path $cbsPath -ErrorAction SilentlyContinue | ForEach-Object {
                if ($_.PSChildName -match '(KB\d{6,8})') {
                    $id = $Matches[1].ToUpper()
                    try {
                        $props = Get-ItemProperty -Path $_.PSPath -Name CurrentState -ErrorAction SilentlyContinue
                        if ($props -and ($props.CurrentState -eq 112 -or $props.CurrentState -eq 0x70)) {
                            if (-not $kbMap.ContainsKey($id)) { $kbMap[$id] = $null }
                        }
                    } catch { $null = $_ }
                }
            }
        }
    } catch { $null = $_ }

    $uninstPaths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    foreach ($up in $uninstPaths) {
        try {
            Get-ItemProperty -Path $up -ErrorAction SilentlyContinue | ForEach-Object {
                $dn = [string]$_.DisplayName
                if ($dn -match '(KB\d{6,8})') {
                    $id = $Matches[1].ToUpper()
                    if (-not $kbMap.ContainsKey($id)) { $kbMap[$id] = $_.InstallDate }
                }
            }
        } catch { $null = $_ }
    }
    return $kbMap
}

function Test-PendingReboot {
    $reasons = New-Object System.Collections.Generic.List[string]
    try {
        if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') {
            $reasons.Add('CBS RebootPending')
        }
        if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') {
            $reasons.Add('Windows Update RebootRequired')
        }
        $sm = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name 'PendingFileRenameOperations' -ErrorAction SilentlyContinue
        if ($sm -and $sm.PendingFileRenameOperations) {
            $reasons.Add('PendingFileRenameOperations')
        }
    } catch { $null = $_ }
    return [PSCustomObject]@{
        IsPending = ($reasons.Count -gt 0)
        Reasons   = @($reasons)
    }
}

function Get-IISDirectories {
    $webRoots = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
    $logDirs  = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)

    if (Test-Path 'C:\inetpub\wwwroot')       { [void]$webRoots.Add('C:\inetpub\wwwroot') }
    if (Test-Path 'C:\inetpub\logs\LogFiles') { [void]$logDirs.Add('C:\inetpub\logs\LogFiles') }

    $appHost = "$env:SystemRoot\System32\inetsrv\config\applicationHost.config"
    if (Test-Path $appHost) {
        try {
            $cfg = Read-XmlSafe -Path $appHost
            foreach ($v in $cfg.SelectNodes('//site/application/virtualDirectory[@physicalPath]')) {
                $expanded = [Environment]::ExpandEnvironmentVariables($v.physicalPath)
                if ($expanded -and (Test-Path $expanded)) { [void]$webRoots.Add($expanded) }
            }
            foreach ($l in $cfg.SelectNodes('//logFile[@directory]')) {
                $expanded = [Environment]::ExpandEnvironmentVariables($l.directory)
                if ($expanded -and (Test-Path $expanded)) { [void]$logDirs.Add($expanded) }
            }
        } catch { $null = $_ }
    }

    return [PSCustomObject]@{
        WebRoots = @($webRoots)
        LogDirs  = @($logDirs)
    }
}

function Search-LogsForPatterns {
    param(
        [string[]]$Directories,
        [string[]]$Patterns,
        [datetime]$MinModifiedDate = [datetime]'2026-12-02 00:00:00'
    )
    $matchedFiles = New-Object System.Collections.Generic.List[string]
    $totalFilesScanned = 0

    foreach ($dir in $Directories) {
        if (-not $dir -or -not (Test-Path $dir)) { continue }
        $files = Get-ChildItem -Path $dir -Filter '*.log' -Recurse -File -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -ge $MinModifiedDate }
        foreach ($f in $files) {
            $totalFilesScanned++
            try {
                $fs = [System.IO.File]::Open($f.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
                $sr = New-Object System.IO.StreamReader($fs)
                try {
                    $found = $false
                    while ($null -ne ($line = $sr.ReadLine())) {
                        foreach ($p in $Patterns) {
                            if ($line.IndexOf($p, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
                                $found = $true
                                break
                            }
                        }
                        if ($found) { break }
                    }
                    if ($found) { $matchedFiles.Add($f.FullName) }
                } finally {
                    $sr.Dispose()
                    $fs.Dispose()
                }
            } catch { $null = $_ }
        }
    }

    return [PSCustomObject]@{
        FilesScanned = $totalFilesScanned
        MatchedFiles = @($matchedFiles)
    }
}

function Find-HistoricalW3wpSpawns {
    <#
    .SYNOPSIS
        Fast historical w3wp.exe suspicious child process hunt using native EventRecord.Properties
        (avoids slow per-event XML serialization):
          - Windows Security Event Log (Event ID 4688)
          - Microsoft-Windows-Sysmon/Operational (Event ID 1)
    #>
    param(
        [datetime]$CutoffDate,
        [string[]]$SuspiciousChildren
    )

    $hits = New-Object System.Collections.Generic.List[string]
    $sourcesChecked = New-Object System.Collections.Generic.List[string]

    # 1. Windows Security Event ID 4688 (Process Creation)
    try {
        $ev4688 = @(Get-WinEvent -FilterHashtable @{
            LogName   = 'Security'
            Id        = 4688
            StartTime = $CutoffDate
        } -MaxEvents 1500 -ErrorAction Stop)
        $sourcesChecked.Add("Security 4688 ($($ev4688.Count) events)")
        foreach ($e in $ev4688) {
            try {
                # Fast in-memory pre-filter: only parse XML if any property ends with \w3wp.exe
                $hasW3wp = $false
                foreach ($p in $e.Properties) {
                    $v = [string]$p.Value
                    if ($v -and $v.EndsWith('\w3wp.exe', [System.StringComparison]::OrdinalIgnoreCase)) {
                        $hasW3wp = $true
                        break
                    }
                }
                if (-not $hasW3wp) { continue }

                $xml = [xml]$e.ToXml()
                $data = @{}
                foreach ($d in $xml.Event.EventData.Data) {
                    if ($d.Name) { $data[$d.Name] = [string]$d.'#text' }
                }
                $parent = $data['ParentProcessName']
                if ($parent -and $parent.EndsWith('\w3wp.exe', [System.StringComparison]::OrdinalIgnoreCase)) {
                    $child = $data['NewProcessName']
                    $childLeaf = if ($child) { [System.IO.Path]::GetFileName($child).ToLower() } else { '' }
                    if ($SuspiciousChildren -contains $childLeaf) {
                        $cmd = if ($data['CommandLine']) { $data['CommandLine'] } else { '(CommandLine auditing disabled)' }
                        $hits.Add("[Security 4688] $($e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')) | Parent=w3wp.exe | Child=$childLeaf | Cmd=$cmd")
                    }
                }
            } catch { $null = $_ }
        }
    } catch {
        $null = $_
        $sourcesChecked.Add('Security 4688 (unavailable/no events)')
    }

    # 2. Sysmon Event ID 1 (Process Create) — schema-agnostic via fast pre-filter + selective XML
    try {
        $evSysmon = @(Get-WinEvent -FilterHashtable @{
            LogName   = 'Microsoft-Windows-Sysmon/Operational'
            Id        = 1
            StartTime = $CutoffDate
        } -MaxEvents 1500 -ErrorAction Stop)
        $sourcesChecked.Add("Sysmon 1 ($($evSysmon.Count) events)")
        foreach ($e in $evSysmon) {
            try {
                $hasW3wp = $false
                foreach ($p in $e.Properties) {
                    $v = [string]$p.Value
                    if ($v -and $v.EndsWith('\w3wp.exe', [System.StringComparison]::OrdinalIgnoreCase)) {
                        $hasW3wp = $true
                        break
                    }
                }
                if (-not $hasW3wp) { continue }

                $xml = [xml]$e.ToXml()
                $data = @{}
                foreach ($d in $xml.Event.EventData.Data) {
                    if ($d.Name) { $data[$d.Name] = [string]$d.'#text' }
                }
                $parent = $data['ParentImage']
                if ($parent -and $parent.EndsWith('\w3wp.exe', [System.StringComparison]::OrdinalIgnoreCase)) {
                    $child = $data['Image']
                    $childLeaf = if ($child) { [System.IO.Path]::GetFileName($child).ToLower() } else { '' }
                    if ($SuspiciousChildren -contains $childLeaf) {
                        $cmd = if ($data['CommandLine']) { $data['CommandLine'] } else { '' }
                        $hits.Add("[Sysmon 1] $($e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')) | Parent=w3wp.exe | Child=$childLeaf | Cmd=$cmd")
                    }
                }
            } catch { $null = $_ }
        }
    } catch {
        $null = $_
        $sourcesChecked.Add('Sysmon 1 (not installed/no events)')
    }

    return [PSCustomObject]@{
        SourcesChecked = @($sourcesChecked)
        Hits           = @($hits)
    }
}

function Find-StaticAspNetMachineKeys {
    param([string[]]$WebRoots)

    $configFiles = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)

    $netRoots = @(
        "$env:SystemRoot\Microsoft.NET\Framework\v4.0.30319\Config",
        "$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319\Config",
        "$env:SystemRoot\Microsoft.NET\Framework\v2.0.50727\CONFIG",
        "$env:SystemRoot\Microsoft.NET\Framework64\v2.0.50727\CONFIG"
    )
    foreach ($nr in $netRoots) {
        foreach ($fn in @('machine.config', 'web.config')) {
            $p = Join-Path $nr $fn
            if (Test-Path $p) { [void]$configFiles.Add($p) }
        }
    }

    foreach ($wr in $WebRoots) {
        if (-not $wr -or -not (Test-Path $wr)) { continue }
        try {
            Get-ChildItem -Path $wr -Filter 'web.config' -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {
                [void]$configFiles.Add($_.FullName)
            }
        } catch { $null = $_ }
    }

    $staticHits = New-Object System.Collections.Generic.List[string]
    foreach ($cf in $configFiles) {
        try {
            $xml = Read-XmlSafe -Path $cf
            foreach ($n in $xml.SelectNodes('//system.web/machineKey')) {
                $valKey = [string]$n.GetAttribute('validationKey')
                $decKey = [string]$n.GetAttribute('decryptionKey')
                $isStaticVal = ($valKey -and ($valKey -notmatch 'AutoGenerate'))
                $isStaticDec = ($decKey -and ($decKey -notmatch 'AutoGenerate'))
                if ($isStaticVal -or $isStaticDec) {
                    $flags = @()
                    if ($isStaticVal) { $flags += 'static validationKey' }
                    if ($isStaticDec) { $flags += 'static decryptionKey' }
                    $staticHits.Add("$cf ($($flags -join ', ') — rotate if server was exposed prior to patching)")
                }
            }
        } catch { $null = $_ }
    }

    return [PSCustomObject]@{
        ConfigsScanned = $configFiles.Count
        StaticKeyFiles = @($staticHits)
    }
}

function Find-PersistenceArtifact {
    <#
    .SYNOPSIS
        Checks Registry Run keys for NemesIIS/FleetAgent persistence names and
        Windows Security Event Log for newly created users (4720) or local group additions (4732).
    #>
    param(
        [datetime]$CutoffDate,
        [string]$RunKeyRegex
    )

    $runKeyHits  = New-Object System.Collections.Generic.List[string]
    $accountHits = New-Object System.Collections.Generic.List[string]

    $runPaths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
    )
    foreach ($rp in $runPaths) {
        if (-not (Test-Path $rp)) { continue }
        try {
            $item = Get-ItemProperty -Path $rp -ErrorAction Stop
            foreach ($prop in $item.PSObject.Properties) {
                if ($prop.Name -in @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider')) { continue }
                $val = [string]$prop.Value
                if (($prop.Name -match $RunKeyRegex) -or ($val -match $RunKeyRegex)) {
                    $runKeyHits.Add("[RunKey] $rp\$($prop.Name) = $val")
                }
            }
        } catch { $null = $_ }
    }

    try {
        $evts = @(Get-WinEvent -FilterHashtable @{
            LogName   = 'Security'
            Id        = @(4720, 4732)
            StartTime = $CutoffDate
        } -MaxEvents 500 -ErrorAction Stop)
        foreach ($e in $evts) {
            try {
                $props = $e.Properties
                if ($e.Id -eq 4720 -and $props.Count -ge 5) {
                    $newUser = [string]$props[0].Value
                    $actor   = [string]$props[4].Value
                    $accountHits.Add("[Event 4720 User Created] $($e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')) | User=$newUser | By=$actor")
                } elseif ($e.Id -eq 4732 -and $props.Count -ge 7) {
                    $group = [string]$props[2].Value
                    if ($group -match 'Administrators|Remote Desktop Users') {
                        $memberSid = [string]$props[0].Value
                        $actor     = [string]$props[6].Value
                        $accountHits.Add("[Event 4732 Group Add] $($e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')) | Group=$group | Member=$memberSid | By=$actor")
                    }
                }
            } catch { $null = $_ }
        }
    } catch { $null = $_ }

    return [PSCustomObject]@{
        RunKeyHits  = @($runKeyHits)
        AccountHits = @($accountHits)
    }
}

#endregion

#region Demo Data Generator

function Get-DemoAuditResult {
    param([scriptblock]$ProgressCallback)
    if ($ProgressCallback) {
        & $ProgressCallback 20 'Demo Mode: Simulating Step 1 (Server & IIS Identification)...'
        Start-Sleep -Milliseconds 120
        & $ProgressCallback 55 'Demo Mode: Simulating Step 2 (Compromise, Event 4688/Sysmon & MachineKey Triage)...'
        Start-Sleep -Milliseconds 120
        & $ProgressCallback 85 'Demo Mode: Simulating Step 3 (Dual-CVE Patch & Reboot Verification)...'
        Start-Sleep -Milliseconds 120
    }

    $now = Get-Date
    $checks = @(
        [PSCustomObject]@{ Step='Step 1'; Name='Server & OS Info'; Status='INFO'; Summary='WEB-PROD-01 (DEMO) | 10.20.30.45 | Server 2022 (Build 20348) | .NET 4.8.1'; Details=@('Simulated Windows Server 2022 Datacenter host for safe preview.', 'System.Web.dll: Framework64\v4.0.30319\System.Web.dll -> 4.8.9282.0') }
        [PSCustomObject]@{ Step='Step 1'; Name='IIS & ASP.NET (W3SVC)'; Status='WARN'; Summary='W3SVC: Running (Automatic) | ASP.NET Features: Web-Asp-Net45'; Details=@('IIS is active with Classic ASP.NET (Web-Asp-Net45). Full compromise triage executed.') }
        [PSCustomObject]@{ Step='Step 1'; Name='IIS2Bleed (HTTP/2 & HTTP/3)'; Status='WARN'; Summary='Enabled: HTTP/2 (TLS), HTTP/2 (Cleartext) — exposed to CVE-2026-145705 until patched & rebooted'; Details=@('http.sys HTTP/2 or HTTP/3 is active. Apply Dec 2026 Windows update + reboot, or disable HTTP/2/3 as temporary mitigation.') }
        [PSCustomObject]@{ Step='Step 2'; Name='Defender History (>= 2 Dec)'; Status='PASS'; Summary='No Defender detections since 2 Dec 2026.'; Details=@() }
        [PSCustomObject]@{ Step='Step 2'; Name='Web Folders (>= 8 Dec)'; Status='ALERT'; Summary='FOUND 1 suspicious webshell/ransomware file(s)!'; Details=@('C:\inetpub\wwwroot\portal\health_check.aspx | Created=2026-12-11 03:14 | Size=1842B (SIMULATED)') }
        [PSCustomObject]@{ Step='Step 2'; Name='Temp / ProgramData / Public'; Status='PASS'; Summary='Clean (no FleetAgent/AVKiller/o_* drops or .sorry/.rox files found).'; Details=@() }
        [PSCustomObject]@{ Step='Step 2'; Name='Scheduled Tasks'; Status='PASS'; Summary='Clean (no WinComponent, WinUpdate, or WinWatchdog tasks found).'; Details=@() }
        [PSCustomObject]@{ Step='Step 2'; Name='IIS & HTTPERR Logs'; Status='WARN'; Summary='MATCHED 1 log file (IIS scanned: 14, HTTPERR scanned: 3). Exploit attempt observed.'; Details=@('C:\inetpub\logs\LogFiles\W3SVC1\u_ex261211.log (SIMULATED)') }
        [PSCustomObject]@{ Step='Step 2'; Name='w3wp.exe Children (Live + 4688/Sysmon)'; Status='ALERT'; Summary='FOUND 1 historical spawn in Security 4688 / Sysmon!'; Details=@('[Sysmon 1] 2026-12-11 03:14:02 | Parent=w3wp.exe | Child=cmd.exe | Cmd=cmd.exe /c whoami (SIMULATED)') }
        [PSCustomObject]@{ Step='Step 2'; Name='ASP.NET MachineKey Risk'; Status='WARN'; Summary='FOUND 1 config file with static machineKey (scanned 6 configs). Rotate keys if exposed!'; Details=@('C:\inetpub\wwwroot\portal\web.config (static validationKey, static decryptionKey — SIMULATED)') }
        [PSCustomObject]@{ Step='Step 2'; Name='Persistence (Run & 4720/4732)'; Status='PASS'; Summary='Clean (no suspicious Run keys or unauthorized local admin additions since 8 Dec).'; Details=@() }
        [PSCustomObject]@{ Step='Step 3'; Name='Required Dec 2026 Patches'; Status='WARN'; Summary='MISSING: .NET (KB5137284) & Windows (KB5143584)'; Details=@('Required: KB5137284 (.NET 4.8.1) + KB5143584 (Windows OOB)') }
        [PSCustomObject]@{ Step='Verify'; Name='Restart & Pending Reboot'; Status='PASS'; Summary='No pending reboot. Last boot: 2026-11-18 04:00'; Details=@() }
    )

    $att = @(
        "Server: WEB-PROD-01 (DEMO) | OS: Server 2022 | IIS (W3SVC): Running",
        "Compromise Triage: ALERT - Escalated to Incident Response (2 host IoC categories, 1 log match, 1 static machineKey)",
        "Patch Status: MISSING (KB5137284, KB5143584) - Patching HELD pending IR clearance",
        "Last Reboot: 2026-11-18 04:00 | Pending Reboot: False"
    ) -join "`r`n"

    return [PSCustomObject]@{
        ScanTime        = $now
        IsDemo          = $true
        IsAdmin         = (Test-IsAdministrator)
        Hostname        = 'WEB-PROD-01-DEMO'
        IPAddress       = '10.20.30.45'
        OSVersion       = 'Microsoft Windows Server 2022 Datacenter (Build 20348) [DEMO]'
        ServerCategory  = 'Server 2022'
        DotNetVersion   = '4.8.1 (Release 533325)'
        W3SVCStatus     = 'Running'
        W3SVCStartMode  = 'Automatic'
        IISInstalled    = $true
        AspNetFeatures  = 'Web-Asp-Net45'
        Http2Http3      = 'Enabled: HTTP/2 (TLS), HTTP/2 (Cleartext)'
        HostIoCCount    = 2
        HostIoCSummary  = 'IIS Web Folders (1 simulated .aspx); w3wp.exe History (1 simulated Sysmon hit)'
        LogMatchCount   = 1
        StaticKeyCount  = 1
        InstalledKBs    = ''
        MissingKBs      = @('KB5137284', 'KB5143584')
        PatchesComplete = $false
        PendingReboot   = $false
        LastBoot        = '2026-11-18 04:00:00'
        OverallStatus   = 'SUSPECTED_COMPROMISE'
        OverallBanner   = '[DEMO] STOP! SUSPECTED COMPROMISE DETECTED - Escalate to Security/IR immediately. Do NOT restart, shut down, scan, patch, or delete files.'
        AttestationText = $att
        Checks          = $checks
    }
}

#endregion

#region Core Audit Engine

function Invoke-NemesIISTriage {
    param(
        [scriptblock]$ProgressCallback,
        [switch]$DemoMode
    )

    if ($DemoMode) {
        return Get-DemoAuditResult -ProgressCallback $ProgressCallback
    }

    function Write-ProgressUpdate {
        param([int]$Percent, [string]$Message)
        if ($ProgressCallback) { & $ProgressCallback $Percent $Message }
    }

    $scanTime = Get-Date
    $isAdmin  = Test-IsAdministrator

    $checks = New-Object System.Collections.Generic.List[PSCustomObject]
    function Add-Check {
        param([string]$Step, [string]$Name, [string]$Status, [string]$Summary, [string[]]$Details = @())
        $checks.Add([PSCustomObject]@{
            Step    = $Step
            Name    = $Name
            Status  = $Status
            Summary = $Summary
            Details = @($Details)
        })
    }

    # --- STEP 1: System & IIS Identification ---
    Write-ProgressUpdate 10 'Step 1: Identifying server, OS, .NET Framework & IIS (W3SVC)...'

    $hostname   = $env:COMPUTERNAME
    $os         = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
    $osCaption  = if ($os) { $os.Caption.Trim() } else { 'Unknown' }
    $osBuild    = if ($os) { $os.BuildNumber } else { 'Unknown' }
    $osVersion  = if ($os) { "$osCaption (Build $osBuild)" } else { 'Unknown' }
    $lastBoot   = if ($os -and $os.LastBootUpTime) { $os.LastBootUpTime } else { $null }
    $serverCat  = Get-ServerVersionCategory -Caption $osCaption -BuildNumber $osBuild
    $dotNetInfo = Get-DotNetVersionInfo

    $ips = @()
    try {
        $ips = @(Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction SilentlyContinue |
            ForEach-Object { $_.IPAddress } |
            Where-Object { $_ -and $_ -match '^\d+\.\d+\.\d+\.\d+$' -and $_ -ne '127.0.0.1' } |
            Select-Object -Unique)
    } catch { $null = $_ }
    $ipText = if ($ips.Count -gt 0) { $ips -join ', ' } else { 'Not detected' }

    $w3svc = Get-Service -Name 'W3SVC' -ErrorAction SilentlyContinue
    $w3svcStatus = 'Not listed'
    $w3svcStart  = 'N/A'
    if ($w3svc) {
        $w3svcStatus = if ($w3svc.Status -eq 'Running') { 'Running' } else { 'Stopped' }
        try {
            $svcCim = Get-CimInstance -ClassName Win32_Service -Filter "Name='W3SVC'" -ErrorAction SilentlyContinue
            if ($svcCim) { $w3svcStart = $svcCim.StartMode }
        } catch { $null = $_ }
    }
    $iisInstalled = ($w3svcStatus -eq 'Running' -or $w3svcStatus -eq 'Stopped')

    # Classic ASP.NET IIS features (Windows Server) & System.Web.dll binary version evidence
    $aspNetFeatText = 'N/A'
    if ($iisInstalled) {
        if (Get-Command -Name 'Get-WindowsFeature' -ErrorAction SilentlyContinue) {
            try {
                $feats = @(Get-WindowsFeature -Name 'Web-Asp-Net*' -ErrorAction Stop | Where-Object { $_.Installed -eq $true })
                $aspNetFeatText = if ($feats.Count -gt 0) { ($feats.Name -join ', ') } else { 'None installed' }
            } catch {
                $null = $_
                $aspNetFeatText = 'Check unavailable'
            }
        } else {
            $aspNetFeatText = 'Get-WindowsFeature unavailable (non-Server or missing module)'
        }
    }
    $sysWebDlls = Get-SystemWebDllVersion

    $osDetails = @(
        "Hostname: $hostname",
        "IPv4: $ipText",
        "OS: $osVersion",
        "Server Category: $serverCat",
        ".NET Framework: $($dotNetInfo.VersionText)",
        "Last Boot: $(if ($lastBoot) { $lastBoot.ToString('yyyy-MM-dd HH:mm:ss') } else { 'Unknown' })",
        "Running as Administrator: $isAdmin"
    )
    if ($sysWebDlls.Count -gt 0) {
        $osDetails += ($sysWebDlls | ForEach-Object { "System.Web.dll: $_" })
    }

    Add-Check -Step 'Step 1' -Name 'Server & OS Info' -Status $(if ($serverCat -eq 'Server 2012 or below') { 'WARN' } else { 'INFO' }) `
        -Summary "$hostname | $ipText | $serverCat (Build $osBuild) | .NET $($dotNetInfo.VersionText)" `
        -Details $osDetails

    Add-Check -Step 'Step 1' -Name 'IIS & ASP.NET (W3SVC)' -Status $(if ($iisInstalled) { 'WARN' } else { 'PASS' }) `
        -Summary "W3SVC: $w3svcStatus ($w3svcStart) | ASP.NET Features: $aspNetFeatText" `
        -Details @(
            if ($iisInstalled) {
                "IIS is installed (treat Stopped the same as Running). Classic ASP.NET features: $aspNetFeatText."
            } else {
                'W3SVC not listed. Compromise triage skipped; patching is still recommended because the vulnerable .NET component exists on Windows.'
            }
        )

    $httpProto = Get-Http2Http3Exposure
    Add-Check -Step 'Step 1' -Name 'IIS2Bleed (HTTP/2 & HTTP/3)' -Status $(if ($iisInstalled -and $httpProto.Exposed) { 'WARN' } else { 'PASS' }) `
        -Summary $(if ($iisInstalled -and $httpProto.Exposed) { "$($httpProto.StatusText) — exposed to CVE-2026-145705 until patched & rebooted" } else { "$($httpProto.StatusText)" }) `
        -Details @(
            'IIS2Bleed (CVE-2026-145705) affects http.sys HTTP/2 & HTTP/3 and can leak ASP.NET machine keys from memory.',
            "Registry HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters -> $($httpProto.StatusText)"
        )

    # --- STEP 2: Compromise & MachineKey Triage ---
    $hostIoCFounds   = New-Object System.Collections.Generic.List[string]
    $logMatchCount   = 0
    $staticKeyCount  = 0
    $accountHitCount = 0

    if (-not $iisInstalled) {
        Write-ProgressUpdate 55 'Step 2: IIS not installed - skipping compromise checks...'
        Add-Check -Step 'Step 2' -Name 'Compromise Triage' -Status 'SKIP' `
            -Summary 'Skipped (World Wide Web Publishing Service is not listed)' `
            -Details @('IIS is not installed on this host. Proceed to Step 3 patch verification.')
    } else {
        # 2.1 Windows Defender Protection History
        Write-ProgressUpdate 20 'Step 2.1: Checking Windows Defender Protection History (since 2 Dec 2026)...'
        $defCutoff   = $IoCConfig.DefenderCutoffDate
        $defFindings = New-Object System.Collections.Generic.List[string]
        $defNote     = ''
        try {
            if (Get-Command Get-MpThreatDetection -ErrorAction SilentlyContinue) {
                $dets = @(Get-MpThreatDetection -ErrorAction Stop | Where-Object {
                    ($_.InitialDetectionTime -and $_.InitialDetectionTime -ge $defCutoff) -or
                    ($_.LastThreatStatusChangeTime -and $_.LastThreatStatusChangeTime -ge $defCutoff)
                })
                foreach ($d in $dets) {
                    $res = if ($d.Resources) { ($d.Resources -join '; ') } else { 'N/A' }
                    $defFindings.Add("[MpThreat] Time=$($d.InitialDetectionTime) | ThreatID=$($d.ThreatID) | Process=$($d.ProcessName) | Resources=$res")
                }
            } else {
                $defNote = 'Get-MpThreatDetection unavailable; checked Defender Event Log.'
            }
        } catch {
            $defNote = "Get-MpThreatDetection unavailable ($($_.Exception.Message)); checked Defender Event Log."
        }

        try {
            $evts = @(Get-WinEvent -FilterHashtable @{
                LogName   = 'Microsoft-Windows-Windows Defender/Operational'
                Id        = @(1006, 1007, 1116, 1117)
                StartTime = $defCutoff
            } -ErrorAction SilentlyContinue)
            foreach ($e in $evts) {
                $firstLine = ($e.Message -split "`r?`n")[0]
                $defFindings.Add("[Event $($e.Id)] $($e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')) | $firstLine")
            }
        } catch { $null = $_ }

        if ($defFindings.Count -gt 0) {
            $hostIoCFounds.Add("Windows Defender ($($defFindings.Count) detection(s) since 2 Dec)")
            Add-Check -Step 'Step 2' -Name 'Defender History (>= 2 Dec)' -Status 'ALERT' `
                -Summary "FOUND $($defFindings.Count) detection(s) since 2 Dec 2026!" -Details @($defFindings)
        } else {
            Add-Check -Step 'Step 2' -Name 'Defender History (>= 2 Dec)' -Status 'PASS' `
                -Summary "No Defender detections since 2 Dec 2026. $defNote".Trim()
        }

        # 2.2 Web Folders (recent .aspx/.ashx/.asmx + ransomware .sorry/.rox extensions)
        Write-ProgressUpdate 30 'Step 2.2: Checking IIS web folders for recent webshells & ransomware extensions...'
        $webCutoff   = $IoCConfig.WebshellCutoffDate
        $iisDirs     = Get-IISDirectories
        $webFindings = New-Object System.Collections.Generic.List[string]
        foreach ($root in $iisDirs.WebRoots) {
            try {
                Get-ChildItem -Path $root -Recurse -File -ErrorAction SilentlyContinue | Where-Object {
                    $extLow = $_.Extension.ToLower()
                    ($IoCConfig.RansomwareExtensions -contains $extLow) -or
                    (($IoCConfig.WebshellExtensions -contains $extLow) -and ($_.CreationTime -ge $webCutoff -or $_.LastWriteTime -ge $webCutoff))
                } | ForEach-Object {
                    $tag = if ($IoCConfig.RansomwareExtensions -contains $_.Extension.ToLower()) { '[RANSOMWARE EXT] ' } else { '' }
                    $webFindings.Add("$tag$($_.FullName) | Created=$($_.CreationTime.ToString('yyyy-MM-dd HH:mm')) | Modified=$($_.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) | Size=$($_.Length)B")
                }
            } catch { $null = $_ }
        }

        if ($webFindings.Count -gt 0) {
            $hostIoCFounds.Add("IIS Web Folders ($($webFindings.Count) suspicious file(s))")
            Add-Check -Step 'Step 2' -Name 'Web Folders (>= 8 Dec)' -Status 'ALERT' `
                -Summary "FOUND $($webFindings.Count) suspicious webshell/ransomware file(s)!" `
                -Details (@("Scanned: $($iisDirs.WebRoots -join '; ')") + @($webFindings))
        } else {
            Add-Check -Step 'Step 2' -Name 'Web Folders (>= 8 Dec)' -Status 'PASS' `
                -Summary "Clean across $($iisDirs.WebRoots.Count) IIS web folder(s)." `
                -Details @("Scanned: $($iisDirs.WebRoots -join '; ')")
        }

        # 2.3 Temp, ProgramData & Users\Public (IoC filenames + ransomware ext + FleetAgent SHA-256 check)
        Write-ProgressUpdate 40 'Step 2.3: Checking Temp, ProgramData & Users\Public for IoC files & SHA-256 hashes...'
        $tempFindings = New-Object System.Collections.Generic.List[string]
        foreach ($td in $IoCConfig.TempDirectories) {
            if (-not (Test-Path $td)) { continue }
            $dirsToCheck = @($td)
            try {
                $subDirs = @(Get-ChildItem -Path $td -Directory -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName)
                if ($subDirs.Count -gt 0) { $dirsToCheck += $subDirs }
            } catch { $null = $_ }
            foreach ($d in $dirsToCheck) {
                try {
                    Get-ChildItem -Path $d -File -ErrorAction SilentlyContinue | Where-Object {
                        ($IoCConfig.TempExactFilenames -contains $_.Name.ToLower()) -or
                        ($IoCConfig.RansomwareExtensions -contains $_.Extension.ToLower()) -or
                        ($_.Name -match $IoCConfig.TempPrefixRegex)
                    } | ForEach-Object {
                        $hashTag = ''
                        try {
                            $h = (Get-FileHash -Path $_.FullName -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower()
                            if ($IoCConfig.KnownMaliciousSHA256 -contains $h) {
                                $hashTag = " [CONFIRMED MALWARE SHA256=$h]"
                            } else {
                                $hashTag = " [SHA256=$h]"
                            }
                        } catch { $null = $_ }
                        $tempFindings.Add("$($_.FullName) | Modified=$($_.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) | Size=$($_.Length)B$hashTag")
                    }
                } catch { $null = $_ }
            }
        }

        if ($tempFindings.Count -gt 0) {
            $hostIoCFounds.Add("Temp/ProgramData/Public ($($tempFindings.Count) suspicious file(s))")
            Add-Check -Step 'Step 2' -Name 'Temp / ProgramData / Public' -Status 'ALERT' `
                -Summary "FOUND $($tempFindings.Count) matching IoC/ransomware file(s)!" -Details @($tempFindings)
        } else {
            Add-Check -Step 'Step 2' -Name 'Temp / ProgramData / Public' -Status 'PASS' `
                -Summary 'Clean (no FleetAgent/AVKiller/o_* drops or .sorry/.rox files found).'
        }

        # 2.4 Scheduled Tasks
        Write-ProgressUpdate 50 'Step 2.4: Checking Scheduled Tasks (WinComponent, WinUpdate, WinWatchdog)...'
        $taskFindings = New-Object System.Collections.Generic.List[string]
        try {
            Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object {
                $tn = $_.TaskName
                foreach ($bt in $IoCConfig.SuspiciousTasks) {
                    if ($tn -like "*$bt*") { return $true }
                }
                return $false
            } | ForEach-Object {
                $taskFindings.Add("$($_.TaskPath)$($_.TaskName) | State=$($_.State)")
            }
        } catch { $null = $_ }

        if ($taskFindings.Count -gt 0) {
            $hostIoCFounds.Add("Scheduled Tasks ($($taskFindings.Count) suspicious task(s))")
            Add-Check -Step 'Step 2' -Name 'Scheduled Tasks' -Status 'ALERT' `
                -Summary "FOUND $($taskFindings.Count) suspicious scheduled task(s)!" -Details @($taskFindings)
        } else {
            Add-Check -Step 'Step 2' -Name 'Scheduled Tasks' -Status 'PASS' `
                -Summary 'Clean (no WinComponent, WinUpdate, or WinWatchdog tasks found).'
        }

        # 2.5 IIS & HTTPERR Logs (only logs modified since DefenderCutoffDate for speed & relevance)
        Write-ProgressUpdate 60 'Step 2.5: Scanning IIS & HTTPERR logs (>= 2 Dec) for NemesIIS exploit strings...'
        $iisLogScan  = Search-LogsForPatterns -Directories $iisDirs.LogDirs -Patterns $IoCConfig.LogExploitPatterns -MinModifiedDate $IoCConfig.DefenderCutoffDate
        $httperrScan = Search-LogsForPatterns -Directories @("$env:SystemRoot\System32\LogFiles\HTTPERR") -Patterns $IoCConfig.LogExploitPatterns -MinModifiedDate $IoCConfig.DefenderCutoffDate
        $allMatchedLogs = @($iisLogScan.MatchedFiles) + @($httperrScan.MatchedFiles)
        $logMatchCount  = $allMatchedLogs.Count

        if ($logMatchCount -gt 0) {
            Add-Check -Step 'Step 2' -Name 'IIS & HTTPERR Logs' -Status 'WARN' `
                -Summary "MATCHED $logMatchCount log file(s) (IIS scanned: $($iisLogScan.FilesScanned), HTTPERR scanned: $($httperrScan.FilesScanned)). Indicates exploit attempt; verify host IoCs." `
                -Details $allMatchedLogs
        } else {
            Add-Check -Step 'Step 2' -Name 'IIS & HTTPERR Logs' -Status 'PASS' `
                -Summary "No exploit patterns found (IIS logs: $($iisLogScan.FilesScanned), HTTPERR logs: $($httperrScan.FilesScanned))."
        }

        # 2.6 Live + Historical (Security 4688 / Sysmon 1) w3wp.exe Child Processes
        Write-ProgressUpdate 70 'Step 2.6: Checking live & historical (4688 / Sysmon 1) w3wp.exe child processes...'
        $procFindings = New-Object System.Collections.Generic.List[string]
        try {
            $allProcs = @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue)
            $procById = @{}
            foreach ($pr in $allProcs) { $procById[[int]$pr.ProcessId] = $pr }

            foreach ($pr in $allProcs) {
                if ($pr.Name -and ($IoCConfig.SuspiciousW3wpChilds -contains $pr.Name.ToLower())) {
                    $parent = $procById[[int]$pr.ParentProcessId]
                    if ($parent -and $parent.Name -and ($parent.Name.ToLower() -eq 'w3wp.exe')) {
                        $procFindings.Add("[LIVE] Child=$($pr.Name) (PID $($pr.ProcessId)) | Parent=w3wp.exe (PID $($pr.ParentProcessId)) | Created=$($pr.CreationDate) | Cmd=$($pr.CommandLine)")
                    }
                }
            }
        } catch { $null = $_ }

        $histProcs = Find-HistoricalW3wpSpawns -CutoffDate $IoCConfig.ProcessLogCutoffDate -SuspiciousChildren $IoCConfig.SuspiciousW3wpChilds
        foreach ($h in $histProcs.Hits) { $procFindings.Add($h) }

        if ($procFindings.Count -gt 0) {
            $hostIoCFounds.Add("w3wp.exe Child Processes ($($procFindings.Count) live/historical hit(s))")
            Add-Check -Step 'Step 2' -Name 'w3wp.exe Children (Live + 4688/Sysmon)' -Status 'ALERT' `
                -Summary "FOUND $($procFindings.Count) suspicious w3wp.exe child process event(s)!" `
                -Details (@("Sources: $($histProcs.SourcesChecked -join '; ')") + @($procFindings))
        } else {
            Add-Check -Step 'Step 2' -Name 'w3wp.exe Children (Live + 4688/Sysmon)' -Status 'PASS' `
                -Summary "No suspicious w3wp.exe child processes found (Live + $($histProcs.SourcesChecked -join ', '))."
        }

        # 2.7 ASP.NET Static MachineKey Exposure Check
        Write-ProgressUpdate 76 'Step 2.7: Checking web.config / machine.config for static ASP.NET machineKey...'
        $mkCheck = Find-StaticAspNetMachineKeys -WebRoots $iisDirs.WebRoots
        $staticKeyCount = $mkCheck.StaticKeyFiles.Count
        if ($staticKeyCount -gt 0) {
            Add-Check -Step 'Step 2' -Name 'ASP.NET MachineKey Risk' -Status 'WARN' `
                -Summary "FOUND $staticKeyCount config(s) with static machineKey (scanned $($mkCheck.ConfigsScanned)). Rotate keys if exposed pre-patch!" `
                -Details $mkCheck.StaticKeyFiles
        } else {
            Add-Check -Step 'Step 2' -Name 'ASP.NET MachineKey Risk' -Status 'PASS' `
                -Summary "No static hardcoded machineKey found (scanned $($mkCheck.ConfigsScanned) config file(s))."
        }

        # 2.8 Persistence: Registry Run Keys & New Local Accounts/Admins (>= 8 Dec)
        Write-ProgressUpdate 82 'Step 2.8: Checking Registry Run keys & Security 4720/4732 (new local admins >= 8 Dec)...'
        $persCheck = Find-PersistenceArtifact -CutoffDate $IoCConfig.ProcessLogCutoffDate -RunKeyRegex $IoCConfig.SuspiciousRunRegex
        $accountHitCount = $persCheck.AccountHits.Count
        if ($persCheck.RunKeyHits.Count -gt 0) {
            $hostIoCFounds.Add("Registry Run Keys ($($persCheck.RunKeyHits.Count) suspicious entry)")
            Add-Check -Step 'Step 2' -Name 'Persistence (Run & 4720/4732)' -Status 'ALERT' `
                -Summary "FOUND $($persCheck.RunKeyHits.Count) suspicious Run key(s) & $($persCheck.AccountHits.Count) recent account event(s)!" `
                -Details (@($persCheck.RunKeyHits) + @($persCheck.AccountHits))
        } elseif ($persCheck.AccountHits.Count -gt 0) {
            Add-Check -Step 'Step 2' -Name 'Persistence (Run & 4720/4732)' -Status 'WARN' `
                -Summary "Run keys clean; FOUND $($persCheck.AccountHits.Count) local user/admin change(s) since 8 Dec (verify legitimacy)." `
                -Details @($persCheck.AccountHits)
        } else {
            Add-Check -Step 'Step 2' -Name 'Persistence (Run & 4720/4732)' -Status 'PASS' `
                -Summary 'Clean (no suspicious Run keys or unauthorized local admin additions since 8 Dec).'
        }
    }

    # --- STEP 3: Dual-CVE Patch & Reboot Verification ---
    Write-ProgressUpdate 88 'Step 3: Checking required December 2026 .NET + Windows OOB KBs & pending reboot...'
    $reqKBs    = Get-RequiredKBs -ServerCategory $serverCat -DotNetTag $dotNetInfo.MajorTag
    $installed = Get-InstalledKBMap
    $reboot    = Test-PendingReboot

    $foundDotNet = @($reqKBs.DotNetKBs | Where-Object { $installed.ContainsKey($_) })
    $foundWin    = @($reqKBs.WindowsKBs | Where-Object { $installed.ContainsKey($_) })

    $dotNetOk = ($foundDotNet.Count -gt 0)
    $winOk    = ($foundWin.Count -gt 0)
    $supersededNote = ''

    if ($reqKBs.AllowSupersede -and $winOk -and (-not $dotNetOk)) {
        $dotNetOk = $true
        $supersededNote = ' (KB5134786 superseded by KB5143581)'
    }

    $installedTargetKBs = @($foundDotNet + $foundWin | Select-Object -Unique)
    $missingKBList = New-Object System.Collections.Generic.List[string]
    if ($reqKBs.Supported) {
        if (-not $dotNetOk -and $reqKBs.DotNetKBs.Count -gt 0) { $missingKBList.Add($reqKBs.DotNetKBs[0]) }
        if (-not $winOk    -and $reqKBs.WindowsKBs.Count -gt 0) { $missingKBList.Add($reqKBs.WindowsKBs[0]) }
    }

    if (-not $reqKBs.Supported) {
        Add-Check -Step 'Step 3' -Name 'Required Dec 2026 Patches' -Status 'WARN' `
            -Summary $reqKBs.Note -Details @("Server Category: $serverCat", $reqKBs.Note)
    } elseif ($dotNetOk -and $winOk) {
        Add-Check -Step 'Step 3' -Name 'Required Dec 2026 Patches' -Status 'PASS' `
            -Summary "INSTALLED: $($installedTargetKBs -join ', ')$supersededNote" `
            -Details @($reqKBs.Note, "Detected KBs: $($installedTargetKBs -join ', ')$supersededNote")
    } else {
        $missingParts = @()
        if (-not $dotNetOk) { $missingParts += ".NET ($($reqKBs.DotNetKBs -join ' or '))" }
        if (-not $winOk)    { $missingParts += "Windows OOB ($($reqKBs.WindowsKBs -join ', '))" }
        Add-Check -Step 'Step 3' -Name 'Required Dec 2026 Patches' -Status 'WARN' `
            -Summary "MISSING: $($missingParts -join ' & ')" `
            -Details @(
                $reqKBs.Note,
                "Detected: $(if ($installedTargetKBs.Count -gt 0) { $installedTargetKBs -join ', ' } else { 'None of the required Dec 2026 KBs' })",
                "Missing: $($missingParts -join '; ')"
            )
    }

    # Compare LastBootUpTime vs latest installed Dec 2026 KB date (detects "patched but not yet rebooted")
    $latestPatchDate  = $null
    foreach ($ikb in $installedTargetKBs) {
        $dVal = $installed[$ikb]
        if ($dVal -is [datetime]) {
            if (-not $latestPatchDate -or $dVal -gt $latestPatchDate) { $latestPatchDate = $dVal }
        }
    }
    $patchNeedsReboot = $false
    if ($dotNetOk -and $winOk -and $lastBoot -and $latestPatchDate -and ($lastBoot.Date -lt $latestPatchDate.Date)) {
        $patchNeedsReboot = $true
    }

    $rebootWarn = ($reboot.IsPending -or $patchNeedsReboot)
    $rebootSummary = if ($patchNeedsReboot) {
        "PATCH INSTALLED BUT NOT ACTIVE YET! Last boot ($($lastBoot.ToString('yyyy-MM-dd HH:mm'))) is BEFORE patch date ($($latestPatchDate.ToString('yyyy-MM-dd'))). Reboot required!"
    } elseif ($reboot.IsPending) {
        "Pending reboot detected: $($reboot.Reasons -join ', ')"
    } else {
        "No pending reboot. Last boot: $(if ($lastBoot) { $lastBoot.ToString('yyyy-MM-dd HH:mm') } else { 'Unknown' })"
    }

    Add-Check -Step 'Verify' -Name 'Restart & Pending Reboot' -Status $(if ($rebootWarn) { 'WARN' } else { 'PASS' }) `
        -Summary $rebootSummary `
        -Details @(
            "Last Boot Time: $(if ($lastBoot) { $lastBoot.ToString('yyyy-MM-dd HH:mm:ss') } else { 'Unknown' })",
            "Latest Dec 2026 Patch Date: $(if ($latestPatchDate) { $latestPatchDate.ToString('yyyy-MM-dd') } else { 'N/A' })",
            "Pending Reboot Flag: $($reboot.IsPending)",
            $(if ($reboot.IsPending) { "Reasons: $($reboot.Reasons -join ', ')" } else { 'No pending reboot flags found.' })
        )

    # --- Overall Verdict ---
    $overallStatus = 'COMPLIANT'
    $overallBanner = 'CLEAN & PATCHED - Host IoCs clean, required December 2026 KBs installed, no pending reboot.'
    if ($hostIoCFounds.Count -gt 0) {
        $overallStatus = 'SUSPECTED_COMPROMISE'
        $overallBanner = 'STOP! SUSPECTED COMPROMISE DETECTED - Escalate to Security/IR immediately. Do NOT restart, shut down, disconnect, scan, patch, or delete anything.'
    } elseif ($serverCat -eq 'Server 2012 or below') {
        $overallStatus = 'AT_RISK_UNSUPPORTED'
        $overallBanner = 'AT RISK - Windows Server 2012 or below has no official patch. Disable IIS if unused, or isolate/WAF-protect and escalate.'
    } elseif (-not $reqKBs.Supported) {
        $overallStatus = 'MANUAL_VERIFY_OS'
        $overallBanner = "NON-SERVER OS ($serverCat) - Verify December 2026 patches manually."
    } elseif ((-not $dotNetOk) -or (-not $winOk) -or $rebootWarn) {
        $overallStatus = 'ACTION_REQUIRED'
        $overallBanner = 'ACTION REQUIRED - Host IoCs clean, but patches are missing or a server restart is still required.'
    } elseif ($logMatchCount -gt 0 -or $staticKeyCount -gt 0 -or $accountHitCount -gt 0) {
        $overallStatus = 'CLEAN_WITH_WARNINGS'
        $overallBanner = 'PATCHED & HOST CLEAN (Review Warnings) - Check matched logs, static ASP.NET machineKeys, or recent local account/admin changes.'
    }

    # --- Generic Ticket Attestation Template ---
    $triageSummary = if (-not $iisInstalled) {
        'Skipped (IIS not installed)'
    } elseif ($hostIoCFounds.Count -gt 0) {
        "ESCALATED - $($hostIoCFounds.Count) host IoC category hit(s)"
    } else {
        "Host IoCs Clean (Log matches: $logMatchCount; Static machineKeys: $staticKeyCount)"
    }
    $patchSummary = if ($serverCat -eq 'Server 2012 or below') {
        'At Risk - EOL OS (No official fix)'
    } elseif (-not $reqKBs.Supported) {
        'Verify Manually (Non-Server OS)'
    } elseif ($dotNetOk -and $winOk) {
        "Patched ($($installedTargetKBs -join ', ')$supersededNote)"
    } else {
        'Unpatched / Incomplete'
    }
    $bootPhrase = if ($lastBoot) { $lastBoot.ToString('yyyy-MM-dd HH:mm') } else { 'Unknown' }

    $attestationText = @(
        "Server: $hostname ($ipText) | OS: $serverCat | IIS (W3SVC): $w3svcStatus",
        "Compromise Triage: $triageSummary",
        "Patch Verification (CVE-2026-142748 & CVE-2026-105519): $patchSummary",
        "Last Reboot: $bootPhrase | Pending Reboot: $($reboot.IsPending) | Verdict: $overallStatus"
    ) -join "`r`n"

    Write-ProgressUpdate 95 $(if ($NoFileOutput) { 'Zero-disk-write mode enabled (-NoFileOutput): skipping report export.' } else { 'Exporting HTML report, JSON, and updating NemesIIS_Summary.csv...' })

    return [PSCustomObject]@{
        ScanTime        = $scanTime
        IsDemo          = $false
        IsAdmin         = $isAdmin
        Hostname        = $hostname
        IPAddress       = $ipText
        OSVersion       = $osVersion
        ServerCategory  = $serverCat
        DotNetVersion   = $dotNetInfo.VersionText
        W3SVCStatus     = $w3svcStatus
        W3SVCStartMode  = $w3svcStart
        IISInstalled    = $iisInstalled
        AspNetFeatures  = $aspNetFeatText
        Http2Http3      = $httpProto.StatusText
        HostIoCCount    = $hostIoCFounds.Count
        HostIoCSummary  = ($hostIoCFounds -join '; ')
        LogMatchCount   = $logMatchCount
        StaticKeyCount  = $staticKeyCount
        InstalledKBs    = ($installedTargetKBs -join '; ')
        MissingKBs      = @($missingKBList)
        PatchesComplete = ($reqKBs.Supported -and $dotNetOk -and $winOk)
        PendingReboot   = $reboot.IsPending
        LastBoot        = if ($lastBoot) { $lastBoot.ToString('yyyy-MM-dd HH:mm:ss') } else { 'Unknown' }
        OverallStatus   = $overallStatus
        OverallBanner   = $overallBanner
        AttestationText = $attestationText
        Checks          = @($checks)
    }
}

#endregion

#region Reporting (HTML + CSV + JSON)

function Export-TriageReports {
    param(
        [PSCustomObject]$Result,
        [string]$TargetDir
    )

    if ($NoFileOutput) {
        return [PSCustomObject]@{ HtmlPath = $null; JsonPath = $null; CsvPath = $null }
    }

    if (-not (Test-Path $TargetDir)) {
        New-Item -Path $TargetDir -ItemType Directory -Force | Out-Null
    }

    $stamp    = $Result.ScanTime.ToString('yyyyMMdd_HHmmss')
    $htmlPath = Join-Path $TargetDir "$($Result.Hostname)_NemesIIS_$stamp.html"
    $jsonPath = Join-Path $TargetDir "$($Result.Hostname)_NemesIIS_$stamp.json"
    $csvPath  = Join-Path $TargetDir 'NemesIIS_Summary.csv'

    $bannerBg = switch ($Result.OverallStatus) {
        'SUSPECTED_COMPROMISE' { '#dc2626' }
        'AT_RISK_UNSUPPORTED'  { '#ea580c' }
        'ACTION_REQUIRED'      { '#d97706' }
        'MANUAL_VERIFY_OS'     { '#475569' }
        'CLEAN_WITH_WARNINGS'  { '#2563eb' }
        default                { '#16a34a' }
    }

    $rowsHtml = New-Object System.Text.StringBuilder
    foreach ($c in $Result.Checks) {
        $badgeColor = switch ($c.Status) {
            'PASS'  { '#16a34a' }
            'WARN'  { '#d97706' }
            'ALERT' { '#dc2626' }
            'SKIP'  { '#64748b' }
            default { '#2563eb' }
        }
        $detailsHtml = ''
        if ($c.Details -and $c.Details.Count -gt 0) {
            $li = ($c.Details | ForEach-Object { "<li>$(ConvertTo-HtmlSafe $_)</li>" }) -join ''
            $detailsHtml = "<ul class='details'>$li</ul>"
        }
        [void]$rowsHtml.AppendLine("<tr><td>$(ConvertTo-HtmlSafe $c.Step)</td><td><strong>$(ConvertTo-HtmlSafe $c.Name)</strong></td><td><span class='badge' style='background:$badgeColor'>$(ConvertTo-HtmlSafe $c.Status)</span></td><td>$(ConvertTo-HtmlSafe $c.Summary)$detailsHtml</td></tr>")
    }

    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>NemesIIS-Triage Report - $(ConvertTo-HtmlSafe $Result.Hostname)</title>
<style>
  body { font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; background: #f8fafc; color: #0f172a; margin: 0; padding: 24px; }
  .wrap { max-width: 1080px; margin: 0 auto; background: #fff; border-radius: 12px; box-shadow: 0 4px 16px rgba(15,23,42,.08); overflow: hidden; }
  .banner { background: $bannerBg; color: #fff; padding: 22px 28px; }
  .banner h1 { margin: 0 0 6px 0; font-size: 21px; }
  .banner p { margin: 0; font-size: 14px; opacity: .96; }
  .content { padding: 24px 28px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; margin-bottom: 22px; }
  .card { background: #f1f5f9; border-radius: 8px; padding: 12px 14px; }
  .card .lbl { font-size: 11px; text-transform: uppercase; color: #475569; letter-spacing: .5px; }
  .card .val { font-size: 14px; font-weight: 600; margin-top: 4px; word-break: break-word; }
  table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }
  th, td { border-bottom: 1px solid #e2e8f0; padding: 10px 12px; text-align: left; vertical-align: top; }
  th { background: #f8fafc; font-weight: 600; color: #334155; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 12px; color: #fff; font-size: 11px; font-weight: 700; }
  ul.details { margin: 6px 0 0 0; padding-left: 18px; color: #334155; font-size: 12px; }
  ul.details li { margin-bottom: 2px; word-break: break-all; }
  .box { background: #0f172a; color: #e2e8f0; padding: 14px 16px; border-radius: 8px; font-family: Consolas, monospace; font-size: 13px; white-space: pre-wrap; margin-top: 8px; }
  h2 { font-size: 16px; margin: 22px 0 8px 0; border-bottom: 2px solid #e2e8f0; padding-bottom: 4px; }
  .footer { font-size: 12px; color: #64748b; margin-top: 20px; text-align: right; }
</style>
</head>
<body>
<div class="wrap">
  <div class="banner">
    <h1>NemesIIS-Triage Report (CVE-2026-142748 &amp; CVE-2026-105519)</h1>
    <p><strong>$(ConvertTo-HtmlSafe $Result.OverallStatus)</strong> — $(ConvertTo-HtmlSafe $Result.OverallBanner)</p>
  </div>
  <div class="content">
    <div class="grid">
      <div class="card"><div class="lbl">Server Name</div><div class="val">$(ConvertTo-HtmlSafe $Result.Hostname)</div></div>
      <div class="card"><div class="lbl">IP Address</div><div class="val">$(ConvertTo-HtmlSafe $Result.IPAddress)</div></div>
      <div class="card"><div class="lbl">OS Version</div><div class="val">$(ConvertTo-HtmlSafe $Result.OSVersion)</div></div>
      <div class="card"><div class="lbl">.NET Framework</div><div class="val">$(ConvertTo-HtmlSafe $Result.DotNetVersion)</div></div>
      <div class="card"><div class="lbl">IIS (W3SVC)</div><div class="val">$(ConvertTo-HtmlSafe $Result.W3SVCStatus) ($(ConvertTo-HtmlSafe $Result.W3SVCStartMode))</div></div>
      <div class="card"><div class="lbl">Scan Time</div><div class="val">$($Result.ScanTime.ToString('yyyy-MM-dd HH:mm:ss'))</div></div>
    </div>

    <h2>Triage &amp; Verification Results</h2>
    <table>
      <thead><tr><th style="width:70px">Step</th><th style="width:215px">Check</th><th style="width:75px">Status</th><th>Findings</th></tr></thead>
      <tbody>
        $($rowsHtml.ToString())
      </tbody>
    </table>

    <h2>Ticket Attestation Summary (Copy &amp; Paste)</h2>
    <div class="box">$(ConvertTo-HtmlSafe $Result.AttestationText)</div>

    <div class="footer">Generated by NemesIIS-Triage v$ToolVersion (Forensics-Safe Read-Only) | Admin: $($Result.IsAdmin) | Demo: $($Result.IsDemo)</div>
  </div>
</div>
</body>
</html>
"@

    $utf8Bom = New-Object System.Text.UTF8Encoding($true)
    [System.IO.File]::WriteAllText($htmlPath, $html, $utf8Bom)
    [System.IO.File]::WriteAllText($jsonPath, ($Result | ConvertTo-Json -Depth 5), $utf8Bom)

    # CSV cells sanitized against Excel Formula Injection
    $csvRow = [PSCustomObject]@{
        ScanTime        = Protect-CsvCell $Result.ScanTime.ToString('yyyy-MM-dd HH:mm:ss')
        Hostname        = Protect-CsvCell $Result.Hostname
        IPAddress       = Protect-CsvCell $Result.IPAddress
        ServerCategory  = Protect-CsvCell $Result.ServerCategory
        OSVersion       = Protect-CsvCell $Result.OSVersion
        DotNetVersion   = Protect-CsvCell $Result.DotNetVersion
        W3SVCStatus     = Protect-CsvCell $Result.W3SVCStatus
        AspNetFeatures  = Protect-CsvCell $Result.AspNetFeatures
        Http2Http3      = Protect-CsvCell $Result.Http2Http3
        OverallStatus   = Protect-CsvCell $Result.OverallStatus
        HostIoCCount    = $Result.HostIoCCount
        HostIoCSummary  = Protect-CsvCell $Result.HostIoCSummary
        LogMatchCount   = $Result.LogMatchCount
        StaticKeyCount  = $Result.StaticKeyCount
        InstalledKBs    = Protect-CsvCell $Result.InstalledKBs
        PatchesComplete = $Result.PatchesComplete
        PendingReboot   = $Result.PendingReboot
        LastBoot        = Protect-CsvCell $Result.LastBoot
        IsDemo          = $Result.IsDemo
        ReportFile      = Protect-CsvCell (Split-Path -Leaf $htmlPath)
    }

    $csvExists = Test-Path $csvPath
    $csvLines  = @($csvRow | ConvertTo-Csv -NoTypeInformation)
    if (-not $csvExists) {
        [System.IO.File]::WriteAllLines($csvPath, $csvLines, $utf8Bom)
    } else {
        # Schema-drift protection: compare existing CSV header before appending
        $existingHeader = ''
        try {
            $srH = New-Object System.IO.StreamReader($csvPath)
            try { $existingHeader = $srH.ReadLine() } finally { $srH.Dispose() }
        } catch { $null = $_ }

        if ($existingHeader -eq $csvLines[0]) {
            [System.IO.File]::AppendAllLines($csvPath, [string[]]@($csvLines[1]), $utf8Bom)
        } else {
            # Safely migrate older CSV schema to current columns
            try {
                $oldRows = @(Import-Csv -Path $csvPath -ErrorAction Stop)
                $colNames = @($csvRow.PSObject.Properties.Name)
                $migrated = New-Object System.Collections.Generic.List[PSCustomObject]
                foreach ($or in $oldRows) {
                    $ht = [ordered]@{}
                    foreach ($cn in $colNames) {
                        $ht[$cn] = if ($or.PSObject.Properties[$cn]) { $or.$cn } else { '' }
                    }
                    $migrated.Add([PSCustomObject]$ht)
                }
                $migrated.Add($csvRow)
                $newLines = @($migrated | ConvertTo-Csv -NoTypeInformation)
                [System.IO.File]::WriteAllLines($csvPath, $newLines, $utf8Bom)
            } catch {
                $null = $_
                [System.IO.File]::AppendAllLines($csvPath, [string[]]@($csvLines[1]), $utf8Bom)
            }
        }
    }

    return [PSCustomObject]@{
        HtmlPath = $htmlPath
        JsonPath = $jsonPath
        CsvPath  = $csvPath
    }
}

#endregion

#region Optional Safety-Gated Patch Installer (Opt-In Only, Never Auto-Runs)

function Resolve-MicrosoftCatalogUrl {
    <#
    .SYNOPSIS
        Queries official Microsoft Update Catalog for a given KB + Windows Server version (x64)
        and returns allowlisted *.microsoft.com / *.windowsupdate.com .msu download URLs.
    #>
    param(
        [Parameter(Mandatory)][string]$KB,
        [Parameter(Mandatory)][string]$ServerCategory
    )

    $mustMatch = switch ($ServerCategory) {
        'Server 2025' { '2025|24H2' }
        'Server 2022' { '2022|21H2' }
        'Server 2019' { '2019|1809' }
        'Server 2016' { '2016|1607' }
        default       { 'Server' }
    }

    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    } catch { $null = $_ }

    $searchUrl = "https://www.catalog.update.microsoft.com/Search.aspx?q=$KB"
    $html = (Invoke-WebRequest -Uri $searchUrl -UseBasicParsing -TimeoutSec 20 -ErrorAction Stop).Content
    $linkMatches = [regex]::Matches($html, '(?s)goToDetails\("([0-9a-fA-F\-]{36})"\)[^>]*>\s*([^<]+?)\s*</a>')

    $pickedGuid  = $null
    $pickedTitle = ''
    foreach ($m in $linkMatches) {
        $guid  = $m.Groups[1].Value
        $title = [System.Net.WebUtility]::HtmlDecode($m.Groups[2].Value.Trim())
        if (($title -match 'x64') -and ($title -match $mustMatch) -and ($title -notmatch 'ARM64|x86|Dynamic')) {
            if (-not $pickedGuid -or ($title -match 'Server' -and $pickedTitle -notmatch 'Server')) {
                $pickedGuid  = $guid
                $pickedTitle = $title
            }
        }
    }

    if (-not $pickedGuid) { return @() }

    $body = @{ updateIDs = "[{`"size`":0,`"languages`":`"`",`"uidInfo`":`"$pickedGuid`",`"updateID`":`"$pickedGuid`"}]" }
    $dlHtml = (Invoke-WebRequest -Uri 'https://www.catalog.update.microsoft.com/DownloadDialog.aspx' -Method Post -Body $body -UseBasicParsing -TimeoutSec 20 -ErrorAction Stop).Content
    $urlMatches = [regex]::Matches($dlHtml, "downloadInformation\[\d+\]\.files\[\d+\]\.url\s*=\s*'([^']+)'")

    $validUrls = New-Object System.Collections.Generic.List[string]
    foreach ($um in $urlMatches) {
        $u = $um.Groups[1].Value
        if ($u -match '\.msu$') {
            try {
                $uri = [uri]$u
                # Strict Microsoft official CDN domain allowlist
                if ($uri.Scheme -eq 'https' -and ($uri.Host -match '(^|\.)microsoft\.com$' -or $uri.Host -match '(^|\.)windowsupdate\.com$')) {
                    if (-not $validUrls.Contains($u)) { $validUrls.Add($u) }
                }
            } catch { $null = $_ }
        }
    }
    return @($validUrls)
}

function Test-MicrosoftMsuPackage {
    <#
    .SYNOPSIS
        Verifies a downloaded .msu package is complete and authentically signed by Microsoft:
          1. If the official filename embeds a 40-char SHA-1 suffix (_<40hex>.msu), verifies SHA-1 matches.
          2. Verifies Microsoft Authenticode signature is Valid.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingBrokenHashAlgorithms', '', Justification = 'Microsoft Update Catalog filenames embed SHA-1 checksums for download completeness; Authenticode signature is also verified.')]
    param([Parameter(Mandatory)][string]$FilePath)

    if (-not (Test-Path $FilePath)) {
        return [PSCustomObject]@{ Valid = $false; Incomplete = $true; Reason = 'File not found' }
    }

    $fname = Split-Path -Leaf $FilePath
    if ($fname -match '_([0-9a-fA-F]{40})\.msu$') {
        $expectedSha1 = $Matches[1].ToLower()
        try {
            $actualSha1 = (Get-FileHash -Path $FilePath -Algorithm SHA1 -ErrorAction Stop).Hash.ToLower()
            if ($actualSha1 -ne $expectedSha1) {
                return [PSCustomObject]@{ Valid = $false; Incomplete = $true; Reason = "Incomplete/corrupted download (SHA-1 mismatch)" }
            }
        } catch {
            return [PSCustomObject]@{ Valid = $false; Incomplete = $true; Reason = "Hash error: $($_.Exception.Message)" }
        }
    }

    try {
        $sig = Get-AuthenticodeSignature -FilePath $FilePath -ErrorAction Stop
        $sigSubject = if ($sig.SignerCertificate) { [string]$sig.SignerCertificate.Subject } else { '' }
        if ($sig.Status -eq 'Valid' -and ($sigSubject -match 'Microsoft')) {
            return [PSCustomObject]@{ Valid = $true; Incomplete = $false; Reason = 'Valid Microsoft Signature' }
        }
        $isInc = ($sig.Status -eq 'UnknownError')
        return [PSCustomObject]@{ Valid = $false; Incomplete = $isInc; Reason = "Invalid or non-Microsoft signature ($($sig.Status))" }
    } catch {
        return [PSCustomObject]@{ Valid = $false; Incomplete = $true; Reason = $_.Exception.Message }
    }
}

function Format-WusaExitCode {
    param([int]$ExitCode)
    $hex = '0x{0:X8}' -f ($ExitCode -band 0xFFFFFFFF)
    switch ($ExitCode) {
        1618        { return "Exit 1618 ($hex): Another Windows Update / wusa installation is already running in the background. Wait a few minutes and click Re-Run Triage." }
        -2145124330 { return "Exit $hex (WU_E_INSTALL_NOT_ALLOWED): Another installation is already in progress. Wait for it to finish, then click Re-Run Triage." }
        -2147023278 { return "Exit $hex (ERROR_INSTALL_ALREADY_RUNNING): Another installation is already in progress. Wait for it to finish, then retry." }
        -2145124329 { return "Exit $hex (WU_E_NOT_APPLICABLE): Update is not applicable to this OS/build, or a prerequisite / pending reboot must be completed first." }
        -2147024891 { return "Exit $hex (Access Denied): Administrator privileges are required to install this update." }
        -2147024784 { return "Exit $hex (Disk Full): Not enough free disk space on the system drive to extract and stage this update." }
        default     { return "Exit $ExitCode ($hex): Installation did not complete. Check Windows Event Viewer -> Setup log (or reboot first if Pending Reboot is True)." }
    }
}

function Install-MissingKBPackage {
    <#
    .SYNOPSIS
        4-tier opt-in installer for missing December 2026 KBs (only invoked after hard safety gate + user confirmation):
          Tier 1: Local / UNC PatchesDir (*KBxxxxxxx*.msu — verifies Microsoft Authenticode -> wusa.exe /quiet /norestart)
          Tier 2: Native Windows Update / WSUS COM API (Microsoft.Update.Session)
          Tier 3: Auto-download official .msu directly from Microsoft Update Catalog (domain allowlist + Authenticode verify)
          Tier 4: Fallback — returns any still-unfound KBs so the UI can open Microsoft Update Catalog in browser.
    #>
    param(
        [string[]]$MissingKBs,
        [string]$PatchesDir,
        [string]$ServerCategory,
        [scriptblock]$ProgressCallback
    )

    $installed = New-Object System.Collections.Generic.List[string]
    $failed    = New-Object System.Collections.Generic.List[string]
    $catalog   = New-Object System.Collections.Generic.List[string]
    $remaining = New-Object System.Collections.Generic.List[string]

    # Tier 1: Check local / UNC Patches folder
    $idx = 0
    foreach ($kb in $MissingKBs) {
        $idx++
        $msuFile = $null
        if ($PatchesDir -and (Test-Path $PatchesDir)) {
            $msuFile = Get-ChildItem -Path $PatchesDir -Filter "*$kb*.msu" -File -ErrorAction SilentlyContinue | Select-Object -First 1
        }

        if ($msuFile) {
            if ($ProgressCallback) { & $ProgressCallback ([Math]::Min(35, 10 + ($idx * 10))) "Tier 1 (Offline): Verifying integrity & Microsoft signature on $($msuFile.Name)..." }
            try {
                $ver = Test-MicrosoftMsuPackage -FilePath $msuFile.FullName
                if (-not $ver.Valid) {
                    if ($ver.Incomplete) {
                        # Incomplete/truncated cached .msu -> fall through to Tier 2/3 to resume/redownload cleanly
                        $remaining.Add($kb)
                        continue
                    }
                    $failed.Add("$kb (REJECTED: $($ver.Reason) on $($msuFile.Name))")
                    continue
                }
                $szMB = [Math]::Round($msuFile.Length / 1MB, 1)
                $sizeNote = if ($szMB -ge 300) { "large ${szMB} MB CU; extracting & staging typically takes 5-15 mins" } else { "${szMB} MB" }
                if ($ProgressCallback) { & $ProgressCallback ([Math]::Min(45, 20 + ($idx * 12))) "Tier 1 (Offline): Signature verified! Installing $kb via wusa.exe ($sizeNote)..." }
                $p = Start-Process -FilePath 'wusa.exe' -ArgumentList @("`"$($msuFile.FullName)`"", '/quiet', '/norestart') -Wait -PassThru -ErrorAction Stop
                if ($p.ExitCode -in @(0, 3010, 1641, 2359302)) {
                    $installed.Add("$kb (Offline MSU)")
                } else {
                    $failed.Add("$kb — $(Format-WusaExitCode -ExitCode $p.ExitCode)")
                }
            } catch {
                $failed.Add("$kb ($($_.Exception.Message))")
            }
        } else {
            $remaining.Add($kb)
        }
    }

    # Tier 2: Native Windows Update / WSUS COM API for remaining KBs
    $afterWu = New-Object System.Collections.Generic.List[string]
    if ($remaining.Count -gt 0) {
        if ($ProgressCallback) { & $ProgressCallback 45 "Tier 2 (WSUS / Windows Update): Searching for $($remaining -join ', ')..." }
        try {
            $session  = New-Object -ComObject Microsoft.Update.Session
            $searcher = $session.CreateUpdateSearcher()
            $searchResult = $searcher.Search("IsInstalled=0 and Type='Software'")

            $toInstall  = New-Object -ComObject Microsoft.Update.UpdateColl
            $matchedKBs = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)

            foreach ($upd in $searchResult.Updates) {
                $kbMatches = $false
                foreach ($reqKb in $remaining) {
                    $num = $reqKb -replace '^KB', ''
                    if (($upd.KBArticleIDs -contains $num) -or ($upd.Title -match $reqKb)) {
                        $kbMatches = $true
                        [void]$matchedKBs.Add($reqKb)
                    }
                }
                if ($kbMatches) {
                    if ($upd.EulaAccepted -eq $false) { $upd.AcceptEula() }
                    [void]$toInstall.Add($upd)
                }
            }

            if ($toInstall.Count -gt 0) {
                if ($ProgressCallback) { & $ProgressCallback 58 "Tier 2: Downloading $($toInstall.Count) update(s) from WSUS / Windows Update..." }
                $downloader = $session.CreateUpdateDownloader()
                $downloader.Updates = $toInstall
                $null = $downloader.Download()

                if ($ProgressCallback) { & $ProgressCallback 66 "Tier 2: Installing $($toInstall.Count) update(s) (no auto-reboot)..." }
                $installer = $session.CreateUpdateInstaller()
                $installer.Updates = $toInstall
                $instRes = $installer.Install()

                if ($instRes.ResultCode -in @(2, 3)) {
                    foreach ($mk in $matchedKBs) { $installed.Add("$mk (Windows Update / WSUS)") }
                } else {
                    foreach ($mk in $matchedKBs) { $failed.Add("$mk (WU ResultCode $($instRes.ResultCode))") }
                }
            }

            foreach ($reqKb in $remaining) {
                if (-not $matchedKBs.Contains($reqKb)) { $afterWu.Add($reqKb) }
            }
        } catch {
            $null = $_
            foreach ($reqKb in $remaining) { $afterWu.Add($reqKb) }
        }
    }

    # Tier 3: Auto-download official .msu from Microsoft Update Catalog -> Cache into PatchesDir -> Verify -> Install
    if ($afterWu.Count -gt 0) {
        # Ensure writable cache directory (fall back to %TEMP%\NemesIIS-Patches if PatchesDir is read-only)
        $cacheDir = $PatchesDir
        try {
            if (-not $cacheDir) { $cacheDir = Join-Path $env:TEMP 'NemesIIS-Patches' }
            if (-not (Test-Path $cacheDir)) { New-Item -Path $cacheDir -ItemType Directory -Force -ErrorAction Stop | Out-Null }
            $probe = Join-Path $cacheDir ".write_test_$([guid]::NewGuid().ToString('N').Substring(0,8))"
            [System.IO.File]::WriteAllText($probe, 'ok')
            Remove-Item -Path $probe -Force -ErrorAction SilentlyContinue
        } catch {
            $null = $_
            $cacheDir = Join-Path $env:TEMP 'NemesIIS-Patches'
            if (-not (Test-Path $cacheDir)) { New-Item -Path $cacheDir -ItemType Directory -Force -ErrorAction SilentlyContinue | Out-Null }
        }

        foreach ($kb in $afterWu) {
            if ($ProgressCallback) { & $ProgressCallback 74 "Tier 3 (Microsoft Catalog): Resolving official $ServerCategory x64 URL for $kb..." }
            $urls = @()
            try {
                $urls = @(Resolve-MicrosoftCatalogUrl -KB $kb -ServerCategory $ServerCategory)
            } catch {
                $null = $_
            }

            if ($urls.Count -eq 0) {
                $catalog.Add($kb)
                continue
            }

            $mainMsuPath = $null
            $dlOk = $true
            foreach ($u in $urls) {
                $fname  = [System.IO.Path]::GetFileName(([uri]$u).AbsolutePath)
                $target = Join-Path $cacheDir $fname
                if ($ProgressCallback) { & $ProgressCallback 82 "Tier 3: Downloading $fname from Microsoft CDN..." }
                try {
                    if (Get-Command -Name 'curl.exe' -ErrorAction SilentlyContinue) {
                        & curl.exe -fL --retry 2 -C - -sS -o "$target" "$u"
                        if ($LASTEXITCODE -ne 0) { throw "curl exit $LASTEXITCODE" }
                    } else {
                        Invoke-WebRequest -Uri $u -OutFile $target -UseBasicParsing -TimeoutSec 300 -ErrorAction Stop
                    }

                    # Mandatory SHA-1 integrity + Microsoft Authenticode verification
                    $ver = Test-MicrosoftMsuPackage -FilePath $target
                    if (-not $ver.Valid) {
                        Remove-Item -Path $target -Force -ErrorAction SilentlyContinue
                        throw $ver.Reason
                    }

                    if ($fname -match $kb) { $mainMsuPath = $target }
                } catch {
                    $failed.Add("$kb (Catalog download failed: $($_.Exception.Message))")
                    $dlOk = $false
                    break
                }
            }

            if ($dlOk -and $mainMsuPath) {
                $dlSzMB = [Math]::Round((Get-Item -Path $mainMsuPath).Length / 1MB, 1)
                $dlNote = if ($dlSzMB -ge 300) { "large ${dlSzMB} MB CU; extracting & staging typically takes 5-15 mins" } else { "${dlSzMB} MB" }
                if ($ProgressCallback) { & $ProgressCallback 92 "Tier 3: Signature verified! Installing $kb via wusa.exe ($dlNote)..." }
                try {
                    $p = Start-Process -FilePath 'wusa.exe' -ArgumentList @("`"$mainMsuPath`"", '/quiet', '/norestart') -Wait -PassThru -ErrorAction Stop
                    if ($p.ExitCode -in @(0, 3010, 1641, 2359302)) {
                        $installed.Add("$kb (Catalog Auto-Download -> $cacheDir)")
                    } else {
                        $failed.Add("$kb — $(Format-WusaExitCode -ExitCode $p.ExitCode)")
                    }
                } catch {
                    $failed.Add("$kb ($($_.Exception.Message))")
                }
            } elseif ($dlOk) {
                $catalog.Add($kb)
            }
        }
    }

    if ($ProgressCallback) { & $ProgressCallback 100 'Patch installation step finished.' }

    return [PSCustomObject]@{
        Installed   = @($installed)
        Failed      = @($failed)
        CatalogOnly = @($catalog)
    }
}

#endregion

#region Execution Entrypoint (Headless CLI or WinForms GUI)

if ($Headless) {
    $res = Invoke-NemesIISTriage -ProgressCallback { param($p, $m) Write-Host "[$p%] $m" } -DemoMode:$Demo
    $out = Export-TriageReports -Result $res -TargetDir $OutputDir
    Write-Host "`n=== OVERALL: $($res.OverallStatus) ==="
    Write-Host $res.OverallBanner
    if (-not $NoFileOutput) {
        Write-Host "`nHTML Report : $($out.HtmlPath)"
        Write-Host "JSON Report : $($out.JsonPath)"
        Write-Host "Summary CSV : $($out.CsvPath)"
    } else {
        Write-Host "`n[NoFileOutput] Zero disk writes performed."
    }
    Write-Host "`n--- Ticket Attestation ---"
    Write-Host $res.AttestationText
    exit 0
}

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

$form = New-Object System.Windows.Forms.Form
$form.Text = "NemesIIS-Triage v$ToolVersion — CVE-2026-142748 & CVE-2026-105519 (Read-Only)"
$form.Size = New-Object System.Drawing.Size(1000, 796)
$form.MinimumSize = New-Object System.Drawing.Size(880, 620)
$form.StartPosition = 'CenterScreen'
$form.Font = New-Object System.Drawing.Font('Segoe UI', 9.5)
$form.BackColor = [System.Drawing.Color]::FromArgb(248, 250, 252)

$bannerPanel = New-Object System.Windows.Forms.Panel
$bannerPanel.Dock = 'Top'
$bannerPanel.Height = 76
$bannerPanel.BackColor = [System.Drawing.Color]::FromArgb(30, 41, 59)

$lblTitle = New-Object System.Windows.Forms.Label
$lblTitle.Text = "NemesIIS-Triage (CVE-2026-142748 & CVE-2026-105519)"
$lblTitle.UseMnemonic = $false
$lblTitle.ForeColor = [System.Drawing.Color]::White
$lblTitle.Font = New-Object System.Drawing.Font('Segoe UI', 13, [System.Drawing.FontStyle]::Bold)
$lblTitle.AutoSize = $true
$lblTitle.Location = New-Object System.Drawing.Point(16, 10)

$lblBannerSub = New-Object System.Windows.Forms.Label
$lblBannerSub.Text = "Starting forensics-safe read-only triage..."
$lblBannerSub.UseMnemonic = $false
$lblBannerSub.ForeColor = [System.Drawing.Color]::FromArgb(226, 232, 240)
$lblBannerSub.Font = New-Object System.Drawing.Font('Segoe UI', 9)
$lblBannerSub.AutoSize = $false
$lblBannerSub.Size = New-Object System.Drawing.Size(950, 32)
$lblBannerSub.Anchor = 'Top, Left, Right'
$lblBannerSub.Location = New-Object System.Drawing.Point(16, 38)

$bannerPanel.Controls.AddRange(@($lblTitle, $lblBannerSub))

$progPanel = New-Object System.Windows.Forms.Panel
$progPanel.Dock = 'Top'
$progPanel.Height = 46

$lblStatus = New-Object System.Windows.Forms.Label
$lblStatus.Text = "Initializing..."
$lblStatus.UseMnemonic = $false
$lblStatus.Location = New-Object System.Drawing.Point(16, 4)
$lblStatus.Size = New-Object System.Drawing.Size(940, 18)

$progBar = New-Object System.Windows.Forms.ProgressBar
$progBar.Location = New-Object System.Drawing.Point(16, 24)
$progBar.Size = New-Object System.Drawing.Size(950, 16)
$progBar.Anchor = 'Top, Left, Right'
$progBar.Minimum = 0
$progBar.Maximum = 100

$progPanel.Controls.AddRange(@($lblStatus, $progBar))

$btnPanel = New-Object System.Windows.Forms.Panel
$btnPanel.Dock = 'Bottom'
$btnPanel.Height = 52
$btnPanel.BackColor = [System.Drawing.Color]::FromArgb(241, 245, 249)

$btnCopy = New-Object System.Windows.Forms.Button
$btnCopy.Text = "Copy Attestation"
$btnCopy.Size = New-Object System.Drawing.Size(130, 32)
$btnCopy.Location = New-Object System.Drawing.Point(16, 10)
$btnCopy.Enabled = $false

$btnOpenHtml = New-Object System.Windows.Forms.Button
$btnOpenHtml.Text = "Open HTML"
$btnOpenHtml.Size = New-Object System.Drawing.Size(105, 32)
$btnOpenHtml.Location = New-Object System.Drawing.Point(154, 10)
$btnOpenHtml.Enabled = $false

$btnOpenDir = New-Object System.Windows.Forms.Button
$btnOpenDir.Text = "Reports (CSV/JSON)"
$btnOpenDir.Size = New-Object System.Drawing.Size(145, 32)
$btnOpenDir.Location = New-Object System.Drawing.Point(267, 10)
$btnOpenDir.Enabled = $false

$btnRerun = New-Object System.Windows.Forms.Button
$btnRerun.Text = "Re-Run"
$btnRerun.Size = New-Object System.Drawing.Size(82, 32)
$btnRerun.Location = New-Object System.Drawing.Point(420, 10)
$btnRerun.Enabled = $false

$btnGenKey = New-Object System.Windows.Forms.Button
$btnGenKey.Text = "Rotate MachineKey..."
$btnGenKey.Size = New-Object System.Drawing.Size(155, 32)
$btnGenKey.Location = New-Object System.Drawing.Point(510, 10)

$btnInstall = New-Object System.Windows.Forms.Button
$btnInstall.Text = "Install Missing KBs..."
$btnInstall.Size = New-Object System.Drawing.Size(175, 32)
$btnInstall.Location = New-Object System.Drawing.Point(673, 10)
$btnInstall.BackColor = [System.Drawing.Color]::FromArgb(217, 119, 6)
$btnInstall.ForeColor = [System.Drawing.Color]::White
$btnInstall.FlatStyle = 'Flat'
$btnInstall.Enabled = $false

$btnPanel.Controls.AddRange(@($btnCopy, $btnOpenHtml, $btnOpenDir, $btnRerun, $btnGenKey, $btnInstall))

# Compact 1-line Patch Folder Bar (supports dropdown presets, Browse..., or manual UNC path)
$patchBarPanel = New-Object System.Windows.Forms.Panel
$patchBarPanel.Size = New-Object System.Drawing.Size(984, 36)
$patchBarPanel.Dock = 'Bottom'
$patchBarPanel.BackColor = [System.Drawing.Color]::FromArgb(248, 250, 252)

$lblPatchDir = New-Object System.Windows.Forms.Label
$lblPatchDir.Text = "Patch Folder (Local / UNC):"
$lblPatchDir.UseMnemonic = $false
$lblPatchDir.AutoSize = $true
$lblPatchDir.Location = New-Object System.Drawing.Point(16, 9)

$txtPatchDir = New-Object System.Windows.Forms.ComboBox
$txtPatchDir.DropDownStyle = 'DropDown'
$txtPatchDir.Location = New-Object System.Drawing.Point(188, 6)
$txtPatchDir.Size = New-Object System.Drawing.Size(686, 24)
$txtPatchDir.Anchor = 'Top, Left, Right'
$presetPatchDirs = @(
    $PatchesDir,
    (Join-Path $env:TEMP 'NemesIIS-Patches'),
    'C:\Patches\NemesIIS'
) | Select-Object -Unique
foreach ($pd in $presetPatchDirs) { [void]$txtPatchDir.Items.Add($pd) }
$txtPatchDir.Text = $PatchesDir

$btnBrowsePatch = New-Object System.Windows.Forms.Button
$btnBrowsePatch.Text = "Browse..."
$btnBrowsePatch.Size = New-Object System.Drawing.Size(86, 25)
$btnBrowsePatch.Location = New-Object System.Drawing.Point(882, 5)
$btnBrowsePatch.Anchor = 'Top, Right'

$btnBrowsePatch.Add_Click({
    $fbd = New-Object System.Windows.Forms.FolderBrowserDialog
    $fbd.Description = 'Select local or UNC folder for offline .msu patches (Tier 1 cache & Tier 3 download target)'
    if ($txtPatchDir.Text -and (Test-Path $txtPatchDir.Text)) { $fbd.SelectedPath = $txtPatchDir.Text }
    if ($fbd.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
        if (-not $txtPatchDir.Items.Contains($fbd.SelectedPath)) {
            [void]$txtPatchDir.Items.Add($fbd.SelectedPath)
        }
        $txtPatchDir.Text = $fbd.SelectedPath
    }
    $fbd.Dispose()
})

$patchBarPanel.Controls.AddRange(@($lblPatchDir, $txtPatchDir, $btnBrowsePatch))

$attPanel = New-Object System.Windows.Forms.Panel
$attPanel.Dock = 'Bottom'
$attPanel.Height = 148
$attPanel.Padding = New-Object System.Windows.Forms.Padding(16, 4, 16, 8)

$lblAtt = New-Object System.Windows.Forms.Label
$lblAtt.Text = "Ticket Attestation Summary (Ready to Copy & Paste):"
$lblAtt.UseMnemonic = $false
$lblAtt.Font = New-Object System.Drawing.Font('Segoe UI', 9.5, [System.Drawing.FontStyle]::Bold)
$lblAtt.Dock = 'Top'
$lblAtt.Height = 22

$txtAtt = New-Object System.Windows.Forms.TextBox
$txtAtt.Multiline = $true
$txtAtt.ReadOnly = $true
$txtAtt.ScrollBars = 'Vertical'
$txtAtt.Font = New-Object System.Drawing.Font('Consolas', 9.5)
$txtAtt.BackColor = [System.Drawing.Color]::White
$txtAtt.Dock = 'Fill'

$attPanel.Controls.Add($txtAtt)
$attPanel.Controls.Add($lblAtt)

$listPanel = New-Object System.Windows.Forms.Panel
$listPanel.Dock = 'Fill'
$listPanel.Padding = New-Object System.Windows.Forms.Padding(16, 4, 16, 8)

$lv = New-Object System.Windows.Forms.ListView
$lv.View = 'Details'
$lv.FullRowSelect = $true
$lv.GridLines = $true
$lv.Dock = 'Fill'
[void]$lv.Columns.Add('Step', 65)
[void]$lv.Columns.Add('Check', 225)
[void]$lv.Columns.Add('Status', 75)
[void]$lv.Columns.Add('Findings Summary', 580)

$listPanel.Controls.Add($lv)

$form.Controls.Add($listPanel)
$form.Controls.Add($attPanel)
$form.Controls.Add($patchBarPanel)
$form.Controls.Add($btnPanel)
$form.Controls.Add($progPanel)
$form.Controls.Add($bannerPanel)

$script:LatestResult = $null
$script:LatestOutput = $null
$script:BgPowerShell = $null
$script:BgRunspace   = $null
$script:BgHandle     = $null
$script:SyncState    = $null

$pollTimer = New-Object System.Windows.Forms.Timer
$pollTimer.Interval = 150

$pollTimer.Add_Tick({
    if (-not $script:SyncState) { return }

    $pct = [Math]::Min(100, [Math]::Max(0, [int]$script:SyncState.Percent))
    if ($progBar.Value -ne $pct) { $progBar.Value = $pct }
    if ($script:SyncState.Message -and ($lblStatus.Text -ne $script:SyncState.Message)) {
        $lblStatus.Text = $script:SyncState.Message
    }

    if ($script:SyncState.Done) {
        $pollTimer.Stop()
        try {
            if ($script:BgPowerShell -and $script:BgHandle) {
                $null = $script:BgPowerShell.EndInvoke($script:BgHandle)
            }
        } catch { $null = $_ }
        try {
            if ($script:BgPowerShell) { $script:BgPowerShell.Dispose() }
            if ($script:BgRunspace)   { $script:BgRunspace.Close(); $script:BgRunspace.Dispose() }
        } catch { $null = $_ }
        $script:BgPowerShell = $null
        $script:BgRunspace   = $null
        $script:BgHandle     = $null

        if ($script:SyncState.Error) {
            $bannerPanel.BackColor = [System.Drawing.Color]::FromArgb(220, 38, 38)
            $lblBannerSub.Text = "Error during triage: $($script:SyncState.Error)"
            $lblStatus.Text = 'Failed.'
            $btnRerun.Enabled = $true
            return
        }

        $script:LatestResult = $script:SyncState.Result
        $script:LatestOutput = $script:SyncState.Output

        $lv.BeginUpdate()
        foreach ($c in $script:LatestResult.Checks) {
            $item = New-Object System.Windows.Forms.ListViewItem($c.Step)
            [void]$item.SubItems.Add($c.Name)
            [void]$item.SubItems.Add($c.Status)
            [void]$item.SubItems.Add($c.Summary)
            switch ($c.Status) {
                'ALERT' { $item.BackColor = [System.Drawing.Color]::FromArgb(254, 226, 226); $item.ForeColor = [System.Drawing.Color]::FromArgb(153, 27, 27) }
                'WARN'  { $item.BackColor = [System.Drawing.Color]::FromArgb(254, 243, 199); $item.ForeColor = [System.Drawing.Color]::FromArgb(146, 64, 14) }
                'PASS'  { $item.BackColor = [System.Drawing.Color]::FromArgb(220, 252, 231); $item.ForeColor = [System.Drawing.Color]::FromArgb(22, 101, 52) }
                'SKIP'  { $item.ForeColor = [System.Drawing.Color]::FromArgb(100, 116, 139) }
            }
            [void]$lv.Items.Add($item)
        }
        $lv.EndUpdate()

        $bannerPanel.BackColor = switch ($script:LatestResult.OverallStatus) {
            'SUSPECTED_COMPROMISE' { [System.Drawing.Color]::FromArgb(220, 38, 38) }
            'AT_RISK_UNSUPPORTED'  { [System.Drawing.Color]::FromArgb(234, 88, 12) }
            'ACTION_REQUIRED'      { [System.Drawing.Color]::FromArgb(217, 119, 6) }
            'MANUAL_VERIFY_OS'     { [System.Drawing.Color]::FromArgb(71, 85, 105) }
            'CLEAN_WITH_WARNINGS'  { [System.Drawing.Color]::FromArgb(37, 99, 235) }
            default                { [System.Drawing.Color]::FromArgb(22, 163, 74) }
        }
        $lblBannerSub.Text = "$($script:LatestResult.OverallStatus) — $($script:LatestResult.OverallBanner)"
        $txtAtt.Text = $script:LatestResult.AttestationText

        $progBar.Value = 100
        $lblStatus.Text = if ($NoFileOutput) {
            'Done! Zero-disk-write mode (-NoFileOutput): no files written.'
        } else {
            "Done! HTML/JSON saved & CSV updated in: $OutputDir"
        }

        $btnCopy.Enabled     = $true
        $btnOpenHtml.Enabled = (-not $NoFileOutput)
        $btnOpenDir.Enabled  = (-not $NoFileOutput)
        $btnRerun.Enabled    = $true

        # Hard Safety Gate: Only enable Install button if Host IoCs == 0, MissingKBs > 0, supported OS, and not Demo/NoFileOutput
        $canInstall = (-not $script:LatestResult.IsDemo) -and
                      (-not $NoFileOutput) -and
                      ($script:LatestResult.HostIoCCount -eq 0) -and
                      ($script:LatestResult.MissingKBs.Count -gt 0) -and
                      ($script:LatestResult.ServerCategory -ne 'Server 2012 or below')
        $btnInstall.Enabled = $canInstall
        if ($canInstall) {
            $btnInstall.Text = "Install Missing KBs ($($script:LatestResult.MissingKBs.Count))"
            $btnInstall.BackColor = [System.Drawing.Color]::FromArgb(217, 119, 6)
        } else {
            $btnInstall.Text = if ($script:LatestResult.HostIoCCount -gt 0) { 'Install Locked (IoC Alert)' } else { 'Install Missing KBs' }
            $btnInstall.BackColor = [System.Drawing.Color]::FromArgb(148, 163, 184)
        }
    }
})

$runScanAction = {
    $btnCopy.Enabled     = $false
    $btnOpenHtml.Enabled = $false
    $btnOpenDir.Enabled  = $false
    $btnRerun.Enabled    = $false
    $btnInstall.Enabled  = $false
    $lv.Items.Clear()
    $progBar.Value = 5
    $txtAtt.Text = 'Running forensics-safe triage in background...'
    $bannerPanel.BackColor = [System.Drawing.Color]::FromArgb(30, 41, 59)
    $lblBannerSub.Text = 'Scanning server in background... window stays responsive.'
    $lblStatus.Text = 'Initializing background scan...'

    $script:SyncState = [hashtable]::Synchronized(@{
        Percent = 5
        Message = 'Initializing background scan...'
        Done    = $false
        Result  = $null
        Output  = $null
        Error   = $null
    })

    $iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    $exportFuncs = @(
        'Test-IsAdministrator', 'ConvertTo-HtmlSafe', 'Protect-CsvCell', 'Read-XmlSafe',
        'Get-DotNetVersionInfo', 'Get-SystemWebDllVersion', 'Get-Http2Http3Exposure', 'Get-ServerVersionCategory', 'Get-RequiredKBs', 'Get-InstalledKBMap',
        'Test-PendingReboot', 'Get-IISDirectories', 'Search-LogsForPatterns', 'Find-HistoricalW3wpSpawns',
        'Find-StaticAspNetMachineKeys', 'Find-PersistenceArtifact', 'Get-DemoAuditResult', 'Invoke-NemesIISTriage', 'Export-TriageReports'
    )
    foreach ($fn in $exportFuncs) {
        $cmd = Get-Command -Name $fn -CommandType Function -ErrorAction SilentlyContinue
        if ($cmd) {
            $iss.Commands.Add((New-Object System.Management.Automation.Runspaces.SessionStateFunctionEntry($cmd.Name, $cmd.Definition)))
        }
    }

    $rs = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace($iss)
    $rs.Open()
    $rs.SessionStateProxy.SetVariable('IoCConfig',    $IoCConfig)
    $rs.SessionStateProxy.SetVariable('ToolVersion',  $ToolVersion)
    $rs.SessionStateProxy.SetVariable('NoFileOutput', $NoFileOutput)
    $rs.SessionStateProxy.SetVariable('OutputDir',    $OutputDir)
    $rs.SessionStateProxy.SetVariable('DemoMode',     $Demo)
    $rs.SessionStateProxy.SetVariable('SyncState',    $script:SyncState)

    $ps = [powershell]::Create()
    $ps.Runspace = $rs
    [void]$ps.AddScript({
        $ErrorActionPreference = 'Continue'
        try {
            $cb = {
                param($pct, $msg)
                $SyncState.Percent = $pct
                $SyncState.Message = $msg
            }
            $res = Invoke-NemesIISTriage -ProgressCallback $cb -DemoMode:$DemoMode
            $out = Export-TriageReports -Result $res -TargetDir $OutputDir
            $SyncState.Result = $res
            $SyncState.Output = $out
        } catch {
            $SyncState.Error = $_.Exception.Message
        } finally {
            $SyncState.Done = $true
        }
    })

    $script:BgRunspace   = $rs
    $script:BgPowerShell = $ps
    $script:BgHandle     = $ps.BeginInvoke()
    $pollTimer.Start()
}

$form.Add_FormClosing({
    $pollTimer.Stop()
    if ($instTimer) { $instTimer.Stop() }
    try {
        if ($script:BgPowerShell) { $script:BgPowerShell.Stop(); $script:BgPowerShell.Dispose() }
        if ($script:BgRunspace)   { $script:BgRunspace.Close(); $script:BgRunspace.Dispose() }
        if ($script:InstPS)       { $script:InstPS.Stop(); $script:InstPS.Dispose() }
        if ($script:InstRS)       { $script:InstRS.Close(); $script:InstRS.Dispose() }
    } catch { $null = $_ }
})

$btnCopy.Add_Click({
    if ($txtAtt.Text) {
        [System.Windows.Forms.Clipboard]::SetText($txtAtt.Text)
        $lblStatus.Text = 'Copied Ticket Attestation text to clipboard!'
    }
})

$btnOpenHtml.Add_Click({
    if ($script:LatestOutput -and $script:LatestOutput.HtmlPath -and (Test-Path $script:LatestOutput.HtmlPath)) {
        Start-Process $script:LatestOutput.HtmlPath
    }
})

$btnOpenDir.Add_Click({
    if (Test-Path $OutputDir) {
        Start-Process 'explorer.exe' $OutputDir
    }
})

$btnRerun.Add_Click($runScanAction)

$btnGenKey.Add_Click({
    $mkForm = New-Object System.Windows.Forms.Form
    $mkForm.Text = 'Generate Fresh ASP.NET machineKey (Read-Only Helper)'
    $mkForm.Size = New-Object System.Drawing.Size(700, 290)
    $mkForm.FormBorderStyle = 'FixedDialog'
    $mkForm.MaximizeBox = $false
    $mkForm.MinimizeBox = $false
    $mkForm.StartPosition = 'CenterParent'
    $mkForm.Font = New-Object System.Drawing.Font('Segoe UI', 9.5)

    $lblInfo = New-Object System.Windows.Forms.Label
    $lblInfo.UseMnemonic = $false
    $lblInfo.Location = New-Object System.Drawing.Point(16, 14)
    $lblInfo.Size = New-Object System.Drawing.Size(650, 56)
    $lblInfo.Text = "Paste this cryptographically secure snippet inside <system.web> in web.config (or across all nodes in a web farm) to rotate compromised/exposed ASP.NET machine keys.`r`nNote: Rotating machineKey invalidates active user sessions and requires recycling the IIS AppPool. This helper NEVER modifies files."

    $txtKey = New-Object System.Windows.Forms.TextBox
    $txtKey.Multiline = $true
    $txtKey.ReadOnly = $true
    $txtKey.WordWrap = $true
    $txtKey.Font = New-Object System.Drawing.Font('Consolas', 9.5)
    $txtKey.Location = New-Object System.Drawing.Point(16, 78)
    $txtKey.Size = New-Object System.Drawing.Size(650, 108)
    $txtKey.Text = Get-AspNetMachineKeySnippet

    $bCopyKey = New-Object System.Windows.Forms.Button
    $bCopyKey.Text = 'Copy XML Snippet'
    $bCopyKey.Size = New-Object System.Drawing.Size(145, 30)
    $bCopyKey.Location = New-Object System.Drawing.Point(16, 200)
    $bCopyKey.Add_Click({
        [System.Windows.Forms.Clipboard]::SetText($txtKey.Text)
        $bCopyKey.Text = 'Copied!'
    })

    $bRegen = New-Object System.Windows.Forms.Button
    $bRegen.Text = 'Regenerate'
    $bRegen.Size = New-Object System.Drawing.Size(110, 30)
    $bRegen.Location = New-Object System.Drawing.Point(170, 200)
    $bRegen.Add_Click({
        $txtKey.Text = Get-AspNetMachineKeySnippet
        $bCopyKey.Text = 'Copy XML Snippet'
    })

    $bClose = New-Object System.Windows.Forms.Button
    $bClose.Text = 'Close'
    $bClose.Size = New-Object System.Drawing.Size(90, 30)
    $bClose.Location = New-Object System.Drawing.Point(576, 200)
    $bClose.Add_Click({ $mkForm.Close() })

    $mkForm.Controls.AddRange(@($lblInfo, $txtKey, $bCopyKey, $bRegen, $bClose))
    [void]$mkForm.ShowDialog($form)
    $mkForm.Dispose()
})

# Background Patch Installer Timer & Action (Opt-In, Safety-Gated)
$script:InstSync     = $null
$script:InstPS       = $null
$script:InstRS       = $null
$script:InstHandle   = $null
$instTimer           = New-Object System.Windows.Forms.Timer
$instTimer.Interval  = 200

$instTimer.Add_Tick({
    if (-not $script:InstSync) { return }
    $elapsed = ''
    if ($script:InstSync.StartTime) {
        $span = (Get-Date) - $script:InstSync.StartTime
        $elapsed = " [Elapsed: $([int]$span.TotalMinutes):$($span.Seconds.ToString('00'))]"
    }
    if ($script:InstSync.Message) {
        $lblStatus.Text = "$($script:InstSync.Message)$elapsed"
    }

    if ($script:InstSync.Done) {
        $instTimer.Stop()
        $progBar.Style = 'Continuous'
        $progBar.Value = 100
        try {
            if ($script:InstPS -and $script:InstHandle) { $null = $script:InstPS.EndInvoke($script:InstHandle) }
        } catch { $null = $_ }
        try {
            if ($script:InstPS) { $script:InstPS.Dispose() }
            if ($script:InstRS) { $script:InstRS.Close(); $script:InstRS.Dispose() }
        } catch { $null = $_ }
        $script:InstPS     = $null
        $script:InstRS     = $null
        $script:InstHandle = $null

        $btnRerun.Enabled    = $true
        $btnCopy.Enabled     = $true
        $btnOpenHtml.Enabled = (-not $NoFileOutput)
        $btnOpenDir.Enabled  = (-not $NoFileOutput)

        if ($script:InstSync.Error) {
            [System.Windows.Forms.MessageBox]::Show("Patch installation encountered an error:`r`n$($script:InstSync.Error)", 'NemesIIS-Triage', 'OK', 'Error') | Out-Null
            return
        }

        $ir = $script:InstSync.Result
        $summaryLines = New-Object System.Collections.Generic.List[string]
        if ($ir.Installed.Count -gt 0)   { $summaryLines.Add("Installed: $($ir.Installed -join ', ')") }
        if ($ir.Failed.Count -gt 0)      { $summaryLines.Add("Failed: $($ir.Failed -join ', ')") }
        if ($ir.CatalogOnly.Count -gt 0) {
            $patchesDir = Join-Path $ScriptDir 'Patches'
            $summaryLines.Add("Not found in local Patches\ or WSUS/Windows Update: $($ir.CatalogOnly -join ', ')")
            $summaryLines.Add("Opening Microsoft Update Catalog for manual download. Tip: Save the .msu file(s) into '$patchesDir' for 1-click offline installs across all servers!")
            foreach ($ckb in $ir.CatalogOnly) {
                try { Start-Process "https://www.catalog.update.microsoft.com/Search.aspx?q=$ckb" } catch { $null = $_ }
            }
        }

        if ($ir.Installed.Count -gt 0) {
            $summaryLines.Add('')
            $summaryLines.Add('A server restart is REQUIRED for the NemesIIS fix to take full effect.')
            $summaryLines.Add('Choose [No] to defer the restart until after-hours / maintenance window (recommended during business hours).')
            $summaryLines.Add('')
            $summaryLines.Add('Do you want to restart this server NOW?')
            $ans = [System.Windows.Forms.MessageBox]::Show(
                ($summaryLines -join "`r`n"),
                'Patch Installed — Restart Required',
                [System.Windows.Forms.MessageBoxButtons]::YesNo,
                [System.Windows.Forms.MessageBoxIcon]::Question,
                [System.Windows.Forms.MessageBoxDefaultButton]::Button2
            )
            if ($ans -eq [System.Windows.Forms.DialogResult]::Yes) {
                Restart-Computer -Force
                return
            } else {
                $lblStatus.Text       = "Patch installed ($($ir.Installed -join ', ')) — restart deferred. Reboot during maintenance window, then click 'Re-Run Triage' to verify."
                $btnInstall.Enabled   = $false
                $btnInstall.Text      = 'Restart Pending'
                $btnInstall.BackColor = [System.Drawing.Color]::FromArgb(148, 163, 184)
                $btnInstall.ForeColor = [System.Drawing.Color]::White
                return
            }
        } elseif ($summaryLines.Count -gt 0) {
            if ($ir.Failed.Count -gt 0) {
                $lblStatus.Text = "Patch notice: $($ir.Failed[0])"
            }
            if ($script:LatestResult -and $script:LatestResult.HostIoCCount -eq 0 -and $script:LatestResult.MissingKBs.Count -gt 0) {
                $btnInstall.Enabled = $true
            }
            [System.Windows.Forms.MessageBox]::Show(
                ($summaryLines -join "`r`n"),
                'Patch Lookup Summary',
                [System.Windows.Forms.MessageBoxButtons]::OK,
                [System.Windows.Forms.MessageBoxIcon]::Information
            ) | Out-Null
        }
    }
})

$installAction = {
    if (-not $btnInstall.Enabled -or -not $script:LatestResult) { return }
    if ($script:LatestResult.HostIoCCount -gt 0) {
        [System.Windows.Forms.MessageBox]::Show('Blocked: Host IoCs were detected. Do NOT patch until Incident Response clears this server.', 'Safety Gate Blocked', 'OK', 'Warning') | Out-Null
        return
    }
    if (-not (Test-IsAdministrator)) {
        [System.Windows.Forms.MessageBox]::Show('Administrator privileges are required to install Windows updates. Please launch via Run-NemesIIS-Triage.bat as Administrator.', 'Admin Required', 'OK', 'Warning') | Out-Null
        return
    }

    $kbsText       = $script:LatestResult.MissingKBs -join ', '
    $activePatches = if ($txtPatchDir.Text -and $txtPatchDir.Text.Trim()) { $txtPatchDir.Text.Trim() } else { Join-Path $ScriptDir 'Patches' }
    $confirmMsg = @(
        "Host IoC triage is CLEAN. Ready to install missing update(s): $kbsText",
        "Detected Target: $($script:LatestResult.ServerCategory) (x64)",
        '',
        '4-Tier Install Order:',
        "  1. Local / UNC cache in '$activePatches' (Microsoft Authenticode verified -> wusa.exe)",
        '  2. Native WSUS / Windows Update (Microsoft.Update.Session)',
        '  3. Auto-download official .msu from Microsoft Update Catalog -> verify signature -> install',
        '  4. Fallback: Open Microsoft Update Catalog page in browser (if offline)',
        '',
        'Before continuing, confirm this server is NOT waiting on third-party vendor approval.',
        'The server will NOT restart automatically — you will be prompted after installation (Default: No).',
        '',
        'Proceed now?'
    ) -join "`r`n"

    $confirm = [System.Windows.Forms.MessageBox]::Show($confirmMsg, 'Confirm Patch Installation', 'YesNo', 'Question')
    if ($confirm -ne [System.Windows.Forms.DialogResult]::Yes) { return }

    $btnInstall.Enabled  = $false
    $btnRerun.Enabled    = $false
    $btnCopy.Enabled     = $false
    $btnOpenHtml.Enabled = $false
    $btnOpenDir.Enabled  = $false
    $progBar.Style       = 'Marquee'
    $progBar.MarqueeAnimationSpeed = 30
    $lblStatus.Text      = "Starting 4-tier patch installation for $kbsText..."

    $script:InstSync = [hashtable]::Synchronized(@{
        Percent   = 5
        Message   = "Starting 4-tier patch installation for $kbsText..."
        StartTime = (Get-Date)
        Done      = $false
        Result    = $null
        Error     = $null
    })

    $iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    foreach ($fn in @('Resolve-MicrosoftCatalogUrl', 'Test-MicrosoftMsuPackage', 'Format-WusaExitCode', 'Install-MissingKBPackage')) {
        $cmd = Get-Command -Name $fn -CommandType Function -ErrorAction SilentlyContinue
        if ($cmd) {
            $iss.Commands.Add((New-Object System.Management.Automation.Runspaces.SessionStateFunctionEntry($cmd.Name, $cmd.Definition)))
        }
    }

    $rs = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace($iss)
    $rs.Open()
    $rs.SessionStateProxy.SetVariable('MissingKBs',     $script:LatestResult.MissingKBs)
    $rs.SessionStateProxy.SetVariable('PatchesDir',     $activePatches)
    $rs.SessionStateProxy.SetVariable('ServerCategory', $script:LatestResult.ServerCategory)
    $rs.SessionStateProxy.SetVariable('InstSync',       $script:InstSync)

    $ps = [powershell]::Create()
    $ps.Runspace = $rs
    [void]$ps.AddScript({
        $ErrorActionPreference = 'Continue'
        try {
            $cb = {
                param($pct, $msg)
                $InstSync.Percent = $pct
                $InstSync.Message = $msg
            }
            $InstSync.Result = Install-MissingKBPackage -MissingKBs $MissingKBs -PatchesDir $PatchesDir -ServerCategory $ServerCategory -ProgressCallback $cb
        } catch {
            $InstSync.Error = $_.Exception.Message
        } finally {
            $InstSync.Done = $true
        }
    })

    $script:InstRS     = $rs
    $script:InstPS     = $ps
    $script:InstHandle = $ps.BeginInvoke()
    $instTimer.Start()
}

$btnInstall.Add_Click($installAction)

# Double-clicking the Step 3 row in ListView also triggers the safety-gated installer
$lv.Add_DoubleClick({
    if ($lv.SelectedItems.Count -gt 0 -and $lv.SelectedItems[0].Text -eq 'Step 3' -and $btnInstall.Enabled) {
        & $installAction
    }
})

$form.Add_Shown({
    $form.Activate()
    & $runScanAction
})

[void]$form.ShowDialog()

#endregion
