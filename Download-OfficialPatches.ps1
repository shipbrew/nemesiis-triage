<#
.SYNOPSIS
    Pre-downloads official Microsoft December 2026 NemesIIS (CVE-2026-142748) & IIS OOB (CVE-2026-105519)
    .msu patches into a local or UNC Patches folder for offline Tier 1 deployment.

.DESCRIPTION
    Resolves live official download URLs directly from Microsoft Update Catalog (no third-party mirrors
    or hosted binaries), enforces an HTTPS *.microsoft.com / *.windowsupdate.com domain allowlist,
    supports resumable downloads, and verifies valid Microsoft Authenticode signatures on every .msu.

.PARAMETER ServerVersion
    Target Windows Server versions to download: 2025, 2022, 2019, 2016. Defaults to all four.

.PARAMETER OutputDir
    Target local or UNC folder to store downloaded .msu files. Defaults to .\Patches.

.PARAMETER IncludeSuperseded
    Also download KB5134786 (Server 2016 Dec 8 CU, superseded by KB5143581).

.PARAMETER DryRun
    Resolve and display official Microsoft download URLs without downloading any files.

.EXAMPLE
    .\Download-OfficialPatches.ps1 -ServerVersion 2025,2022 -OutputDir "\\fileserver\share\NemesIIS-Triage\Patches"

.EXAMPLE
    .\Download-OfficialPatches.ps1 -DryRun
#>

[CmdletBinding()]
param(
    [ValidateSet('2025', '2022', '2019', '2016')]
    [string[]]$ServerVersion = @('2025', '2022', '2019', '2016'),
    [string]$OutputDir,
    [switch]$IncludeSuperseded,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ScriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $ScriptDir) { $ScriptDir = (Get-Location).Path }
if (-not $OutputDir) { $OutputDir = Join-Path $ScriptDir 'Patches' }

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
} catch { $null = $_ }

$catalogMatrix = @(
    @{ OS='2025'; KB='KB5137282'; Desc='.NET 3.5/4.8.1 (CVE-2026-142748)'; MustMatch='2025|24H2'; Superseded=$false }
    @{ OS='2025'; KB='KB5143580'; Desc='Windows OOB (CVE-2026-105519)';   MustMatch='2025|24H2'; Superseded=$false }
    @{ OS='2022'; KB='KB5137284'; Desc='.NET 4.8.1 (CVE-2026-142748)';     MustMatch='2022|21H2'; Superseded=$false }
    @{ OS='2022'; KB='KB5137287'; Desc='.NET 4.8 (CVE-2026-142748)';       MustMatch='2022|21H2'; Superseded=$false }
    @{ OS='2022'; KB='KB5143584'; Desc='Windows OOB (CVE-2026-105519)';   MustMatch='2022|21H2'; Superseded=$false }
    @{ OS='2019'; KB='KB5137289'; Desc='.NET 4.8 (CVE-2026-142748)';       MustMatch='2019|1809'; Superseded=$false }
    @{ OS='2019'; KB='KB5137290'; Desc='.NET 4.7.2 (CVE-2026-142748)';     MustMatch='2019|1809'; Superseded=$false }
    @{ OS='2019'; KB='KB5143582'; Desc='Windows OOB (CVE-2026-105519)';   MustMatch='2019|1809'; Superseded=$false }
    @{ OS='2016'; KB='KB5137295'; Desc='.NET 4.8 (CVE-2026-142748)';       MustMatch='2016|1607'; Superseded=$false }
    @{ OS='2016'; KB='KB5143581'; Desc='Windows OOB (CVE-2026-105519)';   MustMatch='2016|1607'; Superseded=$false }
    @{ OS='2016'; KB='KB5134786'; Desc='Dec 8 CU (superseded by KB5143581)'; MustMatch='2016|1607'; Superseded=$true }
)

$selected = @($catalogMatrix | Where-Object {
    ($ServerVersion -contains $_.OS) -and ($IncludeSuperseded -or (-not $_.Superseded))
})

function Resolve-CatalogDownloadUrl {
    param([string]$KB, [string]$MustMatch)

    $searchUrl = "https://www.catalog.update.microsoft.com/Search.aspx?q=$KB"
    $html = (Invoke-WebRequest -Uri $searchUrl -UseBasicParsing -TimeoutSec 20).Content
    $linkMatches = [regex]::Matches($html, '(?s)goToDetails\("([0-9a-fA-F\-]{36})"\)[^>]*>\s*([^<]+?)\s*</a>')

    $pickedGuid  = $null
    $pickedTitle = ''
    foreach ($m in $linkMatches) {
        $guid  = $m.Groups[1].Value
        $title = [System.Net.WebUtility]::HtmlDecode($m.Groups[2].Value.Trim())
        if (($title -match 'x64') -and ($title -match $MustMatch) -and ($title -notmatch 'ARM64|x86|Dynamic')) {
            if (-not $pickedGuid -or ($title -match 'Server' -and $pickedTitle -notmatch 'Server')) {
                $pickedGuid  = $guid
                $pickedTitle = $title
            }
        }
    }

    if (-not $pickedGuid) { return [PSCustomObject]@{ Title = 'Not found'; Urls = @() } }

    $body = @{ updateIDs = "[{`"size`":0,`"languages`":`"`",`"uidInfo`":`"$pickedGuid`",`"updateID`":`"$pickedGuid`"}]" }
    $dlHtml = (Invoke-WebRequest -Uri 'https://www.catalog.update.microsoft.com/DownloadDialog.aspx' -Method Post -Body $body -UseBasicParsing -TimeoutSec 20).Content
    $urlMatches = [regex]::Matches($dlHtml, "downloadInformation\[\d+\]\.files\[\d+\]\.url\s*=\s*'([^']+)'")

    $validUrls = New-Object System.Collections.Generic.List[string]
    foreach ($um in $urlMatches) {
        $u = $um.Groups[1].Value
        if ($u -match '\.msu$') {
            try {
                $uri = [uri]$u
                if ($uri.Scheme -eq 'https' -and ($uri.Host -match '(^|\.)microsoft\.com$' -or $uri.Host -match '(^|\.)windowsupdate\.com$')) {
                    if (-not $validUrls.Contains($u)) { $validUrls.Add($u) }
                }
            } catch { $null = $_ }
        }
    }
    return [PSCustomObject]@{ Title = $pickedTitle; Urls = @($validUrls) }
}

Write-Host "=== NemesIIS Official Microsoft Patch Pre-Downloader ===" -ForegroundColor Cyan
Write-Host "Target Server Versions : $($ServerVersion -join ', ')"
Write-Host "Output Directory       : $OutputDir"
if ($DryRun) { Write-Host "Mode                   : DRY RUN (resolve URLs only)" -ForegroundColor Yellow }

if (-not $DryRun -and -not (Test-Path $OutputDir)) {
    New-Item -Path $OutputDir -ItemType Directory -Force | Out-Null
}

$downloadQueue = New-Object System.Collections.Generic.List[PSCustomObject]
foreach ($item in $selected) {
    Write-Host "`n[Resolve] Server $($item.OS) | $($item.KB) ($($item.Desc))..."
    $res = Resolve-CatalogDownloadUrl -KB $item.KB -MustMatch $item.MustMatch
    if ($res.Urls.Count -eq 0) {
        Write-Warning "No matching x64 Server .msu found for $($item.KB)."
        continue
    }
    Write-Host "  Title: $($res.Title)" -ForegroundColor Gray
    foreach ($u in $res.Urls) {
        $fname = [System.IO.Path]::GetFileName(([uri]$u).AbsolutePath)
        Write-Host "  URL  : $u"
        $downloadQueue.Add([PSCustomObject]@{ OS=$item.OS; KB=$item.KB; FileName=$fname; Url=$u })
    }
}

if ($DryRun) {
    Write-Host "`nDry run complete. Resolved $($downloadQueue.Count) official .msu file(s)." -ForegroundColor Green
    exit 0
}

Write-Host "`n=== Downloading $($downloadQueue.Count) Official .msu File(s) ===" -ForegroundColor Cyan
$idx = 0
foreach ($dl in $downloadQueue) {
    $idx++
    $target = Join-Path $OutputDir $dl.FileName
    Write-Host "[$idx/$($downloadQueue.Count)] $($dl.KB) (Server $($dl.OS)) -> $($dl.FileName)"
    if (Get-Command -Name 'curl.exe' -ErrorAction SilentlyContinue) {
        & curl.exe -fL --retry 3 --retry-delay 2 -C - -sS -o "$target" "$($dl.Url)"
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "Download failed for $($dl.FileName) (curl exit $LASTEXITCODE)"
            continue
        }
    } else {
        Invoke-WebRequest -Uri $dl.Url -OutFile $target -UseBasicParsing -TimeoutSec 300
    }

    # Verify Microsoft Authenticode signature
    $sig = Get-AuthenticodeSignature -FilePath $target
    $subj = if ($sig.SignerCertificate) { [string]$sig.SignerCertificate.Subject } else { '' }
    $szMB = [Math]::Round((Get-Item -Path $target).Length / 1MB, 1)
    if ($sig.Status -eq 'Valid' -and $subj -match 'Microsoft') {
        Write-Host "  [VERIFIED] $szMB MB | Valid Microsoft Signature" -ForegroundColor Green
    } else {
        Write-Warning "  [REJECTED] Invalid or non-Microsoft signature ($($sig.Status)) — deleting $target"
        Remove-Item -Path $target -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "`nDone! Point NemesIIS-Triage 'Patch Folder' to: $OutputDir" -ForegroundColor Green
