# 🛡️ NemesIIS-Triage (`CVE-2026-142748`, `CVE-2026-105519` & `CVE-2026-145705` IIS2Bleed)

[![Latest Release](https://img.shields.io/github/v/release/shipbrew/nemesiis-triage?label=Release&color=success)](https://github.com/shipbrew/nemesiis-triage/releases/latest)
[![PowerShell Security Lint & Smoke Tests](https://github.com/shipbrew/nemesiis-triage/actions/workflows/lint.yml/badge.svg)](https://github.com/shipbrew/nemesiis-triage/actions/workflows/lint.yml)
[![PowerShell 5.1+](https://img.shields.io/badge/PowerShell-5.1%2B-blue.svg)](https://learn.microsoft.com/powershell/)
[![Mode: Read-Only](https://img.shields.io/badge/Mode-Forensics--Safe%20Read--Only-brightgreen.svg)](#read-only-transparency)
[![CVEs](https://img.shields.io/badge/CVEs-CVE--2026--142748%20%7C%20CVE--2026--105519%20%7C%20CVE--2026--145705-red.svg)](#supported-os--december-2026-patch-matrix)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**A zero-dependency, forensics-safe PowerShell GUI, CLI & WinRM Fleet triage toolkit for Windows Server fleets responding to the December 2026 IIS Triple-Threat: NemesIIS (`CVE-2026-142748`), IIS Path-Bypass (`CVE-2026-105519`), and IIS2Bleed (`CVE-2026-145705`).**

---

## 📸 Screenshots & Workflow at a Glance (`v1.4.0`)

### 1. Action Required — Host IoCs Clean, Selectable Patch Folder & 1-Click Installer Unlocked
*Pick from preset local/temp paths, click **Browse...**, or paste any UNC share (`\\FileServer\Share\Patches`) directly in the Patch Folder bar.*

![NemesIIS-Triage Action Required GUI](docs/gui-action-required.png)

### 2. Multi-Server Fleet Rollup (`NemesIIS_Summary.csv`)
*Every run automatically appends a schema-safe, formula-injection-protected row into a central CSV for instant fleet-wide tracking.*

![Multi-Server Fleet Summary CSV](docs/csv-fleet-summary-demo.png)

### 3. Safe Remediation UX — Pre-Install Confirmation & After-Hours Restart Deferral
*4-Tier installer verifies Microsoft Authenticode signatures and **never force-reboots** during business hours (defaults to **No**).*

| Pre-Install 4-Tier Confirmation | Post-Install Restart Prompt (Default: `No`) |
| :---: | :---: |
| ![4-Tier Pre-Install Confirmation](docs/install-confirm-demo.png) | ![Post-Install Restart Deferral Prompt](docs/restart-prompt-demo.png) |

### 4. Suspected Compromise — Forensics-Safe Hard Gate (`Install Locked`)
![NemesIIS-Triage Suspected Compromise GUI](docs/gui-demo.png)

<details>
<summary><strong>⬇️ Click to view Jump-Box Pre-Downloader CLI (`Download-OfficialPatches.ps1`) screenshot</strong></summary>

![Download-OfficialPatches CLI Output](docs/patch-downloader-cli-demo.png)

</details>

<details>
<summary><strong>✅ Click to view Compliant (Patched &amp; Rebooted) GUI screenshot</strong></summary>

![NemesIIS-Triage Compliant GUI](docs/gui-compliant.png)

</details>

<details>
<summary><strong>📄 Click to view full exported HTML Triage Report screenshot (all 12 checks)</strong></summary>

![NemesIIS-Triage HTML Report](docs/html-report-demo.png)

</details>

---

## 🧭 Forensics-Safe Decision Architecture

```mermaid
flowchart TD
    A["Launch NemesIIS-Triage (Strictly Read-Only)"] --> B["Step 1: OS, .NET, System.Web.dll & IIS / Web-Asp-Net*"]
    B --> C{"IIS (W3SVC) Installed?"}
    C -- No --> E["Step 3: Dual-CVE Patch & Pending Reboot Check"]
    C -- Yes --> D["Step 2: 8-Point Compromise & Persistence Triage\n(Defender, Webshells/Mallox, FleetAgent SHA-256, Tasks,\nIIS/HTTPERR Logs, w3wp 4688/Sysmon, machineKey, Run/4720)"]
    D --> E
    E --> F{"Host IoCs > 0?"}
    F -- "YES (ALERT)" --> G["HARD STOP — Install Button LOCKED\nEscalate to Security / IR\n(Do NOT restart, patch, scan, or delete)"]
    F -- "NO (CLEAN)" --> H{"Missing Dec 2026 KBs?"}
    H -- No --> I["COMPLIANT — Export HTML / JSON / CSV\n& Copy Ticket Attestation"]
    H -- Yes --> J["Unlock 4-Tier Installer (Opt-In)\n1. Offline Patches\\ (MS Signed)\n2. WSUS / Windows Update\n3. Auto Microsoft Catalog CDN\n4. Browser Fallback"]
    J --> K["Restart Prompt (Default: No)\nDefer to After-Hours or Reboot Now"]
    K --> I
```

---

## ✨ Why Use NemesIIS-Triage?

- **100% Forensics-Safe & Hardened**: Strictly read-only — never restarts, patches, deletes files, or triggers Defender scans. Supports **`-NoFileOutput`** (zero-disk-write DFIR mode), XXE-hardened XML parsing (`DtdProcessing = Prohibit`), HTML XSS encoding, and CSV formula injection protection.
- **Live + Historical `w3wp.exe` Process Hunting**: Inspects both currently active processes **and** historical process creation logs in **Windows Security Event ID `4688`** and **Sysmon Event ID `1`**.
- **Zero Dependencies & Plaintext**: Single native Windows PowerShell 5.1+ `.ps1` script — no compiled `.exe`, works offline, with optional external [`iocs.json`](iocs.json) for rapid campaign IoC updates.
- **Dual-CVE Patch Verification + Supersession Logic**: Checks both the **Dec 8 `.NET Framework` updates (`CVE-2026-142748`)** and **Dec 10 Windows OOB updates (`CVE-2026-105519`)** across `Get-HotFix`, CBS Registry, and Uninstall keys — and correctly handles **Windows Server 2016 `KB5134786` being superseded by `KB5143581`**.
- **ASP.NET Static `machineKey` Exposure Check**: Per post-exploitation guidance from CrowdStrike and CISA, flags `web.config` and `machine.config` files containing static/hardcoded `validationKey` or `decryptionKey` values that require rotation if exposed pre-patch (**never logs or displays key values**).
- **Optional Safety-Gated 4-Tier Patch Installer + Custom Patch Folder (`v1.4.0`)**: Strictly read-only by default. Only when **Host IoCs = 0** and missing KBs exist, the **Install Missing KBs** button (or double-clicking Step 3) unlocks a 4-tier installer with a configurable **Patch Folder (Local or UNC share)**:
  1. **Offline Cache (`Patches\*.msu`)** — verifies Microsoft Authenticode signature before installing via `wusa.exe /quiet /norestart`.
  2. **Native Windows Update / WSUS COM API** (`Microsoft.Update.Session`).
  3. **Auto Microsoft Update Catalog Download** — automatically detects your exact OS (`24H2`/`21H2`/`2019`/`2016`, x64), resolves official `*.microsoft.com` / `*.windowsupdate.com` `.msu` links (including Server 2025 Checkpoint prerequisites), caches into `Patches\`, verifies Microsoft signature, and installs silently.
  4. **Offline Fallback** — opens Microsoft Update Catalog in browser if the server has no internet access.
  - Never auto-restarts — prompts **Yes / No** (default: **No**) so you can defer reboot until after-hours.
- **Instant Multi-Host Reporting**: Exports a clean per-server **HTML report**, structured **JSON** (for SIEM ingestion), copy-ready **Ticket Attestation** text, and automatically appends one row per host to a central **`NemesIIS_Summary.csv`**.

---

## 🚀 Quick Start

### 1. Desktop GUI (Double-Click — Zero Forms)
1. Download the latest clean package (`NemesIIS-Triage-v*.zip` + `SHA256SUMS.txt`) from [**Releases**](https://github.com/shipbrew/nemesiis-triage/releases/latest) and extract onto the server (or a shared folder).
   *(Optional integrity check: `Get-FileHash .\NemesIIS-Triage-v*.zip -Algorithm SHA256` and compare against `SHA256SUMS.txt`.)*
2. Double-click **`Run-NemesIIS-Triage.bat`** (auto-elevates to Administrator and starts triage immediately).
3. Review findings, click **Copy Ticket Attestation**, or click **Open HTML Report**.

### 2. Headless CLI / RMM / Fleet Aggregation
Run silently and collect all server results into a single shared `NemesIIS_Summary.csv`:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\NemesIIS-Triage.ps1 -Headless -OutputDir "\\fileserver\share\NemesIIS-Reports"
```

### 3. Safe Preview / Training Mode (`-Demo`)
Preview the red/amber/green alert UI, HTML report, and CSV output safely on any workstation using simulated findings (no live IoC alerting):

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\NemesIIS-Triage.ps1 -Demo
```

> **Tip for Screenshots:** Run `-Demo` to capture clean GUI and HTML report screenshots without exposing real hostnames or IPs.

### 4. Strict Zero-Disk-Write DFIR Mode (`-NoFileOutput`)
Inspect a suspected compromised host without writing any HTML, JSON, or CSV files to disk:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\NemesIIS-Triage.ps1 -NoFileOutput
```

### 5. Pre-Download Official Microsoft Patches for Air-Gapped / Fleet Use (`Download-OfficialPatches.ps1`)
Run once from an internet-connected admin workstation to populate a shared `Patches\` folder (zero binaries are hosted in this repo; all files come directly from Microsoft Update Catalog with mandatory Authenticode verification):

```powershell
# Download official x64 .msu patches for Server 2025 & 2022 into a central UNC share
.\Download-OfficialPatches.ps1 -ServerVersion 2025,2022 -OutputDir "\\fileserver\share\NemesIIS-Triage\Patches"

# Or preview resolved Microsoft CDN URLs without downloading
.\Download-OfficialPatches.ps1 -DryRun
```

### 6. Concurrent WinRM Multi-Server Fleet Scan (`Invoke-FleetTriage.ps1` — `v1.5.0`)
Scan dozens or hundreds of Windows Servers in parallel from a single admin workstation (executes in-memory on remote hosts with **zero remote disk writes**) and outputs a consolidated fleet CSV:

```powershell
.\Invoke-FleetTriage.ps1 -ServerListFile .\servers.txt -ThrottleLimit 15 -OutputDir "\\FileServer\IT\FleetReports"
```

---

## 🔍 What It Checks (13-Point Coverage Matrix)

| Phase | Check | What It Inspects |
| :--- | :--- | :--- |
| **Step 1** | **Host & OS Inventory** | Hostname, IPv4, OS Caption/Build, `.NET Framework` Release, **`System.Web.dll` FileVersion** (32/64-bit v2 & v4), Last Boot Time |
| **Step 1** | **IIS & ASP.NET (`W3SVC`)** | Status (`Running` / `Stopped` / `Not listed`), StartMode, and installed **Classic ASP.NET Windows Features (`Web-Asp-Net*`)** |
| **Step 1** | **IIS2Bleed (`HTTP/2 & HTTP/3`)** | Checks `HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters` for active HTTP/2 & HTTP/3 exposure (`CVE-2026-145705`) |
| **Step 2** | **Defender History** | `Get-MpThreatDetection` + Defender Operational Event Log (`1006, 1007, 1116, 1117`) since `2026-12-02` |
| **Step 2** | **IIS Web Folders** | Dynamically reads `applicationHost.config` + `C:\inetpub\wwwroot` for recent `.aspx/.ashx/.asmx` webshells (>= `2026-12-08`) and **Mallox ransomware extensions (`.sorry`, `.rox`)** |
| **Step 2** | **Temp / ProgramData / Public** | `C:\Windows\Temp`, `C:\ProgramData`, `C:\Users\Public` for **FleetAgent V8 / AVKiller** drops (`svc.exe`, `winsvc.exe`, `v8agent.exe`, `p.ps1`, `s.b64`, `avkiller_2d.zip`, `winmm.dll`, `o_*`, `.sorry`, `.rox`) + **automatic SHA-256 malware hash matching** |
| **Step 2** | **Scheduled Tasks** | Tasks matching `WinComponent`, `WinUpdate`, `WinWatchdog` |
| **Step 2** | **IIS & HTTPERR Logs** | Streaming read-shared scan of all IIS & `HTTPERR` `*.log` files for `NEMESIIS`, `%E2%80%9C/9D/A8`, double-URL-encoded `%25E2%2580%25*`, **`/.../`**, **`WinSxS`**, and **`/(X(`** cookieless patterns |
| **Step 2** | **`w3wp.exe` Children (Live + 4688/Sysmon)** | Active processes **plus** historical Security Event ID `4688` & Sysmon Event ID `1` spawns of `cmd.exe`, `powershell.exe`, `pwsh.exe`, `certutil.exe`, `bitsadmin.exe`, `rundll32.exe`, `whoami.exe`, `hostname.exe`, `ipconfig.exe`, `cscript.exe`, `wscript.exe` |
| **Step 2** | **ASP.NET `machineKey`** | XXE-safe scan of `machine.config` & site `web.config` for static `validationKey`/`decryptionKey` (rotation advisory; never prints secrets) |
| **Step 2** | **Persistence (Run Keys & 4720/4732)** | Registry `Run` keys (`HKLM`/`WOW6432Node`/`HKCU`) for FleetAgent/NemesIIS persistence + Security Event `4720` (user created) & `4732` (added to `Administrators` / `Remote Desktop Users`) since `2026-12-08` |
| **Step 3** | **Dual-CVE Patch Check** | Verifies required Dec 8 `.NET` KB + Dec 10 Windows OOB KB for the exact OS + `.NET` version |
| **Verify** | **Pending Reboot** | Checks CBS `RebootPending`, Windows Update `RebootRequired`, and `PendingFileRenameOperations` |

---

## 📋 Supported OS & December 2026 Patch Matrix

| Windows Server Version | `.NET Framework` Update (`CVE-2026-142748`) | Windows OOB Update (`CVE-2026-105519`) |
| :--- | :--- | :--- |
| **Windows Server 2025** | `KB5137282` (.NET 3.5 / 4.8.1) | `KB5143580` |
| **Windows Server 2022** | `KB5137284` (.NET 4.8.1) or `KB5137287` (.NET 4.8) | `KB5143584` |
| **Windows Server 2019** | `KB5137289` (.NET 4.8) or `KB5137290` (.NET 4.7.2) | `KB5143582` |
| **Windows Server 2016** | `KB5137295` (.NET 4.8) or `KB5134786`\* (.NET 4.6.2–4.7.2) | `KB5143581` |
| **Server 2012 & below** | **No Official Fix (EOL)** — flagged as `AT_RISK_UNSUPPORTED` | **No Official Fix (EOL)** |

*\*Note: On Windows Server 2016 running .NET 4.6.2–4.7.2, `KB5134786` (Dec 8 CU) is superseded by `KB5143581` (Dec 10 OOB CU). `NemesIIS-Triage` accounts for this automatically so patched servers are not falsely flagged as missing a KB.*

---

## 🔒 Read-Only Transparency

To make code review effortless for security teams, here is every location the script reads:

- **Registry (Read-Only)**:
  - `HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full`
  - `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages` & `RebootPending`
  - `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*` (and `WOW6432Node`)
  - `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`
  - `HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager`
- **Filesystem (Read-Only)**:
  - `%SystemRoot%\System32\inetsrv\config\applicationHost.config`
  - IIS site physical paths & log directories (including `C:\inetpub\wwwroot`, `C:\inetpub\logs\LogFiles`, `%SystemRoot%\System32\LogFiles\HTTPERR`)
  - `%SystemRoot%\Microsoft.NET\Framework*\v*\Config\{machine,web}.config`
  - `C:\Windows\Temp` & `C:\ProgramData`
- **WMI / CIM / Event Logs (Read-Only)**: `Win32_OperatingSystem`, `Win32_NetworkAdapterConfiguration`, `Win32_Service`, `Win32_Process`, `Get-HotFix`, `Get-ScheduledTask`, `Get-MpThreatDetection`, `Microsoft-Windows-Windows Defender/Operational`.
- **Disk Writes**: **Only** writes report outputs (`*.html`, `*.json`, `NemesIIS_Summary.csv`) into `-OutputDir` (default: `.\Reports`).

---

## 🤝 Contributing New IoCs

Active exploitation campaigns evolve quickly. All IoC definitions live in the `$IoCConfig` hashtable at the top of `NemesIIS-Triage.ps1`. PRs adding verified campaign IoCs (with references to CISA / Huntress / CrowdStrike / Unit 42 / vendor advisories) are welcome!

---

## ⚠️ Disclaimer

This tool is provided "as is" under the [MIT License](LICENSE) for defensive triage and patch verification. A clean result does not guarantee absence of compromise — always pair rapid triage with EDR telemetry, network logs, and your organization's Incident Response procedures.
