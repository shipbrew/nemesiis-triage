# Security Policy

## Forensics-Safe Design Guarantees

`NemesIIS-Triage` is engineered specifically for incident triage on potentially compromised Windows Servers:

1. **Strictly Read-Only by Default**: Triage execution never restarts, stops services, deletes files, runs Defender scans, or installs patches. The optional **Install Missing KBs** button (v1.2.0+) is hard-locked whenever any Host IoC is detected (`HostIoCCount > 0`), requires explicit user confirmation, uses `/norestart`, and only restarts if the administrator explicitly clicks **Yes** on the post-install prompt.
2. **Zero-Disk-Write Mode (`-NoFileOutput`)**: Supports displaying triage results solely in memory/console/GUI without writing any report files to disk.
3. **XXE-Hardened XML Parsing**: Parses `applicationHost.config`, `web.config`, and `machine.config` with `DtdProcessing = Prohibit` and `XmlResolver = $null`.
4. **Output Sanitization**:
   - HTML reports encode all dynamic strings with `[System.Net.WebUtility]::HtmlEncode()` to prevent stored XSS.
   - CSV rows prefix leading `=`, `+`, `-`, `@`, `\t`, `\r` characters to prevent Excel CSV Formula Injection (CWE-1236).
5. **No Secret Leakage**: ASP.NET `machineKey` checks only report whether static keys exist and their config file paths — never key values.

## Reporting a Vulnerability

If you discover a security issue (e.g., parsing bypass, injection bug, or unintended side effect):

- Please **do not** open a public issue with exploit details.
- Report it privately via GitHub Security Advisories (**Security → Advisories → Report a vulnerability**).
- We aim to acknowledge reports within 24 hours and ship a fix promptly.
