# Incident Response Runbook: Suspicious PowerShell Execution (T1059.001)

## Overview

| Field | Value |
|-------|-------|
| MITRE ATT&CK | T1059.001 (PowerShell) |
| Severity | HIGH - CRITICAL |
| NIST CSF | DE.AE-2, DE.CM-1, RS.AN-1, RS.MI-1 |
| CIS Controls | CIS 2 (Software Inventory), CIS 8 (Audit Log Management) |
| Detection Sources | Sysmon Event 1 (Process Create), Event 3 (Network), PowerShell Script Block Logging (4104) |
| Last Updated | April 2026 |

## Detection Criteria

**Encoded Command Execution (Critical):**
- PowerShell launched with `-EncodedCommand`, `-enc`, or base64 string > 20 characters
- Often used to obfuscate malicious payloads

**Download Cradle (High):**
- `DownloadString`, `DownloadFile`, `Invoke-WebRequest`, `IWR`, `IEX(New-Object Net.WebClient)`
- Used to pull and execute remote payloads

**AMSI Bypass (Critical):**
- References to `AmsiUtils`, `amsiInitFailed`, or `System.Management.Automation.AmsiUtils`
- Disables Windows' built-in script scanning

**Hidden Window Execution (Medium):**
- `-WindowStyle Hidden`, `-W Hidden`, `-NoProfile -NonInteractive`
- Attempts to run PowerShell without user visibility

## Triage Steps

### Step 1: Validate the Alert (2-5 minutes)

1. Open the Sysmon Event ID 1 that triggered the alert
2. Examine the full `CommandLine` field
3. Check the `ParentImage` - what launched PowerShell?
   - `explorer.exe` -> user-initiated (possibly social engineering)
   - `cmd.exe` -> could be script or attacker shell
   - `wmiprvse.exe` -> WMI execution (lateral movement indicator)
   - `svchost.exe` -> scheduled task or service
   - `winword.exe` / `excel.exe` -> macro-based attack (CRITICAL)

4. Check the user context:
   - Is this a privileged account?
   - Does this user normally run PowerShell?

**Common false positives:**
- SCCM/Intune management scripts (encoded for transport)
- Legitimate admin automation (check with IT ops team)
- Software deployment tools

### Step 2: Decode and Analyze (5-10 minutes)

**If encoded command:**
1. Extract the base64 string from the command line
2. Decode it:
   ```python
   import base64
   encoded = "SQBuAHYAbwBrAGUA..."
   decoded = base64.b64decode(encoded).decode('utf-16-le')
   print(decoded)
   ```
3. Analyze the decoded content for:
   - URLs being contacted
   - Files being downloaded or created
   - Registry modifications
   - Credential access attempts

**If download cradle:**
1. Extract the URL being contacted
2. Check the URL/domain against threat intelligence (VirusTotal, URLhaus)
3. Check Sysmon Event 3 (Network Connect) for the actual connection
4. Check Sysmon Event 11 (File Create) for downloaded files

### Step 3: Assess Impact (5-10 minutes)

1. Check what happened AFTER the PowerShell execution:
   - Sysmon Event 1: Were child processes spawned?
   - Sysmon Event 3: Network connections to external IPs?
   - Sysmon Event 11: Files dropped in Temp, AppData, or user directories?
   - Windows Event 4698: Scheduled tasks created (persistence)?
   - Windows Event 4624: New logon sessions (lateral movement)?

2. Query the timeline:
   ```
   Splunk: index=main Computer="<hostname>" earliest=-1h
   | sort _time | table _time, EventCode, Image, CommandLine, DestinationIp
   ```

3. Check if the same activity occurred on other hosts:
   ```
   Splunk: index=main CommandLine="*<unique string from payload>*"
   | stats count by Computer
   ```

### Step 4: Containment

**If confirmed malicious:**

1. **Isolate the host immediately** - remove from network or enable EDR isolation
2. **Kill the PowerShell process** if still running:
   ```powershell
   Get-Process powershell | Stop-Process -Force
   ```
3. **Disable the user account** if likely compromised
4. **Block the C2 IP/domain** at the firewall and DNS level
5. **Preserve evidence:**
   - Export relevant Sysmon and Security event logs
   - Capture memory dump if possible (before reboot)
   - Screenshot the process tree

### Step 5: Investigation

1. Run the automation scripts:
   ```bash
   python scripts/log_parser.py
   python scripts/ioc_extractor.py
   python scripts/alert_enrichment.py --demo
   ```

2. Determine the kill chain stage:
   - Initial Access: How did the attacker get PowerShell to run? (phishing email, exploit, stolen credentials)
   - Execution: What did the PowerShell actually do?
   - Persistence: Were any persistence mechanisms installed?
   - Credential Access: Were credentials dumped or accessed?
   - Lateral Movement: Did the attacker move to other systems?

3. Check for related MITRE techniques:
   - T1053.005: Scheduled task created for persistence
   - T1021.001: RDP sessions from the compromised host
   - T1110: Brute force from the compromised host (pivot)
   - T1003: Credential dumping (Mimikatz, LSASS access)

### Step 6: Remediation

1. Remove any persistence mechanisms found:
   - Delete malicious scheduled tasks
   - Remove registry run keys
   - Delete dropped files/payloads
2. Reset credentials for the affected user and any accounts accessed from the compromised host
3. Re-image the host if full compromise is confirmed
4. Update PowerShell execution policies:
   - Enable Constrained Language Mode where possible
   - Enable Script Block Logging (Event 4104)
   - Enable Module Logging
5. Review and update detection rules based on observed TTPs
6. Block observed IOCs across the environment

### Step 7: Documentation

1. Create incident ticket with full timeline
2. Document the decoded payload and its capabilities
3. List all IOCs (IPs, domains, file hashes, file paths)
4. Record containment and remediation actions
5. Update this runbook with new indicators or techniques observed

## Escalation Criteria

Escalate to senior analyst / incident commander if:
- AMSI bypass was successful and subsequent activity is observed
- Payload contacts a known APT or ransomware C2 infrastructure
- Multiple hosts show the same PowerShell activity (widespread compromise)
- Credential dumping tools (Mimikatz) were executed
- Data staging or exfiltration is observed
