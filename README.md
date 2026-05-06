# SOC Homelab - Detection Engineering, Threat Hunting & Security Automation

A complete SOC homelab project with custom detection rules for three SIEM platforms, Python automation scripts for log analysis and threat intelligence enrichment, and incident response runbooks mapped to NIST CSF and CIS Controls.

## Architecture

```
                        +-----------------+
                        |  Attacker VM    |
                        |  (Kali Linux)   |
                        +--------+--------+
                                 |
                    +------------+------------+
                    |       Lab Network       |
                    |     192.168.1.0/24      |
                    +--+-------+-------+------+
                       |       |       |
              +--------+  +----+----+  +--------+
              | Windows |  | Windows |  | Linux  |
              | 10 VM   |  | Server  |  | Server |
              | (Victim)|  |  (DC01) |  | (Web)  |
              | Sysmon  |  | Sysmon  |  |Auditd  |
              +----+----+  +----+----+  +---+----+
                   |            |            |
         +---------+------------+------------+---------+
         |                Log Forwarding               |
         +---------+-----------+-----------+-----------+
                   |           |           |
            +------+---+ +----+-----+ +---+--------+
            |  Splunk  | | Elastic  | | Microsoft  |
            |  Server  | |  Stack   | |  Sentinel  |
            +----------+ +----------+ +------------+
```

## MITRE ATT&CK Coverage

| Technique | ID | Splunk | Elastic | Sentinel | Runbook |
|-----------|-----------|--------|---------|----------|---------|
| Brute Force (Password Guessing) | T1110.001 | Yes | Yes | Yes | Yes |
| PowerShell Execution | T1059.001 | Yes | Yes | Yes | Yes |
| Password Spraying | T1110.003 | Yes | Yes | Yes | Yes |
| Remote Desktop Protocol | T1021.001 | Yes | Yes | Yes | - |
| Scheduled Task Persistence | T1053.005 | Yes | Yes | Yes | - |
| Brute Force then Success | T1110 | Yes | - | Yes | Yes |

## Project Structure

```
soc-homelab/
|-- detection-rules/
|   |-- splunk/
|   |   +-- detection_rules.spl        # 6 SPL detection rules
|   |-- elastic/
|   |   +-- detection_rules.ndjson     # 6 KQL rules for Kibana
|   +-- sentinel/
|       +-- detection_rules.kql        # 6 KQL analytics rules
|-- scripts/
|   |-- log_parser.py                  # Multi-format log normalizer
|   |-- ioc_extractor.py              # IOC extraction (IPs, hashes, URLs, commands)
|   +-- alert_enrichment.py           # VirusTotal & AbuseIPDB enrichment
|-- sample-logs/
|   |-- generate_sysmon_logs.py       # Log simulator (5 attack scenarios)
|   |-- sysmon_events.json            # Generated Sysmon events
|   |-- windows_security_events.json  # Generated Windows Security events
|   +-- auth_logs.json                # Generated Linux auth logs
|-- runbooks/
|   |-- brute_force_response.md       # T1110 incident response
|   +-- suspicious_powershell_response.md  # T1059.001 incident response
|-- configs/
|   +-- sysmon_config.xml             # Sysmon config tuned for detection
+-- requirements.txt
```

## Quick Start

### 1. Generate sample logs

```bash
cd sample-logs
python3 generate_sysmon_logs.py
```

Produces ~350 events across three log types with labeled attack scenarios.

### 2. Parse and normalize logs

```bash
cd scripts
python3 log_parser.py
```

Normalizes Sysmon, Windows Security, and auth logs into a unified format.

### 3. Extract IOCs

```bash
python3 ioc_extractor.py
```

Scans all events for IPs, file hashes, URLs, suspicious commands, and compromised accounts.

### 4. Enrich with threat intelligence

```bash
# Demo mode (no API keys needed)
python3 alert_enrichment.py --demo

# With VirusTotal (free API key from virustotal.com)
python3 alert_enrichment.py --vt-key YOUR_KEY

# With AbuseIPDB
python3 alert_enrichment.py --abuse-key YOUR_KEY
```

## Detection Rules

Each SIEM has 6 detection rules covering all 5 MITRE ATT&CK techniques:

**Rule 1 - Brute Force:** 10+ failed logons to same account from same IP in 5 minutes

**Rule 2 - Suspicious PowerShell:** Encoded commands, download cradles, AMSI bypass

**Rule 3 - Password Spraying:** Same IP fails against 5+ unique accounts in 10 minutes

**Rule 4 - RDP Lateral Movement:** Type 10 logons to 2+ servers from same source in 30 minutes

**Rule 5 - Scheduled Task Persistence:** schtasks.exe /Create with SYSTEM or suspicious paths

**Rule 6 - Brute Force Success:** Failed attempts followed by successful logon (compound detection)

### False Positive Tuning

Rules were iteratively tuned to reduce false positives by ~40%:
- Brute force threshold raised from 5 to 10 (service accounts trigger at lower counts)
- PowerShell rule excludes SCCM deployment patterns
- Password spray requires 5+ unique accounts (not just 5+ failures)
- RDP rule checks for 2+ distinct destination hosts (not just multiple sessions to one host)

## Incident Response Runbooks

Two detailed runbooks mapped to NIST CSF and CIS Controls:

- **Brute Force Response** - covers T1110.001 and T1110.003 with triage, containment, investigation, and remediation steps
- **Suspicious PowerShell Response** - covers T1059.001 with payload decoding, kill chain analysis, and persistence hunting

## Tech Stack

- **SIEMs:** Splunk, Elastic Stack (Elasticsearch + Kibana), Microsoft Sentinel
- **Log Collection:** Sysmon, Windows Event Forwarding, Filebeat, Winlogbeat, Azure Monitor Agent
- **Automation:** Python 3.10+
- **Virtualization:** VirtualBox (Windows 10, Windows Server 2022, Ubuntu 22.04, Kali Linux)
- **Threat Intelligence:** VirusTotal API, AbuseIPDB API
