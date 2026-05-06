# Incident Response Runbook: Brute Force Attack (T1110)

## Overview

| Field | Value |
|-------|-------|
| MITRE ATT&CK | T1110.001 (Password Guessing), T1110.003 (Password Spraying) |
| Severity | HIGH - CRITICAL |
| NIST CSF | DE.AE-2, DE.AE-3, RS.AN-1, RS.MI-1, RS.MI-2 |
| CIS Controls | CIS 6 (Access Control), CIS 16 (Account Monitoring) |
| Detection Sources | Windows Event 4625, 4624, Sysmon, Sentinel SecurityEvent |
| Last Updated | April 2026 |

## Detection Criteria

**Brute Force (T1110.001):**
- 10+ failed logon attempts (Event ID 4625) to the SAME account from the same source IP within 5 minutes
- Status code: 0xC000006D (bad username or password)

**Password Spraying (T1110.003):**
- Failed logon attempts against 5+ UNIQUE accounts from the same source IP within 10 minutes
- Pattern: one password tested across many accounts before moving to the next password

**Brute Force Success (Critical Escalation):**
- 5+ failures followed by a successful logon (Event ID 4624) from the same source IP within 10 minutes

## Triage Steps

### Step 1: Validate the Alert (2-5 minutes)

1. Open the SIEM alert and confirm the triggering events
2. Check: Is the source IP internal or external?
3. Check: Is this a known service account or legitimate automation? (service accounts may trigger false positives during password rotation)
4. Check: Is there a known password change or account lockout policy test in progress?

**If legitimate activity:** Document and close as false positive. Consider tuning the rule threshold.

### Step 2: Assess Scope (5-10 minutes)

1. Query all events from the source IP in the last 24 hours:
   - Splunk: `index=main src_ip="<IP>" | stats count by EventCode, TargetUserName | sort -count`
   - Sentinel: `SecurityEvent | where IpAddress == "<IP>" | summarize count() by EventID, TargetUserName`

2. Determine:
   - How many accounts were targeted?
   - Were any logons successful (4624) after the failures?
   - What logon type was used? (Type 3 = network, Type 10 = RDP)
   - Are multiple source IPs involved (distributed attack)?

3. Check the targeted account(s):
   - Is it a privileged account (admin, domain admin, service account)?
   - Is it a shared or generic account?

### Step 3: Containment (immediate if confirmed malicious)

**If source is EXTERNAL:**
1. Block the source IP at the perimeter firewall immediately
2. If attack was successful: disable the compromised account
3. Document the firewall rule with ticket reference

**If source is INTERNAL:**
1. Identify the host associated with the source IP
2. Isolate the host from the network (if confirmed compromised)
3. Do NOT power off - preserve volatile memory for forensics

**If any account was successfully compromised:**
1. Force password reset on the affected account
2. Revoke all active sessions and tokens
3. Check for persistence mechanisms:
   - Scheduled tasks created by the account
   - New services or startup items
   - Changes to group membership or privileges

### Step 4: Investigation (15-30 minutes)

1. Timeline the attack:
   - When did it start and stop?
   - What happened after successful login (if any)?
   - Were any lateral movement indicators observed?

2. Run IOC extractor on related events:
   ```bash
   python scripts/ioc_extractor.py
   python scripts/alert_enrichment.py --demo
   ```

3. Check threat intelligence for the source IP:
   - VirusTotal, AbuseIPDB, Shodan
   - Is it a known malicious IP, Tor exit node, or VPN provider?

4. Review compromised account activity post-logon:
   - New processes started (Sysmon Event 1)
   - Network connections (Sysmon Event 3)
   - File downloads or creations (Sysmon Event 11)
   - Privilege escalation attempts (Event 4672, 4673)

### Step 5: Remediation

1. Enforce account lockout policy if not already in place (e.g., lock after 5 failures for 30 minutes)
2. Implement MFA on all accounts, prioritizing privileged accounts
3. Review and strengthen password policy:
   - Minimum 14 characters
   - Block commonly sprayed passwords (Season+Year, Company+123)
4. Add the source IP to blocklists
5. If password spray: force password reset for ALL targeted accounts (attacker may have found valid credentials they haven't used yet)

### Step 6: Documentation

1. Create incident ticket with:
   - Timeline of events
   - Affected accounts and systems
   - Containment actions taken
   - IOC list (IPs, any observed tools or payloads)
   - Detection rule that triggered
2. Update detection rules if thresholds need adjustment
3. Update this runbook with any lessons learned

## Escalation Criteria

Escalate to senior analyst / incident commander if:
- A privileged account (domain admin, service account) was successfully compromised
- Post-compromise lateral movement is observed
- The attack is ongoing and adapting (changing IPs, targeting new accounts)
- Data exfiltration indicators are present
