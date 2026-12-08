
# MITRE ATT&CK Mapping

## Investigation Information

- Incident ID: SOC-2026-001
- Analyst: Ifeanyi Stanley Anya
- Dataset: Splunk BOTS v1
- Framework: MITRE ATT&CK Enterprise

## Mapping Summary

| Tactic | ID | Technique or Behavior | Confidence |
|---|---|---|---|
| Reconnaissance | T1595.002 | Vulnerability Scanning | High |
| Initial Access | T1190 | Exploit Public-Facing Application | Suspected |
| Execution | T1059.003 | Windows Command Shell | Confirmed |
| Command and Control | TA0011 | Suspected C2 Communication | High - Tactic Only |

## 1. Reconnaissance - T1595.002

### Vulnerability Scanning

Observed Evidence:

- Suspicious HTTP traffic originating from 40.80.148.42.
- Acunetix scanner activity.
- Requests targeting Joomla application resources.
- SQL and command injection probes.

Analyst Assessment:

The observed activity is consistent with vulnerability scanning and attempts to identify exploitable weaknesses.

Confidence: High for scanning behavior. Authorization was not established.

Reference:
https://attack.mitre.org/techniques/T1595/002/

## 2. Initial Access - T1190

### Exploit Public-Facing Application

Observed Evidence:

- Suspicious requests targeting a public-facing Joomla application.
- HTTP injection attempts.
- Subsequent malicious process execution involving php-cgi.exe.

Analyst Assessment:

The evidence supports suspected exploitation of a public-facing application. However, the exact vulnerability and successful exploitation mechanism were not established.

Confidence: Suspected.

Reference:
https://attack.mitre.org/techniques/T1190/

## 3. Execution - T1059.003

### Windows Command Shell

Observed Evidence:

- Sysmon Event ID 1.
- php-cgi.exe spawned cmd.exe.
- cmd.exe executed 3791.exe.
- 3791.exe subsequently spawned another cmd.exe process.

Analyst Assessment:

Endpoint telemetry directly supports the use of Windows Command Shell for malicious execution.

Confidence: Confirmed.

Reference:
https://attack.mitre.org/techniques/T1059/003/

## 4. Command and Control - TA0011

### Suspected Command and Control Communication

Observed Evidence:

- Sysmon Event ID 3.
- Malicious process: 3791.exe.
- Source IP: 192.168.250.70.
- Destination IP: 23.22.63.114.
- Destination Port: 3791.
- Transport Protocol: TCP.
- Matching VirusTotal sandbox network indicators.

Analyst Assessment:

Correlation between endpoint telemetry and external threat intelligence supports a high-confidence assessment of suspected Command and Control activity.

The specific application protocol and remote command exchange were not established. Therefore, mapping is restricted to the tactic level.

Confidence: High for suspected C2 activity.

Reference:
https://attack.mitre.org/tactics/TA0011/

## Mapping Methodology

1. Identify observed adversary behavior.
2. Determine the likely tactical objective.
3. Review the official MITRE ATT&CK framework.
4. Compare technique descriptions with collected evidence.
5. Assign the most appropriate tactic or technique.
6. Document confidence levels and investigation limitations.

## Conclusion

MITRE ATT&CK mappings were based on observed evidence rather than assumptions.

Persistence, privilege escalation, lateral movement, and exfiltration were not mapped because sufficient supporting evidence was not established.
