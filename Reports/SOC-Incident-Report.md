
# Security Incident Investigation Report

## 1. Incident Information

| Field | Details |
|---|---|
| Incident ID | SOC-2026-001 |
| Analyst | Ifeanyi Stanley Anya |
| Analyst Role | Level 1 SOC Analyst (Simulated) |
| Incident Type | Web Server Compromise |
| Classification | True Positive |
| Recommended Severity | High |
| Confidence Level | High |
| Dataset | Splunk Boss of the SOC v1 |
| Event Date | August 10, 2016 |
| Investigation Status | Completed |
| Response Status | Escalation Recommended |

## 2. Executive Summary

A security investigation was conducted using Splunk Enterprise to analyze suspicious activity targeting a public-facing Joomla web application.

HTTP traffic analysis revealed vulnerability scanning and suspicious injection attempts originating from an external IP address.

FortiGate firewall logs established the relationship between the public-facing IP address and the internal web server through Destination Network Address Translation (DNAT).

Sysmon endpoint telemetry subsequently revealed malicious process execution involving php-cgi.exe, cmd.exe, and 3791.exe.

Threat intelligence enrichment using VirusTotal identified the executable as malicious, with 66 out of 71 security vendors detecting the sample at the time of investigation.

Network telemetry and sandbox analysis revealed matching external destination indicators, providing high-confidence evidence of suspected Command and Control (C2) communication.

The incident was classified as a true positive, with high severity and escalation recommended.

## 3. Affected Assets

| Asset | Details |
|---|---|
| Hostname | we1149srv |
| Internal IP | 192.168.250.70 |
| Public IP | 71.39.18.126 |
| Application | Joomla |
| Operating System | Windows |
| Execution Account | NT AUTHORITY\IUSR |

## 4. Investigation Methodology

### 4.1 Alert Triage

Analyzed HTTP traffic in Splunk and identified 9,500 events associated with suspicious communication between the external source and the internal web server during the selected investigation window.

Reviewed HTTP methods, response codes, requested resources, and scanner activity.

### 4.2 Network and Firewall Investigation

Reviewed FortiGate traffic logs and identified 177 events associated with the suspicious source IP address.

Destination NAT information established the relationship between the public-facing address and the internal Joomla web server.

Firewall action values were interpreted in context rather than automatically classified as blocked traffic.

### 4.3 Endpoint Investigation

Analyzed Sysmon Event ID 1 for process creation and Event ID 3 for network connections.

The following process relationship was identified:

php-cgi.exe -> cmd.exe -> 3791.exe

The malicious executable was located in:

C:\inetpub\wwwroot\joomla\3791.exe

The process executed under the NT AUTHORITY\IUSR account.

### 4.4 Threat Intelligence Analysis

Extracted the executable's SHA-256 hash from Sysmon telemetry and investigated its reputation using VirusTotal.

SHA-256:

ec78c938d8453739ca2a370b9c275971ec46caf6e479de2b2d04e97cc47fa45d

VirusTotal Detection: 66/71

Sandbox network behavior contained the same external destination IP address and port observed in Sysmon telemetry.

### 4.5 Command and Control Investigation

Sysmon Event ID 3 identified an outbound TCP connection initiated by 3791.exe.

Source: 192.168.250.70

Destination: 23.22.63.114

Destination Port: 3791

The matching sandbox network indicators supported a high-confidence assessment of suspected Command and Control activity.

## 5. Incident Timeline

All times below represent Splunk event time.

| Time | Observed Activity |
|---|---|
| 21:37 | Inbound HTTP traffic recorded by FortiGate |
| 21:48 | Suspicious web application injection attempts |
| 21:56:18 | php-cgi.exe spawned cmd.exe |
| 21:56:18 | cmd.exe executed 3791.exe |
| 21:56:19 | Malicious process initiated outbound TCP communication |
| 21:58:23 | 3791.exe spawned cmd.exe |

## 6. Indicators of Compromise

| Indicator Type | Value |
|---|---|
| Suspicious Source IP | 40.80.148.42 |
| Suspected C2 IP | 23.22.63.114 |
| Destination Port | 3791/TCP |
| Malicious Filename | 3791.exe |
| File Path | C:\inetpub\wwwroot\joomla\3791.exe |
| SHA-256 | ec78c938d8453739ca2a370b9c275971ec46caf6e479de2b2d04e97cc47fa45d |

These indicators originate from a historical training dataset and should not automatically be treated as current malicious infrastructure.

## 7. MITRE ATT&CK Mapping

| Tactic | ID | Technique or Behavior | Confidence |
|---|---|---|---|
| Reconnaissance | T1595.002 | Vulnerability Scanning | High |
| Initial Access | T1190 | Exploit Public-Facing Application | Suspected |
| Execution | T1059.003 | Windows Command Shell | Confirmed |
| Command and Control | TA0011 | Suspected C2 Communication | High - Tactic Only |

## 8. Incident Impact Assessment

Confirmed findings:

- Malicious executable execution.
- Suspicious parent-child process relationships.
- Outbound network communication initiated by malware.
- Matching external threat intelligence indicators.

Potential risks:

- Unauthorized remote access.
- Additional malware deployment.
- Persistence.
- Lateral movement.
- Unauthorized access to sensitive information.
- Data exfiltration.

The potential risks listed above were not independently confirmed.

## 9. Incident Response Recommendations

### Containment

- Escalate immediately to the incident response team.
- Coordinate authorized isolation of the affected server.
- Restrict communication with suspected malicious infrastructure.
- Preserve relevant logs and forensic evidence.
- Coordinate containment with the asset owner to minimize business disruption.

### Eradication

- Investigate and remove malicious artifacts.
- Identify potential persistence mechanisms.
- Determine the underlying exploitation mechanism.
- Remediate identified vulnerabilities.
- Review potentially compromised credentials.

### Recovery

- Restore the affected system to a trusted operational state.
- Validate application functionality and security controls.
- Monitor for recurring suspicious activity.

### Lessons Learned

- Improve detection of web application processes spawning command shells.
- Enhance outbound network monitoring.
- Review firewall policies and web application security controls.
- Improve vulnerability management and patching procedures.

## 10. Escalation Summary

Escalation to Level 2 SOC and Incident Response is recommended due to confirmed malware execution on a public-facing web server and high-confidence suspected Command and Control activity.

Further investigation is required to determine the initial exploitation mechanism, scope of compromise, persistence, lateral movement, remote command exchange, and potential data exfiltration.

## 11. Investigation Limitations

This investigation was conducted using a historical cybersecurity training dataset.

Containment, eradication, recovery, and escalation actions are simulated recommendations and were not performed against a live production system.

The exact initial access mechanism and specific Command and Control technique remain unconfirmed.

## 12. Final Verdict

True Positive - Web Server Compromise with Suspected Command and Control Communication.

Recommended Severity: High.

## 13. References

- [Splunk BOTS v1](https://github.com/splunk/botsv1)
- [MITRE T1595.002](https://attack.mitre.org/techniques/T1595/002/)
- [MITRE T1190](https://attack.mitre.org/techniques/T1190/)
- [MITRE T1059.003](https://attack.mitre.org/techniques/T1059/003/)
- [MITRE TA0011](https://attack.mitre.org/tactics/TA0011/)
- [VirusTotal](https://www.virustotal.com/)

Prepared by: Ifeanyi Stanley Anya
