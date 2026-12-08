
# Splunk SOC Incident Investigation

## Project Overview

This project demonstrates an end-to-end Security Operations Center (SOC) investigation using Splunk Enterprise and the historical Boss of the SOC (BOTS v1) dataset.

The investigation focuses on suspicious web application activity, malware execution, network traffic correlation, and suspected Command and Control (C2) communication involving a compromised Joomla web server.

The project simulates the responsibilities of a Level 1 SOC Analyst, from initial alert triage through incident classification, documentation, and escalation.

## Investigation Objectives

- Identify suspicious web application activity.
- Analyze FortiGate firewall logs and network traffic.
- Investigate endpoint telemetry using Sysmon.
- Reconstruct malicious process relationships.
- Extract and investigate malware indicators.
- Correlate findings with external threat intelligence.
- Map observed behaviors to MITRE ATT&CK.
- Develop incident response and escalation recommendations.

## Tools and Technologies

| Tool | Purpose |
|---|---|
| Splunk Enterprise | SIEM, log analysis and event correlation |
| SPL | Security event searching and investigation |
| FortiGate Logs | Firewall traffic and NAT analysis |
| Sysmon | Endpoint process and network telemetry |
| VirusTotal | Malware reputation and threat intelligence |
| MITRE ATT&CK | Adversary behavior classification |
| REMnux | Security investigation lab environment |

## Investigation Workflow

1. Alert Triage
2. Network and Firewall Investigation
3. Endpoint Investigation
4. Threat Intelligence and Evidence Correlation
5. Incident Response and MITRE ATT&CK Mapping
6. Incident Documentation and Reporting

## Key Investigation Findings

| Indicator | Finding |
|---|---|
| Affected Host | we1149srv |
| Internal IP Address | 192.168.250.70 |
| Public-Facing IP | 71.39.18.126 |
| Suspicious Source IP | 40.80.148.42 |
| Target Application | Joomla |
| Malicious Executable | 3791.exe |
| Suspected C2 IP | 23.22.63.114 |
| Destination Port | 3791 |
| Transport Protocol | TCP |
| VirusTotal Detection | 66/71 at time of investigation |

## Attack Reconstruction

```mermaid
flowchart TD
    A[Vulnerability Scanning] --> B[Suspected Web Application Exploitation]
    B --> C[php-cgi.exe]
    C --> D[cmd.exe]
    D --> E[3791.exe]
    E --> F[Suspected Command and Control]
    F --> G[Incident Classification and Escalation]
```

## MITRE ATT&CK Mapping

| Tactic | ID | Technique or Behavior | Confidence |
|---|---|---|---|
| Reconnaissance | T1595.002 | Vulnerability Scanning | High |
| Initial Access | T1190 | Exploit Public-Facing Application | Suspected |
| Execution | T1059.003 | Windows Command Shell | Confirmed |
| Command and Control | TA0011 | Suspected C2 Communication | High - Tactic Only |

## Incident Classification

- Classification: True Positive
- Recommended Severity: High
- Confidence: High
- Incident Type: Web Server Compromise and Malware Execution
- Recommended Action: Escalation to Incident Response

## Incident Response Recommendations

- Preserve relevant forensic evidence.
- Coordinate authorized containment of the affected server.
- Restrict communication with suspected malicious infrastructure.
- Investigate potential persistence and lateral movement.
- Identify and remediate the underlying vulnerability.
- Escalate to the incident response team for further investigation.

## Investigation Limitations

The exact initial exploitation mechanism, persistence, lateral movement, remote command exchange, and data exfiltration were not established.

Command and Control was mapped at the tactic level because the application protocol and specific communication technique were not confirmed.

This investigation uses a historical training dataset. Containment, eradication, and recovery actions are recommendations rather than actions performed against a live production environment.

## Skills Demonstrated

- Security alert triage
- SIEM investigation
- Splunk Search Processing Language (SPL)
- Firewall log analysis
- Endpoint telemetry analysis
- Process tree reconstruction
- Malware hash analysis
- Threat intelligence enrichment
- Indicator of Compromise identification
- MITRE ATT&CK mapping
- Incident response and escalation
- Technical documentation

## References

- [Splunk BOTS v1 Dataset](https://github.com/splunk/botsv1)
- [MITRE ATT&CK Enterprise Matrix](https://attack.mitre.org/matrices/enterprise/)
- [Vulnerability Scanning - T1595.002](https://attack.mitre.org/techniques/T1595/002/)
- [Exploit Public-Facing Application - T1190](https://attack.mitre.org/techniques/T1190/)
- [Windows Command Shell - T1059.003](https://attack.mitre.org/techniques/T1059/003/)
- [Command and Control - TA0011](https://attack.mitre.org/tactics/TA0011/)
- [VirusTotal](https://www.virustotal.com/)

## Author

Ifeanyi Stanley Anya

Cybersecurity | Security Operations | Incident Response

