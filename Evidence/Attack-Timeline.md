
# Attack Timeline

## Investigation Information

- Incident ID: SOC-2026-001
- Analyst: Ifeanyi Stanley Anya
- Dataset: Splunk BOTS v1
- Event Date: August 10, 2016
- Investigation Window: 21:30–22:00 (Splunk event time)
- Affected Host: we1149srv
- Internal IP: 192.168.250.70

## Chronological Event Reconstruction

| Time | Observed Activity | Evidence Source | Assessment |
|---|---|---|---|
| 21:37 | Inbound HTTP traffic from 40.80.148.42 | FortiGate | Suspicious network activity |
| 21:48 | SQL and command injection probes | HTTP logs | Suspected exploitation attempts |
| 21:56:18 | php-cgi.exe spawned cmd.exe | Sysmon Event ID 1 | Suspicious command execution |
| 21:56:18 | cmd.exe executed 3791.exe | Sysmon Event ID 1 | Malicious execution |
| 21:56:19 | 3791.exe initiated outbound TCP communication with 23.22.63.114:3791 | Sysmon Event ID 3 | Suspected Command and Control |
| 21:58:23 | 3791.exe spawned cmd.exe | Sysmon Event ID 1 | Additional suspicious command execution |

## Attack Progression

```mermaid
flowchart TD
    A[Vulnerability Scanning]
    B[Suspected Web Application Exploitation]
    C[Windows Command Shell Execution]
    D[Malware Execution]
    E[Suspected Command and Control]
    F[Additional Command Shell Execution]

    A -.-> B
    B -.-> C
    C --> D
    D --> E
    D --> F
```

Dashed arrows represent suspected relationships.
Solid arrows represent observed process or network relationships, not proof of attacker intent.

## Analyst Assessment

Correlation of HTTP, FortiGate, Sysmon, and VirusTotal evidence established malicious execution and high-confidence suspected Command and Control activity.

## Investigation Limitations

- The exact initial exploitation mechanism remains unconfirmed.
- Remote attacker command exchange was not established.
- Persistence and lateral movement were not established.
- Data exfiltration was not confirmed.
- Timeline timestamps represent Splunk event time rather than independently validated endpoint UTC timestamps.

## Final Verdict

True Positive - Web Server Compromise with Suspected Command and Control.

Recommended Severity: High.
