
# Indicators of Compromise (IOCs)

## Investigation Details

- Incident ID: SOC-2026-001
- Analyst: Ifeanyi Stanley Anya
- Dataset: Splunk BOTS v1
- Classification: True Positive
- Recommended Severity: High

## Network Indicators

| Indicator | Value | Assessment |
|---|---|---|
| Source IP | 40.80.148.42 | Suspicious vulnerability scanning |
| Destination IP | 23.22.63.114 | Suspected C2 infrastructure |
| Destination Port | 3791/TCP | Malware-associated connection |

## File Indicators

| Indicator | Value |
|---|---|
| Filename | 3791.exe |
| File Path | C:\inetpub\wwwroot\joomla\3791.exe |
| SHA-256 | ec78c938d8453739ca2a370b9c275971ec46caf6e479de2b2d04e97cc47fa45d |
| VirusTotal Detection | 66/71 at time of investigation |

## Behavioral Indicators

- php-cgi.exe spawning cmd.exe.
- cmd.exe executing 3791.exe.
- 3791.exe initiating outbound TCP communication.
- 3791.exe spawning an additional cmd.exe process.
- Matching network indicators in VirusTotal sandbox analysis.

## Affected Asset Information

| Field | Value |
|---|---|
| Hostname | we1149srv |
| Internal IP | 192.168.250.70 |
| Public IP | 71.39.18.126 |
| Application | Joomla |
| Execution Account | NT AUTHORITY\IUSR |

## Evidence Correlation

Sysmon Event ID 1 confirmed malicious process execution.

Sysmon Event ID 3 identified an outbound TCP connection initiated by 3791.exe to 23.22.63.114 on port 3791.

VirusTotal sandbox analysis revealed matching network indicators, supporting a high-confidence assessment of suspected Command and Control activity.

## Recommended SOC Actions

- Search endpoint telemetry for matching file hashes.
- Review network logs for matching destination indicators.
- Hunt for similar suspicious process relationships.
- Preserve relevant forensic evidence.
- Escalate findings to the incident response team.
- Coordinate authorized containment.

## Investigation Limitations

These indicators originate from a historical training dataset and should not automatically be treated as current malicious infrastructure.

Affected asset addresses are contextual information rather than malicious indicators.

Remote command exchange, persistence, lateral movement, and data exfiltration were not confirmed.
