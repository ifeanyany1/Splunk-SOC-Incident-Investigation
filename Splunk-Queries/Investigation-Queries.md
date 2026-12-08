
# Splunk SPL Investigation Queries

## Investigation Information

- Incident ID: SOC-2026-001
- Analyst: Ifeanyi Stanley Anya
- Dataset: Splunk BOTS v1
- Index: botsv1
- Event Date: August 10, 2016
- Investigation Window: 21:30–22:00

## Query 1 - Initial HTTP Traffic Investigation

Purpose:
Identify HTTP communication between the suspicious external IP address and the internal web server.

```spl
index=botsv1 sourcetype="stream:http"
src_ip="40.80.148.42" dest_ip="192.168.250.70"
earliest="08/10/2016:21:30:00"
latest="08/10/2016:22:00:00"
```

Finding:
9,500 HTTP events were identified during the selected investigation window.

## Query 2 - HTTP Status Code Analysis

Purpose:
Identify response patterns and abnormal HTTP activity.

```spl
index=botsv1 sourcetype="stream:http"
src_ip="40.80.148.42" dest_ip="192.168.250.70"
earliest="08/10/2016:21:30:00"
latest="08/10/2016:22:00:00"
| stats count by status
| sort - count
```

Finding:
552 HTTP 500 responses were identified.

HTTP errors alone do not establish successful exploitation.

## Query 3 - Suspicious HTTP Requests

Purpose:
Identify requested resources associated with HTTP server errors.

```spl
index=botsv1 sourcetype="stream:http"
src_ip="40.80.148.42" dest_ip="192.168.250.70"
status=500
earliest="08/10/2016:21:30:00"
latest="08/10/2016:22:00:00"
| stats count by http_method uri_path
| sort - count
```

Finding:
Suspicious requests targeted Joomla resources and Windows configuration files.

## Query 4 - FortiGate Firewall Investigation

Purpose:
Investigate firewall traffic associated with the suspicious source IP address.

```spl
index=botsv1 sourcetype="fgt_traffic"
"40.80.148.42"
earliest="08/10/2016:21:30:00"
latest="08/10/2016:22:00:00"
```

Finding:
177 firewall events were identified.

Destination NAT information linked the public-facing IP address 71.39.18.126 to the internal server 192.168.250.70.

The firewall action "close" was not interpreted as proof of blocked traffic.

## Query 5 - Endpoint Identification

Purpose:
Identify endpoints associated with the internal IP address.

```spl
index=botsv1
sourcetype="xmlwineventlog:microsoft-windows-sysmon/operational"
"192.168.250.70"
| stats count by host
| sort - count
```

Finding:
we1149srv was identified as the primary host associated with the internal IP address.

## Query 6 - Sysmon Event ID Extraction

Purpose:
Extract Windows Sysmon Event IDs from raw XML logs.

```spl
index=botsv1
sourcetype="xmlwineventlog:microsoft-windows-sysmon/operational"
host="we1149srv"
| rex field=_raw "<EventID>(?<EventID>\d+)</EventID>"
| stats count by EventID
| sort - count
```

Analyst Note:
Manual field extraction was necessary because the expected EventCode field was not available.

Relevant Event IDs:

- Event ID 1: Process Creation
- Event ID 3: Network Connection
- Event ID 5: Process Termination
- Event ID 7: Image Loaded

## Query 7 - Malicious Process Investigation

Purpose:
Reconstruct process relationships involving the suspicious executable.

```spl
index=botsv1
sourcetype="xmlwineventlog:microsoft-windows-sysmon/operational"
host="we1149srv" "3791.exe"
| rex field=_raw "<EventID>(?<EventID>\d+)</EventID>"
| search EventID=1
| rex field=_raw "<Data Name='Image'>(?<Image>[^<]+)"
| rex field=_raw "<Data Name='ParentImage'>(?<ParentImage>[^<]+)"
| rex field=_raw "<Data Name='CommandLine'>(?<CommandLine>[^<]+)"
| rex field=_raw "<Data Name='User'>(?<User>[^<]+)"
| table _time ParentImage Image CommandLine User
| sort _time
```

Finding:

php-cgi.exe -> cmd.exe -> 3791.exe

The executable subsequently spawned another cmd.exe process.

## Query 8 - Malware Hash Extraction

Purpose:
Extract the SHA-256 hash for threat intelligence enrichment.

```spl
index=botsv1
sourcetype="xmlwineventlog:microsoft-windows-sysmon/operational"
host="we1149srv" "3791.exe"
| rex field=_raw "<EventID>(?<EventID>\d+)</EventID>"
| search EventID=1
| rex field=_raw "SHA256=(?<SHA256>[A-Fa-f0-9]{64})"
| table _time SHA256
```

Finding:
The extracted executable hash was investigated using VirusTotal.

VirusTotal Detection: 66/71 at time of investigation.

Analyst Note:
The hash must be associated with the event where the created process is 3791.exe, rather than an unrelated parent or child process.

## Query 9 - Suspected Command and Control

Purpose:
Identify network connections associated with the malicious executable.

```spl
index=botsv1
sourcetype="xmlwineventlog:microsoft-windows-sysmon/operational"
host="we1149srv" "3791.exe"
| rex field=_raw "<EventID>(?<EventID>\d+)</EventID>"
| search EventID=3
| rex field=_raw "<Data Name='Image'>(?<Image>[^<]+)"
| rex field=_raw "<Data Name='SourceIp'>(?<SourceIp>[^<]+)"
| rex field=_raw "<Data Name='DestinationIp'>(?<DestinationIp>[^<]+)"
| rex field=_raw "<Data Name='DestinationPort'>(?<DestinationPort>[^<]+)"
| rex field=_raw "<Data Name='Protocol'>(?<Protocol>[^<]+)"
| table _time Image SourceIp DestinationIp DestinationPort Protocol
| sort _time
```

Finding:

- Process: 3791.exe
- Source IP: 192.168.250.70
- Destination IP: 23.22.63.114
- Destination Port: 3791
- Protocol: TCP

The destination IP and port matched network indicators observed in VirusTotal sandbox analysis.

## SPL Commands Demonstrated

| Command | Purpose |
|---|---|
| search | Filter relevant security events |
| stats | Aggregate and summarize events |
| count | Calculate event frequency |
| sort | Organize search results |
| rex | Extract fields using regular expressions |
| table | Display selected fields |
| earliest | Define the beginning of a search window |
| latest | Define the end of a search window |

## Investigation Notes

These queries document the investigation methodology and include reconstructed versions of searches for reproducibility.

For searches without explicit time boundaries, configure the Splunk time picker to match the intended investigation scope.

Field names and extraction behavior may vary depending on Splunk configuration.

## Final Assessment

True Positive - Web Server Compromise with High-Confidence Suspected Command and Control Activity.

Recommended Severity: High.
