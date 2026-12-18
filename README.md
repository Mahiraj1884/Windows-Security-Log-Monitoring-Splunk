# Windows Security Log Monitoring and SIEM Investigation | Splunk

## Overview
A cybersecurity project focused on monitoring and analyzing Windows Security Event Logs using Splunk SIEM to identify suspicious authentication activities and investigate potential security incidents.

## Objectives
- Monitor Windows Security Events.
- Identify successful and failed login attempts.
- Detect repeated failed login patterns.
- Investigate suspicious authentication activities.
- Create Splunk dashboards for security monitoring.
- Document investigation findings.

## Tools & Technologies
- Splunk SIEM
- Windows Event Viewer
- Windows Security Logs
- Windows OS

## Important Windows Event IDs

| Event ID | Description |
|---|---|
| 4624 | Successful Logon |
| 4625 | Failed Logon |
| 4634 | Account Logoff |
| 4672 | Special Privileges Assigned |
| 4740 | Account Lockout |
| 1102 | Security Audit Log Cleared |

## Splunk Queries

### Failed Login Attempts
```spl
index=windows EventCode=4625
```

### Count Failed Logins by Account
```spl
index=windows EventCode=4625
| stats count by Account_Name
```

### Failed Logins by Source IP
```spl
index=windows EventCode=4625
| stats count by Source_Network_Address
| sort - count
```

## Investigation Workflow
1. Collect Windows Security Event Logs.
2. Ingest logs into Splunk.
3. Search for authentication events.
4. Identify repeated failed login attempts.
5. Investigate usernames, timestamps and source IP addresses.
6. Visualize security events using dashboards.
7. Document findings and recommendations.

## Key Learning Outcomes
- SIEM monitoring and investigation.
- Splunk Search Processing Language (SPL).
- Windows Event Log analysis.
- Authentication monitoring.
- Basic security alert investigation.

## Disclaimer
This project is intended for educational and cybersecurity learning purposes in a controlled environment.
