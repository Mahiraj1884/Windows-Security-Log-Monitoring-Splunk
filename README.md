# Windows Security Log Monitoring and SIEM Investigation | Splunk

## Project Overview

This project demonstrates Windows Security Event Log monitoring and security investigation using Splunk Enterprise.

The objective is to collect Windows Security Events, monitor authentication activity, identify repeated failed login attempts, detect potential brute-force patterns, and investigate suspicious login sequences.

This project simulates practical tasks performed by a Level 1 Security Operations Center (SOC) Analyst.

## Technologies Used

- Splunk Enterprise
- Windows 10/11
- Windows Security Event Logs
- Search Processing Language (SPL)
- SIEM Monitoring and Investigation

## Lab Environment

| Component | Configuration |
|---|---|
| SIEM Platform | Splunk Enterprise |
| Operating System | Windows |
| Index | `windows` |
| Sourcetype | `XmlWinEventLog:Security` |
| Host | `Shenshu` |
| Log Source | Windows Security Logs |

## Project Objectives

- Monitor Windows authentication events.
- Identify successful and failed login attempts.
- Detect repeated failed authentication attempts.
- Investigate suspicious login patterns.
- Analyze usernames and source IP addresses.
- Create Splunk dashboards and visualizations.
- Configure scheduled security alerts.
- Document investigation findings.

## Windows Event IDs Monitored

| Event ID | Description |
|---|---|
| 4624 | Successful logon |
| 4625 | Failed logon |
| 4740 | User account locked out |

Additional authentication analysis included Windows logon types:

| Logon Type | Description |
|---|---|
| 2 | Interactive logon |
| 3 | Network logon |
| 5 | Service logon |
| 7 | Unlock |
| 10 | Remote Interactive / RDP |

## Detection Rules and SPL Queries

### 1. Failed Login Monitoring

```spl
index=windows sourcetype="XmlWinEventLog:Security"
| rex field=_raw "<EventID>(?<EventID>\d+)</EventID>"
| search EventID="4625"
| rex field=_raw "Data Name='TargetUserName'>(?<TargetUserName>[^<]*)</Data>"
| rex field=_raw "Data Name='IpAddress'>(?<IpAddress>[^<]*)</Data>"
| rex field=_raw "Data Name='LogonType'>(?<LogonType>[^<]*)</Data>"
| table _time host TargetUserName IpAddress LogonType
| sort - _time
```

### 2. Potential Brute-Force Detection

Detects five or more failed login attempts within a 10-minute time bucket, grouped by username and source IP.

```spl
index=windows sourcetype="XmlWinEventLog:Security"
| rex field=_raw "<EventID>(?<EventID>\d+)</EventID>"
| search EventID="4625"
| rex field=_raw "Data Name='TargetUserName'>(?<TargetUserName>[^<]*)</Data>"
| rex field=_raw "Data Name='IpAddress'>(?<IpAddress>[^<]*)</Data>"
| bin _time span=10m
| stats count as failed_attempts by _time TargetUserName IpAddress
| where failed_attempts >= 5
| sort - failed_attempts
```

### 3. Successful vs Failed Login Analysis

```spl
index=windows sourcetype="XmlWinEventLog:Security"
| rex field=_raw "<EventID>(?<EventID>\d+)</EventID>"
| search EventID IN ("4624","4625")
| eval Login_Status=if(EventID="4624","Successful Login","Failed Login")
| stats count as Attempts by Login_Status
```

### 4. Successful Login Analysis by Username

```spl
index=windows sourcetype="XmlWinEventLog:Security"
| rex field=_raw "<EventID>(?<EventID>\d+)</EventID>"
| search EventID="4624"
| rex field=_raw "Data Name='TargetUserName'>(?<TargetUserName>[^<]*)</Data>"
| stats count as Successful_Logins by TargetUserName
| sort - Successful_Logins
```

### 5. Interactive and Remote Desktop Login Investigation

```spl
index=windows sourcetype="XmlWinEventLog:Security"
| rex field=_raw "<EventID>(?<EventID>\d+)</EventID>"
| search EventID="4624"
| rex field=_raw "Data Name='LogonType'>(?<LogonType>\d+)</Data>"
| search LogonType="2" OR LogonType="10"
| table _time LogonType host
| sort - _time
```

### 6. Failed Login Followed by Successful Login Investigation

```spl
index=windows sourcetype="XmlWinEventLog:Security"
| rex field=_raw "<EventID>(?<EventID>\d+)</EventID>"
| search EventID IN ("4624","4625")
| rex field=_raw "Data Name='TargetUserName'>(?<TargetUserName>[^<]*)</Data>"
| rex field=_raw "Data Name='IpAddress'>(?<IpAddress>[^<]*)</Data>"
| search TargetUserName="SOC-Test"
| eval Login_Status=if(EventID="4624","Successful","Failed")
| table _time Login_Status EventID TargetUserName IpAddress host
| sort _time
```

## Splunk Dashboard

Dashboard name: **Windows Security Monitoring**

The dashboard includes:

1. Repeated Failed Login Attempts
2. Failed Logins by Username
3. Successful vs Failed Logins
4. Top 10 Windows Security Events
5. Successful Logins by Username
6. Successful Logins by Logon Type
7. Successful vs Failed Login Comparison
8. Failed Logins by Logon Type
9. Hourly Authentication Activity
10. Failed Login Investigation by Username and IP
11. Interactive vs Remote Desktop Logins
12. Failed Logins Followed by Successful Login

## Scheduled Security Alert

Alert name: `SOC - Repeated Failed Login Detection`

Configuration:

- Alert type: Scheduled
- Execution frequency: Every 5 minutes
- Search time range: Last 15 minutes
- Trigger condition: Number of results greater than 0
- Detection threshold: 5 or more failed attempts in a 10-minute bucket
- Severity: High
- Trigger action: Add to Triggered Alerts

The alert was configured in Splunk. Actual alert firing should be verified in Triggered Alerts.

## Investigation Case Study

### Scenario: Repeated Failed Login Attempts Followed by Successful Login

A controlled authentication test was performed using a dedicated lab account.

**Observed findings:**

| Attribute | Finding |
|---|---|
| Username | SOC-Test |
| Host | Shenshu |
| Source IP | 127.0.0.1 |
| Failed attempts | 5 |
| Successful logins | 1 |
| Failed login event | 4625 |
| Successful login event | 4624 |

### Event Timeline

| Timestamp | Event | Result |
|---|---|---|
| 18:06:36 | 4625 | Failed |
| 18:06:39 | 4625 | Failed |
| 18:06:43 | 4625 | Failed |
| 18:06:47 | 4625 | Failed |
| 18:06:50 | 4625 | Failed |
| 18:07:03 | 4624 | Successful |

### Analyst Findings

Five failed login attempts were recorded, followed by one successful login approximately 17 seconds after the first failed attempt.

The sequence resembles a potential brute-force authentication pattern.

However, this was an intentionally generated lab test. The source IP address `127.0.0.1` represents localhost, not an external attacker.

### Investigation Conclusion

**Status: Benign lab activity confirmed.**

The investigation demonstrated the ability to identify repeated authentication failures, correlate them with a subsequent successful login, and interpret the findings.

## Additional Findings

- Eight interactive successful login events were identified in the selected search results.
- No successful Remote Desktop login events were found in that search.
- Event ID 4740 returned zero events in the ingested dataset.
- Successful service logons (Type 5) were also observed.

## Skills Demonstrated

- SIEM monitoring using Splunk
- Windows Security Event Log analysis
- SPL query development
- Authentication monitoring
- Brute-force detection logic
- Username and IP investigation
- Event correlation and timeline analysis
- Dashboard development
- Scheduled alert configuration
- Basic security incident investigation
- SOC documentation and reporting

## Repository Structure

```text
Windows-Security-Log-Monitoring-Splunk/
│
├── README.md
│
├── SPL-Queries/
│   ├── failed-login-monitoring.spl
│   ├── brute-force-detection.spl
│   ├── successful-login-analysis.spl
│   ├── authentication-timeline.spl
│   └── login-correlation.spl
│
├── Investigation-Reports/
│   └── brute-force-investigation.md
│
└── Screenshots/
    ├── splunk-dashboard.png
    ├── failed-login-detection.png
    ├── authentication-timeline.png
    └── investigation-results.png
```

## Disclaimer

This project was developed in a controlled personal lab environment for educational and defensive cybersecurity purposes.

All authentication testing was performed on an authorized Windows system.

The results represent lab activity and should not be interpreted as evidence of a real-world cyberattack.

---

**Project:** Windows Security Log Monitoring and SIEM Investigation  
**Platform:** Splunk Enterprise  
**Focus:** SOC Analyst Level 1 Skills
