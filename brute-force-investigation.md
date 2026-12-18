# SOC Investigation Report: Repeated Failed Logins

## 1. Incident Overview

**Investigation Type:** Authentication Monitoring  
**SIEM:** Splunk Enterprise  
**Host:** Shenshu  
**Username:** SOC-Test  
**Source IP:** 127.0.0.1  
**Status:** Benign Lab Activity Confirmed

## 2. Detection

Five failed authentication attempts (Event ID 4625) were followed by one successful authentication (Event ID 4624).

## 3. Event Timeline

| Time | Event ID | Status |
|---|---|---|
| 18:06:36 | 4625 | Failed |
| 18:06:39 | 4625 | Failed |
| 18:06:43 | 4625 | Failed |
| 18:06:47 | 4625 | Failed |
| 18:06:50 | 4625 | Failed |
| 18:07:03 | 4624 | Successful |

## 4. Investigation Findings

- Five failed login attempts were observed.
- One successful login followed.
- The source address was 127.0.0.1 (localhost).
- The activity was intentionally generated for testing the detection.
- No external attacker was involved.

## 5. Analyst Conclusion

The authentication sequence resembles a potential brute-force pattern. However, investigation confirmed that the events were generated during authorized lab testing.

**Final Classification:** Benign / Authorized Lab Activity.

## 6. Skills Demonstrated

- Windows Security Event Analysis
- Splunk SPL
- Authentication Monitoring
- Brute-Force Detection
- Event Timeline Investigation
- Security Incident Documentation
