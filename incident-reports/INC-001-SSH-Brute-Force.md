
# INC-001 - SSH Brute Force Investigation

## Incident Overview

| Field | Details |
| --- | --- |
| Incident ID | INC-001 |
| Date | November 23, 2026 |
| Severity | Medium |
| Detection Source | Splunk SIEM |
| Incident Type | SSH Brute Force |
| Source IP | 192.168.64.5 |
| Destination IP | 192.168.64.2 |
| Affected Endpoint | Ubuntu |
| Targeted Account | fakeuser |
| Status | Closed |
| Final Verdict | Authorized Lab Simulation |

## Incident Summary

Splunk triggered an alert after detecting repeated failed SSH authentication attempts against my Ubuntu virtual machine.

The detection rule identified five or more failed authentication attempts from the same source IP address within a five-minute search window.

## Investigation Process

1. Reviewed the SSH brute force detection alert in Splunk.
2. Examined Ubuntu authentication logs.
3. Identified the source IP address and targeted username.
4. Investigated failed authentication events.
5. Checked for successful authentication from the source IP address.
6. Verified that the activity originated from my Debian virtual machine as part of authorized testing.

## Evidence

- Source IP: 192.168.64.5
- Destination IP: 192.168.64.2
- Destination Port: 22
- Protocol: SSH
- Targeted Username: fakeuser
- Detection Threshold: Five failed attempts
- Alert Triggered: November 23, 2026, approximately 11:25 PM

## Investigation Queries

### Identify failed authentication attempts

```spl
index=main sourcetype="ubuntu:auth" "Failed password" "192.168.64.5"
```

### Check for successful authentication

```spl
index=main sourcetype="ubuntu:auth" "Accepted password" "192.168.64.5"
```

## MITRE ATT&CK Mapping

- Tactic: Credential Access (TA0006)
- Technique: Brute Force (T1110)
- Sub-technique: Password Guessing (T1110.001)

## Findings

The authentication failures originated from my Debian virtual machine and were intentionally generated to test the SSH brute force detection rule.

No successful unauthorized authentication was identified during this investigation.

## Recommended Response

In a real SOC environment, I would:

- Investigate the source IP address.
- Review additional authentication activity.
- Verify whether the targeted account exists.
- Investigate any successful authentication attempts.
- Consider blocking the source IP if malicious activity is confirmed.
- Recommend SSH key-based authentication and appropriate rate limiting.

## Final Verdict

Benign True Positive - Authorized Lab Simulation.

The detection rule correctly identified repeated failed authentication attempts. However, the activity was intentionally generated in a controlled environment.

No containment was required.

## Lessons Learned

This investigation helped me understand how to analyze Linux authentication logs, identify suspicious login activity, investigate source IP addresses, and distinguish between detected behavior and confirmed malicious activity.
