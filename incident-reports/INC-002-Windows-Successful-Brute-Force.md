
# INC-002 - Windows Potential Successful Brute Force

## Incident Overview

| Field | Details |
| --- | --- |
| Incident ID | INC-002 |
| Date | November 25, 2026 |
| Severity | High |
| Detection Source | Splunk SIEM |
| Incident Type | Potential Successful Brute Force |
| Source IP | 127.0.0.1 |
| Affected Endpoint | Windows 11 |
| Targeted Account | Local Windows User |
| Status | Closed |
| Final Verdict | Authorized Lab Simulation |

## Incident Summary

Splunk detected multiple failed Windows authentication attempts followed by successful authentication.

This behavior could indicate that an attacker successfully guessed a user's password and gained access to an account.

## Investigation Process

1. Reviewed Windows authentication events in Splunk.
2. Investigated Event IDs 4625 and 4624.
3. Extracted the source IP address and targeted username.
4. Reviewed the original Windows event timestamps.
5. Correlated failed and successful authentication events.
6. Identified three separate suspicious authentication sequences.
7. Verified that the activity was part of authorized lab testing.

## Evidence

| Evidence | Findings |
| --- | --- |
| Total Authentication Events Reviewed | 18 |
| Failed Authentication Events | 10 |
| Successful Authentication Events | 8 |
| Suspicious Authentication Sequences | 3 |
| Source IP | 127.0.0.1 |
| Failed Authentication Event ID | 4625 |
| Successful Authentication Event ID | 4624 |

## Incident Timeline

All timestamps are in Eastern Standard Time on November 25, 2026.

| First Failure | Successful Login | Failed Attempts | Duration |
| --- | --- | --- | --- |
| 00:07:06 | 00:07:19 | 3 | 12.95 seconds |
| 21:43:43 | 21:43:52 | 3 | 9.03 seconds |
| 22:16:23 | 22:16:29 | 3 | 6.24 seconds |

## Investigation Query

```spl
index=main sourcetype="wineventlog:security" (EventID=4625 OR EventID=4624)
| rex field=Message "Source Network Address:\s+(?<src_ip>\S+)"
| rex field=Message "Account For Which Logon Failed:\s+Security ID:[^\r\n]*\s+Account Name:\s*(?<failed_user>[^\r\n]+)"
| rex field=Message "New Logon:\s+Security ID:[^\r\n]*\s+Account Name:\s*(?<success_user>[^\r\n]+)"
| eval target_user=trim(coalesce(failed_user,success_user))
| search target_user="<LAB_USERNAME>" src_ip="127.0.0.1"
| eval status=if(EventID=4625,"Failed","Successful")
| table TimeCreated host src_ip target_user EventID status
| sort TimeCreated
```

Replace LAB_USERNAME with the account being investigated.

## MITRE ATT&CK Mapping

- Tactic: Credential Access (TA0006)
- Technique: Brute Force (T1110)
- Sub-technique: Password Guessing (T1110.001)
- Potential follow-on technique: Valid Accounts (T1078)

## Findings

The investigation identified three sequences in which three failed authentication attempts were followed by a successful login.

The source IP address was 127.0.0.1, indicating that the authentication activity originated locally.

Although this behavior could indicate account compromise, the activity was intentionally generated during authorized lab testing.

## Recommended Response

In a real SOC environment, I would:

- Contact the account owner to verify the authentication activity.
- Review the logon type and associated processes.
- Investigate activity following the successful authentication.
- Review additional endpoint and network security logs.
- Reset compromised credentials if unauthorized access is suspected.
- Escalate the incident and contain the affected endpoint when appropriate.

## Final Verdict

Benign True Positive - Authorized Lab Simulation.

The detection rule correctly identified suspicious authentication behavior. However, the activity was authorized, and no actual account compromise was confirmed.

No containment was required.

## Lessons Learned

This investigation helped me understand authentication event correlation, timeline analysis, alert severity, incident triage, and the importance of verifying suspicious activity before determining whether an account has been compromised.
