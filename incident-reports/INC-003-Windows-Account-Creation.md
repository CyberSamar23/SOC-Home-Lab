
# INC-003 - Windows Account Creation Investigation

## Incident Overview

| Field | Details |
| --- | --- |
| Incident ID | INC-003 |
| Date | November 25, 2026 |
| Severity | Medium |
| Detection Source | Splunk SIEM |
| Incident Type | Potential Unauthorized Account Creation |
| Affected Endpoint | Windows 11 |
| New User Account | soc-test-win2 |
| Status | Closed |
| Final Verdict | Authorized Lab Simulation |

## Incident Summary

Splunk detected the creation of a new local user account on my Windows virtual machine.

Unauthorized account creation can indicate that an attacker is attempting to maintain persistent access to a compromised system.

## Investigation Process

1. Created a temporary local user account during authorized testing.
2. Verified that Windows generated Event ID 4720.
3. Confirmed that the security event was forwarded to Splunk.
4. Investigated the account creation event.
5. Reviewed the account responsible for creating the new user.
6. Verified that the detection alert successfully triggered.
7. Deleted the temporary test account after completing the simulation.

## Evidence

| Evidence | Findings |
| --- | --- |
| New Account | soc-test-win2 |
| Account Type | Local User |
| Account Creation Event ID | 4720 |
| Account Deletion Event ID | 4726 |
| Alert Triggered | November 25, 2026, approximately 11:15 PM EST |
| Detection Severity | Medium |

## Investigation Queries

### Identify newly created accounts

```spl
index=main sourcetype="wineventlog:security" EventID=4720
| table TimeCreated host Message
```

### Investigate account deletion

```spl
index=main sourcetype="wineventlog:security" EventID=4726
| table TimeCreated host Message
```

## MITRE ATT&CK Mapping

- Tactic: Persistence (TA0003)
- Technique: Create Account (T1136)
- Sub-technique: Local Account (T1136.001)

## Findings

The newly created account was part of an authorized simulation designed to test account creation monitoring.

Splunk successfully detected the account creation and triggered the configured alert.

The temporary account was deleted after testing.

No malicious persistence was confirmed.

## Recommended Response

In a real SOC environment, I would:

- Identify the account responsible for creating the new user.
- Verify whether the account creation was authorized.
- Investigate the permissions and group memberships of the new account.
- Review authentication activity associated with the account.
- Disable unauthorized accounts when appropriate.
- Investigate other potential persistence mechanisms.
- Escalate and document the incident.

## Final Verdict

Benign True Positive - Authorized Lab Simulation.

The detection rule correctly identified account creation activity. However, the activity was intentionally generated in a controlled environment.

No security containment was required.

## Investigation Limitations

The alert successfully triggered during testing but later disappeared from the triggered alert history. The cause was not confirmed.

Account creation alone does not establish malicious persistence.

## Lessons Learned

This investigation helped me understand Windows account management events, persistence techniques, security monitoring, and the importance of verifying whether account creation is authorized.
