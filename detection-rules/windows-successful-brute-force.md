
# Windows Potential Successful Brute Force Detection

## Objective

Detect potential account compromise by identifying multiple failed Windows authentication attempts followed by a successful login from the same source IP address against the same user account and endpoint.

## SPL Detection Query

```spl
index=main sourcetype="wineventlog:security" (EventID=4625 OR EventID=4624)
| rex field=Message "Source Network Address:\s+(?<src_ip>\S+)"
| rex field=Message "Account For Which Logon Failed:\s+Security ID:[^\r\n]*\s+Account Name:\s*(?<failed_user>[^\r\n]+)"
| rex field=Message "New Logon:\s+Security ID:[^\r\n]*\s+Account Name:\s*(?<success_user>[^\r\n]+)"
| eval target_user=trim(coalesce(failed_user, success_user))
| eval event_time=strptime(TimeCreated,"%Y-%m-%dT%H:%M:%S.%7N%:z")
| sort 0 event_time RecordId
| streamstats count(eval(EventID=4624)) as session by host src_ip target_user
| eval session=if(EventID=4624,session-1,session)
| streamstats count(eval(EventID=4625)) as failed_attempts min(eval(if(EventID=4625,event_time,null()))) as first_failure by host src_ip target_user session
| eval duration_seconds=round(event_time-first_failure,2)
| where EventID=4624 AND failed_attempts>=3 AND duration_seconds<=300
| table TimeCreated host src_ip target_user failed_attempts duration_seconds
```

## How the Query Works

- Searches for failed authentication events (4625) and successful authentication events (4624).
- Extracts source IP addresses and usernames.
- Combines usernames from successful and failed authentication events into a single field.
- Converts the original Windows event timestamps for accurate chronological analysis.
- Tracks failed authentication attempts before each successful login.
- Calculates the duration between the first failed attempt and the successful login.
- Returns results when at least three failed attempts are followed by a successful login within 300 seconds.

## Alert Configuration

| Setting | Value |
| --- | --- |
| Alert Name | Windows Potential Successful Brute Force |
| Alert Type | Scheduled |
| Cron Schedule | */5 * * * * |
| Search Time Range | Last 10 minutes |
| Detection Threshold | 3 failed attempts followed by success within 5 minutes |
| Trigger Condition | Number of results greater than 0 |
| Severity | High |
| Throttling | 10 minutes |
| Throttling Fields | host, src_ip, target_user |

## MITRE ATT&CK Mapping

- Tactic: Credential Access (TA0006)
- Technique: Brute Force (T1110)
- Sub-technique: Password Guessing (T1110.001)
- Potential follow-on technique: Valid Accounts (T1078)

## Testing and Results

I tested this detection rule by intentionally entering incorrect passwords on my Windows virtual machine three times before successfully logging in.

Splunk successfully identified the authentication sequence and triggered a high-severity alert.

During my final investigation, I identified three separate authentication sequences matching this behavior.

| Failed Attempts | Successful Logins | Duration |
| --- | --- | --- |
| 3 | 1 | 12.95 seconds |
| 3 | 1 | 9.03 seconds |
| 3 | 1 | 6.24 seconds |

All three sequences were part of authorized lab testing.

## Recommended SOC Response

- Investigate the targeted user account and source IP address.
- Review authentication timestamps and logon types.
- Contact the account owner to verify the activity.
- Investigate activity following the successful login.
- Escalate and contain the incident if unauthorized access is confirmed or strongly suspected.
- Document the investigation and final verdict.

## Limitations

A successful login following multiple failed attempts does not automatically confirm account compromise.

The detection was tested using local Windows authentication rather than an external attacker.

The detection uses the first failed attempt in an authentication sequence rather than a true rolling five-minute window.

The overlapping search windows may generate duplicate alerts. Throttling was configured to reduce duplicates but was not independently retested.

The detection threshold requires additional tuning before production deployment.
