
# Windows Brute Force Detection

## Objective

Detect repeated failed Windows authentication attempts associated with the same host, source IP address, and user account.

## SPL Detection Query

```spl
index=main sourcetype="wineventlog:security" EventID=4625
| rex field=Message "Source Network Address:\s+(?<src_ip>\S+)"
| rex field=Message "Account For Which Logon Failed:\s+Security ID:[^\r\n]*\s+Account Name:\s*(?<target_user>[^\r\n]+)"
| stats count by host src_ip target_user
| where count >= 3
```

## How the Query Works

- Searches Windows Security logs in Splunk.
- Filters for Event ID 4625, which represents failed authentication.
- Extracts the source IP address and targeted user account.
- Groups failed authentication events by host, source IP, and account.
- Returns results when three or more failed authentication attempts are detected.

## Alert Configuration

| Setting | Value |
| --- | --- |
| Alert Name | Windows Brute Force Detection Rule |
| Alert Type | Scheduled |
| Cron Schedule | */5 * * * * |
| Search Time Range | Last 5 minutes |
| Trigger Condition | Number of results greater than 0 |
| Severity | Medium |

## MITRE ATT&CK Mapping

- Tactic: Credential Access (TA0006)
- Technique: Brute Force (T1110)
- Sub-technique: Password Guessing (T1110.001)

## Testing and Results

I tested this detection rule by intentionally entering incorrect passwords on my Windows virtual machine.

The failed authentication events were forwarded to Splunk through my PowerShell log forwarding script.

Splunk successfully detected the repeated failed login attempts and triggered the alert.

## Recommended SOC Response

- Identify the targeted user account.
- Investigate the source IP address and affected endpoint.
- Check for successful authentication following the failed attempts.
- Determine whether the activity is legitimate or suspicious.
- Escalate the incident if unauthorized access is suspected.

## Limitations

Legitimate users may trigger this alert by repeatedly entering incorrect passwords.

The threshold of three failed attempts was selected for my lab environment and would require further tuning in a production environment.

Events without an extracted source IP or username may not be included in the results.
