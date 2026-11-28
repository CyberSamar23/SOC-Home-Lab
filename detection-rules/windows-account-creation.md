
# Windows Account Creation Detection

## Objective

Detect the creation of new Windows user accounts and identify the account responsible for creating them.

## SPL Detection Query

```spl
index=main sourcetype="wineventlog:security" EventID=4720
| rex field=Message "Subject:\s+Security ID:[^\r\n]*\s+Account Name:\s*(?<creator_user>[^\r\n]+)"
| rex field=Message "New Account:\s+Security ID:[^\r\n]*\s+Account Name:\s*(?<new_user>[^\r\n]+)"
| table TimeCreated host creator_user new_user EventID
```

## How the Query Works

- Searches Windows Security logs in Splunk.
- Filters for Event ID 4720, which represents the creation of a user account.
- Extracts the username responsible for creating the account.
- Extracts the name of the newly created account.
- Displays the timestamp, endpoint, creator, new account, and Event ID.

## Alert Configuration

| Setting | Value |
| --- | --- |
| Alert Name | Windows New User Account Detection |
| Alert Type | Scheduled |
| Cron Schedule | */5 * * * * |
| Search Time Range | Last 5 minutes |
| Trigger Condition | Number of results greater than 0 |
| Severity | Medium |

## MITRE ATT&CK Mapping

- Tactic: Persistence (TA0003)
- Technique: Create Account (T1136)
- Sub-technique: Local Account (T1136.001)

## Testing and Results

I created temporary local user accounts on my Windows virtual machine using PowerShell.

Windows generated Event ID 4720, which was forwarded to Splunk through my automated log forwarding script.

Splunk successfully identified the newly created account and triggered the detection alert.

After testing, I deleted the temporary accounts. Windows generated Event ID 4726, which represents user account deletion.

## Recommended SOC Response

- Identify who created the new account.
- Determine whether the account creation was authorized.
- Review the permissions assigned to the new account.
- Investigate authentication activity associated with the account.
- Disable unauthorized accounts and escalate the incident when appropriate.
- Document the investigation and findings.

## Limitations

Not all newly created accounts indicate malicious activity. Administrators may create accounts for legitimate business purposes.

This detection rule does not determine whether the new account has administrative privileges.

Additional investigation is required to determine whether the account was created for malicious persistence.

The alert successfully triggered during testing, but its entry later disappeared from the Splunk triggered alert history. The cause was not confirmed.
