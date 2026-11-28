
# SSH Brute Force Detection

## Objective

Detect repeated failed SSH authentication attempts from the same source IP address on my Ubuntu endpoint.

## SPL Detection Query

```spl
index=main sourcetype="ubuntu:auth" "Failed password"
| rex "from (?<src_ip>\S+)"
| stats count by src_ip
| where count >= 5
```

## How the Query Works

- Searches Ubuntu authentication logs in Splunk.
- Filters events containing "Failed password".
- Extracts the source IP address using a regular expression.
- Counts failed authentication attempts for each source IP.
- Returns IP addresses with five or more failed attempts.

## Alert Configuration

| Setting | Value |
| --- | --- |
| Alert Name | SSH Brute Force Detection |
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

I simulated repeated failed SSH authentication attempts from my Debian virtual machine against my Ubuntu endpoint.

Splunk successfully collected the authentication logs, identified the source IP address, and triggered the alert after the detection threshold was reached.

## Recommended SOC Response

- Investigate the source IP address.
- Identify the targeted user account.
- Check for successful authentication following failed attempts.
- Determine whether the activity is authorized.
- Escalate and contain the activity if unauthorized access is suspected.

## Limitations

Repeated failed logins do not necessarily indicate a malicious attack. Legitimate users may also enter incorrect passwords.

The detection threshold was selected for my lab environment and would require further tuning in a production environment.
