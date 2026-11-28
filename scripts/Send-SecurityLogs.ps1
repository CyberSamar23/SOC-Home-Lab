
# SOC Lab - Automatic Windows Security Log Forwarder

$ErrorActionPreference = "Stop"

# Splunk connection
$SplunkUrl = "https://192.168.64.5:8088/services/collector/event"
$StateFile = "C:\SOC-Lab\last-event.txt"
$TokenFile = "C:\SOC-Lab\hec-token.txt"
$TempStateFile = "$StateFile.tmp"
$BackupStateFile = "$StateFile.bak"

# Load encrypted Splunk token
$SecureToken = Get-Content $TokenFile | ConvertTo-SecureString
$Headers = @{
    Authorization = "Splunk $([System.Net.NetworkCredential]::new('', $SecureToken).Password)"
}

# Validate the checkpoint file
if (-not (Test-Path $StateFile)) {
    throw "Checkpoint file is missing. Manual recovery required."
}

$Checkpoint = [string](Get-Content $StateFile -Raw)
$LastRecordId = 0L

if ([string]::IsNullOrWhiteSpace($Checkpoint)) {
    throw "Checkpoint file is empty. Manual recovery required."
}

if (-not [long]::TryParse($Checkpoint.Trim(), [ref]$LastRecordId) -or $LastRecordId -lt 0) {
    throw "Invalid checkpoint value. Manual recovery required."
}

Write-Host "Current checkpoint:" $LastRecordId

# Find Security events newer than the checkpoint
$XPath = "*[System[EventRecordID > $LastRecordId]]"

try {
    $NewEvents = @(
        Get-WinEvent -LogName Security -FilterXPath $XPath -ErrorAction Stop |
        Sort-Object RecordId
    )
}
catch {
    if ($_.FullyQualifiedErrorId -like "NoMatchingEventsFound*") {
        $NewEvents = @()
    }
    else {
        throw
    }
}

Write-Host "New events found:" $NewEvents.Count

# Send each new event to Splunk
foreach ($Event in $NewEvents) {
    $Body = @{
        event = @{
            EventID = $Event.Id
            RecordId = $Event.RecordId
            TimeCreated = $Event.TimeCreated.ToString("o")
            Message = $Event.Message
        }
        host = $env:COMPUTERNAME
        sourcetype = "WinEventLog:Security"
    } | ConvertTo-Json -Depth 4

    $Response = Invoke-RestMethod `
        -Uri $SplunkUrl `
        -Method Post `
        -Headers $Headers `
        -Body $Body `
        -ContentType "application/json"

    if ($null -eq $Response.code -or $Response.code -ne 0) {
        throw "Splunk rejected event $($Event.RecordId)"
    }

    [System.IO.File]::WriteAllText(
        $TempStateFile,
        [string]$Event.RecordId
    )

    [System.IO.File]::Replace(
        $TempStateFile,
        $StateFile,
        $BackupStateFile
    )

    Write-Host "Sent event:" $Event.RecordId
}

Write-Host "Forwarding complete."
