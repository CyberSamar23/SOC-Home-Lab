# SOC Home Lab-Splunk SIEM

## About This Project

I established my home SOC lab in order to practically explore areas of cybersecurity and further my knowledge in relation to SOC analysts’ roles.

As a Computer Information Systems student specialising in cybersecurity, I desired to move past just studying for certifications and instead began implementing my knowledge.

I established various virtual machines in my home lab. I also directed security event data to Splunk. Attack simulations were conducted and analysis was carried out. Detection rules were developed accordingly.

My key objective was to comprehend how data is gathered, analysed and analysed within the SOC environment.

## Tools & Technologies

-Splunk Enterprise
- UTM
- Ubuntu Linux
-  Debian Linux
- Windows 11
- PowerShell
- Splunk SPL
- HTTP Event Collector (HEC)
- Rsyslog
- OpenSSH
- Windows Task Scheduler
- MITRE ATT&CK Framework


 ## LAB Setup

 I established my entire home SOC lab on my M4 MacBook using UTM. There are three virtual machines in my lab setup.

 | Virtual Machine Type | Function |
 | --- | --- |
 | Ubuntu | Linux system and monitoring of the SSH service |
 | Windows 11 | Monitoring of Windows security events |
 | Debian | Splunk SIEM |

 ### Network Architecture

 ![SOC Home Lab Architecture](SOC-Lab-Architecture.png)

 ## What Was Done

 ### Phase 1 – Linux
 - A virtual Ubuntu machine was established.
 -  Linux commands were explored. Authentication data was analysed.
 -  Linux commands were explored. Authentication data was analysed.
 -  Time synchronisation was set.


### Phase 2 – Splunk

- Splunk Enterprise was installed onto a virtual Debian machine.
-  Splunk was set up. Its web interface was then accessed from my Mac.
-   Splunk was then configured to analyse security event data from my devices.

-   ### Phase 3 – Windows

- A virtual Windows 11 machine was established.
-  Windows Security event data was analysed.
- A PowerShell script was developed to utilise HEC to transmit Windows security event data to Splunk.
- Windows Task Scheduler was used to schedule the script to automatically run every minute and transmit Windows Event data.

 ### Phase 4 – Event Data Transmission

 -Rsyslog was configured to transmit Ubuntu authentication data.
 - Windows and Linux security data was analysed in Splunk.
 -  It was confirmed that my devices were transmitting data correctly.
 -  Log and time related transmission problems were then diagnosed.
  
### Phase 5 – SSH Brute Force

- Brute force SSH login attempts were artificially introduced into my lab.
-  Authentication event data was analysed (both unsuccessful and successful).
-  The IP address and account under attack were then ascertained.
-   An automated brute force detection rule was subsequently devised and tested.

-   ### Phase 6 – Analysis and Investigation

-   Windows authentication and account data was analysed.
-   Further SPL based detection rules were formed.
-    Potential malicious behaviour was cross-referenced against the MITRE ATT&CK framework.
-    A SOC monitoring Splunk dashboard was generated.
-    Authentication event sequencing was analysed and a mock SOC investigation was completed.
-    My Windows Event transmission script was refined.

  ## Detection Rules

  I developed 4 detection rules in Splunk and was able to successfully activate all of these rules.

  | Detection Rule | Activation Condition | Severity |
  | --- | --- | --- |
  | SSH Brute Force | >=5 unsuccessful SSH logins from one IP within 5 minute period | Medium |
  | Windows Brute Force | >=3 unsuccessful logins from one host, IP and account within 5 minute period | Medium |
  | Windows Potential Successful Brute Force | >=3 unsuccessful followed by 1 successful login within 5 minute period | High |
  | Windows New User Account | Detection of Windows Event ID 4720 | Medium |

  ## MITRE ATT&CK Cross Reference

  I also learnt how to cross reference behaviours against the MITRE ATT&CK framework in order to determine if they may be malicious in nature.

  | Technique | Technique ID |
  | --- | --- |
  | Password Guessing | T1110.001 |
  | Valid Accounts (potentially for unauthorised use) | T1078 |
  | Local Account Creation | T1136.001 |

  ## SOC Monitoring Dashboard

  I generated a Splunk dashboard to allow me to monitor the security data of my Windows and Linux systems.

  The dashboard comprises information relating to:

  - Windows unsuccessful logins
  - Windows successful logins
  - Unsuccessful SSH logins
  - Windows new user accounts
  - Windows authentication data
  -  Most common source IP’s for unsuccessful SSH logins
  -   Recent potentially malicious data

  This therefore enables me to observe different types of security data without having to construct individual searches for each data type.

  ## Incident Investigation

  During my final SOC investigation, I analysed a sequence of unsuccessful Windows logins which were then successfully authenticated.

  I discovered that:

  - There had been 18 authentication events in total.
  - Of these 10 had been unsuccessful and 8 had been successful.
  -  There had been 3 occasions on which unsuccessful logins were followed by a successful login.

I analysed the source IP, account under attack, event times and event sequence.

Although this behaviour did activate my detection rule, it was in fact authorised simulated behaviour within my lab. Therefore I labelled it as a benign true positive.

This highlighted that not all alerts equate to account compromise and that further analysis is required.

## Challenges Encountered

I encountered significant difficulties in ensuring that Windows was reliably transmitting security event data to Splunk.

My checkpoint file at one stage became corrupted and my PowerShell script consequently stopped functioning. I researched and resolved this problem. I was then able to restore my checkpoint and refine my script so that it checked, backed up and safely modified my checkpoint file.

Furthermore, I had time related issues with my Ubuntu machine, which impacted on my detection rule scheduling. Once my system time was rectified, I was then able to successfully activate my SSH brute force detection rule.

Investigating and resolving these problems was a key component of my project as it enabled me to further explore how different systems interact.

## What Was Learned

- How a SIEM analyses security event data.
- How to analyse Windows and Linux authentication data.
- How to formulate SPL and develop detection rules.
- How to recognise potentially malicious authentication behaviour.
- How to automate device data transmission.
- How to cross-reference behaviour against the MITRE ATT&CK framework.
- How to conduct alert triage and investigations.
- How to diagnose problems on different operating systems.

- ## Future Development
  
- Include Sysmon in order to further monitor Windows security data.
- Formulate extra detection rules to detect privilege elevation and persistence.
- Extend my lab to analyse network data.
- Refine confirmation of and manage replication of data transmission.
- Investigate why sometimes the history of activated alerts is lost.
- Further test alert suppression functionality.

- ## Disclaimer

- All attacks and security analysis was undertaken in my self-established virtual lab environment for educational reasons.
