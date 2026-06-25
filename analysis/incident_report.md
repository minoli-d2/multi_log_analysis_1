# Incident Report

## Project Overview

### Objective

This project investigates correlated firewall, SSH, and web server logs using Linux command-line tools to identify malicious activity, reconstruct attack timelines, and correlate events across multiple log sources.

### Logs Analysed

* firewall.log
* ssh.log
* web.log

### Tools Used

* grep
* awk
* sort
* uniq
* Linux shell scripting

---

# Incident Summary

| Incident   | Severity | Description                                                                  |
| ---------- | -------- | ---------------------------------------------------------------------------- |
| Incident 1 | Critical | SSH brute-force attack resulting in root compromise and privilege escalation |
| Incident 2 | Critical | Post-compromise data exfiltration through the web server                     |
| Incident 3 | High     | SQL Injection, Cross-Site Scripting and Directory Traversal attacks          |
| Incident 4 | Medium   | Port scanning followed by web file enumeration                               |
| Incident 5 | High     | SSH Password Spraying attack                                                 |
| Incident 6 | Medium   | Port scan against restricted network services                                |

---

# Incident Correlation Table

| Source IP      | Firewall                                      | SSH                                                 | Web                                         | Finding                |
| -------------- | --------------------------------------------- | --------------------------------------------------- | ------------------------------------------- | ---------------------- |
| 185.234.219.12 | Repeated connections, ALLOW TCP/22 and TCP/80 | Brute Force, Successful Login, Privilege Escalation | Sensitive file access and data exfiltration | System compromise      |
| 198.51.100.77  | Repeated ALLOW TCP/80                         | —                                                   | SQL Injection, XSS, Directory Traversal     | Web attack             |
| 203.0.113.50   | Port Scan, ALLOW TCP/80 & TCP/443             | —                                                   | File Enumeration                            | Reconnaissance         |
| 45.77.88.19    | ALLOW TCP/22                                  | Password Spraying                                   | —                                           | Credential attack      |
| 66.23.11.45    | Blocked scan on TCP/445, TCP/3389 and TCP/139 | —                                                   | —                                           | Blocked reconnaissance |

---

# Incident 1 – SSH Brute Force and Privilege Escalation

## Summary

External IP **185.234.219.12** repeatedly connected to the SSH service (TCP/22) and performed a brute-force attack against the **root** account. After successfully authenticating, the attacker created a new privileged account (**backupsvc**), assigned a password, added it to the sudo group, and disabled the host firewall.

These actions indicate a successful compromise with persistence and privilege escalation.

## Timeline

| Time     | Source   | Event                              |
| -------- | -------- | ---------------------------------- |
| 09:10:01 | Firewall | ALLOW TCP/22                       |
| 09:10:02 | Firewall | ALLOW TCP/22                       |
| 09:10:03 | Firewall | ALLOW TCP/22                       |
| 09:10:04 | Firewall | ALLOW TCP/22                       |
| 09:10:05 | SSH      | Failed login for root              |
| 09:10:06 | SSH      | Failed login for root              |
| 09:10:07 | SSH      | Failed login for root              |
| 09:10:08 | SSH      | Failed login for root              |
| 09:10:09 | SSH      | Failed login for root              |
| 09:10:10 | SSH      | Accepted login for root            |
| 09:10:20 | sudo     | Created user **backupsvc**         |
| 09:10:25 | sudo     | Password assigned to **backupsvc** |
| 09:10:35 | sudo     | Added **backupsvc** to sudo group  |
| 09:10:40 | sudo     | Disabled UFW firewall              |

## Indicators of Compromise

* Source IP: 185.234.219.12
* Compromised account: root
* Created account: backupsvc
* UFW firewall disabled

## Recommendations

* Reset the root password.
* Remove the backupsvc account.
* Re-enable UFW.
* Disable direct root SSH logins.
* Restrict SSH access to trusted internal hosts.
* Enable MFA for administrative accounts.

---

# Incident 2 – Post-Compromise Data Exfiltration

## Summary

**This activity is believed to be a continuation of Incident 1.**

Following the successful SSH compromise, the attacker used HTTP (TCP/80) to access administrative resources and download sensitive files from the web server.

## Timeline

| Time     | Source   | Event                           |
| -------- | -------- | ------------------------------- |
| 09:10:30 | Firewall | ALLOW TCP/80                    |
| 09:11:00 | Web      | Accessed /admin                 |
| 09:11:05 | Web      | Downloaded backup.zip           |
| 09:11:10 | Web      | Downloaded exports/database.sql |

## Indicators of Compromise

* Source IP: 185.234.219.12
* Accessed administrative page
* Downloaded backup.zip
* Downloaded database.sql

## Recommendations

* Investigate potential data exposure.
* Restrict access to administrative resources.
* Remove sensitive backup files from public web directories.
* Review web server access controls.
* Rotate any credentials contained within exported files.

---

# Incident 3 – Web Application Attack

## Summary

External IP **198.51.100.77** repeatedly connected to the web server and attempted several common web application attacks, including SQL Injection, Cross-Site Scripting (XSS), and Directory Traversal.

No evidence of successful exploitation was identified.

## Timeline

| Time     | Source   | Event                        |
| -------- | -------- | ---------------------------- |
| 09:15:01 | Firewall | ALLOW TCP/80                 |
| 09:15:02 | Firewall | ALLOW TCP/80                 |
| 09:15:03 | Firewall | ALLOW TCP/80                 |
| 09:15:05 | Web      | SQL Injection attempt        |
| 09:15:08 | Web      | UNION SELECT SQL Injection   |
| 09:15:10 | Web      | Cross-Site Scripting attempt |
| 09:15:15 | Web      | Directory Traversal attempt  |

## Recommendations

* Use prepared SQL statements.
* Validate user input.
* Implement output encoding.
* Deploy a Web Application Firewall.
* Block the offending IP.

---

# Incident 4 – Port Scan and File Enumeration

## Summary

External IP **203.0.113.50** scanned several ports before successfully connecting to the web server and enumerating publicly accessible resources.

The behaviour is consistent with attacker reconnaissance.

## Timeline

| Time     | Source   | Event                |
| -------- | -------- | -------------------- |
| 09:05:01 | Firewall | BLOCK TCP/21         |
| 09:05:02 | Firewall | BLOCK TCP/23         |
| 09:05:03 | Firewall | BLOCK TCP/25         |
| 09:05:04 | Firewall | BLOCK TCP/53         |
| 09:05:05 | Firewall | ALLOW TCP/80         |
| 09:05:06 | Firewall | ALLOW TCP/443        |
| 09:05:10 | Web      | Requested robots.txt |
| 09:05:12 | Web      | Requested .git       |
| 09:05:14 | Web      | Requested .env       |
| 09:05:16 | Web      | Requested /admin     |
| 09:05:18 | Web      | Requested phpMyAdmin |

## Recommendations

* Restrict access to sensitive files.
* Remove exposed administrative resources.
* Continue monitoring reconnaissance attempts.
* Block repeated offenders.

---

# Incident 5 – Password Spraying

## Summary

External IP **45.77.88.19** attempted authentication against multiple user accounts using a limited number of password guesses.

The activity is consistent with a Password Spraying attack.

## Timeline

| Time     | Source   | Event                    |
| -------- | -------- | ------------------------ |
| 09:11:03 | Firewall | ALLOW TCP/22             |
| 09:18:01 | SSH      | Failed login for alice   |
| 09:18:02 | SSH      | Failed login for bob     |
| 09:18:03 | SSH      | Failed login for charlie |
| 09:18:04 | SSH      | Failed login for david   |
| 09:18:05 | SSH      | Failed login for eve     |

## Recommendations

* Block the source IP.
* Enable account lockout policies.
* Enable multi-factor authentication.
* Monitor repeated failed authentication attempts.

---

# Incident 6 – Blocked Port Scan

## Summary

External IP **66.23.11.45** attempted to access several commonly targeted network services including SMB (TCP/445), RDP (TCP/3389), and NetBIOS (TCP/139).

The firewall successfully blocked every connection attempt, and no additional malicious activity was observed in the SSH or web logs.

Since the activity was contained entirely within the firewall logs, no cross-log timeline was required.

## Recommendations

* Continue monitoring for repeated scanning activity.
* Retain the existing firewall rules.
* Consider blocking the source IP if further reconnaissance is detected.

---

# Conclusion

This investigation identified six security incidents ranging from reconnaissance to a complete host compromise. By correlating firewall, SSH, and web server logs, it was possible to reconstruct attacker activity, identify indicators of compromise, determine the sequence of events, and recommend appropriate remediation actions.

The investigation demonstrates practical experience in Linux-based log analysis, multi-source event correlation, incident timeline reconstruction, and security incident reporting using standard command-line tools.
