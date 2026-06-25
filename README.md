# Multi Log Analysis using Linux

## Overview

This project demonstrates security log analysis and event correlation using Linux command-line tools. Firewall, SSH, and web server logs were analyzed to identify malicious activity, reconstruct attack timelines, and correlate events across multiple log sources.

The investigation identified several common attack techniques including:

* SSH Brute Force
* Password Spraying
* Privilege Escalation
* SQL Injection (SQLi)
* Cross-Site Scripting (XSS)
* Directory Traversal
* Web File Enumeration
* Data Exfiltration
* Network Port Scanning

No SIEM platform was used during this investigation. All analysis was performed using standard Linux utilities.

---

# Objectives

* Analyze firewall, SSH and web server logs
* Detect malicious activity
* Correlate events across multiple log sources
* Reconstruct attacker timelines
* Produce incident reports
* Practice Linux-based SOC investigation techniques

---

# Skills Demonstrated

* Linux Log Analysis
* Event Correlation
* Incident Response
* IOC Identification
* Timeline Reconstruction
* Security Investigation
* Bash Scripting
* Linux Text Processing

---

# Tools Used

* grep
* awk
* sort
* uniq
* head
* while loops
* shell scripting

---

# Project Structure

```text
multi_log_analysis/
│
├── README.md
│
├── logs/
│   ├── firewall.log
│   ├── ssh.log
│   └── web.log
│
├── analysis/
│   ├── incident_report.md
│   ├── commands.sh
│   │
│   ├── outputs/
│   │   ├── acceptedPwds.txt
│   │   ├── bruteForce.txt
│   │   ├── fileEnumeration.txt
│   │   ├── PortScan.txt
│   │   ├── pwdSpraying.txt
│   │   ├── RConnAttempts.txt
│   │   ├── sqli_ips.txt
│   │   ├── traversal_ips.txt
│   │   └── xss_ips.txt
│   │
│   └── timelines/
│       ├── incident1.txt
│       ├── incident2.txt
│       ├── incident3.txt
│       ├── incident4.txt
│       └── incident5.txt
│
└── screenshots/
    ├── firewall/
    ├── ssh/
    └── web/
```

---

# Investigation Workflow

The investigation followed a correlation-based approach.

## 1. Firewall Analysis

The firewall logs were analyzed first to identify:

* Repeated connection attempts
* Allowed connections
* Blocked connections
* Port scanning activity

Suspicious IP addresses were extracted for further investigation.

---

## 2. SSH Analysis

Suspicious IPs identified in the firewall logs were searched within the SSH logs to identify:

* Brute Force attacks
* Password Spraying
* Successful logins
* Privilege Escalation
* Administrative commands executed through sudo

---

## 3. Web Log Analysis

The same IPs were then investigated within the web logs to identify:

* SQL Injection
* Cross-Site Scripting
* Directory Traversal
* File Enumeration
* Sensitive File Access
* Data Exfiltration

---

## 4. Event Correlation

Events from all three log sources were correlated to reconstruct attacker activity and produce complete incident timelines.

---

# Incidents Identified

| Incident                                  | Severity |
| ----------------------------------------- | -------- |
| SSH Brute Force & Privilege Escalation    | Critical |
| Data Exfiltration                         | Critical |
| SQL Injection / XSS / Directory Traversal | High     |
| Port Scan & File Enumeration              | Medium   |
| Password Spraying                         | High     |
| Blocked Port Scan                         | Medium   |

---

# Example Event Correlation

| Source IP      | Firewall              | SSH                                           | Web                                      |
| -------------- | --------------------- | --------------------------------------------- | ---------------------------------------- |
| 185.234.219.12 | ALLOW TCP/22 & TCP/80 | Brute Force, Root Login, Privilege Escalation | Sensitive File Access, Data Exfiltration |
| 198.51.100.77  | ALLOW TCP/80          | —                                             | SQLi, XSS, Directory Traversal           |
| 203.0.113.50   | Port Scan             | —                                             | File Enumeration                         |
| 45.77.88.19    | ALLOW TCP/22          | Password Spraying                             | —                                        |
| 66.23.11.45    | Blocked Port Scan     | —                                             | —                                        |

---

# Screenshots

## Firewall Analysis

* Allowed Connections
* Repeated Connection Attempts
* Port Scan Detection

## SSH Analysis

* Brute Force Detection
* Password Spraying
* Successful Authentication
* Privilege Escalation

## Web Analysis

* SQL Injection Detection
* XSS Detection
* Directory Traversal Detection
* File Enumeration

---

# Incident Report

A complete investigation report including:

* Incident summaries
* Correlated timelines
* Indicators of Compromise (IOCs)
* Findings
* Recommendations

can be found in:

```text
analysis/incident_report.md
```

---

# Key Takeaways

This project demonstrates how multiple log sources can be correlated without a SIEM to identify attacker behaviour across a network. By combining firewall, SSH, and web server logs, it is possible to reconstruct complete attack chains, identify indicators of compromise, and produce structured incident reports using only Linux command-line tools.

---

# Future Improvements

* Automate event correlation with Bash scripts
* Create Sigma detection rules
* Perform the same investigation using Splunk
* Build dashboards and alerts
* Expand the dataset with additional attack scenarios
