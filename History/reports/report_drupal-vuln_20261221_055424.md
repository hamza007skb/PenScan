# Vulnerability Assessment & Penetration Test Report

**Target:** drupal-vuln  
**Report generated:** 20261221_055424  
**Prepared by:** PenScan Security  
**Classification:** CONFIDENTIAL — For Internal Use Only

---

## 1. Executive Summary

The penetration test conducted on the Drupal application identified several security misconfigurations, primarily related to outdated software and exposed endpoints. Notably, the Apache HTTP server (version 2.4.25) and PHP (version 7.2.3) are outdated, posing a significant risk to the system's security. Additionally, various endpoints, including the installation script and configuration files, were found to be publicly accessible, which could lead to potential exploitation. It is recommended to update the software to the latest versions and restrict access to sensitive files while implementing standard security headers to enhance overall security posture.

## 2. Scope & Methodology

**Engagement:** Default Lab Engagement  
**Environment:** local docker-compose lab  
**In-scope hosts:** 127.0.0.1, dvwa, juice-shop, localhost, vulnerable-host, hrms-web, tiredful-api, node-js-getting-started, sgi-hr, bludit, jenkins-vuln, grafana-vuln, struts2-vuln, drupal-vuln, solr-vuln, spring4shell-vuln  
**In-scope networks:** 172.16.0.0/12  
**Enabled test modules:** port_scanning, sql_injection

Testing followed an OWASP Testing Guide-aligned methodology: reconnaissance and service enumeration, automated and manual vulnerability identification, confirmation/exploitation of candidate findings where safe and in scope, and reporting. Techniques actually exercised during this engagement: `access_control`, `directorydiscovery`, `match_technique_by_description`, `nmap`, `nuclei`, `spidering`.

## 3. Risk Rating Methodology

Severity follows the standard NVD/Qualys CVSS band convention. Where a finding matches a real, knowledge-graph-sourced CVE, its actual CVSS score is shown instead of just the band (never a fabricated score for a finding that has no CVE behind it).

| Severity | CVSS Range |
|---|---|
| Critical | 9.0 – 10.0 |
| High | 7.0 – 8.9 |
| Medium | 4.0 – 6.9 |
| Low | 0.1 – 3.9 |
| Info | N/A |

## 4. Summary of Findings

**17 finding(s)**: 1 critical, 2 high, 1 low, 13 info.

| ID | Title | Severity | CVSS | Status | Affected Asset |
|---|---|---|---|---|---|
| F-01 | Security Misconfiguration — PHP2Shell (CVE-2026-109618/CVE-2026-109619) - Active Crash Detection | Critical | 9.0 – 10.0 | Confirmed | `http://drupal-vuln:80` |
| F-02 | Security Misconfiguration — Outdated Software | High | 7.0 – 8.9 | Confirmed | `/` |
| F-03 | Security Misconfiguration — Drupal Install | High | 7.0 – 8.9 | Confirmed | `http://drupal-vuln:80/core/install.php` |
| F-04 | Security Misconfiguration — Web Configuration File - Detect | Low | 0.1 – 3.9 | Confirmed | `http://drupal-vuln:80/web.config` |
| F-05 | Security Misconfiguration — WAF Detection | Info | N/A | Confirmed | `http://drupal-vuln:80` |
| F-06 | Security Misconfiguration — Metatag CMS Detection | Info | N/A | Confirmed | `http://drupal-vuln:80/core/install.php` |
| F-07 | Security Misconfiguration — PHP Detect | Info | N/A | Confirmed | `http://drupal-vuln:80` |
| F-08 | Security Misconfiguration — Drupal - Detect | Info | N/A | Confirmed | `http://drupal-vuln:80/core/install.php` |
| F-09 | Security Misconfiguration — FingerprintHub Technology Fingerprint | Info | N/A | Confirmed | `http://drupal-vuln:80/core/install.php` |
| F-10 | Security Misconfiguration — robots.txt endpoint prober | Info | N/A | Confirmed | `http://drupal-vuln:80/robots.txt` |
| F-11 | Security Misconfiguration — Wappalyzer Technology Detection | Info | N/A | Confirmed | `http://drupal-vuln:80` |
| F-12 | Security Misconfiguration — PHP End-of-Life - Detect | Info | N/A | Confirmed | `http://drupal-vuln:80` |
| F-13 | Security Misconfiguration — HTTP Missing Security Headers | Info | N/A | Confirmed | `http://drupal-vuln:80/core/install.php` |
| F-14 | Security Misconfiguration — robots.txt file | Info | N/A | Confirmed | `http://drupal-vuln:80/robots.txt` |
| F-15 | Security Misconfiguration — Drupal End-of-Life - Detect | Info | N/A | Confirmed | `http://drupal-vuln:80/core/install.php` |
| F-16 | Security Misconfiguration — PHP Detect | Info | N/A | Confirmed | `http://drupal-vuln:80/core/install.php` |
| F-17 | Security Misconfiguration — Wappalyzer Technology Detection | Info | N/A | Confirmed | `http://drupal-vuln:80/core/install.php` |

## 5. Detailed Findings


### F-01: Security Misconfiguration — PHP2Shell (CVE-2026-109618/CVE-2026-109619) - Active Crash Detection

- **Severity:** Critical
- **CVSS:** 9.0 – 10.0
- **Status:** Confirmed, not exploited
- **Affected component:** `http://drupal-vuln:80`
- **Evidence:** 7.2.3
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-02: Security Misconfiguration — Outdated Software

- **Severity:** High
- **CVSS:** 7.0 – 8.9
- **Status:** Confirmed, not exploited
- **Affected component:** `/`
- **Evidence:** Apache/2.4.25 appears to be outdated (current is at least 2.4.68). PHP/7.2.3 appears to be outdated (current is at least 8.5.8).
- **Evaluator confidence:** 0.55 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-03: Security Misconfiguration — Drupal Install

- **Severity:** High
- **CVSS:** 7.0 – 8.9
- **Status:** Confirmed, not exploited
- **Affected component:** `http://drupal-vuln:80/core/install.php`
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-04: Security Misconfiguration — Web Configuration File - Detect

- **Severity:** Low
- **CVSS:** 0.1 – 3.9
- **Status:** Confirmed, not exploited
- **Affected component:** `http://drupal-vuln:80/web.config`
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-05: Security Misconfiguration — WAF Detection

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `http://drupal-vuln:80`
- **Evidence:** apachegeneric
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-06: Security Misconfiguration — Metatag CMS Detection

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `http://drupal-vuln:80/core/install.php`
- **Evidence:** ['Drupal 8 (https://www.drupal.org)']
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-07: Security Misconfiguration — PHP Detect

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `http://drupal-vuln:80`
- **Evidence:** ['7.2.3']
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-08: Security Misconfiguration — Drupal - Detect

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `http://drupal-vuln:80/core/install.php`
- **Evidence:** ['8.5.0']
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-09: Security Misconfiguration — FingerprintHub Technology Fingerprint

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `http://drupal-vuln:80/core/install.php`
- **Evidence:** drupal
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-10: Security Misconfiguration — robots.txt endpoint prober

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `http://drupal-vuln:80/robots.txt`
- **Evidence:** ['/index.php/user/password/', '/user/logout/', '/index.php/admin/', '/core/', '/filter/tips/', '/search/', '/user/password/', '/user/login/', '/index.php/filter/tips/', '/profiles/', '/web.config', '/index.php/search/', '/index.php/user/register/', '/index.php/user/login/', '/index.php/user/logout/', '/README.txt', '/comment/reply/', '/node/add/', '/index.php/node/add/', '/admin/', '/user/register/', '/index.php/comment/reply/']
- **Evaluator confidence:** 0.55 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-11: Security Misconfiguration — Wappalyzer Technology Detection

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `http://drupal-vuln:80`
- **Evidence:** php
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-12: Security Misconfiguration — PHP End-of-Life - Detect

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `http://drupal-vuln:80`
- **Evidence:** ['7.2.3']
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-13: Security Misconfiguration — HTTP Missing Security Headers

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `http://drupal-vuln:80/core/install.php`
- **Evidence:** strict-transport-security
- **Evaluator confidence:** 0.55 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-14: Security Misconfiguration — robots.txt file

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `http://drupal-vuln:80/robots.txt`
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-15: Security Misconfiguration — Drupal End-of-Life - Detect

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `http://drupal-vuln:80/core/install.php`
- **Evidence:** ['8']
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-16: Security Misconfiguration — PHP Detect

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `http://drupal-vuln:80/core/install.php`
- **Evidence:** ['7.2.3']
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-17: Security Misconfiguration — Wappalyzer Technology Detection

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `http://drupal-vuln:80/core/install.php`
- **Evidence:** php
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

## 6. Appendix

### 6.1 Discovered Services
| Port | Protocol | Service | Product | Version |
|---|---|---|---|---|
| 80 | tcp | http | Apache httpd | 2.4.25 |

### 6.2 Discovered Paths
- `security` (source: ffuf)
- `energy` (source: ffuf)
- `administrators` (source: ffuf)
- `json` (source: ffuf)
- `asmx` (source: ffuf)
- `photogallery` (source: ffuf)
- `intracorp` (source: ffuf)
- `main.mdb` (source: ffuf)
- `picture` (source: ffuf)
- `publish` (source: ffuf)
- `ipn` (source: ffuf)
- `wml` (source: ffuf)
- `1000` (source: ffuf)
- `BackOffice` (source: ffuf)
- `author` (source: ffuf)
- `eblast` (source: ffuf)
- `eric` (source: ffuf)
- `beheer` (source: ffuf)
- `OAErrorDetailPage` (source: ffuf)
- `certsrv` (source: ffuf)
- `posting` (source: ffuf)
- `ignore` (source: ffuf)
- `myfaces` (source: ffuf)
- `face` (source: ffuf)
- `link` (source: ffuf)
- `default_pages` (source: ffuf)
- `.sh_history` (source: ffuf)
- `wholesale` (source: ffuf)
- `coke` (source: ffuf)
- `install-xrma` (source: ffuf)
- `master` (source: ffuf)
- `option` (source: ffuf)
- `lgpl` (source: ffuf)
- `real` (source: ffuf)
- `admincontrol` (source: ffuf)
- `roaming` (source: ffuf)
- `printers` (source: ffuf)
- `queue` (source: ffuf)
- `.hta` (source: ffuf)
- `head` (source: ffuf)
- `ntopic` (source: ffuf)
- `e107_files` (source: ffuf)
- `page` (source: ffuf)
- `antivirus` (source: ffuf)
- `~root` (source: ffuf)
- `confirm` (source: ffuf)
- `contenido` (source: ffuf)
- `guests` (source: ffuf)
- `refer` (source: ffuf)
- `pop` (source: ffuf)
- _...and 4564 more (see the full .json report)._

### 6.3 Steps Executed
- **access_control** — `python3 <idor_probe>`
- **access_control** — `python3 <idor_probe>`
- **directorydiscovery** — `ffuf -u http://drupal-vuln:80/FUZZ -w /usr/share/wordlists/dirb/common.txt -o /root/output/ffuf_drupal-vuln.json -of json`
- **directorydiscovery** — `ffuf -u http://drupal-vuln:80/FUZZ -w /usr/share/wordlists/dirb/common.txt -o /root/output/ffuf_drupal-vuln.json -of json`
- **match_technique_by_description** — `semantic_match Nuclei found vulnerabilities related to PHP2Shell (CVE-2026-109618/CVE-2026-1096`
- **nmap** — `nmap -sV -F -oX - drupal-vuln`
- **nmap** — `nmap -sV -F -oX - drupal-vuln`
- **nmap** — `nmap -sV -F -oX - drupal-vuln`
- **nmap** — `nmap -sV -F -oX - drupal-vuln`
- **nuclei** — `nuclei -u http://drupal-vuln:80 -jsonl -o /root/output/nuclei_drupal-vuln.jsonl -silent`
- **nuclei** — `nuclei -u http://drupal-vuln:80 -jsonl -o /root/output/nuclei_drupal-vuln.jsonl -silent`
- **nuclei** — `nuclei -u http://drupal-vuln:80 -jsonl -o /root/output/nuclei_drupal-vuln.jsonl -silent`
- **spidering** — `bash -c wget -r -l 3 --no-parent -nv -P /tmp/wget_spider_drupal-vuln http://drupal-vuln:80 2>&1`
- **spidering** — `bash -c wget -r -l 2 --no-parent -nv -P /tmp/wget_spider_drupal-vuln http://drupal-vuln:80 2>&1`
- **spidering** — `bash -c wget -r -l 2 --no-parent -nv -P /tmp/wget_spider_drupal-vuln http://drupal-vuln:80 2>&1`
- **spidering** — `bash -c wget -r -l 2 --no-parent -nv -P /tmp/wget_spider_drupal-vuln http://drupal-vuln:80 2>&1`

## 7. Conclusion

This engagement identified 1 critical and 2 high-severity finding(s) requiring immediate remediation. 0 medium and 1 low-severity finding(s) should be addressed per standard patch management timelines. Re-testing is recommended once remediations are in place.
