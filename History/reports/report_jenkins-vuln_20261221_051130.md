# Vulnerability Assessment & Penetration Test Report

**Target:** jenkins-vuln  
**Report generated:** 20261221_051130  
**Prepared by:** PenScan Security  
**Classification:** CONFIDENTIAL — For Internal Use Only

---

## 1. Executive Summary

The penetration test conducted on the Jenkins instance at jenkins-vuln revealed several vulnerabilities, most notably the Jenkins Command Line Interface (CLI) Path Traversal Vulnerability (CVE-2024-23897), which has a CVSS score of 9.8, indicating a high severity risk. Additional findings included various security misconfigurations, such as missing security headers and cookies lacking secure attributes, which could expose the system to potential attacks. It is recommended to review these vulnerabilities against OWASP guidelines and implement appropriate remediation measures to enhance the security posture of the application. Immediate action is advised to mitigate the identified risks and protect sensitive data.

## 2. Scope & Methodology

**Engagement:** Default Lab Engagement  
**Environment:** local docker-compose lab  
**In-scope hosts:** 127.0.0.1, dvwa, juice-shop, localhost, vulnerable-host, hrms-web, tiredful-api, node-js-getting-started, sgi-hr, bludit, jenkins-vuln, grafana-vuln, struts2-vuln, drupal-vuln, solr-vuln, spring4shell-vuln  
**In-scope networks:** 172.16.0.0/12  
**Enabled test modules:** port_scanning, sql_injection

Testing followed an OWASP Testing Guide-aligned methodology: reconnaissance and service enumeration, automated and manual vulnerability identification, confirmation/exploitation of candidate findings where safe and in scope, and reporting. Techniques actually exercised during this engagement: `access_control`, `authenticate`, `directorydiscovery`, `fingerprint_and_match_cve`, `nmap`, `nuclei`, `spidering`.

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

**13 finding(s)**: 1 high, 3 medium, 9 info.

| ID | Title | Severity | CVSS | Status | Affected Asset |
|---|---|---|---|---|---|
| F-01 | Vulnerability — Path Traversal | High | 7.0 – 8.9 | Confirmed | `http://jenkins-vuln:8080` |
| F-02 | Vulnerability — CVE-2024-23897 | Medium | 9.8 | Confirmed | `http://jenkins-vuln:8080` |
| F-03 | Path Traversal — CVE-2024-23897 | Medium | 9.8 | Confirmed | `http://jenkins-vuln:8080` |
| F-04 | Security Misconfiguration — Missing Security Headers | Medium | 4.0 – 6.9 | Confirmed | `http://jenkins-vuln:8080` |
| F-05 | Security Misconfiguration — Wappalyzer Technology Detection | Info | N/A | Confirmed | `http://jenkins-vuln:8080` |
| F-06 | Security Misconfiguration — Cookies without Secure attribute - Detect | Info | N/A | Confirmed | `jenkins-vuln:8080` |
| F-07 | Security Misconfiguration — HTTP Missing Security Headers | Info | N/A | Confirmed | `http://jenkins-vuln:8080` |
| F-08 | Security Misconfiguration — robots.txt file | Info | N/A | Confirmed | `http://jenkins-vuln:8080/robots.txt` |
| F-09 | Security Misconfiguration — Missing Cookie SameSite Strict | Info | N/A | Confirmed | `http://jenkins-vuln:8080` |
| F-10 | Security Misconfiguration — robots.txt endpoint prober | Info | N/A | Confirmed | `http://jenkins-vuln:8080/robots.txt` |
| F-11 | Security Misconfiguration — Jenkins Detection | Info | N/A | Confirmed | `http://jenkins-vuln:8080/whoAmI/` |
| F-12 | Security Misconfiguration — Jenkins Login Detected | Info | N/A | Confirmed | `http://jenkins-vuln:8080/login` |
| F-13 | Security Misconfiguration — favicon-detection | Info | N/A | Confirmed | `http://jenkins-vuln:8080/favicon.ico` |

## 5. Detailed Findings


### F-01: Vulnerability — Path Traversal

- **Severity:** High
- **CVSS:** 7.0 – 8.9
- **Status:** Confirmed, not exploited
- **Affected component:** `http://jenkins-vuln:8080`
- **Evidence:** Matched Jenkins Command Line Interface (CLI) Path Traversal Vulnerability (CVE-2024-23897)
- **Evaluator confidence:** 0.55 (probable)
- **Recommended remediation:** Review this finding against OWASP guidance for its category and remediate accordingly.

### F-02: Vulnerability — CVE-2024-23897

- **Severity:** Medium
- **CVSS:** 9.8 (real, CVE CVE-2024-23897)
- **Status:** Confirmed, not exploited
- **Affected component:** `http://jenkins-vuln:8080`
- **Evidence:** Matched Jenkins Command Line Interface (CLI) Path Traversal Vulnerability (CVE-2024-23897) with CVSS 9.8, confidence 0.7.
- **Evaluator confidence:** 0.55 (probable)
- **Recommended remediation:** Review this finding against OWASP guidance for its category and remediate accordingly.

### F-03: Path Traversal — CVE-2024-23897

- **Severity:** Medium
- **CVSS:** 9.8 (real, CVE CVE-2024-23897)
- **Status:** Confirmed, not exploited
- **Affected component:** `http://jenkins-vuln:8080`
- **Evidence:** Matched Jenkins Command Line Interface (CLI) Path Traversal Vulnerability (CVE-2024-23897) with CVSS 9.8, confidence 0.7.
- **Evaluator confidence:** 0.55 (probable)
- **Recommended remediation:** Review this finding against OWASP guidance for its category and remediate accordingly.

### F-04: Security Misconfiguration — Missing Security Headers

- **Severity:** Medium
- **CVSS:** 4.0 – 6.9
- **Status:** Confirmed, not exploited
- **Affected component:** `http://jenkins-vuln:8080`
- **Evidence:** Found multiple instances of missing security headers.
- **Evaluator confidence:** 0.55 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-05: Security Misconfiguration — Wappalyzer Technology Detection

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `http://jenkins-vuln:8080`
- **Evidence:** jenkins
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-06: Security Misconfiguration — Cookies without Secure attribute - Detect

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `jenkins-vuln:8080`
- **Evidence:** ['JSESSIONID', '1623e848']
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-07: Security Misconfiguration — HTTP Missing Security Headers

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `http://jenkins-vuln:8080`
- **Evidence:** referrer-policy
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-08: Security Misconfiguration — robots.txt file

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `http://jenkins-vuln:8080/robots.txt`
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-09: Security Misconfiguration — Missing Cookie SameSite Strict

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `http://jenkins-vuln:8080`
- **Evidence:** ['JSESSIONID.1623e848=node01dq1zwzsnyk7yml55xr8160of10947.node0; Path=/; HttpOnly']
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-10: Security Misconfiguration — robots.txt endpoint prober

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `http://jenkins-vuln:8080/robots.txt`
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-11: Security Misconfiguration — Jenkins Detection

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `http://jenkins-vuln:8080/whoAmI/`
- **Evidence:** ['2.426.1']
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-12: Security Misconfiguration — Jenkins Login Detected

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `http://jenkins-vuln:8080/login`
- **Evidence:** ['2.426.1']
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-13: Security Misconfiguration — favicon-detection

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `http://jenkins-vuln:8080/favicon.ico`
- **Evidence:** ['81586312']
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

## 6. Appendix

### 6.1 Discovered Services
| Port | Protocol | Service | Product | Version |
|---|---|---|---|---|
| 8080 | tcp | http | Jetty | 10.0.17 |

### 6.2 Discovered Paths
- `slashdot` (source: ffuf)
- `albums` (source: ffuf)
- `siteadmin` (source: ffuf)
- `cal` (source: ffuf)
- `privatemsg` (source: ffuf)
- `yt` (source: ffuf)
- `crypto` (source: ffuf)
- `basket` (source: ffuf)
- `pricing` (source: ffuf)
- `diag` (source: ffuf)
- `keygen` (source: ffuf)
- `3g` (source: ffuf)
- `bonus` (source: ffuf)
- `admin_interface` (source: ffuf)
- `switch` (source: ffuf)
- `filez` (source: ffuf)
- `administr8` (source: ffuf)
- `recovery` (source: ffuf)
- `ftp` (source: ffuf)
- `wp-app` (source: ffuf)
- `web1` (source: ffuf)
- `pp` (source: ffuf)
- `memcached` (source: ffuf)
- `usuarios` (source: ffuf)
- `serv` (source: ffuf)
- `proto` (source: ffuf)
- `js` (source: ffuf)
- `acp` (source: ffuf)
- `m` (source: ffuf)
- `free` (source: ffuf)
- `cgi-perl` (source: ffuf)
- `religion` (source: ffuf)
- `dec` (source: ffuf)
- `current` (source: ffuf)
- `v4` (source: ffuf)
- `action` (source: ffuf)
- `states` (source: ffuf)
- `patents` (source: ffuf)
- `child` (source: ffuf)
- `blocked` (source: ffuf)
- `samples` (source: ffuf)
- `assetmanage` (source: ffuf)
- `trac` (source: ffuf)
- `abuse` (source: ffuf)
- `submit` (source: ffuf)
- `db` (source: ffuf)
- `injection` (source: ffuf)
- `pages` (source: ffuf)
- `learners` (source: ffuf)
- `tool` (source: ffuf)
- _...and 4557 more (see the full .json report)._

### 6.3 Steps Executed
- **access_control** — `python3 <idor_probe>`
- **access_control** — `python3 <idor_probe>`
- **access_control** — `python3 <idor_probe>`
- **access_control** — `python3 <idor_probe>`
- **access_control** — `python3 <idor_probe>`
- **access_control** — `python3 <idor_probe>`
- **access_control** — `python3 <idor_probe>`
- **access_control** — `python3 <idor_probe>`
- **access_control** — `python3 <idor_probe>`
- **access_control** — `python3 <idor_probe>`
- **access_control** — `python3 <idor_probe>`
- **access_control** — `python3 <idor_probe>`
- **access_control** — `python3 <idor_probe>`
- **access_control** — `python3 <idor_probe>`
- **access_control** — `python3 <idor_probe>`
- **access_control** — `python3 <idor_probe>`
- **access_control** — `python3 <idor_probe>`
- **access_control** — `python3 <idor_probe>`
- **access_control** — `python3 <idor_probe>`
- **authenticate** — `python3 <login>`
- **directorydiscovery** — `ffuf -u http://jenkins-vuln:8080/FUZZ -w /usr/share/wordlists/dirb/common.txt -o /root/output/ffuf_jenkins-vuln.json -of json`
- **fingerprint_and_match_cve** — `match_cve http://jenkins-vuln:8080`
- **fingerprint_and_match_cve** — `match_cve http://jenkins-vuln:8080`
- **fingerprint_and_match_cve** — `match_cve http://jenkins-vuln:8080`
- **fingerprint_and_match_cve** — `match_cve http://jenkins-vuln:8080`
- **nmap** — `nmap -sV -F -oX - jenkins-vuln`
- **nmap** — `nmap -sV -F -oX - jenkins-vuln`
- **nmap** — `nmap -sV -F -oX - jenkins-vuln`
- **nmap** — `nmap -sV -F -oX - jenkins-vuln`
- **nmap** — `nmap -sV -F -oX - jenkins-vuln`
- **nmap** — `nmap -sV -F -oX - jenkins-vuln`
- **nuclei** — `nuclei -u http://jenkins-vuln:8080 -jsonl -o /root/output/nuclei_jenkins-vuln.jsonl -silent`
- **nuclei** — `nuclei -u http://jenkins-vuln:8080 -jsonl -o /root/output/nuclei_jenkins-vuln.jsonl -silent`
- **nuclei** — `nuclei -u http://jenkins-vuln:8080 -jsonl -o /root/output/nuclei_jenkins-vuln.jsonl -silent`
- **spidering** — `bash -c wget -r -l 2 --no-parent -nv -P /tmp/wget_spider_jenkins-vuln http://jenkins-vuln:8080 2>&1`
- **spidering** — `bash -c wget -r -l 2 --no-parent -nv -P /tmp/wget_spider_jenkins-vuln http://jenkins-vuln:8080 2>&1`
- **spidering** — `bash -c wget -r -l 2 --no-parent -nv -P /tmp/wget_spider_jenkins-vuln http://jenkins-vuln:8080 2>&1`

## 7. Conclusion

This engagement identified 0 critical and 1 high-severity finding(s) requiring immediate remediation. 3 medium and 0 low-severity finding(s) should be addressed per standard patch management timelines. Re-testing is recommended once remediations are in place.
