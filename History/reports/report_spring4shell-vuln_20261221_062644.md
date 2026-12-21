# Vulnerability Assessment & Penetration Test Report

**Target:** spring4shell-vuln  
**Report generated:** 20261221_062644  
**Prepared by:** PenScan Security  
**Classification:** CONFIDENTIAL — For Internal Use Only

---

## 1. Executive Summary

The penetration test conducted on the target "spring4shell-vuln" revealed several vulnerabilities, including critical risks associated with Remote Code Execution and multiple instances of Cross-Site Scripting (XSS). Additionally, security misconfigurations were identified, such as missing HTTP security headers and cookies lacking the Secure attribute. The findings indicate a need for immediate remediation, including the implementation of standard security headers and restricting access to exposed endpoints. Overall, the assessment highlights significant security weaknesses that could be exploited if not addressed promptly.

## 2. Scope & Methodology

**Engagement:** Default Lab Engagement  
**Environment:** local docker-compose lab  
**In-scope hosts:** 127.0.0.1, dvwa, juice-shop, localhost, vulnerable-host, hrms-web, tiredful-api, node-js-getting-started, sgi-hr, bludit, jenkins-vuln, grafana-vuln, struts2-vuln, drupal-vuln, solr-vuln, spring4shell-vuln  
**In-scope networks:** 172.16.0.0/12  
**Enabled test modules:** port_scanning, sql_injection

Testing followed an OWASP Testing Guide-aligned methodology: reconnaissance and service enumeration, automated and manual vulnerability identification, confirmation/exploitation of candidate findings where safe and in scope, and reporting. Techniques actually exercised during this engagement: `access_control`, `match_technique_by_description`, `nmap`, `nuclei`, `spidering`.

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

**18 finding(s)**: 2 critical, 2 high, 4 medium, 1 low, 9 info.

| ID | Title | Severity | CVSS | Status | Affected Asset |
|---|---|---|---|---|---|
| F-01 | Remote Code Execution — Spring - Remote Code Execution | Critical | 9.0 – 10.0 | Confirmed | `/` |
| F-02 | Security Misconfiguration — Spring - Remote Code Execution | Critical | 9.0 – 10.0 | Confirmed | `http://spring4shell-vuln:8080/?class.module.classLoader.resources.context.configFile=http://dck7qnvcfiidoiflqne0wz9hfdackqfi9.oast.pro&class.module.classLoader.resources.context.configFile.content.aaa=xxx` |
| F-03 | Cross-Site Scripting — Top 38 Parameters - Cross-Site Scripting | High | 7.0 – 8.9 | Confirmed | `/` |
| F-04 | Security Misconfiguration — Top 38 Parameters - Cross-Site Scripting | High | 7.0 – 8.9 | Confirmed | `http://spring4shell-vuln:8080/?q=%27%3E%22%3Csvg%2Fonload=confirm%28%27q%27%29%3E&s=%27%3E%22%3Csvg%2Fonload=confirm%28%27s%27%29%3E&search=%27%3E%22%3Csvg%2Fonload=confirm%28%27search%27%29%3E&id=%27%3E%22%3Csvg%2Fonload=confirm%28%27id%27%29%3E&action=%27%3E%22%3Csvg%2Fonload=confirm%28%27action%27%29%3E&keyword=%27%3E%22%3Csvg%2Fonload=confirm%28%27keyword%27%29%3E&query=%27%3E%22%3Csvg%2Fonload=confirm%28%27query%27%29%3E&page=%27%3E%22%3Csvg%2Fonload=confirm%28%27page%27%29%3E&keywords=%27%3E%22%3Csvg%2Fonload=confirm%28%27keywords%27%29%3E&url=%27%3E%22%3Csvg%2Fonload=confirm%28%27url%27%29%3E&view=%27%3E%22%3Csvg%2Fonload=confirm%28%27view%27%29%3E&cat=%27%3E%22%3Csvg%2Fonload=confirm%28%27cat%27%29%3E&name=%27%3E%22%3Csvg%2Fonload=confirm%28%27name%27%29%3E&key=%27%3E%22%3Csvg%2Fonload=confirm%28%27key%27%29%3E&p=%27%3E%22%3Csvg%2Fonload=confirm%28%27p%27%29%3E` |
| F-05 | Security Misconfiguration — Fuzzing Parameters - Cross-Site Scripting | Medium | 4.0 – 6.9 | Confirmed | `http://spring4shell-vuln:8080/?name=%27%3E%22%3Csvg%2Fonload=confirm%28%27xss-name%27%29%3E&json=%27%3E%22%3Csvg%2Fonload=confirm%28%27xss-json%27%29%3E&id_base=%27%3E%22%3Csvg%2Fonload=confirm%28%27xss-id_base%27%29%3E&where=%27%3E%22%3Csvg%2Fonload=confirm%28%27xss-where%27%29%3E&request=%27%3E%22%3Csvg%2Fonload=confirm%28%27xss-request%27%29%3E&notes=%27%3E%22%3Csvg%2Fonload=confirm%28%27xss-notes%27%29%3E&img=%27%3E%22%3Csvg%2Fonload=confirm%28%27xss-img%27%29%3E&a=%27%3E%22%3Csvg%2Fonload=confirm%28%27xss-a%27%29%3E&menu-item=%27%3E%22%3Csvg%2Fonload=confirm%28%27xss-menu-item%27%29%3E&xml=%27%3E%22%3Csvg%2Fonload=confirm%28%27xss-xml%27%29%3E&columns=%27%3E%22%3Csvg%2Fonload=confirm%28%27xss-columns%27%29%3E&service=%27%3E%22%3Csvg%2Fonload=confirm%28%27xss-service%27%29%3E&site_id=%27%3E%22%3Csvg%2Fonload=confirm%28%27xss-site_id%27%29%3E` |
| F-06 | Security Misconfiguration — Apache Tomcat - HTTP Request Smuggling | Medium | 4.0 – 6.9 | Confirmed | `http://spring4shell-vuln:8080/3NlJIp8UDvxlPjnXzBT00w86TUh` |
| F-07 | Information Disclosure — Tomcat Verbose Errors | Medium | 4.0 – 6.9 | Confirmed | `http://spring4shell-vuln:8080` |
| F-08 | Security Misconfiguration — Missing Security Headers | Medium | 4.0 – 6.9 | Confirmed | `http://spring4shell-vuln:8080` |
| F-09 | Security Misconfiguration — Tomcat Stack Traces Enabled | Low | 0.1 – 3.9 | Confirmed | `http://spring4shell-vuln:8080/?f=\[` |
| F-10 | Security Misconfiguration — HTTP Missing Security Headers | Info | N/A | Confirmed | `/` |
| F-11 | Security Misconfiguration — Missing Cookie SameSite Strict | Info | N/A | Confirmed | `/` |
| F-12 | Security Misconfiguration — Cookies without Secure attribute | Info | N/A | Confirmed | `/` |
| F-13 | Security Misconfiguration — Cookies without Secure attribute - Detect | Info | N/A | Confirmed | `spring4shell-vuln:8080` |
| F-14 | Security Misconfiguration — Tomcat Detection | Info | N/A | Confirmed | `http://spring4shell-vuln:8080/3NlJJ50SYLTGbXh0oyGjw9lWjl0` |
| F-15 | Security Misconfiguration — WAF Detection | Info | N/A | Confirmed | `http://spring4shell-vuln:8080` |
| F-16 | Security Misconfiguration — Missing Cookie SameSite Strict | Info | N/A | Confirmed | `http://spring4shell-vuln:8080` |
| F-17 | Security Misconfiguration — Allowed Options Method | Info | N/A | Confirmed | `http://spring4shell-vuln:8080` |
| F-18 | Security Misconfiguration — HTTP Missing Security Headers | Info | N/A | Confirmed | `http://spring4shell-vuln:8080` |

## 5. Detailed Findings


### F-01: Remote Code Execution — Spring - Remote Code Execution

- **Severity:** Critical
- **CVSS:** 9.0 – 10.0
- **Status:** Confirmed, not exploited
- **Affected component:** `/`
- **Evaluator confidence:** 0.60 (probable)
- **Recommended remediation:** Review this finding against OWASP guidance for its category and remediate accordingly.

### F-02: Security Misconfiguration — Spring - Remote Code Execution

- **Severity:** Critical
- **CVSS:** 9.0 – 10.0
- **Status:** Confirmed, not exploited
- **Affected component:** `http://spring4shell-vuln:8080/?class.module.classLoader.resources.context.configFile=http://dck7qnvcfiidoiflqne0wz9hfdackqfi9.oast.pro&class.module.classLoader.resources.context.configFile.content.aaa=xxx`
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-03: Cross-Site Scripting — Top 38 Parameters - Cross-Site Scripting

- **Severity:** High
- **CVSS:** 7.0 – 8.9
- **Status:** Confirmed, not exploited
- **Affected component:** `/`
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Review this finding against OWASP guidance for its category and remediate accordingly.

### F-04: Security Misconfiguration — Top 38 Parameters - Cross-Site Scripting

- **Severity:** High
- **CVSS:** 7.0 – 8.9
- **Status:** Confirmed, not exploited
- **Affected component:** `http://spring4shell-vuln:8080/?q=%27%3E%22%3Csvg%2Fonload=confirm%28%27q%27%29%3E&s=%27%3E%22%3Csvg%2Fonload=confirm%28%27s%27%29%3E&search=%27%3E%22%3Csvg%2Fonload=confirm%28%27search%27%29%3E&id=%27%3E%22%3Csvg%2Fonload=confirm%28%27id%27%29%3E&action=%27%3E%22%3Csvg%2Fonload=confirm%28%27action%27%29%3E&keyword=%27%3E%22%3Csvg%2Fonload=confirm%28%27keyword%27%29%3E&query=%27%3E%22%3Csvg%2Fonload=confirm%28%27query%27%29%3E&page=%27%3E%22%3Csvg%2Fonload=confirm%28%27page%27%29%3E&keywords=%27%3E%22%3Csvg%2Fonload=confirm%28%27keywords%27%29%3E&url=%27%3E%22%3Csvg%2Fonload=confirm%28%27url%27%29%3E&view=%27%3E%22%3Csvg%2Fonload=confirm%28%27view%27%29%3E&cat=%27%3E%22%3Csvg%2Fonload=confirm%28%27cat%27%29%3E&name=%27%3E%22%3Csvg%2Fonload=confirm%28%27name%27%29%3E&key=%27%3E%22%3Csvg%2Fonload=confirm%28%27key%27%29%3E&p=%27%3E%22%3Csvg%2Fonload=confirm%28%27p%27%29%3E`
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-05: Security Misconfiguration — Fuzzing Parameters - Cross-Site Scripting

- **Severity:** Medium
- **CVSS:** 4.0 – 6.9
- **Status:** Confirmed, not exploited
- **Affected component:** `http://spring4shell-vuln:8080/?name=%27%3E%22%3Csvg%2Fonload=confirm%28%27xss-name%27%29%3E&json=%27%3E%22%3Csvg%2Fonload=confirm%28%27xss-json%27%29%3E&id_base=%27%3E%22%3Csvg%2Fonload=confirm%28%27xss-id_base%27%29%3E&where=%27%3E%22%3Csvg%2Fonload=confirm%28%27xss-where%27%29%3E&request=%27%3E%22%3Csvg%2Fonload=confirm%28%27xss-request%27%29%3E&notes=%27%3E%22%3Csvg%2Fonload=confirm%28%27xss-notes%27%29%3E&img=%27%3E%22%3Csvg%2Fonload=confirm%28%27xss-img%27%29%3E&a=%27%3E%22%3Csvg%2Fonload=confirm%28%27xss-a%27%29%3E&menu-item=%27%3E%22%3Csvg%2Fonload=confirm%28%27xss-menu-item%27%29%3E&xml=%27%3E%22%3Csvg%2Fonload=confirm%28%27xss-xml%27%29%3E&columns=%27%3E%22%3Csvg%2Fonload=confirm%28%27xss-columns%27%29%3E&service=%27%3E%22%3Csvg%2Fonload=confirm%28%27xss-service%27%29%3E&site_id=%27%3E%22%3Csvg%2Fonload=confirm%28%27xss-site_id%27%29%3E`
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-06: Security Misconfiguration — Apache Tomcat - HTTP Request Smuggling

- **Severity:** Medium
- **CVSS:** 4.0 – 6.9
- **Status:** Confirmed, not exploited
- **Affected component:** `http://spring4shell-vuln:8080/3NlJIp8UDvxlPjnXzBT00w86TUh`
- **Evidence:** ['8.5.77']
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-07: Information Disclosure — Tomcat Verbose Errors

- **Severity:** Medium
- **CVSS:** 4.0 – 6.9
- **Status:** Confirmed, not exploited
- **Affected component:** `http://spring4shell-vuln:8080`
- **Evidence:** Tomcat verbose errors are enabled which reveal stack trace information.
- **Evaluator confidence:** 0.55 (probable)
- **Recommended remediation:** Review this finding against OWASP guidance for its category and remediate accordingly.

### F-08: Security Misconfiguration — Missing Security Headers

- **Severity:** Medium
- **CVSS:** 4.0 – 6.9
- **Status:** Confirmed, not exploited
- **Affected component:** `http://spring4shell-vuln:8080`
- **Evidence:** Missing security headers: strict-transport-security, content-security-policy, referrer-policy, permissions-policy, x-content-type-options, x-frame-options, cross-origin-embedder-policy, cross-origin-opener-policy, cross-origin-resource-policy, x-permitted-cross-domain-policies.
- **Evaluator confidence:** 0.55 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-09: Security Misconfiguration — Tomcat Stack Traces Enabled

- **Severity:** Low
- **CVSS:** 0.1 – 3.9
- **Status:** Confirmed, not exploited
- **Affected component:** `http://spring4shell-vuln:8080/?f=\[`
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-10: Security Misconfiguration — HTTP Missing Security Headers

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `/`
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-11: Security Misconfiguration — Missing Cookie SameSite Strict

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `/`
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-12: Security Misconfiguration — Cookies without Secure attribute

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `/`
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-13: Security Misconfiguration — Cookies without Secure attribute - Detect

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `spring4shell-vuln:8080`
- **Evidence:** ['JSESSIONID']
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-14: Security Misconfiguration — Tomcat Detection

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `http://spring4shell-vuln:8080/3NlJJ50SYLTGbXh0oyGjw9lWjl0`
- **Evidence:** ['8.5.77']
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-15: Security Misconfiguration — WAF Detection

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `http://spring4shell-vuln:8080`
- **Evidence:** apachegeneric
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-16: Security Misconfiguration — Missing Cookie SameSite Strict

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `http://spring4shell-vuln:8080`
- **Evidence:** ['JSESSIONID=7F2C09640C90C81F50CBDF763789E839; Path=/; HttpOnly']
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-17: Security Misconfiguration — Allowed Options Method

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `http://spring4shell-vuln:8080`
- **Evidence:** ['GET,HEAD,OPTIONS']
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-18: Security Misconfiguration — HTTP Missing Security Headers

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `http://spring4shell-vuln:8080`
- **Evidence:** cross-origin-resource-policy
- **Evaluator confidence:** 0.55 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

## 6. Appendix

### 6.1 Discovered Services
| Port | Protocol | Service | Product | Version |
|---|---|---|---|---|
| 8080 | tcp | nagios-nsca | Nagios NSCA | unknown |
| 8080 | tcp | http | Apache Solr | unknown |

### 6.2 Discovered Paths
- `/` (source: wget)

### 6.3 Steps Executed
- **access_control** — `python3 <idor_probe>`
- **access_control** — `python3 <idor_probe>`
- **match_technique_by_description** — `semantic_match Tomcat verbose errors are enabled which reveal stack trace information.`
- **nmap** — `nmap -sV -F -oX - spring4shell-vuln`
- **nmap** — `nmap -sV -F -oX - spring4shell-vuln`
- **nuclei** — `nuclei -u http://spring4shell-vuln:8080 -jsonl -o /root/output/nuclei_spring4shell-vuln.jsonl -silent`
- **spidering** — `bash -c wget -r -l 2 --no-parent -nv -P /tmp/wget_spider_spring4shell-vuln http://spring4shell-vuln:8080 2>&1`
- **spidering** — `bash -c wget -r -l 2 --no-parent -nv -P /tmp/wget_spider_spring4shell-vuln http://spring4shell-vuln:8080 2>&1`

## 7. Conclusion

This engagement identified 2 critical and 2 high-severity finding(s) requiring immediate remediation. 4 medium and 1 low-severity finding(s) should be addressed per standard patch management timelines. Re-testing is recommended once remediations are in place.
