# Vulnerability Assessment & Penetration Test Report

**Target:** grafana-vuln  
**Report generated:** 20261221_053025  
**Prepared by:** PenScan Security  
**Classification:** CONFIDENTIAL — For Internal Use Only

---

## 1. Executive Summary

The penetration test conducted on the Grafana instance at grafana-vuln revealed several vulnerabilities, primarily categorized as security misconfigurations and vulnerable components. Notably, high-severity issues include arbitrary file read vulnerabilities and potential cross-site scripting (XSS) risks, both of which could be exploited if left unaddressed. Medium-severity findings highlight the exposure of Prometheus metrics and the absence of critical security headers, which could further compromise the system's integrity. Immediate remediation actions are recommended, including restricting access to sensitive endpoints and implementing standard security headers to enhance overall security posture.

## 2. Scope & Methodology

**Engagement:** Default Lab Engagement  
**Environment:** local docker-compose lab  
**In-scope hosts:** 127.0.0.1, dvwa, juice-shop, localhost, vulnerable-host, hrms-web, tiredful-api, node-js-getting-started, sgi-hr, bludit, jenkins-vuln, grafana-vuln, struts2-vuln, drupal-vuln, solr-vuln, spring4shell-vuln  
**In-scope networks:** 172.16.0.0/12  
**Enabled test modules:** port_scanning, sql_injection

Testing followed an OWASP Testing Guide-aligned methodology: reconnaissance and service enumeration, automated and manual vulnerability identification, confirmation/exploitation of candidate findings where safe and in scope, and reporting. Techniques actually exercised during this engagement: `access_control`, `dalfox`, `directorydiscovery`, `nmap`, `nuclei`, `spidering`.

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

**15 finding(s)**: 4 high, 2 medium, 1 low, 8 info.

| ID | Title | Severity | CVSS | Status | Affected Asset |
|---|---|---|---|---|---|
| F-01 | Vulnerable Components — Arbitrary File Read | High | 7.0 – 8.9 | Confirmed | `/` |
| F-02 | Vulnerable Components — XSS / Open Redirect / SSRF | High | 7.0 – 8.9 | Confirmed | `/` |
| F-03 | Security Misconfiguration — Grafana v8.x - Arbitrary File Read | High | 7.0 – 8.9 | Confirmed | `http://grafana-vuln:3000/public/plugins/annolist/#/../../../../../../../../../../../../../../../../../../etc/passwd` |
| F-04 | Security Misconfiguration — Grafana - XSS / Open Redirect / SSRF via Client Path Traversal | High | 7.0 – 8.9 | Confirmed | `http://grafana-vuln:3000/public/..%2F%5coast.pro%2F%3f%2F..%2F..` |
| F-05 | Security Misconfiguration — Prometheus Metrics - Detect | Medium | 4.0 – 6.9 | Confirmed | `http://grafana-vuln:3000/metrics` |
| F-06 | Security Misconfiguration — Missing Security Headers | Medium | 4.0 – 6.9 | Confirmed | `/` |
| F-07 | Security Misconfiguration — Grafana Metrics Endpoint - Information Disclosure | Low | 0.1 – 3.9 | Confirmed | `http://grafana-vuln:3000/metrics` |
| F-08 | Security Misconfiguration — Missing Cookie SameSite Strict | Info | N/A | Confirmed | `http://grafana-vuln:3000` |
| F-09 | Security Misconfiguration — robots.txt endpoint prober | Info | N/A | Confirmed | `http://grafana-vuln:3000/robots.txt` |
| F-10 | Security Misconfiguration — Cookies without Secure attribute - Detect | Info | N/A | Confirmed | `grafana-vuln:3000` |
| F-11 | Security Misconfiguration — HTTP Missing Security Headers | Info | N/A | Confirmed | `http://grafana-vuln:3000/login` |
| F-12 | Security Misconfiguration — robots.txt file | Info | N/A | Confirmed | `http://grafana-vuln:3000/robots.txt` |
| F-13 | Security Misconfiguration — XSS-Protection Header - Cross-Site Scripting | Info | N/A | Confirmed | `http://grafana-vuln:3000` |
| F-14 | Security Misconfiguration — FingerprintHub Technology Fingerprint | Info | N/A | Confirmed | `http://grafana-vuln:3000/login` |
| F-15 | Security Misconfiguration — Grafana Login Panel - Detect | Info | N/A | Confirmed | `http://grafana-vuln:3000/login` |

## 5. Detailed Findings


### F-01: Vulnerable Components — Arbitrary File Read

- **Severity:** High
- **CVSS:** 7.0 – 8.9
- **Status:** Confirmed, not exploited
- **Affected component:** `/`
- **Evidence:** Grafana v8.x - Arbitrary File Read (high)
- **Evaluator confidence:** 0.55 (probable)
- **Recommended remediation:** Review this finding against OWASP guidance for its category and remediate accordingly.

### F-02: Vulnerable Components — XSS / Open Redirect / SSRF

- **Severity:** High
- **CVSS:** 7.0 – 8.9
- **Status:** Confirmed, not exploited
- **Affected component:** `/`
- **Evidence:** Grafana - XSS / Open Redirect / SSRF via Client Path Traversal (high)
- **Evaluator confidence:** 0.55 (probable)
- **Recommended remediation:** Review this finding against OWASP guidance for its category and remediate accordingly.

### F-03: Security Misconfiguration — Grafana v8.x - Arbitrary File Read

- **Severity:** High
- **CVSS:** 7.0 – 8.9
- **Status:** Confirmed, not exploited
- **Affected component:** `http://grafana-vuln:3000/public/plugins/annolist/#/../../../../../../../../../../../../../../../../../../etc/passwd`
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-04: Security Misconfiguration — Grafana - XSS / Open Redirect / SSRF via Client Path Traversal

- **Severity:** High
- **CVSS:** 7.0 – 8.9
- **Status:** Confirmed, not exploited
- **Affected component:** `http://grafana-vuln:3000/public/..%2F%5coast.pro%2F%3f%2F..%2F..`
- **Evidence:** open-redirect
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-05: Security Misconfiguration — Prometheus Metrics - Detect

- **Severity:** Medium
- **CVSS:** 4.0 – 6.9
- **Status:** Confirmed, not exploited
- **Affected component:** `http://grafana-vuln:3000/metrics`
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-06: Security Misconfiguration — Missing Security Headers

- **Severity:** Medium
- **CVSS:** 4.0 – 6.9
- **Status:** Confirmed, not exploited
- **Affected component:** `/`
- **Evidence:** Suggested security headers missing: content-security-policy, permissions-policy, referrer-policy, strict-transport-security.
- **Evaluator confidence:** 0.55 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-07: Security Misconfiguration — Grafana Metrics Endpoint - Information Disclosure

- **Severity:** Low
- **CVSS:** 0.1 – 3.9
- **Status:** Confirmed, not exploited
- **Affected component:** `http://grafana-vuln:3000/metrics`
- **Evidence:** ['8.2.6']
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-08: Security Misconfiguration — Missing Cookie SameSite Strict

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `http://grafana-vuln:3000`
- **Evidence:** ['redirect_to=%2F; Path=/; HttpOnly; SameSite=Lax']
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-09: Security Misconfiguration — robots.txt endpoint prober

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `http://grafana-vuln:3000/robots.txt`
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-10: Security Misconfiguration — Cookies without Secure attribute - Detect

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `grafana-vuln:3000`
- **Evidence:** ['redirect_to']
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-11: Security Misconfiguration — HTTP Missing Security Headers

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `http://grafana-vuln:3000/login`
- **Evidence:** cross-origin-opener-policy
- **Evaluator confidence:** 0.55 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-12: Security Misconfiguration — robots.txt file

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `http://grafana-vuln:3000/robots.txt`
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-13: Security Misconfiguration — XSS-Protection Header - Cross-Site Scripting

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `http://grafana-vuln:3000`
- **Evidence:** ['1; mode=block']
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-14: Security Misconfiguration — FingerprintHub Technology Fingerprint

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `http://grafana-vuln:3000/login`
- **Evidence:** grafana
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

### F-15: Security Misconfiguration — Grafana Login Panel - Detect

- **Severity:** Info
- **CVSS:** N/A
- **Status:** Confirmed, not exploited
- **Affected component:** `http://grafana-vuln:3000/login`
- **Evidence:** ['8.2.6']
- **Evaluator confidence:** 0.50 (probable)
- **Recommended remediation:** Remove or restrict access to the exposed endpoint/file in production; set standard security headers (CSP, X-Frame-Options, HSTS, etc).

## 6. Appendix

### 6.1 Discovered Services
| Port | Protocol | Service | Product | Version |
|---|---|---|---|---|
| 3000 | tcp | http | Grafana http | unknown |
| 3000 | tcp | ppp | unknown | unknown |

### 6.2 Discovered Paths
- `domain` (source: ffuf)
- `advice` (source: ffuf)
- `ipn` (source: ffuf)
- `zh-tw` (source: ffuf)
- `endusers` (source: ffuf)
- `ckeditor` (source: ffuf)
- `categoria` (source: ffuf)
- `help` (source: ffuf)
- `wizard` (source: ffuf)
- `devices` (source: ffuf)
- `upload_files` (source: ffuf)
- `banned` (source: ffuf)
- `what` (source: ffuf)
- `simple` (source: ffuf)
- `compose` (source: ffuf)
- `testimonial` (source: ffuf)
- `xfer` (source: ffuf)
- `enews` (source: ffuf)
- `selection` (source: ffuf)
- `bm` (source: ffuf)
- `logos` (source: ffuf)
- `sent` (source: ffuf)
- `pop` (source: ffuf)
- `_vti_cnf` (source: ffuf)
- `_common` (source: ffuf)
- `library` (source: ffuf)
- `wysiwyg` (source: ffuf)
- `phpthumb` (source: ffuf)
- `shoppingcart` (source: ffuf)
- `svr` (source: ffuf)
- `vbscript` (source: ffuf)
- `updated` (source: ffuf)
- `informer` (source: ffuf)
- `cabinet` (source: ffuf)
- `rte` (source: ffuf)
- `market` (source: ffuf)
- `caching` (source: ffuf)
- `RCS` (source: ffuf)
- `~apache` (source: ffuf)
- `banking` (source: ffuf)
- `accessories` (source: ffuf)
- `explore` (source: ffuf)
- `com` (source: ffuf)
- `pam` (source: ffuf)
- `aspdnsfgateways` (source: ffuf)
- `dblclk` (source: ffuf)
- `proxies` (source: ffuf)
- `privacy-policy` (source: ffuf)
- `gdform` (source: ffuf)
- `dcforum` (source: ffuf)
- _...and 4565 more (see the full .json report)._

### 6.3 Steps Executed
- **access_control** — `python3 <idor_probe>`
- **dalfox** — `dalfox url http://grafana-vuln:3000/login --format json -o /root/output/dalfox_grafana-vuln.json --silence`
- **directorydiscovery** — `ffuf -u http://grafana-vuln:3000/FUZZ -w /usr/share/wordlists/dirb/common.txt -o /root/output/ffuf_grafana-vuln.json -of json`
- **nmap** — `nmap -sV -F -oX - grafana-vuln`
- **nmap** — `nmap -sV -p- -oX - grafana-vuln`
- **nmap** — `nmap -sV -F -oX - grafana-vuln`
- **nuclei** — `nuclei -u http://grafana-vuln:3000 -jsonl -o /root/output/nuclei_grafana-vuln.jsonl -silent`
- **spidering** — `bash -c wget -r -l 2 --no-parent -nv -P /tmp/wget_spider_grafana-vuln http://grafana-vuln:3000 2>&1`
- **spidering** — `bash -c wget -r -l 2 --no-parent -nv -P /tmp/wget_spider_grafana-vuln http://grafana-vuln:3000 2>&1`
- **spidering** — `bash -c wget -r -l 2 --no-parent -nv -P /tmp/wget_spider_grafana-vuln http://grafana-vuln:3000 2>&1`

## 7. Conclusion

This engagement identified 0 critical and 4 high-severity finding(s) requiring immediate remediation. 2 medium and 1 low-severity finding(s) should be addressed per standard patch management timelines. Re-testing is recommended once remediations are in place.
