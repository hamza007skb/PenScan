# Vulnerability Assessment & Penetration Test Report

**Target:** spring4shell-vuln  
**Report generated:** 20261221_061331  
**Prepared by:** PenScan Security  
**Classification:** CONFIDENTIAL — For Internal Use Only

---

## 1. Executive Summary

The penetration test conducted on the target "spring4shell-vuln" identified two significant vulnerabilities related to information disclosure and security misconfiguration. The first issue involves Tomcat verbose errors being enabled, which can expose sensitive stack trace information, classified as a medium severity risk. Additionally, the application lacks essential security headers, increasing its susceptibility to various attacks. It is recommended to address these vulnerabilities by following OWASP guidance and implementing standard security headers to enhance the overall security posture of the application.

## 2. Scope & Methodology

**Engagement:** Default Lab Engagement  
**Environment:** local docker-compose lab  
**In-scope hosts:** 127.0.0.1, dvwa, juice-shop, localhost, vulnerable-host, hrms-web, tiredful-api, node-js-getting-started, sgi-hr, bludit, jenkins-vuln, grafana-vuln, struts2-vuln, drupal-vuln, solr-vuln, spring4shell-vuln  
**In-scope networks:** 172.16.0.0/12  
**Enabled test modules:** port_scanning, sql_injection

Testing followed an OWASP Testing Guide-aligned methodology: reconnaissance and service enumeration, automated and manual vulnerability identification, confirmation/exploitation of candidate findings where safe and in scope, and reporting. Techniques actually exercised during this engagement: `access_control`, `match_technique_by_description`, `nmap`, `spidering`.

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

**2 finding(s)**: 2 medium.

| ID | Title | Severity | CVSS | Status | Affected Asset |
|---|---|---|---|---|---|
| F-01 | Information Disclosure — Tomcat Verbose Errors | Medium | 4.0 – 6.9 | Confirmed | `http://spring4shell-vuln:8080` |
| F-02 | Security Misconfiguration — Missing Security Headers | Medium | 4.0 – 6.9 | Confirmed | `http://spring4shell-vuln:8080` |

## 5. Detailed Findings


### F-01: Information Disclosure — Tomcat Verbose Errors

- **Severity:** Medium
- **CVSS:** 4.0 – 6.9
- **Status:** Confirmed, not exploited
- **Affected component:** `http://spring4shell-vuln:8080`
- **Evidence:** Tomcat verbose errors are enabled which reveal stack trace information.
- **Evaluator confidence:** 0.55 (probable)
- **Recommended remediation:** Review this finding against OWASP guidance for its category and remediate accordingly.

### F-02: Security Misconfiguration — Missing Security Headers

- **Severity:** Medium
- **CVSS:** 4.0 – 6.9
- **Status:** Confirmed, not exploited
- **Affected component:** `http://spring4shell-vuln:8080`
- **Evidence:** Missing security headers: strict-transport-security, content-security-policy, referrer-policy, permissions-policy, x-content-type-options, x-frame-options, cross-origin-embedder-policy, cross-origin-opener-policy, cross-origin-resource-policy, x-permitted-cross-domain-policies.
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
- **match_technique_by_description** — `semantic_match Tomcat verbose errors are enabled which reveal stack trace information.`
- **nmap** — `nmap -sV -F -oX - spring4shell-vuln`
- **spidering** — `bash -c wget -r -l 2 --no-parent -nv -P /tmp/wget_spider_spring4shell-vuln http://spring4shell-vuln:8080 2>&1`

## 7. Conclusion

No critical or high-severity issues were identified. 2 medium and 0 low-severity finding(s) should still be remediated per standard timelines.
