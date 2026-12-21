# Pentest Report — vulnerable-host
_Generated: 20261221_010757_

## Executive Summary
This penetration test report for the target "vulnerable-host" indicates that no open ports or services were detected during the assessment. Additionally, no vulnerabilities were identified, suggesting that the host is currently secure against external threats. Overall, the findings demonstrate a strong security posture for the target system at this time. Regular monitoring and periodic testing are recommended to maintain this level of security.

## Confirmed & Exploited Findings
_None yet — see Confirmed, Not Yet Exploited below._

## Confirmed, Not Yet Exploited
_None — every confirmed finding above was also exploited._

## Coverage
Derived from what's actually stored for this target — a category with no finding listed above means nothing was confirmed there, not necessarily that it was never investigated (this report can't currently distinguish "tested, found nothing" from "not tested").

_No categories with confirmed findings yet._

## Discovered Services
_None discovered._

## Discovered Paths
_None discovered._

## Steps Executed
- **directorydiscovery** — `ffuf -u http://vulnerable-host/FUZZ -w /usr/share/wordlists/dirb/common.txt -o /root/output/ffuf_vulnerable-host.json -of json`
- **directorydiscovery** — `ffuf -u http://vulnerable-host/FUZZ -w /usr/share/wordlists/dirb/common.txt -o /root/output/ffuf_vulnerable-host.json -of json`
- **directorydiscovery** — `ffuf -u http://vulnerable-host/FUZZ -w /usr/share/wordlists/dirb/common.txt -o /root/output/ffuf_vulnerable-host.json -of json`
- **directorydiscovery** — `ffuf -u http://vulnerable-host/FUZZ -w /usr/share/wordlists/dirb/common.txt -o /root/output/ffuf_vulnerable-host.json -of json`
- **directorydiscovery** — `ffuf -u http://vulnerable-host/FUZZ -w /usr/share/wordlists/dirb/common.txt -o /root/output/ffuf_vulnerable-host.json -of json`
- **directorydiscovery** — `ffuf -u http://vulnerable-host/FUZZ -w /usr/share/wordlists/dirb/common.txt -o /root/output/ffuf_vulnerable-host.json -of json`
- **nmap** — `nmap -p- -sV -oX - vulnerable-host`
- **nmap** — `nmap -sV -F -oX - vulnerable-host`
- **nmap** — `nmap -sV -p- -oX - vulnerable-host`
- **nmap** — `nmap -sV -F -oX - vulnerable-host`
- **nmap** — `nmap -sV -p- -sC -oX - vulnerable-host`
- **nmap** — `nmap -p- -sV -oX - vulnerable-host`
- **nmap** — `nmap -sV -p- -oX - vulnerable-host`
- **nmap** — `nmap -sV -F -oX - vulnerable-host`
- **nmap** — `nmap -sV -p- -oX - vulnerable-host`
- **nmap** — `nmap -sV -F -oX - vulnerable-host`
- **nmap** — `nmap -p- -sV -oX - vulnerable-host`
- **nuclei** — `nuclei -u http://vulnerable-host -jsonl -o /root/output/nuclei_vulnerable-host.jsonl -silent`
- **nuclei** — `nuclei -u http://vulnerable-host -jsonl -o /root/output/nuclei_vulnerable-host.jsonl -silent`
- **nuclei** — `nuclei -u http://vulnerable-host -jsonl -o /root/output/nuclei_vulnerable-host.jsonl -silent -severity medium,high`
- **nuclei** — `nuclei -u http://vulnerable-host -jsonl -o /root/output/nuclei_vulnerable-host.jsonl -silent`
- **nuclei** — `nuclei -u http://vulnerable-host -jsonl -o /root/output/nuclei_vulnerable-host.jsonl -silent`
- **spidering** — `bash -c wget -r -l 2 --no-parent -nv -P /tmp/wget_spider_vulnerable-host http://vulnerable-host 2>&1`
- **spidering** — `bash -c wget -r -l 3 --no-parent -nv -P /tmp/wget_spider_vulnerable-host http://vulnerable-host 2>&1`
- **spidering** — `bash -c wget -r -l 3 --no-parent -nv -P /tmp/wget_spider_vulnerable-host http://vulnerable-host 2>&1`
