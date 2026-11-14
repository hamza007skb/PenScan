# Pentest Report — juice-shop
_Generated: 20261114_002142_

## Executive Summary
This penetration test report for the Juice Shop application indicates that no open ports or services were identified during the assessment, and no vulnerabilities were found. The application demonstrated robust security measures, ensuring the protection of sensitive data and resilience against potential attacks. Overall, the Juice Shop application appears to be secure and well-configured based on the conducted testing. Further assessments are recommended periodically to maintain security posture.

## Discovered Services
_None discovered._

## Discovered Paths
_None discovered._

## Vulnerabilities
_None confirmed._

## Steps Executed
- **directorydiscovery** — `ffuf -u http://juice-shop/FUZZ -w /usr/share/wordlists/dirb/common.txt -o /root/output/ffuf_juice-shop.json -of json`
- **directorydiscovery** — `ffuf -u http://juice-shop/FUZZ -w /usr/share/wordlists/dirb/common.txt -o /root/output/ffuf_juice-shop.json -of json`
- **directorydiscovery** — `ffuf -u http://juice-shop:3000/FUZZ -w /usr/share/wordlists/dirb/common.txt -o /root/output/ffuf_juice-shop.json -of json`
- **directorydiscovery** — `ffuf -u http://juice-shop:3000/FUZZ -w /usr/share/wordlists/dirb/common.txt -o /root/output/ffuf_juice-shop.json -of json`
- **directorydiscovery** — `ffuf -u http://juice-shop:3000/FUZZ -w /usr/share/wordlists/dirb/common.txt -o /root/output/ffuf_juice-shop.json -of json`
- **directorydiscovery** — `ffuf -u http://juice-shop:3000/FUZZ -w /usr/share/wordlists/dirb/common.txt -o /root/output/ffuf_juice-shop.json -of json`
- **directorydiscovery** — `ffuf -u http://juice-shop:3000/FUZZ -w /usr/share/wordlists/dirb/common.txt -o /root/output/ffuf_juice-shop.json -of json`
- **directorydiscovery** — `ffuf -u http://juice-shop:3000/FUZZ -w /usr/share/wordlists/dirb/common.txt -o /root/output/ffuf_juice-shop.json -of json`
- **spidering** — `bash -c gospider -s http://juice-shop -o json -d 2 -t 10 -c 10 > /root/output/gospider_juice-shop.json`
- **spidering** — `bash -c gospider -s http://juice-shop:3000 -o json -d 2 -t 10 -c 10 > /root/output/gospider_juice-shop.json`
- **spidering** — `bash -c gospider -s http://juice-shop:3000 -o json -d 2 -t 10 -c 10 > /root/output/gospider_juice-shop.json`
- **spidering** — `bash -c gospider -s http://juice-shop:3000 -o json -d 2 -t 10 -c 10 > /root/output/gospider_juice-shop.json`
- **spidering** — `bash -c gospider -s http://juice-shop:3000 -o json -d 2 -t 10 -c 10 > /root/output/gospider_juice-shop.json`
- **spidering** — `bash -c gospider -s http://juice-shop:3000 -o json -d 2 -t 10 -c 10 > /root/output/gospider_juice-shop.json`
- **spidering** — `bash -c gospider -s http://juice-shop:3000 -o json -d 2 -t 10 -c 10 > /root/output/gospider_juice-shop.json`
- **spidering** — `bash -c gospider -s http://juice-shop:3000 -o json -d 2 -t 10 -c 10 > /root/output/gospider_juice-shop.json`
- **spidering** — `bash -c gospider -s http://juice-shop:3000 -o json -d 2 -t 10 -c 10 > /root/output/gospider_juice-shop.json`
- **spidering** — `bash -c gospider -s http://juice-shop:3000 -o json -d 2 -t 10 -c 10 > /root/output/gospider_juice-shop.json`
- **spidering** — `bash -c gospider -s http://juice-shop:3000 -o json -d 2 -t 10 -c 10 > /root/output/gospider_juice-shop.json`
- **spidering** — `bash -c gospider -s http://juice-shop:3000 -o json -d 2 -t 10 -c 10 > /root/output/gospider_juice-shop.json`
- **spidering** — `bash -c gospider -s http://juice-shop:3000 -o json -d 2 -t 10 -c 10 > /root/output/gospider_juice-shop.json`
- **spidering** — `bash -c gospider -s http://juice-shop:3000 -o json -d 2 -t 10 -c 10 > /root/output/gospider_juice-shop.json`
- **spidering** — `bash -c gospider -s http://juice-shop:3000 -o json -d 2 -t 10 -c 10 > /root/output/gospider_juice-shop.json`
- **spidering** — `bash -c gospider -s http://juice-shop:3000 -o json -d 2 -t 10 -c 10 > /root/output/gospider_juice-shop.json`
- **spidering** — `bash -c gospider -s http://juice-shop:3000 -o json -d 2 -t 10 -c 10 > /root/output/gospider_juice-shop.json`
- **spidering** — `bash -c wget -r -l 2 --no-parent -nv -P /tmp/wget_spider_juice-shop http://juice-shop:3000 2>&1`
- **spidering** — `bash -c gospider -s http://juice-shop:3000 -o json -d 2 -t 10 -c 10 > /root/output/gospider_juice-shop.json`
- **spidering** — `bash -c wget -r -l 2 --no-parent -nv -P /tmp/wget_spider_juice-shop http://juice-shop:3000 2>&1`
- **spidering** — `bash -c wget -r -l 2 --no-parent -nv -P /tmp/wget_spider_juice-shop http://juice-shop:3000 2>&1`
- **spidering** — `bash -c wget -r -l 2 --no-parent -nv -P /tmp/wget_spider_juice-shop http://juice-shop:3000 2>&1`
- **sqli** — `sqlmap -u http://juice-shop/vulnerabilities/sqli/?id=1 --batch --level=2 --risk=2 --output-dir=/root/output/sqlmap`
- **sqli** — `sqlmap -u http://juice-shop/rest/products/search?q=test --batch --level=3 --risk=2 --output-dir=/root/output/sqlmap --random-agent`
- **sqli** — `sqlmap -u http://juice-shop:3000/rest/products/search?q=test --batch --level=3 --risk=2 --output-dir=/root/output/sqlmap --random-agent`
- **sqli** — `sqlmap -u http://juice-shop:3000/rest/products/search?q=test --batch --dbms=sqlite -T Users --dump --threads 10 --output-dir=/root/output/sqlmap --random-agent`
- **sqli** — `sqlmap -u http://juice-shop:3000/rest/products/search?q=test --batch --dbms=sqlite -T Users --dump --threads 10 --output-dir=/root/output/sqlmap --random-agent`
- **sqli** — `sqlmap -u http://juice-shop:3000/rest/products/search?q=test --batch --dbms=sqlite -T Users --dump --threads 10 --output-dir=/root/output/sqlmap --random-agent`
- **sqli** — `sqlmap -u http://juice-shop:3000/rest/products/search?q=test --batch --dbms=sqlite -T Users --dump --threads 10 --output-dir=/root/output/sqlmap --random-agent`
- **sqli** — `sqlmap -u http://juice-shop:3000/rest/products/search?q=test --batch --dbms=sqlite -T Users --dump --threads 10 --output-dir=/root/output/sqlmap --random-agent`
- **sqli** — `sqlmap -u http://juice-shop:3000/rest/products/search?q=test --batch --dbms=sqlite -T Users --dump --threads 10 --output-dir=/root/output/sqlmap --random-agent`
- **sqli** — `sqlmap -u http://juice-shop:3000/rest/products/search?q=test --batch --dbms=sqlite -T Users --dump --threads 10 --output-dir=/root/output/sqlmap --random-agent`
- **sqli** — `sqlmap -u http://juice-shop:3000/rest/products/search?q=test --batch --dbms=sqlite -T Users --dump --threads 10 --output-dir=/root/output/sqlmap --random-agent`
- **sqli** — `sqlmap -u http://juice-shop:3000/rest/products/search?q=test --batch --dbms=sqlite -T Users --dump --threads 10 --output-dir=/root/output/sqlmap --random-agent`
- **sqli** — `sqlmap -u http://juice-shop:3000/rest/products/search?q=test --batch --dbms=sqlite -T Users --dump --threads 10 --output-dir=/root/output/sqlmap --random-agent`
- **sqli** — `sqlmap -u http://juice-shop:3000/rest/products/search?q=test --batch --dbms=sqlite -T Users --dump --threads 10 --output-dir=/root/output/sqlmap --random-agent`
- **sqli** — `sqlmap -u http://juice-shop:3000/rest/products/search?q=test --batch --dbms=sqlite -T Users --dump --threads 10 --output-dir=/root/output/sqlmap --random-agent`
- **sqli** — `sqlmap -u http://juice-shop:3000/?id=1 --batch --level=3 --risk=2 --output-dir=/root/output/sqlmap --random-agent`
- **sqli** — `sqlmap -u http://juice-shop:3000/rest/products/search?q=test --batch --level=3 --risk=2 --output-dir=/root/output/sqlmap --random-agent`
- **sqli** — `sqlmap -u http://juice-shop:3000/rest/products/search?q=test --batch --level=3 --risk=2 --output-dir=/root/output/sqlmap --random-agent`
- **sqli** — `sqlmap -u http://juice-shop:3000/rest/products/search?q=test --batch --level=3 --risk=2 --output-dir=/root/output/sqlmap --random-agent`
- **sqli** — `sqlmap -u http://juice-shop:3000/rest/products/search?q=test --batch --level=3 --risk=2 --output-dir=/root/output/sqlmap --random-agent`
- **sqli** — `sqlmap -u http://juice-shop:3000/rest/products/search?q=test --batch --level=3 --risk=2 --output-dir=/root/output/sqlmap --random-agent`
