# SentinelTIP — Threat Intelligence Platform & IOC Log Correlation Workbench

A full-stack Security Operations Center (SOC) workbench built with **React, Tailwind CSS, Node.js/Express, and MariaDB** that ingests live threat intelligence feeds, correlates raw security logs against known Indicators of Compromise (IOCs), automates alert creation, and tracks SOC operational KPIs (**MTTD** and **MTTR**).

## Key Capabilities
- **Automated Threat Feed Ingestion:** Pulls live botnet C2 IPs and malware distribution URLs from **Abuse.ch Feodo Tracker** and **URLhaus** into MariaDB.
- **Multi-Format Log Correlation Engine:** Extracts IPv4 addresses, URLs, domains, SHA-256, and MD5 hashes via regex from firewall, DNS, proxy, or Sysmon logs and cross-references them against the IOC database.
- **Live Host Telemetry Scanner:** Captures active local connections (`netstat -ano`) and DNS cache records for immediate endpoint IOC checks.
- **SOC Alert Triage & KPI Tracking:** Automatically raises severity-scored alerts mapped to **MITRE ATT&CK** tactics and calculates live **Mean Time to Detect (MTTD)** and **Mean Time to Respond (MTTR)**.
- **STIX 2.1 & VirusTotal Integration:** Exports IOCs as standard STIX 2.1 JSON bundles and supports on-demand VirusTotal v3 reputation enrichment.

## Architecture
`Abuse.ch Feeds (Feodo / URLhaus)` ➔ `Node.js Ingestion Pipeline` ➔ `MariaDB (iocs & alerts)` ➔ `Express Correlation API` ➔ `React + Tailwind SOC Dashboard`


## Sample Tier-1 SOC Incident Triage Note
- **Alert:** Detected Cobalt Strike C2 Server traffic (`185.220.101.45`)
- **Severity:** Critical | **MITRE ATT&CK:** Command and Control (`TA0011` / `T1071.001`)
- **Investigation:** Correlated outbound perimeter firewall logs (`TCP/443`, 60-second periodic beacon interval) from internal workstation `10.20.5.14` against Abuse.ch threat intelligence (95% confidence).
- **Containment & Remediation:** Blocked egress traffic to `185.220.101.45` at perimeter firewall, isolated host `10.20.5.14` for EDR memory acquisition, and initiated credential reset for the affected user account.

## Local Setup
1. Import `backend/schema.sql` into MariaDB/MySQL.
2. Configure `backend/.env` with `DB_HOST`, `DB_USER`, `DB_PASSWORD`, `DB_NAME`, and `PORT=5000`.
3. Run `cd backend && npm install && node server.js`.
4. Run `cd frontend && npm install && npm run dev`.
