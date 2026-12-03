# Windows Port & Service Auditor

A Python network and host-exposure auditing utility for Windows that inspects active listening sockets mapped to running processes and runs concurrent TCP port probes against target hosts.

## Features
- **Listener-to-Process Mapping:** Correlates `netstat -ano` listening endpoints with process names via `tasklist` and highlights high-risk ports.
- **Concurrent TCP Port Scanning:** Scans target hosts across configured ports using `ThreadPoolExecutor` and captures lightweight service banners when available.
- **Configurable Risk Policy:** Customize targets, port lists, `high_risk_ports`, timeouts, and worker threads in `config.json`.
- **Audit Logging:** Outputs findings to console and saves timestamped logs to `logs/port_audit.log`.

## MITRE ATT&CK Mapping
- **T1046 (Network Service Discovery):** Enumerates active listening services and exposed network ports on hosts.

## Usage
```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
python .\auditor.py
python .\auditor.py --listeners-only