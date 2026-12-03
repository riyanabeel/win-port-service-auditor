import argparse
import json
import logging
import os
import re
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed

COMMON_SERVICES = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    53: "DNS",
    80: "HTTP",
    135: "MS-RPC",
    139: "NetBIOS-SSN",
    443: "HTTPS",
    445: "SMB",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
}


def load_config(config_path: str = "config.json") -> dict:
    with open(config_path, "r", encoding="utf-8-sig") as f:
        return json.load(f)


def setup_logger(log_path: str) -> logging.Logger:
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    logger = logging.getLogger("win_port_service_auditor")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()

    formatter = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    file_handler = logging.FileHandler(log_path, encoding="utf-8")
    file_handler.setFormatter(formatter)

    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(formatter)

    logger.addHandler(file_handler)
    logger.addHandler(stream_handler)
    return logger


def get_pid_process_map() -> dict[str, str]:
    pid_map: dict[str, str] = {}
    try:
        result = subprocess.run(
            ["tasklist", "/FO", "CSV", "/NH"],
            capture_output=True,
            text=True,
            check=False,
        )
        for line in result.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            parts = [p.strip('"') for p in re.split(r'",\s*"', line)]
            if len(parts) >= 2:
                proc_name, pid = parts[0], parts[1]
                pid_map[pid] = proc_name
    except FileNotFoundError:
        pass
    return pid_map


def split_host_port(endpoint: str) -> tuple[str, int | None]:
    endpoint = endpoint.strip()
    if endpoint.startswith("["):
        match = re.match(r"^\[([^\]]+)\]:(\d+)$", endpoint)
        if not match:
            return endpoint, None
        return match.group(1), int(match.group(2))
    if ":" not in endpoint:
        return endpoint, None
    host, port_str = endpoint.rsplit(":", 1)
    if not port_str.isdigit():
        return host, None
    return host, int(port_str)


def audit_listeners(high_risk_ports: set[int], logger: logging.Logger) -> None:
    logger.info("Starting active listening socket audit...")
    pid_map = get_pid_process_map()

    try:
        result = subprocess.run(
            ["netstat", "-ano"],
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError:
        logger.error("netstat command not found.")
        return

    listening_count = 0
    flagged_count = 0

    for raw_line in result.stdout.splitlines():
        tokens = raw_line.split()
        if len(tokens) < 4:
            continue
        proto = tokens[0].upper()
        if proto == "TCP" and len(tokens) >= 5 and tokens[3].upper() == "LISTENING":
            local_addr = tokens[1]
            pid = tokens[4]
        elif proto == "UDP":
            local_addr = tokens[1]
            pid = tokens[3] if len(tokens) >= 4 else "0"
        else:
            continue

        ip_addr, port = split_host_port(local_addr)
        if port is None:
            continue

        listening_count += 1
        proc_name = pid_map.get(pid, "unknown")
        service = COMMON_SERVICES.get(port, "Unknown")

        if port in high_risk_ports:
            flagged_count += 1
            logger.warning(
                "HIGH-RISK LISTENER | proto=%s | local=%s:%d | service=%s | pid=%s | process=%s",
                proto,
                ip_addr,
                port,
                service,
                pid,
                proc_name,
            )

    logger.info(
        "Listener audit complete. Total listening sockets inspected: %d | High-risk flagged: %d",
        listening_count,
        flagged_count,
    )


def grab_banner(conn: socket.socket) -> str:
    try:
        conn.settimeout(0.4)
        data = conn.recv(128)
        if not data:
            return ""
        cleaned = "".join(ch for ch in data.decode("utf-8", errors="ignore") if ch.isprintable())
        return cleaned.strip()[:80]
    except Exception:
        return ""


def probe_port(host: str, port: int, timeout: float, high_risk_ports: set[int]) -> dict | None:
    try:
        with socket.create_connection((host, port), timeout=timeout) as conn:
            banner = grab_banner(conn)
            risk = "HIGH" if port in high_risk_ports else "INFO"
            service = COMMON_SERVICES.get(port, "Unknown")
            return {
                "host": host,
                "port": port,
                "service": service,
                "risk": risk,
                "banner": banner,
            }
    except (OSError, TimeoutError):
        return None


def scan_targets(config: dict, logger: logging.Logger) -> None:
    targets = config.get("targets", ["127.0.0.1"])
    ports = [int(p) for p in config.get("ports", [])]
    high_risk = {int(p) for p in config.get("high_risk_ports", [])}
    timeout = float(config.get("timeout_seconds", 0.6))
    max_workers = int(config.get("max_workers", 25))

    open_findings: list[dict] = []

    for host in targets:
        logger.info("Scanning %s across %d port(s)...", host, len(ports))
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {
                executor.submit(probe_port, host, port, timeout, high_risk): port
                for port in ports
            }
            for future in as_completed(futures):
                finding = future.result()
                if finding:
                    open_findings.append(finding)
                    msg = (
                        "OPEN PORT | risk=%s | host=%s | port=%d | service=%s"
                        % (
                            finding["risk"],
                            finding["host"],
                            finding["port"],
                            finding["service"],
                        )
                    )
                    if finding["banner"]:
                        msg += f" | banner={finding['banner']}"
                    if finding["risk"] == "HIGH":
                        logger.warning(msg)
                    else:
                        logger.info(msg)

    open_findings.sort(key=lambda item: (item["host"], item["port"]))
    logger.info("Port scan complete. Total open ports found: %d", len(open_findings))


def main() -> None:
    parser = argparse.ArgumentParser(description="Windows Port & Service Auditor")
    parser.add_argument("--config", default="config.json", help="Path to config file")
    parser.add_argument(
        "--listeners-only",
        action="store_true",
        help="Only audit active local listening sockets and processes",
    )
    parser.add_argument(
        "--scan-only",
        action="store_true",
        help="Only run TCP port scan against configured targets",
    )
    args = parser.parse_args()

    config = load_config(args.config)
    logger = setup_logger(config["log_path"])
    high_risk = {int(p) for p in config.get("high_risk_ports", [])}

    if args.listeners_only and not args.scan_only:
        audit_listeners(high_risk, logger)
    elif args.scan_only and not args.listeners_only:
        scan_targets(config, logger)
    else:
        audit_listeners(high_risk, logger)
        scan_targets(config, logger)


if __name__ == "__main__":
    main()