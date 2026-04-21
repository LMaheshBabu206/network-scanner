import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    from scapy.all import ARP, Ether, conf, srp  # pyright: ignore[reportMissingImports]
except ImportError:  # pragma: no cover - handled at runtime with a clear error
    ARP = Ether = conf = srp = None

DEFAULT_TIMEOUT = 0.35
DEFAULT_WORKERS = 64
DEFAULT_SUBNET_PREFIX = 24
COMMON_PORT_SCAN_LIMIT = 1024
COMMON_PORT_SERVICES = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3389: "RDP",
}


def _validate_ip(ip_address: str) -> str:
    try:
        return str(ipaddress.ip_address(ip_address))
    except ValueError as exc:
        raise ValueError(f"Invalid IP address: {ip_address}") from exc


def _validate_port_range(start_port: int, end_port: int) -> tuple[int, int]:
    if start_port < 1 or end_port > 65535 or start_port > end_port:
        raise ValueError("Invalid port range.")
    return start_port, end_port


def scan_port(ip_address: str, port: int, timeout: float = DEFAULT_TIMEOUT) -> bool:
    ip_address = _validate_ip(ip_address)
    if port < 1 or port > 65535:
        raise ValueError("Port must be between 1 and 65535.")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
        connection.settimeout(timeout)
        return connection.connect_ex((ip_address, port)) == 0


def service_name_for_port(port: int) -> str:
    return COMMON_PORT_SERVICES.get(port, "Unknown")


def get_local_ip_address() -> str:
    """Return the best-effort local IPv4 address for the active network."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as connection:
        try:
            # No packets are sent; this only asks the OS which local address would be used.
            connection.connect(("8.8.8.8", 80))
            return connection.getsockname()[0]
        except OSError:
            return "127.0.0.1"


def get_local_subnet(prefix_length: int = DEFAULT_SUBNET_PREFIX) -> str:
    """Infer a subnet from the local IP address, defaulting to a /24 network."""
    local_ip = get_local_ip_address()
    network = ipaddress.ip_network(f"{local_ip}/{prefix_length}", strict=False)
    return str(network)


def resolve_hostname(ip_address: str) -> str:
    """Best-effort reverse DNS lookup for a discovered host."""
    try:
        hostname, _, _ = socket.gethostbyaddr(ip_address)
        return hostname
    except (socket.herror, socket.gaierror, OSError):
        return "Unknown Device"


def scan_ports(
    ip_address: str,
    start_port: int = 1,
    end_port: int = COMMON_PORT_SCAN_LIMIT,
    timeout: float = DEFAULT_TIMEOUT,
    workers: int = DEFAULT_WORKERS,
) -> list[dict[str, object]]:
    ip_address = _validate_ip(ip_address)
    start_port, end_port = _validate_port_range(start_port, end_port)

    open_ports: list[dict[str, object]] = []
    with ThreadPoolExecutor(max_workers=workers) as executor:
        future_to_port = {
            executor.submit(scan_port, ip_address, port, timeout): port
            for port in range(start_port, end_port + 1)
        }
        for future in as_completed(future_to_port):
            port = future_to_port[future]
            if future.result():
                open_ports.append(
                    {
                        "port": port,
                        "status": "Open",
                        "service": service_name_for_port(port),
                    }
                )

    return sorted(open_ports, key=lambda item: item["port"])


def scan_network(subnet: str | None = None, timeout: float = DEFAULT_TIMEOUT) -> list[dict[str, object]]:
    if ARP is None or Ether is None or srp is None or conf is None:
        raise RuntimeError("Scapy is required for ARP network discovery. Install dependencies first.")

    if not subnet:
        subnet = get_local_subnet()

    try:
        network = ipaddress.ip_network(subnet, strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid subnet: {subnet}") from exc

    original_verbosity = conf.verb
    try:
        # Broadcast ARP to every address in the subnet and collect responses.
        packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(network))
        conf.verb = 0
        answered, _ = srp(packet, timeout=timeout, retry=1, verbose=False)
    except OSError as exc:
        raise RuntimeError("ARP scan failed while sending or receiving packets.") from exc
    finally:
        conf.verb = original_verbosity

    results: list[dict[str, object]] = []
    for _, response in answered:
        results.append(
            {
                "ip": response.psrc,
                "mac": response.hwsrc,
                "hostname": resolve_hostname(response.psrc),
            }
        )

    results.sort(key=lambda item: item["ip"])
    return results
