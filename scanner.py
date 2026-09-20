import argparse
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor

WSAECONNREFUSED = getattr(socket, "WSAECONNREFUSED", socket.errno.ECONNREFUSED)
WSAETIMEDOUT = getattr(socket, "WSAETIMEDOUT", socket.errno.ETIMEDOUT)
WSAECONNRESET = getattr(socket, "WSAECONNRESET", socket.errno.ECONNRESET)

SERVICE_PORTS = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet",
    25: "smtp", 53: "dns", 80: "http", 110: "pop3",
    135: "msrpc", 139: "netbios-ssn", 143: "imap", 443: "https",
    445: "microsoft-ds", 3306: "mysql", 3389: "rdp", 5432: "postgresql",
    5900: "vnc", 6379: "redis", 8080: "http-alt", 8443: "https-alt",
}

BANNER_TIMEOUT = 1.0


def service_name(port):
    """Return the well-known service name for a port, or 'unknown'."""
    return SERVICE_PORTS.get(port, "unknown")


def parse_ports(spec):
    """Parse a port spec like '22', '1-1000', '22,80,443', or mixed."""
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-", 1)
            ports.update(range(int(start), int(end) + 1))
        else:
            ports.add(int(part))
    return sorted(p for p in ports if 1 <= p <= 65535)


def grab_banner(sock, timeout=BANNER_TIMEOUT):
    """Try to read whatever a service sends right after connecting."""
    try:
        sock.settimeout(timeout)
        data = sock.recv(256)
        return data.strip().decode(errors="replace")[:100] if data else None
    except socket.timeout:
        return None
    except OSError:
        return None


def scan_port(host, port, timeout, want_banner=False):
    """
    Scan one TCP port on host.
    Returns a (port, status, note) tuple.
    status: 'open', 'closed', or 'timeout'
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    note = None
    try:
        result = sock.connect_ex((host, port))
        if result == 0:
            status = "open"
            if want_banner:
                note = grab_banner(sock)
        elif result in (WSAECONNREFUSED, WSAECONNRESET):
            status = "closed"
        elif result == WSAETIMEDOUT:
            status = "timeout"
        else:
            status = "timeout"
            note = f"errno {result}"
    except socket.timeout:
        status = "timeout"
    except OSError as e:
        status = "timeout"
        note = str(e)
    finally:
        sock.close()
    return (port, status, note)


def scan(host, ports, timeout, threads, want_banner=False):
    """Scan all ports in the list concurrently and return results."""
    results = []
    start = time.time()
    with ThreadPoolExecutor(max_workers=threads) as pool:
        futures = {pool.submit(scan_port, host, p, timeout, want_banner): p for p in ports}
        for future in futures:
            try:
                results.append(future.result())
            except Exception as e:
                port = futures[future]
                results.append((port, "error", str(e)))
    results.sort(key=lambda r: r[0])
    elapsed = time.time() - start
    return results, elapsed


def print_report(host, results, elapsed):
    open_ports = [r for r in results if r[1] == "open"]
    print(f"\nScan of {host}: {len(results)} ports, {len(open_ports)} open, {elapsed:.1f}s\n")
    print(f"{'PORT':>7}  {'STATUS':<8} {'SERVICE':<14} NOTE")
    print("-" * 60)
    for port, status, note in results:
        if status == "open":
            banner = f"  [{note}]" if note else ""
            print(f"{port:>7}  {'open':<8} {service_name(port):<14} {banner}")
        elif status == "closed":
            print(f"{port:>7}  {'closed':<8} {service_name(port):<14}")
        else:
            print(f"{port:>7}  {'timeout':<8} {service_name(port):<14} (no response{f' - {note}' if note else ''})")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="TCP port scanner - find open ports, detect services, grab banners")
    parser.add_argument("host", help="IP address or hostname to scan")
    parser.add_argument("--ports", default="1-1024",
                        help="port range, e.g. '22', '1-1000', '22,80,443' (default: 1-1024)")
    parser.add_argument("--threads", type=int, default=50,
                        help="number of concurrent connections (default: 50)")
    parser.add_argument("--timeout", type=float, default=1.0,
                        help="connect timeout in seconds (default: 1.0)")
    parser.add_argument("--banners", action="store_true",
                        help="try to grab banners from open ports")
    args = parser.parse_args(argv)

    try:
        ports = parse_ports(args.ports)
    except ValueError:
        print(f"Bad port spec: {args.ports}")
        return 2

    if not ports:
        print("No ports to scan (spec must be within 1-65535).")
        return 2

    results, elapsed = scan(args.host, ports, args.timeout, args.threads, args.banners)
    print_report(args.host, results, elapsed)
    return 0


if __name__ == "__main__":
    sys.exit(main())