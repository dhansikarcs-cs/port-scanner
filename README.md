# TCP Port Scanner — find open ports, detect services, grab banners

A concurrent TCP port scanner. It connects to many ports at once, classifies
each as open / closed / timeout, recognizes well-known services, and can grab
the banner a service sends when you connect.

## Why I Built It

After building a TCP echo server, a multi-client chat, and a DNS lookup tool,
port scanning was the natural step: it uses the TCP handshake itself as the
probe. Every connect attempt is a real three-way handshake — an open port
completes it, a closed port refuses, and a silent one times out. Scanning
shows exactly what that looks like at scale, and it's the foundation of
defensive network checks: "what am I actually exposing on this machine?"

## How It Works

1. For each port, open a TCP socket to `host:port`.
2. `connect_ex()` returns:
   - `0` -> open (handshake completed)
   - refusal/reset -> closed
   - timeout -> no reply (could be filtered by a firewall)
3. Connections run on a thread pool (`--threads`, default 50) so hundreds of
   ports scan at once instead of one at a time.
4. Optional banner grab (`--banners`): after a successful connect, try to read
   whatever the service sends first.

## Features

- Concurrent scanning with `ThreadPoolExecutor`
- Port specs: `22`, `1-1000`, `22,80,443`, mixed (`22,80-85`)
- Well-known service names for common ports
- Optional banner grabbing on open ports
- Platform-aware classification (handles Windows WSA error codes)
- Scan timing report

## Tech Stack

- Python 3.11 stdlib only (`socket`, `argparse`, `concurrent.futures`)
- `unittest` for tests

## Installation

No packages needed. Python 3.8+.

## Usage

```powershell
# scan common ports on localhost
python scanner.py 127.0.0.1

# scan a specific range
python scanner.py 127.0.0.1 --ports 1-100

# custom thread count + timeout
python scanner.py 192.168.1.1 --ports 1-1024 --threads 100 --timeout 0.5

# grab banners from whatever is listening
python scanner.py 127.0.0.1 --ports 8080,8123 --banners
```

## Example

```
Scan of 127.0.0.1: 2 ports, 2 open, 1.0s

   PORT  STATUS   SERVICE        NOTE
------------------------------------------------------------
   8080  open     http-alt
   8123  open     unknown          [Welcome to dummy mail service v1.0]
```

## Project Structure

```
port-scanner/
├── scanner.py               # connect scanner, banner grabber, CLI
├── tests/
│   └── test_scanner.py      # 12 tests (parsing, classification, banners)
├── docs/
│   └── OBSERVATIONS.md      # what was observed running the real system
├── .gitignore
├── LICENSE
└── README.md
```

## Testing

```powershell
python -m unittest discover -s tests -v
```

Latest run: **12 tests, 12 passed.** Tests spin up real temporary TCP
listeners on random loopback ports and verify the scanner finds them — so the
open/closed/banner paths are tested against actual kernel behaviour, not mocks.

## Results / Observations

| What was tried | What happened |
|---|---|
| Scan 127.0.0.1 ports 1-25 | All closed, 2.1s total (50 threads) |
| Serial vs threaded | ~50s serial -> ~2.1s threaded for 25 ports |
| Open ports (8080, 8123) | Detected instantly |
| Banner grab on SMTP-like listener | Captured `Welcome to dummy mail service v1.0` |
| Banner grab on HTTP-like listener | Empty — HTTP servers wait for a request |
| Closed port, 3s timeout | Classified "closed" (RST won the race) |
| Closed port, short timeout | Would classify "timeout" (looks like a firewall) |

Full detail: [docs/OBSERVATIONS.md](docs/OBSERVATIONS.md).

## Limitations

- **CONNECT scan only** — full handshake, visible in logs. A SYN scan would be
  stealthier but needs raw sockets/privileges.
- **Banner grab reads, never probes** — no HTTP `GET`, no SSH negotiation, so
  silent-first protocols yield no banner.
- **Filtered can't be proven** — a timeout means "no reply in time"; on a slow
  host it's indistinguishable from a firewall drop.
- **Single target only** — no CIDR ranges or host lists yet.
- **No port reuse detection** — a port could open mid-scan.

## Future Work

- SYN scan support (raw sockets)
- Protocol-specific probes (GET / HTTP/1.0, TLS hello) after banner grab fails
- Scan ranges of hosts (CIDR)
- UDP port scanning
- Sort/filter options (show only open)
- Export report to JSON/CSV

## Safety Note

Scanning a system you don't own is a crime in most places. This project is for
learning on your own machines and localhost only.

## License

MIT — see [LICENSE](LICENSE).