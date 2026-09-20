# Observations — Port Scanner

Every entry below is a real observation from running the actual scanner.

---

## 1. Scanning 127.0.0.1 ports 1-25: all closed, 2.1 seconds

With 50 threads and a 3s timeout, 25 ports finished in 2.1s. If this had been a
single socket in a loop it would have taken much longer — the closed-port
behaviour on this machine delays the RST by about 2 seconds. Parallel
connections are exactly what makes port scanning fast, and why real scanners
use hundreds of threads or more.

## 2. The closed-port delay appeared as "closed", not "timeout"

Earlier loopback experiments showed connecting to a closed port takes ~2s
before the refusal arrives. With a 3s timeout, `connect_ex()` returned the
refusal/reset error before the timeout — so the scanner classified ports as
"closed" (10061 or 10054). If the timeout had been shorter than the RST delay
(e.g. 1s), those same ports would have looked like "timeout / filtered".

This is the key subtlety: **a slow reply looks identical to no reply**. On this
localhost they resolved to "closed"; against a real firewall they'd often be
"filtered". Same scanner, different network, different verdict.

## 3. Open ports were instant

The two temporary listeners (8080, 8123) were detected as open in ~1s total.
An open port completes the TCP handshake immediately — there is no artificial
delay. Detection speed is fundamentally different for open vs closed.

## 4. Banner grabbing works, but only if the service speaks first

Port 8123 (dummy mail service) sent `Welcome to dummy mail service v1.0`
immediately after connection — the scanner caught it. Port 8080 (dummy http)
sent nothing, so no banner. Real HTTP servers don't greet you; you have to ask
(first). SSH, SMTP, FTP and many others do send a banner. This is why banner
grabbing pairs with service-specific probes in real tools like nmap.

## 5. Well-known port names come from IANA

The service table (80=http, 443=https, 22=ssh, 3306=mysql, ...) mirrors the
IANA Service Name and Transport Protocol Port Number registry. The port number
itself doesn't tell you what runs there — anything can listen on any port. The
table is a guess based on convention, which is why the scanner labels it as a
note and still reports the real banner.

## 6. Only TCP scanning here

The scanner connects ("CONNECT scanning"), which opens a full TCP handshake.
A "SYN scan" (used by nmap with privileges) sends a bare SYN and never finishes
the handshake — stealthier and leaves no full connection in the log. Also: the
scanner only touches live loopback targets for the tests. Scanning other
people's machines without permission is illegal in most places, so real-world
use here is limited to your own system.

## 7. Performance math: threads matter

25 ports serially at ~2s delay each would be ~50 seconds. With 50 threads:
~2.1s. The bottleneck is the slowest thread, not the sum. Scanning 1000 ports
with 50 threads and a 3s timeout should complete in a few seconds — unless many
ports are genuinely filtered (each waits the full timeout).