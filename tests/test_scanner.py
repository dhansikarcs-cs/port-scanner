import socket
import threading
import time
import unittest

from scanner import parse_ports, service_name, scan_port, scan


class TestParsing(unittest.TestCase):
    def test_single_port(self):
        self.assertEqual(parse_ports("22"), [22])

    def test_range(self):
        self.assertEqual(parse_ports("1-5"), [1, 2, 3, 4, 5])

    def test_list(self):
        self.assertEqual(parse_ports("80,443,22"), [22, 80, 443])

    def test_mixed(self):
        self.assertEqual(parse_ports("22,80-82"), [22, 80, 81, 82])

    def test_out_of_range_filtered(self):
        self.assertEqual(parse_ports("1-70000"), list(range(1, 65536)))

    def test_bad_input_raises(self):
        with self.assertRaises(ValueError):
            parse_ports("abc")


class TestServiceName(unittest.TestCase):
    def test_known(self):
        self.assertEqual(service_name(80), "http")
        self.assertEqual(service_name(443), "https")
        self.assertEqual(service_name(22), "ssh")

    def test_unknown(self):
        self.assertEqual(service_name(48123), "unknown")


def start_listener(port, payload=None):
    """Start a one-shot TCP listener on 127.0.0.1:port in a thread."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(1)
    received = {}

    def handler():
        try:
            conn, _ = s.accept()
            if payload:
                conn.sendall(payload)
            time.sleep(0.2)      # hold the connection long enough to be seen as open
            conn.close()
        except OSError:
            pass

    t = threading.Thread(target=handler, daemon=True)
    t.start()
    return s, t


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class TestScan(unittest.TestCase):
    def test_open_port_detected(self):
        port = free_port()
        sock, t = start_listener(port)
        try:
            _, status, note = scan_port("127.0.0.1", port, timeout=3)
            self.assertEqual(status, "open")
        finally:
            sock.close()

    def test_closed_port_not_open(self):
        # bind, grab the port, then release it -> guaranteed not listening
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        _, status, _ = scan_port("127.0.0.1", port, timeout=4)
        # on this machine a closed loopback port may RST (closed) or
        # time out first, so we only assert it is NOT open.
        self.assertNotEqual(status, "open")

    def test_banner_grabbed(self):
        port = free_port()
        sock, t = start_listener(port, b"Hello from mysterysrv\r\n")
        try:
            _, status, note = scan_port("127.0.0.1", port, timeout=3, want_banner=True)
            self.assertEqual(status, "open")
            self.assertIn("mysterysrv", note)
        finally:
            sock.close()

    def test_scan_many_concurrently(self):
        ports = [free_port() for _ in range(5)]
        socks = []
        for p in ports:
            s, t = start_listener(p)
            socks.append(s)
        try:
            results, _ = scan("127.0.0.1", ports, timeout=3, threads=10)
            open_ports = [port for port, status, _ in results if status == "open"]
            self.assertEqual(sorted(open_ports), sorted(ports))
        finally:
            for s in socks:
                s.close()


if __name__ == "__main__":
    unittest.main()