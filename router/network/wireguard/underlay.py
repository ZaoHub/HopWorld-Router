"""Forward the public WireGuard UDP port into the isolated K7 namespace."""

import json
import socket
import time


def main():
    for _ in range(50):
        with socket.socket(socket.AF_UNIX) as conn:
            conn.settimeout(2)
            try:
                conn.connect('/run/hopworld-k7-net/slirp.sock')
            except (FileNotFoundError, ConnectionRefusedError):
                time.sleep(0.1)
                continue
            message = {
                'execute': 'add_hostfwd',
                'arguments': {
                    'proto': 'udp', 'host_addr': '0.0.0.0', 'host_port': 51820,
                    'guest_addr': '10.0.2.100', 'guest_port': 51820,
                },
            }
            conn.sendall(json.dumps(message).encode() + b'\n')
            conn.shutdown(socket.SHUT_WR)
            with conn.makefile('rb') as stream:
                response = json.load(stream)
            if 'return' in response:
                return
            raise SystemExit('K7 could not bind the public UDP port 51820')
    raise SystemExit('K7 isolated underlay did not start')


if __name__ == '__main__':
    main()
