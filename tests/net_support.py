"""Shared fixtures for HW-NET-1 tests."""

import base64
import json
import tempfile
import threading
from datetime import timedelta
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from router.network.ipam import create_pool
from router.server import Store, make_handler


PASSWORD = 'net-contract-password'


def open_store():
    temp = tempfile.TemporaryDirectory()
    store = Store(Path(temp.name) / 'router.db')
    return temp, store


def measured(node, *, country=None, udp=False, family='ipv4', ip='8.8.8.8'):
    return {
        'observed_ip': ip,
        'ip_family': family,
        'geo_source': 'test-fixture',
        'country_code': country or node['country_code'],
        'tcp_ok': True,
        'udp_ok': udp,
        'rtt_ms': 20,
        'loss': 0,
        'reason': 'fixture',
    }


class Api:
    def __init__(self):
        self.temp, self.store = open_store()
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), make_handler(self.store, PASSWORD))
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True)
        self.thread.start()
        self.root = f'http://127.0.0.1:{self.server.server_port}'
        self.admin = 'Basic ' + base64.b64encode(f'admin:{PASSWORD}'.encode()).decode()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.temp.cleanup()

    def request(self, path, data=None, method=None, *, token=None, auth=True, origin=True, headers=None):
        extra = dict(headers or {})
        if token:
            extra['Authorization'] = f'Bearer {token}'
        elif auth:
            extra['Authorization'] = self.admin
        if data is not None or method in ('POST', 'PUT', 'DELETE'):
            if origin:
                extra['Origin'] = self.root
            extra.setdefault('Content-Type', 'application/json')
        payload = None if data is None and method not in ('POST', 'PUT') else json.dumps(data or {}).encode()
        request = Request(self.root + path, data=payload, headers=extra, method=method or ('POST' if data is not None else 'GET'))
        try:
            response = urlopen(request, timeout=5)
            raw = response.read()
            try:
                body = json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                body = {'raw': raw.decode()}
            return response.status, dict(response.headers), body
        except HTTPError as error:
            raw = error.read()
            try:
                body = json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                body = {'raw': raw.decode()}
            return error.code, dict(error.headers), body


def shift(store, seconds):
    current = store.network.now()
    store.network.now = lambda current=current, seconds=seconds: current + timedelta(seconds=seconds)


def pool(store, cidr='10.253.1.0/24', **extra):
    body = {
        'name': extra.pop('name', 'home'), 'family': extra.pop('family', 'ipv4'), 'cidr': cidr,
        'lease_ttl_seconds': extra.pop('lease_ttl_seconds', 3600), 'accept_unverified_conflict': True,
    }
    body.update(extra)
    return create_pool(store.network, 'test', body)
