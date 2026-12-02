"""HW-NET-1 control plane. The host data plane stays unchanged unless a later gateway owns it."""

from pathlib import Path
import threading

from router.network.errors import utcnow
from router.network.migrations import migrate
from router.network.policy_compiler import recover
from router.network.quality import Quality
from router.network.wireguard.migrations import migrate as migrate_wireguard
from router.network.wireguard.service import WireGuard


class Network:
    def __init__(self, store, *, now=None, probe_transport=None):
        self.store = store
        self.now = now or utcnow
        self.probe_transport = probe_transport
        self.lock = threading.Lock()
        self.pairing_failures = {}
        self.probe_next = {}
        self.probe_slots = threading.BoundedSemaphore(2)
        migrate(store)
        self.quality = Quality(self)
        migrate_wireguard(store)
        self.wireguard = WireGuard(self)
        self.wireguard.recover()
        recover(self.directory)

    @property
    def directory(self):
        return Path(self.store.data_dir) / 'network'

    def handle(self, handler):
        from router.network.api import handle
        return handle(self, handler)
