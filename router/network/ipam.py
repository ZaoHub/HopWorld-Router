"""Virtual address pools and leases. Allocation runs inside one immediate transaction."""

from datetime import timedelta
import ipaddress
import json
import sqlite3
import sys
import uuid

from router.network.errors import NetError, iso
from router.network.migrations import HELD, audit, bump_device_policy, immediate


HELD_SQL = ','.join(f"'{state}'" for state in HELD)


def create_pool(network, actor, payload):
    family = payload.get('family', 'ipv4')
    if family not in ('ipv4', 'ipv6'):
        raise NetError('BAD_REQUEST', 'Address family is invalid', 400, False)
    name = payload.get('name')
    if not isinstance(name, str) or not name.strip() or len(name.strip()) > 80:
        raise NetError('BAD_REQUEST', 'Pool name is invalid', 400, False)
    mode = payload.get('allocation_mode', 'sequential')
    if mode != 'sequential':
        raise NetError('BAD_REQUEST', 'Allocation mode is invalid', 400, False)
    ttl = _bounded(payload.get('lease_ttl_seconds', 86400), 'lease_ttl_seconds', 60, 2_592_000)
    grace = _bounded(payload.get('grace_seconds', 300), 'grace_seconds', 0, 604_800)
    quarantine = _bounded(payload.get('quarantine_seconds', 300), 'quarantine_seconds', 0, 604_800)
    excluded = _excluded(payload.get('excluded_ranges', []))
    scope = payload.get('isolation_scope', 'host')
    if not isinstance(scope, str) or not scope.strip() or len(scope) > 80:
        raise NetError('BAD_REQUEST', 'Isolation scope is invalid', 400, False)
    now = network.now()
    with immediate(network.store) as db:
        parent = _network_for(db, family, name.strip(), scope.strip(), now)
        cidr = _pool_cidr(family, payload.get('cidr'), parent)
        pool_net = ipaddress.ip_network(cidr, strict=True)
        if not pool_net.is_private:
            raise NetError('IP_CONFLICT', 'Virtual addresses must come from private space', 409, False)
        gateway = _gateway(family, payload.get('gateway'), pool_net, parent)
        _conflicts(db, pool_net, scope.strip(), payload, network)
        if family == 'ipv4':
            db.execute(
                'UPDATE net_virtual_networks SET gateway4=COALESCE(gateway4, ?), ipv4_cidr=COALESCE(ipv4_cidr, ?) WHERE id=?',
                (gateway, str(pool_net), parent['id']),
            )
        elif gateway:
            db.execute('UPDATE net_virtual_networks SET gateway6=? WHERE id=?', (gateway, parent['id']))
        parent = dict(db.execute('SELECT * FROM net_virtual_networks WHERE id=?', (parent['id'],)).fetchone())
        pool_id = str(uuid.uuid4())
        db.execute(
            'INSERT INTO net_ip_pools(id, network_id, family, cidr, excluded_ranges, lease_ttl_seconds, '
            'grace_seconds, quarantine_seconds, allocation_mode) VALUES (?,?,?,?,?,?,?,?,?)',
            (pool_id, parent['id'], family, str(pool_net), json.dumps(excluded), ttl, grace, quarantine, mode),
        )
        risk = payload.get('_conflict_risk', 'none')
        audit(db, now, actor, 'pool.create', pool_id, {'cidr': str(pool_net), 'conflict_risk': risk})
        stored = dict(db.execute('SELECT * FROM net_ip_pools WHERE id=?', (pool_id,)).fetchone())
    stored['conflict_risk'] = payload.get('_conflict_risk', 'none')
    stored['excluded_ranges'] = json.loads(stored['excluded_ranges'])
    return stored


def list_admin(network):
    with immediate(network.store) as db:
        sweep(db, network.now())
        networks = [dict(row) for row in db.execute('SELECT * FROM net_virtual_networks ORDER BY created_at')]
        pools = []
        for row in db.execute('SELECT * FROM net_ip_pools ORDER BY family, cidr'):
            item = dict(row)
            item['excluded_ranges'] = json.loads(item['excluded_ranges'])
            parent = next(entry for entry in networks if entry['id'] == item['network_id'])
            usable = _usable_total(item, parent)
            used = db.execute(
                f"SELECT COUNT(*) AS n FROM net_ip_leases WHERE pool_id=? AND state IN ({HELD_SQL})",
                (item['id'],),
            ).fetchone()['n']
            item['usable'] = usable
            item['used'] = used
            item['utilization'] = round(used / usable, 4) if usable else 0
            pools.append(item)
        leases = [dict(row) for row in db.execute('SELECT * FROM net_ip_leases ORDER BY created_at')]
    detected, unverified = local_networks()
    occupied = [*detected, *(ipaddress.ip_network(pool['cidr']) for pool in pools)]
    return {
        'conflict_check': 'unverified' if unverified else 'complete',
        'detected_networks': [str(item) for item in detected],
        'suggested_ipv4_pools': _suggest_ipv4_pools(occupied),
        'networks': networks,
        'pools': pools,
        'leases': leases,
    }


def _suggest_ipv4_pools(occupied):
    occupied = [network for network in occupied if network.version == 4]
    suggestions = []
    for prefix in ('10.253', '172.30', '192.168'):
        for octet in (*range(1, 256), 0):
            subnet = ipaddress.IPv4Network(f'{prefix}.{octet}.0/24')
            if any(subnet.overlaps(other) for other in occupied):
                continue
            suggestions.append({'cidr': str(subnet), 'gateway': _gateway('ipv4', None, subnet, {})})
            if len(suggestions) == 4:
                return suggestions
    return suggestions


def allocate(network, device, family='ipv4', network_id=None, idempotency_key=None):
    if device['assignment_kind'] != 'l3_tunnel':
        raise NetError('CAPABILITY_UNSUPPORTED', 'Logical identity cannot receive a tunnel address', 409, False)
    if device['status'] != 'active':
        raise NetError('DEVICE_REVOKED', 'Device credential has been revoked', 403, False)
    if family not in ('ipv4', 'ipv6'):
        raise NetError('BAD_REQUEST', 'Address family is invalid', 400, False)
    key = _idempotency(idempotency_key)
    now = network.now()
    with immediate(network.store) as db:
        sweep(db, now)
        pool = _select_pool(db, family, network_id)
        parent = dict(db.execute('SELECT * FROM net_virtual_networks WHERE id=?', (pool['network_id'],)).fetchone())
        if not parent['enabled']:
            raise NetError('CONFIG_APPLY_FAILED', 'Virtual network is disabled', 409, False)
        existing = _held_for_device(db, device['id'], pool)
        if key:
            prior = db.execute(
                f"SELECT * FROM net_ip_leases WHERE network_id=? AND idempotency_key=? AND state IN ({HELD_SQL})",
                (pool['network_id'], key),
            ).fetchone()
            if prior is not None and prior['device_id'] != device['id']:
                raise NetError('IP_CONFLICT', 'Idempotency key is already in use', 409, False)
            if prior is not None:
                existing = prior
        if existing is not None:
            return _lease_view(existing, parent)
        address = _pick(db, pool, parent)
        if address is None:
            raise NetError('IP_POOL_EXHAUSTED', 'IP pool has no free address', 409, True)
        lease_id = str(uuid.uuid4())
        expires = iso(now + timedelta(seconds=pool['lease_ttl_seconds']))
        try:
            db.execute(
                'INSERT INTO net_ip_leases(id, network_id, pool_id, device_id, address, state, is_static, '
                'expires_at, idempotency_key, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)',
                (lease_id, pool['network_id'], pool['id'], device['id'], str(address), 'active', 0,
                 expires, key, iso(now), iso(now)),
            )
        except sqlite3.IntegrityError:
            raced = _held_for_device(db, device['id'], pool)
            if raced is not None:
                return _lease_view(raced, parent)
            raise NetError('IP_CONFLICT', 'Address allocation conflicted', 409, True) from None
        bump_device_policy(db, device['id'], now)
        audit(db, now, device['id'], 'lease.allocate', lease_id, {'address': str(address), 'family': family})
        stored = dict(db.execute('SELECT * FROM net_ip_leases WHERE id=?', (lease_id,)).fetchone())
    return _lease_view(stored, parent)


def bind_static(network, actor, device_id, address):
    if not isinstance(address, str):
        raise NetError('BAD_REQUEST', 'Static address is invalid', 400, False)
    now = network.now()
    with immediate(network.store) as db:
        device = db.execute('SELECT * FROM net_devices WHERE id=?', (device_id,)).fetchone()
        if device is None:
            raise NetError('NOT_FOUND', 'Device was not found', 404, False)
        if device['assignment_kind'] != 'l3_tunnel' or device['status'] != 'active':
            raise NetError('CAPABILITY_UNSUPPORTED', 'Device cannot hold a static tunnel address', 409, False)
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            raise NetError('BAD_REQUEST', 'Static address is invalid', 400, False) from None
        family = 'ipv6' if ip.version == 6 else 'ipv4'
        pool = _pool_containing(db, ip)
        parent = dict(db.execute('SELECT * FROM net_virtual_networks WHERE id=?', (pool['network_id'],)).fetchone())
        if _pick_blocked(ip, pool, parent, db):
            raise NetError('IP_CONFLICT', 'Static address is reserved, excluded, or already held', 409, False)
        existing = _held_for_device(db, device_id, pool)
        if existing is not None:
            raise NetError('IP_CONFLICT', 'Device already holds an address in this pool', 409, False)
        lease_id = str(uuid.uuid4())
        db.execute(
            'INSERT INTO net_ip_leases(id, network_id, pool_id, device_id, address, state, is_static, '
            'expires_at, idempotency_key, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)',
            (lease_id, pool['network_id'], pool['id'], device_id, str(ip), 'active', 1, None, None, iso(now), iso(now)),
        )
        bump_device_policy(db, device_id, now)
        audit(db, now, actor, 'lease.static', lease_id, {'address': str(ip)})
        stored = dict(db.execute('SELECT * FROM net_ip_leases WHERE id=?', (lease_id,)).fetchone())
    return _lease_view(stored, parent)


def release(network, actor, lease_id, confirm):
    if confirm is not True:
        raise NetError('BAD_REQUEST', 'Release requires confirmation', 400, False)
    now = network.now()
    with immediate(network.store) as db:
        row = db.execute('SELECT * FROM net_ip_leases WHERE id=?', (lease_id,)).fetchone()
        if row is None or row['state'] not in HELD:
            raise NetError('NOT_FOUND', 'Lease was not found', 404, False)
        network.wireguard.revoke_bound(db, lease_id=lease_id, actor=actor)
        pool = dict(db.execute('SELECT * FROM net_ip_pools WHERE id=?', (row['pool_id'],)).fetchone())
        _move(db, row, 'grace', iso(now + timedelta(seconds=pool['grace_seconds'])), now)
        sweep(db, now)
        bump_device_policy(db, row['device_id'], now)
        audit(db, now, actor, 'lease.release', lease_id, {'static': bool(row['is_static'])})
        stored = dict(db.execute('SELECT * FROM net_ip_leases WHERE id=?', (lease_id,)).fetchone())
    return stored


def release_device(db, device_id, now):
    rows = db.execute(
        f"SELECT * FROM net_ip_leases WHERE device_id=? AND state IN ('reserved','active','grace')",
        (device_id,),
    ).fetchall()
    for row in rows:
        pool = dict(db.execute('SELECT * FROM net_ip_pools WHERE id=?', (row['pool_id'],)).fetchone())
        _move(db, row, 'grace', iso(now + timedelta(seconds=pool['grace_seconds'])), now)
    sweep(db, now)


def list_device(network, device):
    with immediate(network.store) as db:
        sweep(db, network.now())
        rows = db.execute(
            'SELECT leases.*, pools.family, networks.gateway4, networks.gateway6 '
            'FROM net_ip_leases AS leases '
            'JOIN net_ip_pools AS pools ON pools.id = leases.pool_id '
            'JOIN net_virtual_networks AS networks ON networks.id = leases.network_id '
            "WHERE leases.device_id=? AND leases.state IN ('reserved','active','grace') "
            'ORDER BY leases.created_at',
            (device['id'],),
        ).fetchall()
    return {'leases': [_lease_view(row, row) for row in rows]}


def sweep(db, now):
    changed = set()
    stamp = iso(now)
    for _ in range(3):
        rows = db.execute(
            "SELECT leases.*, pools.grace_seconds, pools.quarantine_seconds FROM net_ip_leases AS leases "
            'JOIN net_ip_pools AS pools ON pools.id = leases.pool_id '
            "WHERE leases.state IN ('active','grace','quarantined')",
        ).fetchall()
        moved = False
        for row in rows:
            if row['is_static'] and row['state'] == 'active':
                continue
            if row['expires_at'] and row['expires_at'] > stamp:
                continue
            if row['state'] == 'active':
                _move(db, row, 'grace', iso(now + timedelta(seconds=row['grace_seconds'])), now)
            elif row['state'] == 'grace':
                _move(db, row, 'quarantined', iso(now + timedelta(seconds=row['quarantine_seconds'])), now)
            else:
                _move(db, row, 'released', row['expires_at'], now)
            changed.add(row['device_id'])
            moved = True
        if not moved:
            break
    for device_id in changed:
        bump_device_policy(db, device_id, now)
    return changed


def local_networks():
    found = []
    if sys.platform != 'linux':
        return found, True
    try:
        import json as json_mod
        import subprocess
        raw = subprocess.check_output(['ip', '-j', 'addr'], text=True, timeout=2)
        for link in json_mod.loads(raw):
            for addr in link.get('addr_info') or []:
                local = addr.get('local')
                prefix = addr.get('prefixlen')
                if local is None or prefix is None:
                    continue
                found.append(ipaddress.ip_network(f'{local}/{prefix}', strict=False))
    except (OSError, ValueError, subprocess.SubprocessError, json.JSONDecodeError):
        return found, True
    return found, False


def _conflicts(db, pool_net, scope, payload, network):
    detected, unverified = local_networks()
    overlaps = [str(item) for item in detected if pool_net.overlaps(item)]
    rows = db.execute(
        'SELECT pools.cidr, networks.isolation_scope FROM net_ip_pools AS pools '
        'JOIN net_virtual_networks AS networks ON networks.id = pools.network_id',
    ).fetchall()
    same_scope = []
    other_scope = []
    for row in rows:
        other = ipaddress.ip_network(row['cidr'])
        if not pool_net.overlaps(other):
            continue
        if row['isolation_scope'] == scope:
            same_scope.append(row['cidr'])
        else:
            other_scope.append(row['cidr'])
    if same_scope or (overlaps and not payload.get('accept_overlap')):
        raise NetError('IP_CONFLICT', 'Pool overlaps a network in the same isolation scope', 409, False)
    if other_scope and payload.get('accept_overlap') is not True:
        raise NetError('IP_CONFLICT', 'Overlapping pools require an explicit isolation exception', 409, False)
    if overlaps and payload.get('accept_overlap') is True and not same_scope:
        payload['_conflict_risk'] = 'overlap'
        return
    if unverified and payload.get('accept_unverified_conflict') is not True:
        raise NetError('IP_CONFLICT', 'Address conflict check is incomplete and is not a guarantee', 409, False)
    payload['_conflict_risk'] = 'unverified' if unverified else 'none'
    del network


def _network_for(db, family, name, scope, now):
    row = db.execute(
        'SELECT * FROM net_virtual_networks WHERE name=? AND isolation_scope=? ORDER BY created_at LIMIT 1',
        (name, scope),
    ).fetchone()
    if row is not None:
        return dict(row)
    network_id = str(uuid.uuid4())
    ula = _ula()
    gateway6 = str(ipaddress.ip_address(int(ipaddress.ip_network(ula).network_address) + 1))
    db.execute(
        'INSERT INTO net_virtual_networks(id, name, ipv4_cidr, ipv6_ula_prefix, gateway4, gateway6, '
        'isolation_scope, enabled, created_at) VALUES (?,?,?,?,?,?,?,?,?)',
        (network_id, name, None, ula, None, gateway6, scope, 1, iso(now)),
    )
    return dict(db.execute('SELECT * FROM net_virtual_networks WHERE id=?', (network_id,)).fetchone())


def _ula():
    import secrets
    raw = bytearray(16)
    raw[0] = 0xfd
    raw[1:6] = secrets.token_bytes(5)
    return str(ipaddress.IPv6Network((bytes(raw), 48)))


def _pool_cidr(family, cidr, parent):
    if family == 'ipv6' and not cidr:
        parent_net = ipaddress.ip_network(parent['ipv6_ula_prefix'])
        return str(next(parent_net.subnets(new_prefix=64)))
    if not isinstance(cidr, str):
        raise NetError('BAD_REQUEST', 'Pool CIDR is invalid', 400, False)
    try:
        pool_net = ipaddress.ip_network(cidr, strict=True)
    except ValueError:
        raise NetError('BAD_REQUEST', 'Pool CIDR is invalid', 400, False) from None
    if pool_net.version != (6 if family == 'ipv6' else 4):
        raise NetError('BAD_REQUEST', 'Pool CIDR family does not match', 400, False)
    if family == 'ipv6' and not pool_net.subnet_of(ipaddress.ip_network(parent['ipv6_ula_prefix'])):
        raise NetError('IP_CONFLICT', 'IPv6 pool must stay inside the generated ULA prefix', 409, False)
    return str(pool_net)


def _gateway(family, requested, pool_net, parent):
    special = pool_net.prefixlen >= (127 if family == 'ipv6' else 31)
    if requested in (None, ''):
        if special:
            return parent['gateway6'] if family == 'ipv6' else parent['gateway4']
        return str(ipaddress.ip_address(int(pool_net.network_address) + 1))
    try:
        gateway = ipaddress.ip_address(requested)
    except ValueError:
        raise NetError('BAD_REQUEST', 'Gateway is invalid', 400, False) from None
    if gateway.version != pool_net.version:
        raise NetError('BAD_REQUEST', 'Gateway family does not match the pool', 400, False)
    if not special and gateway not in pool_net:
        raise NetError('BAD_REQUEST', 'Gateway must belong to the pool', 400, False)
    return str(gateway)


def _excluded(value):
    if not isinstance(value, list):
        raise NetError('BAD_REQUEST', 'Excluded ranges are invalid', 400, False)
    ranges = []
    for item in value:
        try:
            ranges.append(str(ipaddress.ip_network(item, strict=False)))
        except (TypeError, ValueError):
            raise NetError('BAD_REQUEST', 'Excluded ranges are invalid', 400, False) from None
    return ranges


def _bounded(value, field, low, high):
    if type(value) is not int or not low <= value <= high:
        raise NetError('BAD_REQUEST', f'{field} is invalid', 400, False)
    return value


def _span(pool_net):
    special = (pool_net.version == 4 and pool_net.prefixlen >= 31) or (
        pool_net.version == 6 and pool_net.prefixlen >= 127
    )
    if special:
        return int(pool_net.network_address), pool_net.num_addresses
    if pool_net.num_addresses < 4 and pool_net.version == 4:
        return int(pool_net.network_address) + 1, max(pool_net.num_addresses - 2, 0)
    return int(pool_net.network_address) + 1, max(pool_net.num_addresses - 2, 0)


def _select_pool(db, family, network_id):
    query = 'SELECT * FROM net_ip_pools WHERE family=?'
    args = [family]
    if network_id:
        query += ' AND network_id=?'
        args.append(network_id)
    rows = db.execute(query, args).fetchall()
    if len(rows) != 1:
        raise NetError('BAD_REQUEST', 'Address pool is ambiguous or missing', 400, False)
    return dict(rows[0])


def _pool_containing(db, ip):
    for row in db.execute('SELECT * FROM net_ip_pools').fetchall():
        if ip in ipaddress.ip_network(row['cidr']):
            return dict(row)
    raise NetError('IP_CONFLICT', 'Static address is outside every pool', 409, False)


def _held_for_device(db, device_id, pool):
    return db.execute(
        f"SELECT * FROM net_ip_leases WHERE pool_id=? AND device_id=? AND state IN ('reserved','active','grace')",
        (pool['id'], device_id),
    ).fetchone()


def _pick(db, pool, parent):
    pool_net = ipaddress.ip_network(pool['cidr'])
    start, count = _span(pool_net)
    excluded = [ipaddress.ip_network(item) for item in json.loads(pool['excluded_ranges'])]
    used = {
        ipaddress.ip_address(row['address'])
        for row in db.execute(
            f"SELECT address FROM net_ip_leases WHERE network_id=? AND state IN ({HELD_SQL})",
            (pool['network_id'],),
        )
    }
    gateway_text = parent['gateway4'] if pool_net.version == 4 else parent['gateway6']
    gateway = ipaddress.ip_address(gateway_text) if gateway_text else None
    for offset in range(count):
        addr = ipaddress.ip_address(start + offset)
        if gateway is not None and addr == gateway:
            continue
        if addr in used or any(addr in item for item in excluded):
            continue
        return addr
    return None


def _pick_blocked(ip, pool, parent, db):
    pool_net = ipaddress.ip_network(pool['cidr'])
    start, count = _span(pool_net)
    if int(ip) < start or int(ip) >= start + count:
        return True
    gateway = parent['gateway4'] if ip.version == 4 else parent['gateway6']
    if gateway and ipaddress.ip_address(gateway) == ip:
        return True
    if any(ip in ipaddress.ip_network(item) for item in json.loads(pool['excluded_ranges'])):
        return True
    held = db.execute(
        f"SELECT 1 FROM net_ip_leases WHERE network_id=? AND address=? AND state IN ({HELD_SQL})",
        (pool['network_id'], str(ip)),
    ).fetchone()
    return held is not None


def _usable_total(pool, parent):
    pool_net = ipaddress.ip_network(pool['cidr'])
    _start, count = _span(pool_net)
    if count > 65536:
        return count
    saved = {'cidr': pool['cidr'], 'excluded_ranges': json.dumps(pool['excluded_ranges']), 'network_id': pool['network_id']}
    class Empty:
        def execute(self, *_args):
            return self
        def fetchall(self):
            return []
    return sum(1 for _ in _iter_free(saved, parent, Empty()))


def _iter_free(pool, parent, db):
    pool_net = ipaddress.ip_network(pool['cidr'])
    start, count = _span(pool_net)
    excluded = [ipaddress.ip_network(item) for item in json.loads(pool['excluded_ranges'])]
    gateway_text = parent['gateway4'] if pool_net.version == 4 else parent['gateway6']
    gateway = ipaddress.ip_address(gateway_text) if gateway_text else None
    for offset in range(count):
        addr = ipaddress.ip_address(start + offset)
        if gateway is not None and addr == gateway:
            continue
        if any(addr in item for item in excluded):
            continue
        yield addr


def _move(db, row, state, expires, now):
    db.execute(
        'UPDATE net_ip_leases SET state=?, expires_at=?, updated_at=? WHERE id=?',
        (state, expires, iso(now), row['id']),
    )


def _lease_view(row, parent):
    family = 'ipv6' if ':' in row['address'] else 'ipv4'
    gateway = parent['gateway6'] if family == 'ipv6' else parent['gateway4']
    return {
        'id': row['id'],
        'network_id': row['network_id'],
        'pool_id': row['pool_id'],
        'device_id': row['device_id'],
        'address': row['address'],
        'prefix': 128 if family == 'ipv6' else 32,
        'state': row['state'],
        'is_static': bool(row['is_static']),
        'expires_at': row['expires_at'],
        'gateway': gateway,
        'family': family,
        'evidence': '配置',
    }


def _idempotency(value):
    if value in (None, ''):
        return None
    if not isinstance(value, str) or len(value) > 200:
        raise NetError('BAD_REQUEST', 'Idempotency key is invalid', 400, False)
    return value
