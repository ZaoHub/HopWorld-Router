"""Versioned, read-only component manifests shipped with Router."""

import json
from pathlib import Path
import re
from urllib.parse import urlsplit

CATEGORIES = {
    'proxy_core': '通用代理', 'native_proxy': '原生独立代理',
    'native_vpn': '原生 VPN', 'mesh': '虚拟组网',
}
ADAPTER_STATES = {
    'catalog_only': '待开发', 'adapter_in_progress': '测试中',
    'available': '已支持', 'unsupported': '暂不可用',
}
OFFICIAL_HOSTS = {
    'sing-box.sagernet.org', 'github.com', 'xtls.github.io', 'wiki.metacubex.one',
    'v2.hysteria.network', 'shadowsocks.org', 'www.wireguard.com', 'openvpn.net',
    'www.strongswan.org', 'docs.strongswan.org', 'www.softether.org',
    'www.infradead.org', 'ocserv.gitlab.io', 'www.easytier.cn',
    'nebula.defined.net', 'www.zerotier.com', 'docs.zerotier.com',
}


def _string(value):
    return isinstance(value, str) and bool(value.strip())


def _fields(value, fields):
    return isinstance(value, dict) and all(_string(value.get(field)) for field in fields)


def _strings(value, minimum=1):
    return isinstance(value, list) and len(value) >= minimum and all(map(_string, value))


def _official_url(value):
    url = urlsplit(value)
    return (url.scheme == 'https' and url.netloc in OFFICIAL_HOSTS and
            not any(character.isspace() for character in value))


def validate(item):
    if not _fields(item, ('component_id', 'slug', 'display_name_zh', 'display_name_en',
                          'summary_zh', 'description_zh', 'protocol_notes', 'platform_notes',
                          'runtime_notes')):
        raise ValueError('组件目录缺少必填字段')
    cid = item['component_id']
    if (item.get('schema_version') != 'HW-COMP-1' or item.get('category') not in CATEGORIES or
            item.get('adapter_status') not in ('catalog_only', 'adapter_in_progress', 'unsupported') or
            not re.fullmatch(r'(?:K[1-7]|[a-z][a-z0-9-]{1,63})', cid) or
            not re.fullmatch(r'[a-z][a-z0-9-]{1,63}', item['slug']) or 'runtime' in item):
        raise ValueError(f'{cid} 组件身份、状态或规范版本无效')
    module = item.get('adapter_module')
    if module is not None and (not isinstance(module, str) or not re.fullmatch(r'[a-z][a-z0-9_]{1,63}', module)):
        raise ValueError(f'{cid} 适配器模块名无效')
    if not 50 <= len(re.findall(r'[\u4e00-\u9fff]', item['summary_zh'])) <= 100 or len(item['summary_zh']) > 240:
        raise ValueError(f'{cid} 简介须包含 50～100 个汉字')
    for field, minimum in (('aliases', 0), ('use_cases', 1), ('limitations', 1)):
        if not _strings(item.get(field), minimum):
            raise ValueError(f'{cid} 的 {field} 无效')
    if not _fields(item.get('security'), ('encryption', 'authentication', 'key_management')):
        raise ValueError(f'{cid} 安全机制不完整')
    requirements = item.get('system_requirements')
    if not isinstance(requirements, dict) or any(not _strings(requirements.get(field))
            for field in ('dependencies', 'permissions', 'ports', 'backend_types')):
        raise ValueError(f'{cid} 系统要求不完整')
    official = item.get('official')
    if not _fields(official, ('project_url', 'docs_url', 'license_id', 'license_source')) or any(
            not _official_url(official[key]) for key in ('project_url', 'docs_url', 'license_source')):
        raise ValueError(f'{cid} 官方资料链接无效')
    platforms = item.get('platform_support')
    if not isinstance(platforms, list) or not platforms or any(
        not _fields(row, ('os', 'arch', 'role', 'status', 'prerequisites')) or
        row['role'] not in ('server', 'client', 'node') or row['status'] != 'requires_probe' or
        'tested_version' not in row or row['tested_version'] is not None for row in platforms
    ):
        raise ValueError(f'{cid} 平台声明无效')
    protocols = item.get('protocol_capabilities')
    if not isinstance(protocols, list) or any(
        not _fields(row, ('name', 'direction', 'transport', 'version_constraint', 'source')) or
        row['direction'] not in ('inbound', 'outbound', 'transport') or
        row.get('capability_status') not in ('unknown', 'supported', 'unsupported') or
        row.get('verification') != 'unverified' or
        any(key not in row or row[key] is not None for key in ('tested_version', 'verified_at'))
        for row in protocols
    ):
        raise ValueError(f'{cid} 能力声明无效')
    summary = item.get('technical_summary')
    if not isinstance(summary, dict) or len(summary) < 4 or not all(map(_string, (*summary, *summary.values()))):
        raise ValueError(f'{cid} 技术摘要不完整')


def load_catalog(path=Path(__file__).with_name('catalog.json')):
    items = json.loads(path.read_text(encoding='utf-8'))
    catalog = {}
    slugs = set()
    for item in items:
        validate(item)
        if item['component_id'] in catalog or item['slug'] in slugs:
            raise ValueError('组件 ID 或 slug 重复')
        catalog[item['component_id']] = item
        slugs.add(item['slug'])
    return catalog
