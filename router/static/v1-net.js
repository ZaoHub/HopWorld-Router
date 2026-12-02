(() => {
  const roots = {
    'net-ip': 'v1-net-ip',
    'net-egress': 'v1-net-egress',
    'net-policy': 'v1-net-policy',
    'net-identity': 'v1-net-identity',
  };
  const messages = {
    EGRESS_UNAVAILABLE: '所选地区没有已验证的可达出口',
    IP_POOL_EXHAUSTED: '地址池已经没有空闲地址',
    IP_CONFLICT: '地址冲突，或冲突检查无法给出保证',
    PAIRING_EXPIRED: '配对码已失效',
    DEVICE_REVOKED: '设备已撤销',
    CAPABILITY_UNSUPPORTED: '设备能力不满足这条策略',
    POLICY_STALE: '策略版本已过期，请刷新后重试',
    DNS_GUARD_FAILED: '隧道 DNS 条件不满足',
    CONFIG_APPLY_FAILED: '策略没有应用到数据面',
    UNAUTHORIZED: '没有权限',
    BAD_REQUEST: '请求无效',
    NOT_FOUND: '没有找到对应记录',
    UPSTREAM_UNSUPPORTED: '上游不可用',
  };
  const labels = {
    local_direct: '本地直连', remote_proxy: '远程代理', wireguard_peer: 'WireGuard', remote_gateway: '远程网关',
    unknown: '未知', verified: '已验证', rejected: '已拒绝', reserved: '已预留', active: '使用中', grace: '宽限',
    released: '已释放', quarantined: '隔离', revoked: '已撤销', client_direct: '客户端直连', router_gateway: '路由器网关',
    block: '阻断', same_region: '同地区', allow_other_region: '允许跨地区', complete: '已核对', unverified: '未完整读取',
    logical_identity: '逻辑身份', l3_tunnel: '三层隧道', proxy_only: '仅代理',
  };
  function label(value) {
    if (value == null || value === '') return '—';
    return labels[value] || String(value);
  }
  function placeholder(select, text) {
    if (select.options.length) return;
    const option = element('option', text);
    option.value = '';
    option.disabled = true;
    option.selected = true;
    select.append(option);
  }
  const note = '虚拟地址只来自私有网段。公网出口只显示实际探测结果；没有探测结果时标为未知。这里不会把“已防泄漏”当作检测结论。数据面默认不改写主机路由或防火墙。';

  function element(tag, text, className) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text != null) node.textContent = text;
    return node;
  }

  async function netCall(path, data, method) {
    const headers = {Accept: 'application/json'};
    const options = {method: method || (data ? 'POST' : 'GET'), headers};
    if (data !== undefined) {
      headers['Content-Type'] = 'application/json';
      options.body = JSON.stringify(data);
    }
    const response = await fetch(path, options);
    if (response.status === 401) location.replace('/login' + location.hash);
    const text = await response.text();
    let body = {};
    if (text) body = JSON.parse(text);
    if (!response.ok) {
      const error = body.error || {};
      const failure = new Error(messages[error.code] || error.message || '请求失败');
      failure.code = error.code || '';
      throw failure;
    }
    return body;
  }

  function confirmDanger(title, body) {
    const dialog = document.getElementById('v1-net-confirm');
    document.getElementById('v1-net-confirm-title').textContent = title;
    document.getElementById('v1-net-confirm-body').textContent = body;
    if (dialog.open) dialog.close();
    dialog.showModal();
    return new Promise(resolve => {
      dialog.addEventListener('close', () => resolve(dialog.returnValue === 'ok'), {once: true});
    });
  }

  function card(title, intro) {
    const section = element('section', null, 'card');
    section.append(element('div', null, 'v1-panel-head'), element('p', intro || note, 'v1-net-note'));
    section.querySelector('.v1-panel-head').append(element('h2', title));
    return section;
  }

  function table(headers, rows) {
    const wrap = element('div', null, 'v1-table-wrap');
    const grid = element('table', null, 'v1-table');
    const head = element('tr');
    headers.forEach(label => head.append(element('th', label)));
    grid.append(element('thead'), element('tbody'));
    grid.querySelector('thead').append(head);
    rows.forEach(cells => {
      const row = element('tr');
      cells.forEach(cell => {
        const column = element('td');
        if (cell instanceof Node) column.append(cell);
        else column.textContent = cell == null || cell === '' ? '—' : String(cell);
        row.append(column);
      });
      grid.querySelector('tbody').append(row);
    });
    if (!rows.length) {
      const row = element('tr');
      const column = element('td', '暂无记录');
      column.colSpan = headers.length;
      row.append(column);
      grid.querySelector('tbody').append(row);
    }
    wrap.append(grid);
    return wrap;
  }

  function field(label, name, value, type = 'text') {
    const wrap = element('label');
    wrap.append(label);
    const input = element('input');
    input.name = name;
    input.type = type;
    if (value != null) input.value = value;
    wrap.append(input);
    return wrap;
  }

  function statusLine() {
    return element('p', '', 'v1-net-status');
  }

  function showError(node, error) {
    node.textContent = error.message || '请求失败';
    node.classList.add('is-error');
  }

  function percent(value) {
    const number = Number(value);
    if (!Number.isFinite(number)) return '—';
    return `${(number * 100).toFixed(1)}%`;
  }

  function namedSelect(title, name, choices, emptyText) {
    const select = element('select');
    select.name = name;
    choices.forEach(([value, text]) => {
      const option = element('option', text);
      option.value = value;
      select.append(option);
    });
    placeholder(select, emptyText);
    const wrap = element('label', title);
    wrap.append(select);
    return wrap;
  }

  async function renderIp(root) {
    const data = await netCall('/api/v1/net/admin/ip-pools');
    const devices = await netCall('/api/v1/net/admin/devices');
    const networkName = id => ((data.networks || []).find(item => item.id === id) || {}).name;
    const deviceName = id => ((devices.devices || []).find(item => item.id === id) || {}).name;
    const form = element('form', null, 'v1-net-form');
    form.append(
      field('名称', 'name', 'home'),
      field('网段', 'cidr', '10.253.1.0/24'),
      field('网关', 'gateway', '10.253.1.1'),
      field('租期秒数', 'lease_ttl_seconds', '86400', 'number'),
    );
    const risk = element('label', null, 'v1-checkbox v1-net-check v1-net-wide');
    const box = element('input');
    box.type = 'checkbox';
    box.name = 'accept_unverified_conflict';
    box.checked = data.conflict_check !== 'complete';
    risk.append(box, document.createTextNode(' 本机网段未能完整读取时，我知道这不是无冲突保证'));
    const status = statusLine();
    const submit = element('button', '创建地址池', 'primary');
    submit.type = 'submit';
    const actions = element('div', null, 'v1-actions v1-net-wide');
    actions.append(submit);
    form.append(risk, actions, status);
    form.addEventListener('submit', async event => {
      event.preventDefault();
      const input = Object.fromEntries(new FormData(form));
      submit.disabled = true;
      try {
        await netCall('/api/v1/net/admin/ip-pools', {
          name: input.name,
          cidr: input.cidr,
          gateway: input.gateway,
          family: 'ipv4',
          lease_ttl_seconds: Number(input.lease_ttl_seconds),
          accept_unverified_conflict: box.checked,
        });
        window.hopworldNet.show('net-ip');
      } catch (error) {
        showError(status, error);
        submit.disabled = false;
      }
    });
    const pools = table(['网络', '网段', '已用', '可用', '利用率', '冲突检查'], (data.pools || []).map(pool => [
      networkName(pool.network_id), pool.cidr, pool.used, pool.usable, percent(pool.utilization), label(data.conflict_check),
    ]));
    const leases = table(['地址', '设备', '状态', '静态', '证据', '到期', ''], (data.leases || []).map(lease => {
      const button = element('button', '释放', 'secondary');
      button.type = 'button';
      button.disabled = !['reserved', 'active', 'grace'].includes(lease.state);
      button.addEventListener('click', async () => {
        if (!await confirmDanger('释放租约', `确认释放 ${lease.address}。静态地址也要等隔离期结束后才能再次分配。`)) return;
        try { await netCall(`/api/v1/net/admin/leases/${lease.id}/release`, {confirm: true}); }
        catch (error) { showError(status, error); return; }
        window.hopworldNet.show('net-ip');
      });
      return [lease.address, deviceName(lease.device_id), label(lease.state), lease.is_static ? '是' : '否', '配置', lease.expires_at, button];
    }));
    const staticForm = element('form', null, 'v1-net-form');
    const eligible = (devices.devices || []).filter(item => item.assignment_kind === 'l3_tunnel' && item.status === 'active')
      .map(item => [item.id, item.name]);
    staticForm.append(namedSelect('设备', 'device_id', eligible, '还没有可绑定的三层设备'), field('静态地址', 'address', ''));
    const bind = element('button', '绑定静态地址', 'primary');
    bind.type = 'submit';
    bind.disabled = !eligible.length;
    const staticActions = element('div', null, 'v1-actions v1-net-wide');
    const staticStatus = statusLine();
    staticActions.append(bind);
    staticForm.append(staticActions, staticStatus);
    staticForm.addEventListener('submit', async event => {
      event.preventDefault();
      const input = Object.fromEntries(new FormData(staticForm));
      if (!input.device_id || !input.address) return;
      if (!await confirmDanger('绑定静态地址', `${input.address} 会固定给这台设备，不会因租期到期被回收。`)) return;
      bind.disabled = true;
      try {
        await netCall('/api/v1/net/admin/static-leases', {device_id: input.device_id, address: input.address});
        window.hopworldNet.show('net-ip');
      } catch (error) {
        showError(staticStatus, error);
        bind.disabled = false;
      }
    });
    const poolCard = card('地址池');
    poolCard.append(form, pools);
    const leaseCard = card('租约', '释放前需要再次确认。固定地址不会因为租期到期被自动回收。');
    leaseCard.append(staticForm, leases);
    root.replaceChildren(poolCard, leaseCard);
  }

  async function renderEgress(root) {
    const data = await netCall('/api/v1/net/admin/egress-nodes');
    const status = statusLine();
    const nodeForm = element('form', null, 'v1-net-form');
    const upstream = element('select');
    upstream.name = 'upstream_ref';
    const direct = element('option', '本地直连');
    direct.value = '';
    upstream.append(direct);
    (data.upstreams || []).forEach(item => {
      const option = element('option', `${item.title} · ${item.protocol}`);
      option.value = item.id;
      upstream.append(option);
    });
    const upstreamLabel = element('label', '上游引用');
    upstreamLabel.append(upstream);
    nodeForm.append(field('国家码', 'country_code', 'JP'), upstreamLabel, field('城市（仅配置）', 'city', ''));
    const create = element('button', '登记出口', 'primary');
    create.type = 'submit';
    const nodeActions = element('div', null, 'v1-actions v1-net-wide');
    nodeActions.append(create);
    nodeForm.append(nodeActions, status);
    nodeForm.addEventListener('submit', async event => {
      event.preventDefault();
      const input = Object.fromEntries(new FormData(nodeForm));
      try {
        await netCall('/api/v1/net/admin/egress-nodes', {
          kind: input.upstream_ref ? 'remote_proxy' : 'local_direct',
          country_code: input.country_code,
          city: input.city,
          upstream_ref: input.upstream_ref,
          capabilities: {tcp: false, udp: false, ipv4: false, ipv6: false},
        });
        window.hopworldNet.show('net-egress');
      } catch (error) { showError(status, error); }
    });
    const protocolOf = node => {
      if (!node.upstream_ref) return '本地直连';
      const upstream = (data.upstreams || []).find(item => item.id === node.upstream_ref);
      return upstream && upstream.protocol ? upstream.protocol : '—';
    };
    const nodes = table(
      ['国家', '协议', '类型', '状态', 'IPv4/IPv6', 'TCP', 'UDP', '最后检测', '证据', '原因', ''],
      (data.nodes || []).map(node => {
        const probe = element('button', '探测', 'secondary');
        probe.type = 'button';
        probe.addEventListener('click', async () => {
          try { await netCall(`/api/v1/net/admin/egress-nodes/${node.id}/probe`, {}); }
          catch (error) { showError(status, error); return; }
          window.hopworldNet.show('net-egress');
        });
        const measured = node.measured || {};
        return [
          node.country_code, protocolOf(node), label(node.kind), label(node.status), measured.ip_family,
          measured.tcp_ok ? '是' : '否', measured.udp_ok ? '是' : '否', measured.ts,
          measured.evidence, measured.reason, probe,
        ];
      }),
    );
    const poolForm = element('form', null, 'v1-net-form');
    poolForm.append(field('池名称', 'name', 'JP'), field('国家码', 'country_code', 'JP'));
    const mode = element('select');
    mode.name = 'failure_mode';
    [['block', '阻断'], ['same_region', '同地区'], ['allow_other_region', '允许跨地区']].forEach(([value, label]) => {
      const option = element('option', label);
      option.value = value;
      mode.append(option);
    });
    const modeLabel = element('label', '失败模式');
    modeLabel.append(mode);
    const members = element('div', null, 'v1-net-members v1-net-wide');
    (data.nodes || []).forEach(node => {
      const row = element('label', null, 'v1-checkbox');
      const box = element('input');
      box.type = 'checkbox';
      box.name = 'node_id';
      box.value = node.id;
      box.checked = node.country_code === 'JP';
      box.dataset.country = node.country_code;
      row.append(box, document.createTextNode(` ${node.country_code} · ${label(node.kind)}`));
      members.append(row);
    });
    if (!(data.nodes || []).length) members.append(element('p', '还没有出口节点，创建后的池里不会有成员。', 'v1-net-note'));
    const save = element('button', '创建出口池', 'primary');
    save.type = 'submit';
    const poolActions = element('div', null, 'v1-actions v1-net-wide');
    poolActions.append(save);
    poolForm.append(modeLabel, members, poolActions);
    poolForm.country_code.addEventListener('input', () => {
      const country = poolForm.country_code.value.trim().toUpperCase();
      members.querySelectorAll('input').forEach(box => { box.checked = box.dataset.country === country; });
    });
    poolForm.addEventListener('submit', async event => {
      event.preventDefault();
      const input = Object.fromEntries(new FormData(poolForm));
      if (input.failure_mode === 'allow_other_region' && !await confirmDanger(
        '允许跨地区容灾', '只有管理员和客户端都明确授权时，故障才可以离开原国家。默认不会跨国家，也不会改走直连。',
      )) return;
      const selected = new FormData(poolForm).getAll('node_id');
      try {
        await netCall('/api/v1/net/admin/egress-pools', {
          name: input.name,
          country_code: input.country_code,
          failure_mode: input.failure_mode,
          node_ids: selected,
          confirm: input.failure_mode === 'allow_other_region',
        });
        window.hopworldNet.show('net-egress');
      } catch (error) { showError(status, error); }
    });
    const nodeCard = card('出口节点', '城市是配置标签，不是实测位置。TCP 成功不会被当成 UDP 可用。');
    nodeCard.append(nodeForm, nodes);
    const poolCard = card('出口池');
    poolCard.append(poolForm, table(
      ['名称', '国家', '失败模式', '节点数'],
      (data.pools || []).map(pool => [pool.name, pool.country_code, label(pool.failure_mode), (pool.node_ids || []).length]),
    ));
    root.replaceChildren(nodeCard, poolCard);
  }

  async function renderPolicy(root) {
    const data = await netCall('/api/v1/net/admin/policies');
    const egress = await netCall('/api/v1/net/admin/egress-nodes');
    const status = statusLine();
    const form = element('form', null, 'v1-net-form');
    const device = element('select');
    device.name = 'device_id';
    (data.devices || []).forEach(item => {
      const option = element('option', `${item.name} · ${label(item.route_mode)} · 版本 ${item.revision}`);
      option.value = item.id;
      device.append(option);
    });
    placeholder(device, '还没有设备');
    const pool = element('select');
    pool.name = 'egress_pool_id';
    (egress.pools || []).forEach(item => {
      const option = element('option', `${item.name} · ${item.country_code}`);
      option.value = item.id;
      pool.append(option);
    });
    placeholder(pool, '还没有出口池');
    const route = element('select');
    route.name = 'route_mode';
    [['router_gateway', '路由器网关'], ['client_direct', '客户端直连']].forEach(([value, text]) => {
      const option = element('option', text);
      option.value = value;
      route.append(option);
    });
    const routeLabel = element('label', '路由方式');
    routeLabel.append(route);
    const cross = element('label', null, 'v1-checkbox v1-net-check v1-net-wide');
    const crossBox = element('input');
    crossBox.type = 'checkbox';
    crossBox.name = 'allow_other_region';
    cross.append(crossBox, document.createTextNode(' 允许跨地区容灾'));
    form.append(element('label', '设备'), element('label', '出口池'), routeLabel, field('国家码', 'country_code', 'JP'), cross);
    form.children[0].append(device);
    form.children[1].append(pool);
    const save = element('button', '发布新版本', 'primary');
    save.type = 'submit';
    const rollback = element('button', '回滚到上一版本', 'secondary');
    rollback.type = 'button';
    if (!(data.devices || []).length) {
      save.disabled = true;
      rollback.disabled = true;
      status.textContent = '还没有设备，不能发布或回滚策略。';
    }
    const policyActions = element('div', null, 'v1-actions v1-net-wide');
    policyActions.append(save, rollback);
    form.append(policyActions, status);
    form.addEventListener('submit', async event => {
      event.preventDefault();
      const input = Object.fromEntries(new FormData(form));
      const current = (data.devices || []).find(item => item.id === input.device_id);
      if (input.route_mode === 'router_gateway' && !input.egress_pool_id) {
        showError(status, new Error('路由器网关需要选择一个出口池'));
        return;
      }
      const fallback = crossBox.checked ? 'allow_other_region' : 'same_region';
      if (crossBox.checked && !await confirmDanger(
        '允许跨地区容灾', '只有管理员和客户端都明确授权时，故障才可以离开原国家。默认不会跨国家，也不会改走直连。',
      )) return;
      try {
        await netCall('/api/v1/net/admin/policies', {
          device_id: input.device_id,
          country_code: input.country_code,
          egress_pool_id: input.egress_pool_id || null,
          route_mode: input.route_mode,
          fallback,
          expected_revision: current ? current.revision : undefined,
        });
        window.hopworldNet.show('net-policy');
      } catch (error) { showError(status, error); }
    });
    rollback.addEventListener('click', async () => {
      const input = Object.fromEntries(new FormData(form));
      if (!input.device_id || !await confirmDanger('回滚策略', '回滚会发布一个新的版本号，内容回到上一份有效策略。')) return;
      try { await netCall('/api/v1/net/admin/policies/rollback', {device_id: input.device_id, confirm: true}); }
      catch (error) { showError(status, error); return; }
      window.hopworldNet.show('net-policy');
    });
    const preview = table(
      ['设备', '版本', '路由', '国家', '出口池', '容灾', '说明'],
      (data.devices || []).map(item => {
        const policy = item.policy || {};
        const selection = policy.selection || {};
        const poolName = ((egress.pools || []).find(pool => pool.id === selection.egress_pool_id) || {}).name;
        return [
          item.name, item.revision, label(policy.route_mode || item.route_mode),
          selection.country_code || (item.egress && item.egress.country_code),
          poolName, label(policy.fallback),
          item.error ? (messages[item.error.code] || item.error.message) : '当前版本',
        ];
      }),
    );
    const policyCard = card('策略版本', '发布会生成新的版本号。没有设备时不能发布或回滚。');
    policyCard.append(form, preview);
    root.replaceChildren(policyCard);
  }

  async function renderIdentity(root) {
    const data = await netCall('/api/v1/net/admin/devices');
    const status = statusLine();
    const pairing = element('button', '生成一次性配对码', 'primary');
    pairing.type = 'button';
    pairing.addEventListener('click', async () => {
      try {
        const created = await netCall('/api/v1/net/pairings', {});
        status.classList.remove('is-error');
        status.textContent = `配对码 ${created.code}，${created.expires_at} 前有效。关闭后不再显示。`;
      } catch (error) { showError(status, error); }
    });
    const rows = table(
      ['设备', '平台', '状态', '身份', '地址', '地址证据', '出口', '出口证据', 'DNS', '最近在线', ''],
      (data.devices || []).map(device => {
        const revoke = element('button', '撤销', 'secondary');
        revoke.type = 'button';
        revoke.disabled = device.status !== 'active';
        revoke.addEventListener('click', async () => {
          if (!await confirmDanger('撤销设备', `确认撤销 ${device.name}。设备令牌会立即失效，租约进入隔离期。`)) return;
          try { await netCall(`/api/v1/net/devices/${device.id}`, undefined, 'DELETE'); }
          catch (error) { showError(status, error); return; }
          window.hopworldNet.show('net-identity');
        });
        return [
          device.name, device.platform, label(device.status), label(device.assignment_kind), device.address, device.address_evidence,
          device.egress && device.egress.observed_ip, device.egress && device.egress.evidence,
          label(device.dns), device.last_seen_at, revoke,
        ];
      }),
    );
    const identityActions = element('div', null, 'v1-actions');
    identityActions.append(pairing);
    const identityCard = card('设备身份', '配对码只显示一次。撤销后设备令牌立即失效，租约进入隔离期。');
    identityCard.append(identityActions, status, rows);
    root.replaceChildren(identityCard);
  }

  const renderers = {'net-ip': renderIp, 'net-egress': renderEgress, 'net-policy': renderPolicy, 'net-identity': renderIdentity};
  window.hopworldNet = {
    async show(page) {
      const root = document.getElementById(roots[page]);
      if (!root || !renderers[page]) return;
      try { await renderers[page](root); }
      catch (error) {
        const line = statusLine();
        showError(line, error);
        root.replaceChildren(line);
      }
    },
  };
})();
