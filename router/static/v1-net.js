(() => {
  const roots = {
    'net-ip': 'v1-net-ip',
    'net-egress': 'v1-net-egress',
    'net-policy': 'v1-net-policy',
    'net-wireguard': 'v1-net-wireguard',
    'net-identity': 'v1-net-identity',
    'net-quality': 'v1-net-quality',
    'net-upstream-health': 'v1-net-upstream-health',
    'net-acceleration': 'v1-net-acceleration',
  };
  const messages = {
    WIREGUARD_UNSUPPORTED: 'WireGuard 运行条件尚未满足，请查看主机预检',
    WG_INTERFACE_NOT_READY: 'WireGuard 接口尚未就绪',
    WG_PORT_CONFLICT: 'WireGuard UDP 端口已占用',
    WG_ROUTE_CONFLICT: 'WireGuard 接口或网络与现有资源冲突',
    WG_PEER_CONFLICT: 'WireGuard 密钥或租约绑定冲突',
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
    QUALITY_DISABLED: '监测或此上游节点已停用',
    PROBE_RATE_LIMITED: '节点仍在冷却或检测队列已满',
  };
  const labels = {
    residential: '家庭住宅', hosting: '机房托管',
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
    dialog.returnValue = '';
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

  function table(headers, rows, compact = false) {
    const wrap = element('div', null, compact ? 'v1-table-wrap v1-component-capabilities' : 'v1-table-wrap');
    const grid = element('table', null, 'v1-table');
    const head = element('tr');
    headers.forEach(label => head.append(element('th', label)));
    grid.append(element('thead'), element('tbody'));
    grid.querySelector('thead').append(head);
    rows.forEach(cells => {
      const row = element('tr');
      cells.forEach((cell, index) => {
        const column = element('td');
        if (compact) column.append(element('span', headers[index], 'v1-component-cell-label'));
        column.append(cell instanceof Node ? cell : cell == null || cell === '' ? '—' : String(cell));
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
    select.setAttribute('aria-label', title);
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

  const countryCodes = `AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL
    BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV
    CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD
    GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM
    IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK
    LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW
    MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR
    PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS
    ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY
    UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW`.split(/\s+/);
  const countryNames = typeof Intl.DisplayNames === 'function' ? new Intl.DisplayNames(['zh-CN'], {type: 'region'}) : null;
  function countryChoices(codes) {
    return codes.map(code => {
      const name = countryNames?.of(code) || code;
      return [code, name === code ? code : `${name} · ${code}`];
    }).sort((a, b) => a[1].localeCompare(b[1], 'zh-CN'));
  }

  function netSettingsDialog(section, key, title, body) {
    const opener = element('button', title, 'primary');
    opener.type = 'button';
    opener.id = `v1-net-ip-open-${key}`;
    const dialog = element('dialog', null, 'v1-dialog v1-net-settings-dialog');
    const heading = element('h2', title);
    heading.id = `v1-net-ip-title-${key}`;
    dialog.setAttribute('aria-labelledby', heading.id);
    const close = element('button', '关闭', 'secondary');
    close.type = 'button';
    close.addEventListener('click', () => dialog.close());
    const header = element('header');
    header.append(heading, close);
    dialog.append(header, body);
    opener.setAttribute('aria-haspopup', 'dialog');
    opener.addEventListener('click', () => dialog.showModal());
    dialog.addEventListener('click', event => {
      if (event.target.closest('a[href^="#"]')) dialog.close();
    });
    section.querySelector('.v1-panel-head').append(opener);
    section.append(dialog);
    return dialog;
  }

  function ipSetupLink(text, page) {
    const link = element('a', text);
    link.href = `#${page}`;
    return link;
  }

  async function refreshSettings(page, key) {
    await window.hopworldNet.show(page);
    document.getElementById(`v1-net-ip-open-${key}`)?.focus();
  }

  const netAdmin = '/api/v1/net/admin/';
  const guideTargets = {
    pool: ['net-ip', '#v1-net-ip-open-pool'],
    wireguard: ['net-wireguard', '#v1-guide-wireguard'],
    gateway: ['net-wireguard', '#v1-net-ip-open-gateway'],
    applyGateway: ['net-wireguard', '[data-guide-apply="inbound_gateway"]:not(:disabled)'],
    upstream: ['net-wireguard', '#v1-net-ip-open-upstream'],
    applyUpstream: ['net-wireguard', '[data-guide-apply="outbound_peer"]:not(:disabled)'],
    egress: ['net-egress', '#v1-net-ip-open-egress'],
    probe: ['net-egress', '#v1-guide-egress'],
    runProbe: ['net-egress', '[data-guide-probe]:not(:disabled)'],
    egressPool: ['net-egress', '#v1-net-ip-open-egress-pool'],
    pairing: ['net-identity', '#v1-guide-pair'],
    publish: ['net-ip', '#v1-net-ip-open-publish'],
  };
  let guideDestination;

  function reachGuideTarget(page, key) {
    const [destination, selector] = guideTargets[key];
    if (destination !== page) return;
    const target = document.querySelector(selector);
    if (!target) return;
    target.focus();
    if (target.getAttribute('aria-haspopup') === 'dialog' || target.hasAttribute('data-guide-apply') ||
      target.hasAttribute('data-guide-probe')) target.click();
  }

  function guideAction(key, title, page) {
    const destination = guideTargets[key][0];
    const link = ipSetupLink(title, destination);
    link.addEventListener('click', event => {
      if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      if (destination === page) {
        event.preventDefault();
        reachGuideTarget(page, key);
      } else {
        guideDestination = key;
      }
    });
    return link;
  }

  function virtualSetup(data, deviceData, exits, peerData) {
    const devices = new Map(deviceData.devices.map(device => [device.id, device]));
    const peers = new Map(peerData.peers.filter(peer => peer.observed).map(peer => [peer.lease_id, peer]));
    const leases = new Map(data.leases.filter(lease => lease.state === 'active' && !lease.address.includes(':') &&
      peers.has(lease.id) && devices.get(lease.device_id)?.status === 'active').map(lease => [lease.id, lease]));
    const nodes = new Map(exits.nodes.filter(node => node.kind === 'wireguard_peer' && node.status === 'verified' &&
      node.measured?.ip_family === 'ipv4' && node.measured.tcp_ok).map(node => [node.id, node]));
    const pools = exits.pools.filter(pool => pool.node_ids.some(id => nodes.get(id)?.country_code === pool.country_code));
    return {devices, peers, leases, nodes, pools};
  }

  function connectionGuide(page, data, deviceData, exits, peerData, interfaces) {
    const setup = virtualSetup(data, deviceData, exits, peerData);
    const poolNetworks = new Set(data.pools.filter(pool => pool.family === 'ipv4').map(pool => pool.network_id));
    const running = interfaces?.filter(item => item.actual_state === 'running');
    const hasGateway = running?.some(item => item.role === 'inbound_gateway' && poolNetworks.has(item.network_id));
    const hasUpstream = running?.some(item => item.role === 'outbound_peer');
    const gatewayDraft = interfaces?.some(item => item.role === 'inbound_gateway' && poolNetworks.has(item.network_id));
    const upstreamDraft = interfaces?.some(item => item.role === 'outbound_peer');
    const hasRegisteredExit = exits.nodes.some(node => node.kind === 'wireguard_peer');
    const handshakes = [...setup.leases.keys()].filter(id => setup.peers.get(id).observed.last_handshake_at);
    const published = handshakes.map(id => setup.leases.get(id)).find(lease => {
      const policy = setup.devices.get(lease.device_id).policy;
      return policy?.route_mode === 'router_gateway' && policy.assignment?.ipv4?.split('/')[0] === lease.address &&
        setup.pools.some(pool => pool.id === policy.selection?.egress_pool_id);
    });
    const steps = [
      [exits.wireguard_routing, '启用 K7 网关', '打开 WireGuard 查看主机条件。启用后刷新本引导。', 'wireguard', '查看 WireGuard'],
      [poolNetworks.size > 0, '创建虚拟 IP 地址池', '选择一个推荐网段。网关可自动分配，测试租期用 1 天。', 'pool', '创建地址池'],
      [hasGateway, '应用接入网关', gatewayDraft ? '接入网关已保存。应用后等待接口显示「运行中」。'
        : '选择刚建的虚拟网络，填写设备可达的 UDP 入口并保存草稿。',
        gatewayDraft ? 'applyGateway' : 'gateway', gatewayDraft ? '应用接入网关' : '新建接入网关'],
      [hasUpstream, '导入并应用 WireGuard 上游', upstreamDraft ? '上游配置已导入。应用后等待接口显示「运行中」。'
        : '选择目标地区的 WireGuard .conf 文件，预览并确认导入。',
        upstreamDraft ? 'applyUpstream' : 'upstream', upstreamDraft ? '应用上游接口' : '导入上游配置'],
      [setup.nodes.size > 0, '登记出口并探测', '选择已应用的 WireGuard 上游及其地区。登记后点「探测」，等待已验证的 IPv4 出口。',
        hasRegisteredExit ? (exits.wireguard_routing ? 'runProbe' : 'probe') : 'egress',
        hasRegisteredExit ? (exits.wireguard_routing ? '探测出口' : '查看出口节点') : '登记出口'],
      [setup.pools.length > 0, '创建出口 IP 池', '选已验证节点所在地区并勾选该节点。首次验证可使用「阻断」。', 'egressPool', '创建出口池'],
      [handshakes.length > 0, '配对设备并确认握手', '在网络身份监控生成配对码，再到支持 Router 配对和 Peer 注册的客户端领取 IPv4、注册 WireGuard 并连接。回到这里刷新进度。', 'pairing', '打开设备配对'],
      [Boolean(published), '发布虚拟 IP 节点', '选择已接入设备的虚拟 IP、地区和出口池，公网 IP 类型先选「不限」，再点「确认发布」。', 'publish', '发布节点'],
    ];
    const firstPending = steps.findIndex(([done]) => !done);
    const guide = element('details', null, 'card v1-net-guide');
    guide.open = true;
    const doneCount = steps.filter(([done]) => done).length;
    guide.append(element('summary', `从零到连通 · ${doneCount}/${steps.length} 项配置就绪`));
    guide.append(element('p', '让一台设备经 Router 的 WireGuard 网关使用指定地区的出口。按顺序操作后，到设备上验证公网 IPv4。', 'v1-net-note'));
    if (firstPending !== -1) {
      const [, title, instruction, key, action] = steps[firstPending];
      const step = element('div', null, 'v1-net-settings-content');
      const next = guideAction(key, action, page);
      step.append(element('p', `第 ${firstPending + 1} 步 · ${title}`), element('p', instruction), next);
      const actions = element('div', null, 'v1-panel-head');
      guide.append(actions);
      const prompt = netSettingsDialog(guide, doneCount ? 'continue-guide' : 'start-guide',
        doneCount ? '继续引导' : '开始引导', step);
      next.addEventListener('click', () => {
        if (prompt.open) prompt.close();
      }, {capture: true});
    }
    const list = element('ol', null, 'v1-net-guide-steps');
    steps.forEach(([done, title, instruction, key, action], index) => {
      const item = element('li');
      if (index === firstPending) item.setAttribute('aria-current', 'step');
      const heading = element(done ? 'div' : 'summary', null, 'v1-net-guide-heading');
      heading.append(element('strong', title), element('span',
        done ? '已就绪' : done === undefined ? '状态未取得' : index === firstPending ? '下一步' : '待完成'));
      if (done) {
        item.append(heading);
      } else {
        const detail = element('details');
        detail.open = index === firstPending;
        detail.append(heading, element('p', instruction), guideAction(key, action, page));
        item.append(detail);
      }
      list.append(item);
    });
    const verify = element('li');
    const policy = published && setup.devices.get(published.device_id).policy;
    const expectedIp = policy && setup.nodes.get(policy.selection.node_id)?.measured.observed_ip;
    if (firstPending === -1 && published) {
      const content = element('div', null, 'v1-net-settings-content');
      const device = setup.devices.get(published.device_id);
      const instructions = element('ol');
      instructions.append(
        element('li', `在「${device.name}」刷新 WireGuard 配置。它的虚拟 IPv4 是 ${published.address}。`),
        element('li', '重新连接 WireGuard。在同一台设备上打开公网 IP 查询页，记下其显示的 IPv4。'),
      );
      content.append(instructions);
      if (expectedIp) {
        const form = element('form', null, 'v1-net-form');
        const observed = field('设备测得的公网 IPv4', 'observed_ip', '');
        const input = observed.querySelector('input');
        input.required = true;
        input.autocomplete = 'off';
        input.inputMode = 'decimal';
        const check = element('button', '核对出口 IP', 'primary');
        check.type = 'submit';
        const actions = element('div', null, 'v1-actions');
        actions.append(check);
        const result = statusLine();
        result.setAttribute('role', 'status');
        form.append(observed, actions, result);
        form.addEventListener('submit', event => {
          event.preventDefault();
          const ip = input.value.trim();
          const octets = ip.split('.');
          if (octets.length !== 4 || octets.some(octet => !/^(0|[1-9][0-9]{0,2})$/.test(octet) || Number(octet) > 255)) {
            showError(result, new Error('请输入设备查询到的 IPv4 地址。'));
          } else if (ip !== expectedIp) {
            showError(result, new Error(`设备显示 ${ip}，与预期出口 ${expectedIp} 不一致。请确认查询是在该设备连接隧道后完成的。`));
          } else {
            result.classList.remove('is-error');
            result.textContent = `核对通过。你输入的设备公网 IPv4 与预期出口 ${expectedIp} 一致。`;
          }
        });
        input.addEventListener('input', () => { result.textContent = ''; });
        content.append(element('p', `预期公网 IPv4 ${expectedIp}`), form);
      } else {
        content.append(element('p', '当前选中出口没有可用于核对的实测 IPv4，请先在出口 IP 池重新探测。'),
          guideAction('probe', '前往出口节点', page));
      }
      guide.append(element('div', null, 'v1-panel-head'));
      netSettingsDialog(guide, 'verify-connection', '验证设备连接', content);
    }
    verify.append(element('strong', '从设备验证连通'), element('p', published
      ? `在设备上刷新 WireGuard 配置并重连，再用设备查询公网 IPv4。结果应与${expectedIp || '出口节点的「实测出口 IP」'}一致。`
      : '发布成功后，刷新设备的 WireGuard 配置并重连，最后比对公网 IPv4。'));
    if (published) verify.append(guideAction('probe', '查看实测出口 IP', page));
    list.append(verify);
    const refresh = element('button', '刷新引导进度', 'secondary');
    refresh.id = `v1-guide-refresh-${page}`;
    refresh.type = 'button';
    refresh.addEventListener('click', async () => {
      refresh.disabled = true;
      await window.hopworldNet.show(page);
      document.getElementById(refresh.id)?.focus();
    });
    if (firstPending === -1) {
      const checks = element('details');
      checks.append(element('summary', '查看配置检查'), list);
      guide.append(checks);
    } else {
      guide.append(list);
    }
    guide.append(refresh);
    return guide;
  }

  async function renderIp(root) {
    const [data, devices, exits, peers, interfaceView] = await Promise.all([
      netCall('/api/v1/net/admin/ip-pools'),
      netCall('/api/v1/net/admin/devices'),
      netCall('/api/v1/net/admin/egress-nodes'),
      netCall('/api/v1/net/admin/wireguard/peers'),
      netCall(netAdmin + 'wireguard/interfaces').catch(() => null),
    ]);
    const networkName = id => ((data.networks || []).find(item => item.id === id) || {}).name;
    const deviceName = id => ((devices.devices || []).find(item => item.id === id) || {}).name;
    const form = element('form', null, 'v1-net-form');
    const usedPools = (data.pools || []).filter(pool => pool.family === 'ipv4' || !pool.cidr.includes(':'));
    const suggestions = new Map((data.suggested_ipv4_pools || []).map(pool => [pool.cidr, pool.gateway]));
    const customCidr = field('自定义网段', 'cidr');
    const gatewayField = field('自定义网关', 'gateway');
    const customTtl = field('自定义租期（秒）', 'lease_ttl_seconds', '86400', 'number');
    const advanced = element('details', null, 'v1-net-wide v1-net-pool-advanced');
    const advancedFields = element('div', null, 'v1-net-form');
    advancedFields.append(customCidr, gatewayField, customTtl);
    advanced.append(element('summary', '高级设置'), advancedFields);
    const defaultGateway = element('p', '', 'v1-net-note v1-net-wide');
    defaultGateway.setAttribute('role', 'status');
    form.append(
      field('名称', 'name', usedPools.length ? '' : 'home'),
      namedSelect('网段', 'cidr_choice', [
        ...Array.from(suggestions.keys(), cidr => [cidr, cidr]),
        ['custom', '自定义网段'],
      ], ''),
      namedSelect('租期', 'ttl_choice', [
        ['86400', '1 天'], ['3600', '1 小时'], ['43200', '12 小时'],
        ['604800', '7 天'], ['2592000', '30 天'], ['custom', '自定义租期'],
      ], ''),
      defaultGateway, advanced,
    );
    form.elements.name.required = true;
    form.elements.cidr.placeholder = '例如 10.253.2.0/24';
    form.elements.gateway.placeholder = '留空自动分配';
    form.elements.lease_ttl_seconds.min = '60';
    form.elements.lease_ttl_seconds.max = '2592000';

    function updatePoolOptions(openAdvanced = false) {
      const cidr = form.elements.cidr_choice.value;
      const manualCidr = cidr === 'custom';
      const manualTtl = form.elements.ttl_choice.value === 'custom';
      customCidr.hidden = form.elements.cidr.disabled = !manualCidr;
      customTtl.hidden = form.elements.lease_ttl_seconds.disabled = !manualTtl;
      form.elements.cidr.required = manualCidr;
      form.elements.lease_ttl_seconds.required = manualTtl;
      const gateway = form.elements.gateway.value.trim() || suggestions.get(cidr);
      defaultGateway.textContent = gateway ? `网关 ${gateway}` : '网关将按所填网段自动分配';
      if (openAdvanced && (manualCidr || manualTtl)) advanced.open = true;
    }
    form.elements.cidr_choice.addEventListener('change', () => {
      form.elements.gateway.value = '';
      updatePoolOptions(true);
    });
    form.elements.ttl_choice.addEventListener('change', () => updatePoolOptions(true));
    form.elements.gateway.addEventListener('input', () => updatePoolOptions());
    advanced.addEventListener('invalid', () => { advanced.open = true; }, true);
    updatePoolOptions(true);
    const risk = element('label', null, 'v1-checkbox v1-net-check v1-net-wide');
    const box = element('input');
    box.type = 'checkbox';
    box.name = 'accept_unverified_conflict';
    risk.append(box, document.createTextNode(' 本机网段读取不完整，我已在服务器侧核对所填网段'));
    const status = statusLine();
    status.setAttribute('role', 'status');
    const submit = element('button', '创建地址池', 'primary');
    submit.type = 'submit';
    const actions = element('div', null, 'v1-actions v1-net-wide');
    actions.append(submit);
    if (data.conflict_check !== 'complete') form.append(risk);
    form.append(actions, status);
    const poolCard = card('地址池', '从私有网段给设备分配虚拟 IP。');
    const poolDialog = netSettingsDialog(poolCard, 'pool', '创建地址池', form);
    form.addEventListener('submit', async event => {
      event.preventDefault();
      if (submit.disabled) return;
      const input = Object.fromEntries(new FormData(form));
      const cidr = input.cidr_choice === 'custom' ? input.cidr.trim() : input.cidr_choice;
      const duplicate = usedPools.find(pool => pool.cidr === cidr);
      if (duplicate) {
        showError(status, new Error(`网段 ${cidr} 已在「${networkName(duplicate.network_id) || '地址池'}」中，可直接使用。`));
        if (input.cidr_choice === 'custom') advanced.open = true;
        (input.cidr_choice === 'custom' ? form.elements.cidr : form.elements.cidr_choice).focus();
        return;
      }
      if (data.conflict_check !== 'complete' && !box.checked) {
        showError(status, new Error('请核对网段后勾选确认。'));
        box.focus();
        return;
      }
      submit.disabled = true;
      status.classList.remove('is-error');
      status.textContent = '正在创建地址池…';
      try {
        await netCall('/api/v1/net/admin/ip-pools', {
          name: input.name.trim(),
          cidr,
          gateway: input.gateway.trim() || undefined,
          family: 'ipv4',
          lease_ttl_seconds: Number(input.ttl_choice === 'custom' ? input.lease_ttl_seconds : input.ttl_choice),
          accept_unverified_conflict: box.checked,
        });
        poolDialog.close();
        await refreshSettings('net-ip', 'pool');
      } catch (error) {
        showError(status, error.code === 'IP_CONFLICT'
          ? new Error('这个网段与已有地址池或服务器网络重叠，请换一个私有网段。') : error);
        submit.disabled = false;
      }
    });
    const pools = table(['网络', '网段', '已用', '可用', '利用率', '冲突检查'], (data.pools || []).map(pool => [
      networkName(pool.network_id), pool.cidr, pool.used, pool.usable, percent(pool.utilization), label(data.conflict_check),
    ]));
    const leaseFeedback = statusLine();
    leaseFeedback.setAttribute('role', 'status');
    const leases = table(['地址', '设备', '状态', '静态', '证据', '到期', ''], (data.leases || []).map(lease => {
      const button = element('button', '释放', 'secondary');
      button.type = 'button';
      button.disabled = !['reserved', 'active', 'grace'].includes(lease.state);
      button.addEventListener('click', async () => {
        if (!await confirmDanger('释放租约', `确认释放 ${lease.address}。静态地址也要等隔离期结束后才能再次分配。`)) return;
        try { await netCall(`/api/v1/net/admin/leases/${lease.id}/release`, {confirm: true}); }
        catch (error) { showError(leaseFeedback, error); return; }
        await refreshSettings('net-ip', 'bind');
      });
      return [lease.address, deviceName(lease.device_id), label(lease.state), lease.is_static ? '是' : '否', '配置', lease.expires_at, button];
    }));
    const eligible = (devices.devices || []).filter(item => item.assignment_kind === 'l3_tunnel' && item.status === 'active')
      .map(item => [item.id, item.name]);
    const leaseCard = card('租约', '固定地址会保留给设备，直到手动释放。');
    if (!eligible.length) {
      const prompt = element('p', '绑定静态地址前，请先配对支持三层隧道的设备。 ', 'v1-net-settings-content');
      prompt.append(ipSetupLink('前往设备配对', 'net-identity'));
      netSettingsDialog(leaseCard, 'bind', '绑定静态地址', prompt);
    } else {
      const staticForm = element('form', null, 'v1-net-form');
      staticForm.append(namedSelect('设备', 'device_id', eligible, ''), field('静态地址', 'address', ''));
      staticForm.elements.address.required = true;
      const bind = element('button', '保存绑定', 'primary');
      bind.type = 'submit';
      const staticActions = element('div', null, 'v1-actions v1-net-wide');
      const staticStatus = statusLine();
      staticStatus.setAttribute('role', 'status');
      staticActions.append(bind);
      staticForm.append(staticActions, staticStatus);
      const staticDialog = netSettingsDialog(leaseCard, 'bind', '绑定静态地址', staticForm);
      staticForm.addEventListener('submit', async event => {
        event.preventDefault();
        if (bind.disabled) return;
        const input = Object.fromEntries(new FormData(staticForm));
        bind.disabled = true;
        staticStatus.classList.remove('is-error');
        staticStatus.textContent = '正在保存绑定…';
        try {
          await netCall('/api/v1/net/admin/static-leases', {device_id: input.device_id, address: input.address.trim()});
          staticDialog.close();
          await refreshSettings('net-ip', 'bind');
        } catch (error) {
          showError(staticStatus, error);
          bind.disabled = false;
        }
      });
    }
    poolCard.append(pools);
    leaseCard.append(leaseFeedback, leases);
    const renderGuide = () => connectionGuide('net-ip', data, devices, exits, peers, interfaceView?.interfaces);
    let guide = renderGuide();
    root.replaceChildren(guide, virtualNodeCard(data, devices, exits, peers, () => {
      const updated = renderGuide();
      updated.open = guide.open;
      guide.replaceWith(updated);
      guide = updated;
    }), poolCard, leaseCard);
  }

  function virtualNodeCard(data, deviceData, exits, peerData, onPublish) {
    const section = card('发布虚拟 IP 节点', '为已注册 WireGuard 的 IPv4 租约绑定指定国家或地区的公网出口。');
    const form = element('form', null, 'v1-net-form');
    const {devices: knownDevices, leases, nodes, pools: usablePools} = virtualSetup(data, deviceData, exits, peerData);
    const prerequisites = element('ul', null, 'v1-net-readiness');
    const ready = [
      [exits.wireguard_routing, '隔离 WireGuard IPv4 网关已启用', '服务器端尚未启用隔离 WireGuard IPv4 网关。', '查看网关条件', 'net-wireguard'],
      [leases.size, `${leases.size} 个 IPv4 租约可发布`, '需要配对设备、分配 IPv4 地址并注册 WireGuard Peer。', '前往设备配对', 'net-identity'],
      [usablePools.length, `${usablePools.length} 个出口池已核验`, '需要创建含已核验 IPv4 WireGuard 出口的地区池。', '前往出口 IP 池', 'net-egress'],
    ];
    for (const [available, summary, instruction, linkText, page] of ready) {
      const row = element('li', available ? summary : instruction);
      if (!available) row.append(' ', ipSetupLink(linkText, page));
      prerequisites.append(row);
    }
    section.append(prerequisites);
    if (ready.some(([available]) => !available)) {
      const guide = element('div', null, 'v1-net-settings-content');
      guide.append(element('p', '完成以下配置后，即可在这里选择虚拟 IP 和地区。'), prerequisites.cloneNode(true));
      netSettingsDialog(section, 'publish', '发布节点', guide);
      return section;
    }

    const regions = [...new Set(usablePools.map(pool => pool.country_code))];
    const ipTypes = {'': '不限', residential: label('residential'), hosting: label('hosting')};

    form.append(
      namedSelect('虚拟 IP', 'lease_id', [...leases.values()].map(lease =>
        [lease.id, `${lease.address} · ${knownDevices.get(lease.device_id).name}`]), '还没有已注册 WireGuard 的 IPv4 租约'),
      namedSelect('国家或地区', 'country_code', countryChoices(regions), '还没有地区出口池'),
      namedSelect('公网 IP 类型', 'ip_type', Object.entries(ipTypes), ''),
      namedSelect('出口池', 'egress_pool_id', [], '所选地区暂无匹配出口'),
    );
    const pool = form.elements.egress_pool_id;
    const status = statusLine();
    status.setAttribute('aria-live', 'polite');
    const publish = element('button', '确认发布', 'primary');
    let publishing = false;
    publish.type = 'submit';
    const actions = element('div', null, 'v1-actions v1-net-wide');
    actions.append(publish);
    form.append(actions, status);

    function updatePools() {
      const previous = pool.value;
      const country = form.elements.country_code.value;
      const type = form.elements.ip_type.value;
      pool.replaceChildren();
      usablePools.filter(item => item.country_code === country && item.node_ids.some(id => {
        const node = nodes.get(id);
        return node?.country_code === country && (!type || node.measured.ip_type === type);
      })).forEach(item => {
        const option = element('option', item.name);
        option.value = item.id;
        pool.append(option);
      });
      const available = pool.options.length > 0;
      if ([...pool.options].some(option => option.value === previous)) pool.value = previous;
      placeholder(pool, '所选地区暂无匹配出口');
      pool.disabled = !available;
      publish.disabled = publishing || !available;
      status.classList.remove('is-error');
      status.textContent = available ? '' : '当前地区没有符合所选类型的 IPv4 出口。';
    }

    form.elements.country_code.addEventListener('change', updatePools);
    form.elements.ip_type.addEventListener('change', updatePools);
    updatePools();
    form.addEventListener('submit', async event => {
      event.preventDefault();
      const input = Object.fromEntries(new FormData(form));
      const lease = leases.get(input.lease_id);
      if (publishing || !lease || !input.egress_pool_id) return;
      const device = knownDevices.get(lease.device_id);
      publishing = true;
      publish.disabled = true;
      status.classList.remove('is-error');
      status.textContent = '正在发布节点…';
      try {
        const policy = await netCall('/api/v1/net/admin/virtual-nodes', {
          ...input, ip_type: input.ip_type || null, device_id: device.id, expected_revision: device.revision,
        });
        device.revision = policy.revision;
        device.policy = policy;
        onPublish();
        status.textContent = `${lease.address} 已发布。设备可刷新 WireGuard 配置以使用所选出口。`;
      } catch (error) {
        showError(status, error);
      } finally {
        publishing = false;
        publish.disabled = pool.disabled;
      }
    });
    netSettingsDialog(section, 'publish', '发布节点', form);
    return section;
  }

  async function renderEgress(root) {
    const [data, guideData] = await Promise.all([
      netCall(netAdmin + 'egress-nodes'),
      Promise.all(['ip-pools', 'devices', 'wireguard/peers', 'wireguard/interfaces'].map(path =>
        netCall(netAdmin + path).catch(() => null))),
    ]);
    const entries = data.nodes || [];
    const upstreams = new Map((data.upstreams || []).map(item => [item.id, item]));
    const status = statusLine();
    status.setAttribute('role', 'status');
    const nodeForm = element('form', null, 'v1-net-form');
    const nodeStatus = statusLine();
    nodeStatus.setAttribute('role', 'status');
    const upstream = element('select');
    upstream.name = 'upstream_ref';
    const direct = element('option', '不关联上游（本地直连出口）');
    direct.value = '';
    upstream.append(direct);
    upstreams.forEach(item => {
      const option = element('option', `${item.title} · ${item.protocol}`);
      option.value = item.id;
      option.dataset.kind = item.kind || 'remote_proxy';
      upstream.append(option);
    });
    const upstreamLabel = element('label', '上游引用');
    upstreamLabel.append(upstream);
    const allCountries = countryChoices(countryCodes);
    const regionSearch = field('搜索国家或地区', 'country_search', '', 'search');
    const registerCountry = namedSelect('国家或地区', 'country_code', [
      ['', '请选择国家或地区'], ...allCountries,
    ], '');
    nodeForm.append(upstreamLabel, regionSearch, registerCountry, field('城市（仅配置）', 'city', ''));
    const search = nodeForm.elements.country_search;
    const countrySelect = nodeForm.elements.country_code;
    countrySelect.required = true;
    search.placeholder = '搜索名称或国家码';
    search.addEventListener('keydown', event => {
      if (event.key === 'Enter' && !event.isComposing) {
        event.preventDefault();
        countrySelect.focus();
      }
    });
    search.addEventListener('input', () => {
      const selected = countrySelect.value;
      const query = search.value.trim().toLowerCase();
      const matches = allCountries.filter(([, text]) => text.toLowerCase().includes(query));
      countrySelect.replaceChildren(new Option(matches.length ? '请选择国家或地区' : '没有匹配的国家或地区', ''),
        ...matches.map(([code, text]) => new Option(text, code)));
      countrySelect.value = matches.some(([code]) => code === selected) ? selected : '';
    });
    const create = element('button', '登记出口', 'primary');
    create.type = 'submit';
    const nodeActions = element('div', null, 'v1-actions v1-net-wide');
    nodeActions.append(create);
    nodeForm.append(nodeActions, nodeStatus);
    nodeForm.addEventListener('submit', async event => {
      event.preventDefault();
      if (create.disabled) return;
      const input = Object.fromEntries(new FormData(nodeForm));
      create.disabled = true;
      nodeStatus.classList.remove('is-error');
      nodeStatus.textContent = '正在登记出口…';
      try {
        await netCall('/api/v1/net/admin/egress-nodes', {
          kind: input.upstream_ref ? upstream.selectedOptions[0].dataset.kind : 'local_direct',
          country_code: input.country_code,
          city: input.city,
          upstream_ref: input.upstream_ref,
          capabilities: {tcp: false, udp: false, ipv4: false, ipv6: false},
        });
        nodeDialog.close();
        await refreshSettings('net-egress', 'egress');
      } catch (error) { showError(nodeStatus, error); }
      finally { create.disabled = false; }
    });
    const protocolOf = node => {
      if (node.kind === 'wireguard_peer') return 'WireGuard';
      if (!node.upstream_ref) return '本地直连';
      return upstreams.get(node.upstream_ref)?.protocol || '—';
    };
    const nodes = table(
      ['国家', '协议', '类型', '状态', '实测出口 IP', '公网 IP 类型', 'TCP', 'UDP', '最后检测', '证据', '原因', ''],
      entries.map(node => {
        const probe = element('button', '探测', 'secondary');
        probe.type = 'button';
        if (node.kind === 'wireguard_peer' && !(node.status === 'verified' &&
          node.measured?.ip_family === 'ipv4' && node.measured.tcp_ok)) probe.dataset.guideProbe = '';
        probe.disabled = node.kind === 'wireguard_peer' && !data.wireguard_routing;
        probe.addEventListener('click', async () => {
          probe.disabled = true;
          status.classList.remove('is-error');
          status.textContent = '正在探测出口…';
          try { await netCall(`/api/v1/net/admin/egress-nodes/${node.id}/probe`, {}); }
          catch (error) { probe.disabled = false; showError(status, error); return; }
          window.hopworldNet.show('net-egress');
        });
        const measured = node.measured || {};
        return [
          node.country_code, protocolOf(node), label(node.kind), label(node.status),
          measured.evidence === '实测' ? measured.observed_ip : null,
          label(measured.ip_type || 'unknown'),
          measured.tcp_ok ? '是' : '否', measured.udp_ok ? '是' : '否', measured.ts,
          measured.evidence, measured.reason, probe,
        ];
      }),
    );
    const poolForm = element('form', null, 'v1-net-form');
    const poolCountries = countryChoices([...new Set(entries.map(node => node.country_code))]);
    if (poolCountries.length > 1) poolCountries.unshift(['', '请选择国家或地区']);
    poolForm.append(field('池名称', 'name', ''), namedSelect('国家或地区', 'country_code', poolCountries, '请先登记出口节点'));
    const poolCountry = poolForm.elements.country_code;
    poolForm.elements.name.required = true;
    poolCountry.required = true;
    const mode = element('select');
    mode.name = 'failure_mode';
    [['block', '阻断'], ['same_region', '同地区'], ['allow_other_region', '允许跨地区']].forEach(([value, label]) => {
      const option = element('option', label);
      option.value = value;
      mode.append(option);
    });
    const modeLabel = element('label', '失败模式');
    modeLabel.append(mode);
    const members = element('fieldset', null, 'v1-net-members v1-net-wide');
    members.append(element('legend', '出口成员'));
    const memberNote = element('p', '', 'v1-net-note');
    memberNote.setAttribute('role', 'status');
    members.append(memberNote);
    const memberRows = entries.map(node => {
      const row = element('label', null, 'v1-checkbox v1-net-check');
      const box = element('input');
      box.type = 'checkbox';
      box.name = 'node_id';
      box.value = node.id;
      const title = node.title || upstreams.get(node.upstream_ref)?.title || label(node.kind);
      const protocol = protocolOf(node);
      const measured = node.measured || {};
      const ip = measured.evidence === '实测' && measured.observed_ip ? measured.observed_ip : '暂无实测 IP';
      const description = title === protocol ? title : `${title} · ${protocol}`;
      row.append(box, element('span', `${description} · ${node.country_code} · ${ip} · ${label(node.status)}`));
      members.append(row);
      return {row, box, country: node.country_code};
    });
    const save = element('button', '创建出口池', 'primary');
    save.type = 'submit';
    let saving = false;
    const poolStatus = statusLine();
    poolStatus.setAttribute('role', 'status');
    const poolActions = element('div', null, 'v1-actions v1-net-wide');
    poolActions.append(save);
    poolForm.append(modeLabel, members, poolActions, poolStatus);
    function updateMembers(reset) {
      const country = poolCountry.value;
      memberNote.textContent = !entries.length ? '登记出口节点后即可创建出口池。' : !country ? '选择国家或地区后即可勾选成员。' : '';
      memberNote.hidden = !memberNote.textContent;
      save.disabled = saving || !country;
      memberRows.forEach(({row, box, country: memberCountry}) => {
        const sameCountry = memberCountry === country;
        row.hidden = box.disabled = !country || (!sameCountry && mode.value !== 'allow_other_region');
        if (reset) box.checked = sameCountry;
      });
    }
    poolCountry.addEventListener('change', () => updateMembers(true));
    mode.addEventListener('change', () => updateMembers(false));
    updateMembers(true);
    poolForm.addEventListener('submit', async event => {
      event.preventDefault();
      if (saving) return;
      const formData = new FormData(poolForm);
      const selected = formData.getAll('node_id');
      if (!selected.length) {
        showError(poolStatus, new Error('请至少勾选一个出口成员。'));
        memberRows.find(({box}) => !box.disabled)?.box.focus();
        return;
      }
      const input = Object.fromEntries(formData);
      saving = true;
      save.disabled = true;
      try {
        if (input.failure_mode === 'allow_other_region' && !await confirmDanger(
          '允许跨地区容灾', '只有管理员和客户端都明确授权时，故障才可以离开原国家。默认不会跨国家，也不会改走直连。',
        )) return;
        poolStatus.classList.remove('is-error');
        poolStatus.textContent = '正在创建出口池…';
        await netCall('/api/v1/net/admin/egress-pools', {
          name: input.name,
          country_code: input.country_code,
          failure_mode: input.failure_mode,
          node_ids: selected,
          confirm: input.failure_mode === 'allow_other_region',
        });
        poolDialog.close();
        await refreshSettings('net-egress', 'egress-pool');
      } catch (error) { showError(poolStatus, error); }
      finally {
        saving = false;
        save.disabled = !poolCountry.value;
      }
    });
    const nodeCard = card('出口节点', '城市是配置标签，不是实测位置。TCP 成功不会被当成 UDP 可用。');
    nodeCard.id = 'v1-guide-egress';
    nodeCard.tabIndex = -1;
    const nodeDialog = netSettingsDialog(nodeCard, 'egress', '登记出口', nodeForm);
    nodeCard.append(status, nodes);
    const poolCard = card('出口池');
    const poolDialog = netSettingsDialog(poolCard, 'egress-pool', '创建出口池', poolForm);
    poolCard.append(table(
      ['名称', '国家', '失败模式', '节点数'],
      (data.pools || []).map(pool => [pool.name, pool.country_code, label(pool.failure_mode), (pool.node_ids || []).length]),
    ));
    const records = element('a', '出口调度记录');
    records.href = '#net-acceleration';
    nodeCard.append(records);
    root.replaceChildren(nodeCard, poolCard);
    const [ipam, devices, peers, interfaces] = guideData;
    if (ipam && devices && peers) {
      root.prepend(connectionGuide('net-egress', ipam, devices, data, peers, interfaces?.interfaces));
    } else {
      const guide = card('从零到连通', '部分进度暂时无法读取。请在虚拟 IP 管理查看完整步骤。');
      guide.append(ipSetupLink('前往虚拟 IP 管理', 'net-ip'));
      root.prepend(guide);
    }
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
    const fallback = element('select');
    fallback.name = 'fallback';
    const fallbackLabel = element('label', '故障处理');
    fallbackLabel.append(fallback);
    form.append(element('label', '设备'), element('label', '出口池'), routeLabel, fallbackLabel);
    form.children[0].append(device);
    form.children[1].append(pool);
    const failureModes = ['block', 'same_region', 'allow_other_region'];
    function updateFallback() {
      const selected = (egress.pools || []).find(item => item.id === pool.value);
      const limit = route.value === 'router_gateway' && selected ? failureModes.indexOf(selected.failure_mode) : 0;
      fallback.replaceChildren(...failureModes.slice(0, Math.max(0, limit) + 1).map(value => {
        const option = element('option', label(value));
        option.value = value;
        return option;
      }));
      pool.disabled = route.value === 'client_direct' || !(egress.pools || []).length;
      fallback.disabled = route.value === 'client_direct';
    }
    pool.addEventListener('change', updateFallback);
    route.addEventListener('change', updateFallback);
    updateFallback();
    const save = element('button', '保存策略版本', 'primary');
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
      const selected = (egress.pools || []).find(item => item.id === input.egress_pool_id);
      if (!current) return;
      if (input.route_mode === 'router_gateway' && !selected) {
        showError(status, new Error('路由器网关需要选择一个出口池'));
        return;
      }
      if (input.fallback === 'allow_other_region' && !await confirmDanger(
        '允许跨地区容灾', '同地区出口不可用时，此设备可使用池内已验证的其他地区出口。',
      )) return;
      save.disabled = true;
      status.classList.remove('is-error');
      status.textContent = '正在保存策略…';
      try {
        await netCall('/api/v1/net/admin/policies', {
          device_id: current.id,
          country_code: selected ? selected.country_code : null,
          egress_pool_id: selected ? selected.id : null,
          route_mode: input.route_mode,
          fallback: input.fallback || 'block',
          expected_revision: current.revision,
        });
        window.hopworldNet.show('net-policy');
      } catch (error) {
        showError(status, error);
        save.disabled = false;
      }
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
    const policyCard = card('策略版本', egress.wireguard_routing
      ? '网关策略需要已绑定的 IPv4 WireGuard 设备和实测出口。未验证的流量会被阻断。'
      : '保存与回滚会更新控制面的策略版本。当前网关未启用公网转发。');
    policyCard.append(form, preview);
    root.replaceChildren(policyCard);
  }

  async function renderIdentity(root) {
    const [data, wireguard] = await Promise.all([
      netCall('/api/v1/net/admin/devices'),
      netCall('/api/v1/net/admin/wireguard/peers').catch(() => ({peers: []})),
    ]);
    const peerCounts = new Map();
    for (const peer of wireguard.peers) {
      if (peer.device_id) peerCounts.set(peer.device_id, (peerCounts.get(peer.device_id) || 0) + 1);
    }
    const status = statusLine();
    const pairing = element('button', '生成一次性配对码', 'primary');
    pairing.id = 'v1-guide-pair';
    pairing.type = 'button';
    pairing.addEventListener('click', async () => {
      try {
        const created = await netCall('/api/v1/net/pairings', {});
        status.classList.remove('is-error');
        status.textContent = `配对码 ${created.code}，${created.expires_at} 前有效。关闭后不再显示。`;
      } catch (error) { showError(status, error); }
    });
    const rows = table(
      ['设备', '平台', '状态', '身份', '地址', '地址证据', '出口 IP / 地区', '出口证据', 'DNS', '最近在线', 'WireGuard', ''],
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
        const peerCount = peerCounts.get(device.id);
        const peers = peerCount ? element('a', peerCount + ' 个绑定') : null;
        if (peers) peers.href = '#net-wireguard';
        return [
          device.name, device.platform, label(device.status), label(device.assignment_kind), device.address, device.address_evidence,
          device.egress && (device.egress.observed_ip || device.egress.country_code), device.egress && device.egress.evidence,
          label(device.dns), device.last_seen_at, peers, revoke,
        ];
      }),
    );
    const identityActions = element('div', null, 'v1-actions');
    identityActions.append(ipSetupLink('返回连通引导', 'net-ip'));
    identityActions.append(pairing);
    const identityCard = card('设备身份', '配对码只显示一次。撤销后设备令牌立即失效，租约进入隔离期。');
    identityCard.append(identityActions, status, rows);
    root.replaceChildren(identityCard);
  }

  const qualityApi = '/api/v1/net/admin/quality';
  const statusLabels = {
    unknown: '未知', probing: '检测中 / 样本不足', healthy: '健康', degraded: '降级',
    unavailable: '不可用', recovering: '恢复观察', disabled: '已停用', unsupported: '暂不支持',
    auth_failed: '鉴权失败', stale: '已过期', success: '成功', failed: '失败', missing: '缺测或不可测',
  };
  const segmentLabels = {
    router_to_upstream: 'L1 · Router → 上游入口',
    proxy_handshake: 'L2 · 指定代理通道',
    proxy_to_trusted_target: 'L3 · 代理 → 受控 HTTPS 目标',
    proxy_to_trusted_udp: 'L3 · 代理 → 受控 UDP 回显',
  };
  const qualityWindows = {'5min': '5 分钟', '1h': '1 小时', '24h': '24 小时', '7d': '7 天', '30d': '30 天'};
  const confidenceLabels = {low: '低', medium: '中', high: '高', insufficient_data: '样本不足'};
  const qualityDate = value => value ? new Date(value).toLocaleString() : '—';
  const number = value => Number.isFinite(value) ? value.toFixed(1) : '—';
  const ratio = value => Number.isFinite(value) ? (100 * value).toFixed(1) + '%' : '—';
  const capability = value => value == null ? '未知' : value ? '可用' : '不可用';
  const qualitySettings = {
    interval_seconds: '探测间隔（秒）', ttl_seconds: '样本有效期（秒）', rtt_limit_ms: 'P95 上限（毫秒）',
    jitter_limit_ms: '抖动上限（毫秒）', timeout_limit: '超时率上限（0–1）', success_min: '成功率下限（0–1）',
    minimum_gain: '最小评分差', cooldown_seconds: '切换冷却（秒）', max_switches: '15 分钟内最大优化切换次数',
  };

  function qualitySelect(label, name, options, selected) {
    const wrap = element('label', label);
    const select = element('select');
    select.name = name;
    for (const [value, title] of Object.entries(options)) {
      const option = element('option', title);
      option.value = value;
      select.append(option);
    }
    if (selected !== undefined) select.value = selected;
    wrap.append(select);
    return wrap;
  }

  function qualityButton(label, action) {
    const button = element('button', label, 'secondary');
    button.type = 'button';
    button.addEventListener('click', action);
    return button;
  }

  function qualityStatus() {
    const status = statusLine();
    status.setAttribute('role', 'status');
    return status;
  }

  async function renderQuality(root) {
    const data = await netCall(qualityApi + '/summary');
    const overview = card('路径观测', '本机 Router 探针按链路分段记录。样本超出有效期后转为过期。');
    const toolbar = element('div', null, 'v1-quality-actions');
    const upstreamLink = element('a', '查看上游节点健康');
    upstreamLink.href = '#net-upstream-health';
    toolbar.append(qualityButton('刷新', () => window.hopworldNet.show('net-quality')), upstreamLink);
    overview.append(toolbar, table(['节点状态', '节点数'],
      Object.entries(data.statuses).map(([state, count]) => [statusLabels[state] || state, count])),
      table(['探测段', '结果', '路径数'],
        data.segments.map(item => [segmentLabels[item.segment], statusLabels[item.outcome] || item.outcome, item.count])),
      element('p', '汇总时间 ' + qualityDate(data.as_of), 'v1-net-note'));
    if (data.paths.length) overview.append(table(['监测路径', '阶段 / 地址族', 'P50 / P95（ms）', '抖动（ms）',
      '探测超时率', 'UDP 回显丢包率', '评分', '最近检测'], data.paths.map(path => {
      const metrics = path.metrics;
      return [path.title, segmentLabels[metrics.segment] + ' / ' + (metrics.ip_family || '未知'),
        [metrics.rtt_p50_ms, metrics.rtt_p95_ms].map(number).join(' / '), number(metrics.jitter_ms),
        ratio(metrics.probe_timeout_ratio), ratio(path.udp_metrics?.packet_loss_ratio),
        number(metrics.score), qualityDate(metrics.observed_at)];
    })));

    const settings = card('监测与调度设置', data.config.target_configured ?
      '受控 HTTPS 回显端点已配置。' : '服务尚未配置受控 HTTPS 回显端点，定时探测暂停。');
    if (data.config.udp_target_configured) settings.append(element('p', '受控 UDP 回显端点已配置。', 'v1-net-note'));
    settings.append(element('p', data.config.dataplane_available
      ? 'WireGuard IPv4 转发已启用。'
      : 'WireGuard IPv4 转发待启用。', 'v1-net-note'));
    const form = element('form', null, 'v1-net-form');
    for (const [key, label] of Object.entries({enabled: '开启上游健康监测', auto_switch_enabled: '授权智能自动切换'})) {
      const wrap = element('label', null, 'v1-net-check');
      const box = element('input');
      box.type = 'checkbox';
      box.name = key;
      box.checked = data.config[key];
      wrap.append(box, document.createTextNode(label));
      form.append(wrap);
    }
    for (const [key, label] of Object.entries(qualitySettings)) {
      const wrap = field(label, key, data.config[key], 'number');
      const input = wrap.querySelector('input');
      input.required = true;
      input.step = ['timeout_limit', 'success_min'].includes(key) ? '0.01' : '1';
      form.append(wrap);
    }
    const status = qualityStatus();
    const save = element('button', '保存设置', 'primary');
    save.type = 'submit';
    form.append(save, status);
    let revision = data.config.revision;
    form.addEventListener('submit', async event => {
      event.preventDefault();
      save.disabled = true;
      status.classList.remove('is-error');
      try {
        const payload = {revision};
        for (const key of Object.keys(qualitySettings)) payload[key] = form.elements[key].valueAsNumber;
        for (const key of ['enabled', 'auto_switch_enabled']) payload[key] = form.elements[key].checked;
        const config = await netCall(qualityApi + '/config', payload, 'PUT');
        revision = config.revision;
        status.textContent = '已保存';
      } catch (error) { showError(status, error); }
      finally { save.disabled = false; }
    });
    settings.append(form);
    root.replaceChildren(overview, settings);
  }

  async function renderUpstreamHealth(root) {
    const board = card('上游节点列表', '当前指标使用最近 15 分钟的可比样本。所选时间范围应用于详情趋势。');
    const form = element('form', null, 'v1-net-form');
    const range = qualitySelect('时间范围', 'range', qualityWindows);
    range.querySelector('select').value = '1h';
    form.append(field('搜索名称', 'q', '', 'search'), field('配置国家', 'country', ''),
      field('来源标识', 'source', ''),
      qualitySelect('协议', 'protocol', {'': '全部', vless: 'VLESS', vmess: 'VMess', trojan: 'Trojan', ss: 'Shadowsocks',
        hysteria2: 'Hysteria 2', hy2: 'Hysteria 2 (hy2)', tuic: 'TUIC', http: 'HTTP', https: 'HTTPS', socks: 'SOCKS', socks5: 'SOCKS5', anytls: 'AnyTLS'}),
      qualitySelect('探测内核', 'core', {'': '全部', 'xray-core': 'Xray', 'sing-box': 'sing-box', mihomo: 'mihomo',
        hysteria2: 'Hysteria 2', 'shadowsocks-rust': 'shadowsocks-rust', 'tuic-server': 'TUIC'}),
      qualitySelect('状态', 'status', {'': '全部', ...Object.fromEntries(Object.entries(statusLabels).slice(0, 10))}),
      qualitySelect('排序', 'sort', {'': '默认', rtt_ms: '延迟', jitter_ms: '抖动', packet_loss_ratio: '真实丢包率', score: '评分'}),
      range);
    const submit = element('button', '筛选 / 刷新', 'primary');
    submit.type = 'submit';
    form.append(submit);
    const results = element('div');
    const detail = element('div');
    const status = qualityStatus();
    board.append(form, status, results);
    root.replaceChildren(board, detail);
    let request = 0;
    async function page(offset = 0) {
      const requestId = ++request;
      const query = new URLSearchParams(Object.entries(Object.fromEntries(new FormData(form))).filter(([, value]) => value));
      const window = query.get('range');
      query.set('limit', '20');
      query.set('offset', String(offset));
      status.classList.remove('is-error');
      status.textContent = '正在读取节点…';
      try {
        const data = await netCall(qualityApi + '/upstreams?' + query);
        if (requestId !== request) return;
        const grid = table(['节点 / 来源', '配置 / 实测国家', '内核 / 协议', '延迟 / P50 / P95（ms）',
          '抖动（ms）', 'UDP 回显丢包率', '探测超时率', '连接 / HTTPS 成功率', 'TCP / UDP / IP',
          '评分 / 置信度', '状态 / 检测时间'], data.upstreams.map(row => {
          const m = row.metrics;
          const checking = qualityButton('详情', () => renderUpstreamDetail(detail, row.node_id, window));
          checking.setAttribute('aria-label', row.title + '的详情');
          const identity = element('div', null, 'v1-quality-node');
          identity.append(element('strong', row.title),
            element('small', row.sources.map((name, index) => name + ' [' + row.source_ids[index] + ']').join('、')), checking);
          return [
            identity,
            (row.egresses.map(egress => egress.country_code).join('、') || '—') + ' / ' + (row.exit.verified_country_code || '未知'),
            (row.core || '—') + ' / ' + row.protocol,
            [m.rtt_ms, m.rtt_p50_ms, m.rtt_p95_ms].map(number).join(' / '),
            number(m.jitter_ms) + (Number.isFinite(m.jitter_ms) ? (m.measurement_layer === 'application' ? ' · 应用层' : ' · 连接层') : ''),
            ratio(row.udp_metrics?.packet_loss_ratio), ratio(m.probe_timeout_ratio),
            ratio(m.connect_success_ratio) + ' / ' + ratio(m.http_success_ratio),
            capability(row.tcp_ok) + ' / ' + capability(row.udp_ok) + ' / ' + (m.ip_family || '未知'),
            number(m.score) + ' / ' + confidenceLabels[m.confidence],
            (statusLabels[row.status] || row.status) + ' · ' + qualityDate(row.last_checked_at),
          ];
        }));
        grid.tabIndex = 0;
        grid.setAttribute('aria-label', '上游监测结果，可横向滚动');
        const nav = element('div', null, 'v1-quality-actions');
        if (offset) nav.append(qualityButton('上一页', () => page(Math.max(0, offset - 20))));
        if (offset + 20 < data.total) nav.append(qualityButton('下一页', () => page(offset + 20)));
        results.replaceChildren(grid, nav);
        status.textContent = data.total ? '显示 ' + (offset + 1) + '–' + Math.min(offset + 20, data.total) + '，共 ' + data.total + ' 个节点' : '暂无匹配节点';
      } catch (error) { if (requestId === request) showError(status, error); }
    }
    form.addEventListener('submit', event => { event.preventDefault(); page(); });
    await page();
  }

  function qualityTrend(points, field, label, format) {
    const figure = element('figure', null, 'v1-quality-trend');
    figure.append(element('figcaption', label));
    const values = points.map(point => field === 'rtt_p50_ms' ? point[field] ?? point.rtt_ms : point[field]);
    const present = values.filter(Number.isFinite);
    if (!present.length) {
      figure.append(element('p', '缺测'));
      return figure;
    }
    const canvas = element('canvas');
    canvas.width = 400;
    canvas.height = 100;
    const first = points[0].started_at;
    const last = points.at(-1).started_at;
    canvas.setAttribute('role', 'img');
    canvas.setAttribute('aria-label', label + '，观测 ' + present.length + ' 个时间窗，范围 ' +
      format(Math.min(...present)) + ' 到 ' + format(Math.max(...present)));
    const context = canvas.getContext('2d');
    const max = Math.max(...present, 0.01);
    const start = new Date(first).getTime(), duration = Math.max(new Date(last).getTime() - start, 1);
    context.strokeStyle = context.fillStyle = getComputedStyle(canvas).color || '#5379c9';
    context.lineWidth = 2;
    let previous = null;
    points.forEach((point, index) => {
      if (!Number.isFinite(values[index])) { previous = null; return; }
      const at = new Date(point.started_at).getTime();
      const x = 8 + 384 * (at - start) / duration;
      const y = 92 - 84 * values[index] / max;
      if (previous && at - previous[2] <= (point.window_seconds || 60) * 2000) {
        context.beginPath();
        context.moveTo(previous[0], previous[1]);
        context.lineTo(x, y);
        context.stroke();
      }
      context.fillRect(x - 2, y - 2, 4, 4);
      previous = [x, y, at];
    });
    figure.append(canvas, element('p', qualityDate(first) + ' – ' + qualityDate(last), 'v1-net-note'));
    return figure;
  }

  async function renderUpstreamDetail(root, nodeId, range) {
    const url = qualityApi + '/upstreams/' + encodeURIComponent(nodeId);
    const pane = element('div');
    const status = qualityStatus();
    status.textContent = '正在读取详情…';
    pane.append(status);
    root.replaceChildren(pane);
    try {
      const [node, events] = await Promise.all([netCall(url), netCall(url + '/events?limit=20')]);
      if (!pane.isConnected) return;
      const section = card(node.title, '分段证据以最新一次检测为准。历史趋势按探针、阶段、出口路径和地址族分开。');
      const actions = element('div', null, 'v1-quality-actions');
      const run = qualityButton('立即检测', async () => {
        run.disabled = true;
        try {
          const {task_id} = await netCall(url + '/probe', {});
          for (let i = 0; i < 45 && pane.isConnected && !root.closest('[data-v1-view]')?.hidden; i++) {
            const job = await netCall(qualityApi + '/probes/' + encodeURIComponent(task_id));
            if (job.status === 'done' || job.status === 'failed') {
              await renderUpstreamDetail(root, nodeId, range);
              return;
            }
            status.textContent = job.status === 'running' ? '检测中…' : '已排队…';
            await new Promise(resolve => setTimeout(resolve, 2000));
          }
          status.textContent = '任务仍可在详情中查看。';
        } catch (error) { showError(status, error); }
        finally { run.disabled = false; }
      });
      run.disabled = !node.enabled;
      actions.append(run, qualityButton('关闭详情', () => pane.remove()));
      section.append(actions, status, table(['状态', 'IPv4 出口', 'IPv6 出口', '实测国家', '核验时间'],
        [[statusLabels[node.status] || node.status, node.exit.observed_exit_ipv4, node.exit.observed_exit_ipv6,
          node.exit.verified_country_code || '未知', qualityDate(node.exit.verified_at)]]),
        table(['链路阶段', '入口 IP', '地址族', '耗时（ms）', '结果', '指定出站已验证'],
          node.stages.map(stage => [segmentLabels[stage.segment], stage.entry_ip, stage.ip_family, number(stage.rtt_ms),
            stage.success ? '成功' : stage.error_code, stage.route_verified ? '是' : '—'])));
      const trends = card('质量趋势', '绿为成功，黄为降级，红为失败，灰为缺测。应用层超时率与 UDP 回显丢包率各自记录。');
      const history = new Map([...node.history_paths, ...node.stages].map(stage => [stage.path_id, stage]));
      const paths = Object.fromEntries([...history.values()].map(stage => [stage.path_id,
        segmentLabels[stage.segment] + ' · ' + (stage.ip_family || '地址族未知') + ' · ' + qualityDate(stage.started_at)]));
      const pathField = qualitySelect('链路', 'path', paths);
      const select = pathField.querySelector('select');
      if (node.path_id) select.value = node.path_id;
      const plots = element('div');
      let version = 0;
      async function readSeries(offset = 0) {
        const reading = ++version;
        const file = await netCall(url + '/series?' + new URLSearchParams({range, path_id: select.value, limit: '24', offset}));
        if (reading !== version) return;
        const points = file.points;
        const graphs = element('div', null, 'v1-quality-charts');
        plots.replaceChildren(qualityTimeline(points, file.resolution_seconds), graphs);
        const series = [
          ['rtt_p50_ms', '延迟 / P50（ms）', number], ['rtt_p95_ms', 'P95 延迟（ms）', number],
          ['jitter_ms', '抖动（ms）', number], ['packet_loss_ratio', '真实丢包率', ratio],
          ['probe_timeout_ratio', '探测超时率', ratio], ['connect_success_ratio', '连接成功率', ratio],
        ];
        for (const [key, label, formatter] of series) graphs.append(qualityTrend(points, key, label, formatter));
        plots.append(table(['时间', '结果', '测量层', '样本数', 'P50（ms）', 'P95（ms）', '抖动（ms）', '超时率'],
          points.map(point => [
            qualityDate(point.started_at), qualityTimelineStatus(point),
            {application: '应用层', connection: '连接层', transport: '传输层'}[point.measurement_layer], point.sample_count,
            number(point.rtt_p50_ms ?? point.rtt_ms), number(point.rtt_p95_ms), number(point.jitter_ms), ratio(point.probe_timeout_ratio),
          ])));
        const pages = element('div', null, 'v1-quality-actions');
        const read = start => readSeries(start).catch(error => showError(status, error));
        if (offset) pages.append(qualityButton('较新窗口', () => read(Math.max(0, offset - 24))));
        if (file.has_more) pages.append(qualityButton('较早窗口', () => read(offset + 24)));
        plots.append(pages);
      }
      select.addEventListener('change', () => readSeries().catch(error => showError(status, error)));
      status.textContent = node.pending_task_id ? '检测任务处理中' : '';
      const records = card('检测与诊断记录', '这里显示该节点的管理员检测记录。');
      records.append(table(['时间', '事件', '操作者'], events.events.map(event =>
        [qualityDate(event.ts), event.action, event.actor])));
      if (select.options.length) {
        trends.append(pathField, plots);
        await readSeries();
      } else {
        trends.append(element('p', '暂无可用趋势'));
      }
      pane.replaceChildren(section, trends, records);
      section.querySelector('h2').tabIndex = -1;
      section.querySelector('h2').focus();
    } catch (error) { showError(status, error); }
  }

  function qualityTimelineStatus(point) {
    const state = point.status || (point.success ? 'success' : point.rtt_ms == null && [
      'unsupported', 'udp_unsupported', 'udp_unverified', 'core_unavailable', 'target_not_configured', 'core_start_failed',
    ].includes(point.error_code) ? 'missing' : 'failed');
    const label = element('span', statusLabels[state] || state, 'v1-quality-state');
    label.dataset.state = state;
    return label;
  }

  function qualityTimeline(points, resolution) {
    const bar = element('div', null, 'v1-quality-timeline');
    if (!resolution || !points.length) return bar;
    bar.setAttribute('role', 'list');
    bar.setAttribute('aria-label', '历史质量时间窗');
    const latest = Date.parse(points.at(-1).started_at);
    const windows = new Map(points.map(point => [Date.parse(point.started_at), point]));
    for (let index = 23; index >= 0; index--) {
      const date = latest - index * resolution * 1000;
      const marker = qualityTimelineStatus(windows.get(date) || {status: 'missing'});
      const label = qualityDate(new Date(date).toISOString()) + ' · ' + marker.textContent;
      marker.textContent = '';
      marker.title = label;
      marker.setAttribute('role', 'listitem');
      marker.setAttribute('aria-label', label);
      bar.append(marker);
    }
    return bar;
  }

  async function renderAccelerationRecords(root) {
    const [data, policy] = await Promise.all([
      netCall('/api/v1/net/acceleration/events?limit=50'),
      netCall('/api/v1/net/admin/policies'),
    ]);
    const records = card('出口调度记录', '记录来自网络策略与探测的审计日志。');
    records.append(table(['时间', '事件', '对象', '详情'], data.events.map(event =>
      [qualityDate(event.ts), event.action, event.target, JSON.stringify(event.details_redacted)])));
    const advisory = card('设备出口', '同国 WireGuard 出口可在复查后切换。代理出口显示评分建议。');
    const devices = (policy.devices || []).filter(device => device.route_mode === 'router_gateway' && device.status === 'active');
    const field = qualitySelect('设备', 'device_id',
      Object.fromEntries([['', '请选择设备'], ...devices.map(device => [device.id, device.name])]));
    const select = field.querySelector('select');
    const result = element('div');
    const status = qualityStatus();
    let revision = 0;
    select.addEventListener('change', async () => {
      const request = ++revision;
      status.classList.remove('is-error');
      status.textContent = select.value ? '正在计算建议…' : '';
      result.replaceChildren();
      if (!select.value) return;
      try {
        const deviceId = select.value;
        const query = new URLSearchParams({device_id: deviceId});
        const [data, paths] = await Promise.all([
          netCall('/api/v1/net/acceleration/recommendation?' + query),
          netCall('/api/v1/net/acceleration/paths?' + query),
        ]);
        if (revision !== request) return;
        status.textContent = '';
        const wireGuard = paths.paths.filter(path => path.kind === 'wireguard_peer');
        if (wireGuard.length) {
          result.append(table(['WireGuard 出口', '核验状态', '当前策略', '操作'], wireGuard.map(path => {
            const button = qualityButton('切换到此出口', async () => {
              if (!await confirmDanger('切换 WireGuard 出口', '切换前会复查此出口，现有连接可能中断。')) return;
              if (request !== revision) return;
              button.disabled = true;
              status.classList.remove('is-error');
              status.textContent = '正在复查并切换…';
              try {
                const switched = await netCall('/api/v1/net/admin/acceleration/switch', {
                  device_id: deviceId, node_id: path.egress_id, expected_revision: paths.revision, confirm: true,
                });
                if (switched.applied) window.hopworldNet.show('net-acceleration');
              } catch (error) {
                if (request === revision) { showError(status, error); button.disabled = false; }
              }
            });
            button.disabled = !path.switch_eligible;
            return [path.egress_id, path.route_verified ? '已核验' : '待核验',
              data.current_egress_id === path.egress_id ? '当前出口' : '候选出口', button];
          })));
        } else {
          result.append(table(['候选出口', '策略版本', '评分差', '原因', '执行状态'], [
            [data.candidate_egress_id, data.policy_revision, number(data.score_delta), data.reason, '建议'],
          ]));
        }
        if (Object.keys(data.excluded).length) result.append(table(['排除出口', '原因'], Object.entries(data.excluded)));
      } catch (error) { if (revision === request) showError(status, error); }
    });
    advisory.append(field, status, result);
    root.replaceChildren(advisory, records);
  }

  async function renderWireGuard(root) {
    const admin = '/api/v1/net/admin/wireguard';
    const compactTable = (headers, rows) => table(headers, rows, true);
    const [caps, {interfaces}, {peers}, ipam] = await Promise.all([
      netCall('/api/v1/net/wireguard/capabilities'), netCall(admin + '/interfaces'),
      netCall(admin + '/peers'), netCall('/api/v1/net/admin/ip-pools'),
    ]);
    const backends = {'auto': '自动选择', 'kernel_wireguard': 'Linux 内核态', 'wireguard_go': 'wireguard-go 用户态'};
    const stateLabels = {disabled: '草稿', stopped: '已停止', running: '运行中', degraded: '异常', unknown: '未知'};
    const info = card('K7 · WireGuard', caps.reason);
    info.id = 'v1-guide-wireguard';
    info.tabIndex = -1;
    const status = statusLine();
    status.setAttribute('role', 'status');
    status.tabIndex = -1;
    const notify = error => { showError(status, error); status.focus(); };
    const userspace = caps.backends.wireguard_go;
    const missing = [];
    if (userspace.executable === false) missing.push('未安装 wireguard-go');
    if (userspace.tun === false) missing.push('/dev/net/tun 不可读写');
    if (!caps.isolated_namespace) missing.push('K7 隔离运行环境未就绪');
    else if (!['wg', 'ip', 'nft'].every(tool => caps.tools?.[tool])) missing.push('缺少 wg、ip 或 nft');
    info.append(compactTable(['后端', '主机检查'], [
      [backends.kernel_wireguard, caps.backends.kernel_wireguard.eligible ? '启动时核验' : '缺少运行条件'],
      [backends.wireguard_go, userspace.eligible ? '可尝试启动' : missing.join('；') || '请检查 K7 后台服务'],
    ]), element('p', '管理接入隧道、上游和设备绑定。出口验证在「出口 IP 池」中执行。', 'v1-net-note'), status);
    info.append(ipSetupLink('继续连通引导', 'net-ip'));
    if (caps.platform === 'Linux' && !userspace.eligible) {
      const installPath = admin + '/userspace-install';
      const installation = await netCall(installPath).catch(() => ({state: 'unavailable'}));
      const install = element('button', installation.state === 'installing' ? '查看安装进度' : '安装用户态后端', 'secondary');
      install.type = 'button';
      install.disabled = installation.state === 'unavailable';
      info.querySelector('.v1-panel-head').append(install);
      if (install.disabled) {
        status.textContent = '当前 K7 安装尚未注册页面安装服务。初次启用或升级 K7 系统服务时会注册此权限。';
      }
      install.addEventListener('click', async () => {
        install.disabled = true;
        try {
          let current = await netCall(installPath);
          if (current.state !== 'installing') {
            if (!await confirmDanger('安装用户态后端', '服务器将通过 APT 安装 wireguard-go 并检查 TUN。此操作不会重启 Router。')) return;
            current = await netCall(installPath, {confirm: true});
          }
          status.classList.remove('is-error');
          status.textContent = '正在安装 wireguard-go…';
          for (let attempt = 0; attempt < 90 && info.isConnected; attempt++) {
            await new Promise(resolve => setTimeout(resolve, 2000));
            current = await netCall(installPath);
            if (current.state === 'installing') continue;
            if (current.state === 'failed') throw new Error('APT 安装失败，请检查服务器的软件源或系统安装服务日志。');
            const latest = await netCall('/api/v1/net/wireguard/capabilities');
            if (!latest.backends.wireguard_go.eligible) {
              throw new Error('安装服务已结束，但用户态后端尚未就绪。请复查页面中的主机条件。');
            }
            await window.hopworldNet.show('net-wireguard');
            return;
          }
          status.textContent = '安装仍在进行，请稍后刷新 WireGuard 页面查看结果。';
        } catch (error) { notify(error); }
        finally { install.disabled = false; }
      });
    }
    const button = (label, action, disabled = false, reportError = notify) => {
      const node = element('button', label);
      node.type = 'button';
      node.disabled = disabled;
      node.addEventListener('click', async () => {
        node.disabled = true;
        try { await action(); } catch (error) { reportError(error); }
        finally { node.disabled = disabled; }
      });
      return node;
    };
    const reload = () => renderWireGuard(root);
    const list = card('接口', '修改监听端口或后端后，应用配置会中断这个接口的现有会话。');
    list.append(compactTable(['接口', '角色', '后端', 'UDP 端口', '运行状态', '操作'], interfaces.map(item => {
      const controls = element('div', null, 'v1-component-actions');
      const uri = admin + '/interfaces/' + encodeURIComponent(item.id);
      const stopped = item.actual_state === 'disabled' || item.actual_state === 'stopped';
      const apply = button('应用', async () => {
        if (!await confirmDanger('应用 WireGuard 接口', '应用可能中断这个接口的会话。')) return;
        await netCall(uri + '/apply', {confirm: true});
        await reload();
      }, caps.management_only);
      if (item.actual_state !== 'running') apply.dataset.guideApply = item.role;
      controls.append(apply);
      controls.append(button('重启', async () => {
        if (!await confirmDanger('重启 WireGuard 接口', '当前接口的会话将重新握手。')) return;
        await netCall(uri + '/restart', {confirm: true});
        await reload();
      }, stopped || caps.management_only));
      controls.append(button('停止', async () => {
        if (!await confirmDanger('停止 WireGuard 接口', '当前接口的会话将断开。')) return;
        await netCall(uri + '/stop', {confirm: true});
        await reload();
      }, stopped || caps.management_only));
      controls.append(button('编辑', () => {
        const edit = element('form', null, 'v1-net-form');
        const port = field('UDP 监听端口', 'listen_port', item.listen_port, 'number');
        port.querySelector('input').required = true;
        port.querySelector('input').min = item.role === 'inbound_gateway' ? '1' : '0';
        port.querySelector('input').max = '65535';
        if (item.role === 'inbound_gateway' && caps.published_udp_port) {
          port.querySelector('input').readOnly = true;
          port.querySelector('input').value = caps.published_udp_port;
        }
        edit.append(qualitySelect('后端', 'backend', backends, item.backend), port);
        if (item.role === 'inbound_gateway') edit.append(field('公布入口（含端口）', 'endpoint', item.endpoint));
        const save = element('button', '保存配置');
        edit.append(save);
        edit.addEventListener('submit', async event => {
          event.preventDefault();
          save.disabled = true;
          try {
            if (!await confirmDanger('保存 WireGuard 配置', '保存后可在接口列表应用新配置。')) return;
            const data = Object.fromEntries(new FormData(edit));
            await netCall(uri, {...data, listen_port: Number(data.listen_port), confirm: true, revision: item.revision}, 'PATCH');
            await reload();
          } catch (error) { notify(error); }
          finally { save.disabled = false; }
        });
        controls.replaceChildren(edit);
      }));
      controls.append(button('删除', async () => {
        if (!await confirmDanger('删除 WireGuard 接口', '草稿、配置修订和此接口的 Peer 将被删除。')) return;
        await netCall(uri + '/delete', {confirm: true});
        await reload();
      }, item.desired_state === 'running'));
      return [item.name, item.role === 'inbound_gateway' ? '接入网关' : '上游出口',
        backends[item.runtime.backend || item.backend], item.runtime.port || item.listen_port || '自动',
        stateLabels[item.actual_state] || item.actual_state, controls];
    })));
    const form = element('form', null, 'v1-net-form');
    const gatewayStatus = statusLine();
    gatewayStatus.setAttribute('role', 'status');
    const ipNetworks = Object.fromEntries((ipam.networks || []).map(item => [item.id, item.name]));
    form.append(qualitySelect('虚拟网络', 'network_id', {'': '请选择虚拟网络', ...ipNetworks}),
      qualitySelect('后端', 'backend', backends), field('UDP 监听端口', 'listen_port', 51820, 'number'),
      field('公布入口（域名或 IP，含端口）', 'endpoint'));
    const create = element('button', '保存网关草稿');
    const gatewayActions = element('div', null, 'v1-actions v1-net-wide');
    gatewayActions.append(create);
    form.append(element('p', '选择虚拟 IP 管理中已有的虚拟网络。保存草稿后，在接口列表点「应用」。', 'v1-net-note v1-net-wide'),
      gatewayActions, gatewayStatus);
    form.querySelectorAll('input, select').forEach(input => { input.required = true; });
    form.querySelector('[name="listen_port"]').min = '1';
    form.querySelector('[name="listen_port"]').max = '65535';
    if (caps.published_udp_port) {
      form.querySelector('[name="listen_port"]').readOnly = true;
      form.querySelector('[name="listen_port"]').value = caps.published_udp_port;
    }
    form.addEventListener('submit', async event => {
      event.preventDefault();
      if (create.disabled) return;
      create.disabled = true;
      try {
        const data = Object.fromEntries(new FormData(form));
        await netCall(admin + '/interfaces', {...data, listen_port: Number(data.listen_port)});
        gatewayDialog.close();
        await refreshSettings('net-wireguard', 'gateway');
      } catch (error) { showError(gatewayStatus, error); }
      finally { create.disabled = false; }
    });
    const gatewayDialog = netSettingsDialog(list, 'gateway', '新建接入网关', form);
    const upstreamContent = element('div', null, 'v1-net-settings-content');
    const importStatus = statusLine();
    importStatus.setAttribute('role', 'status');
    const importError = error => showError(importStatus, error);
    const file = field('WireGuard 配置文件', 'config', null, 'file');
    const input = file.querySelector('input');
    input.accept = '.conf';
    const backend = qualitySelect('后端', 'backend', backends);
    const preview = element('div');
    const selection = element('div', null, 'v1-net-form');
    selection.append(file, backend, button('预览配置', async () => {
      importStatus.textContent = '';
      preview.replaceChildren();
      const source = input.files[0];
      if (!source || source.size > 15000) throw new Error('请选择不超过 15 KB 的 .conf 文件');
      const data = {config: await source.text(), backend: backend.querySelector('select').value};
      const result = await netCall(admin + '/upstreams/import', data);
      if (!upstreamDialog.open || input.files[0] !== source || backend.querySelector('select').value !== data.backend) return;
      const spec = result.preview;
      preview.replaceChildren(compactTable(['隧道地址', 'DNS', '上游端点', 'AllowedIPs'], spec.peers.map(peer =>
        [spec.addresses.join(', '), spec.dns.join(', '), peer.endpoint, peer.allowed_ips.join(', ')])));
      if (caps.secrets_ready) preview.append(button('确认导入', async () => {
        if (!await confirmDanger('导入 WireGuard 上游', '密钥将被加密保存，接口保持停用。')) return;
        await netCall(admin + '/upstreams/import', {...data, confirm: true, fingerprint: result.fingerprint});
        upstreamDialog.close();
        await refreshSettings('net-wireguard', 'upstream');
      }, false, importError));
      else preview.append(element('p', '配置 age 密钥后可保存此上游。', 'v1-net-note'));
    }, false, importError));
    selection.addEventListener('change', () => {
      preview.replaceChildren();
      importStatus.textContent = '';
    });
    upstreamContent.append(element('p', '选择本地 WireGuard .conf 文件。预览只展示地址、端点和路由范围。', 'v1-net-note'),
      selection, importStatus, preview);
    const upstreamDialog = netSettingsDialog(list, 'upstream', '导入上游配置', upstreamContent);
    upstreamDialog.addEventListener('close', () => {
      input.value = '';
      preview.replaceChildren();
      importStatus.textContent = '';
    });
    const telemetry = card('Peer 握手与流量', '握手时间和接口累计字节来自 wg show。');
    telemetry.append(compactTable(['Peer 公钥', '设备', '租约地址', '最后握手', '接收 B', '发送 B', '操作'], peers.map(peer =>
      [peer.public_key, peer.device_id, peer.allowed_ips.join(', '), peer.observed?.last_handshake_at,
        peer.observed?.rx_bytes, peer.observed?.tx_bytes, peer.lease_id ? button('撤销', async () => {
          if (!await confirmDanger('撤销 WireGuard Peer', '撤销后这个租约的 WireGuard 连接将中断。')) return;
          await netCall(admin + '/peers/' + encodeURIComponent(peer.lease_id), {confirm: true});
          await reload();
        }) : null])));
    root.replaceChildren(info, list, telemetry);
  }

  const renderers = {'net-ip': renderIp, 'net-egress': renderEgress, 'net-policy': renderPolicy, 'net-identity': renderIdentity,
    'net-wireguard': renderWireGuard, 'net-quality': renderQuality, 'net-upstream-health': renderUpstreamHealth, 'net-acceleration': renderAccelerationRecords};
  window.hopworldNet = {
    async show(page) {
      const root = document.getElementById(roots[page]);
      if (!root || !renderers[page]) return;
      try {
        await renderers[page](root);
        if (guideDestination && guideTargets[guideDestination][0] === page) {
          const key = guideDestination;
          guideDestination = undefined;
          if (location.hash === `#${page}`) reachGuideTarget(page, key);
        }
      }
      catch (error) {
        const line = statusLine();
        showError(line, error);
        root.replaceChildren(line);
      }
    },
  };
})();
