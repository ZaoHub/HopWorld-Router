/* Network component catalog. All displayed metadata is supplied by the authenticated API. */
(() => {
  'use strict';
  const prefix = '/api/v1/components';
  const endpoint = id => prefix + '/' + encodeURIComponent(id);
  const byId = id => document.getElementById('v1-component-' + id);
  const tabs = ['功能介绍', '协议与能力', '安装配置', '运行监控', '日志'];
  const states = {disabled: '草稿', not_installed: '未安装', installed: '已安装', running: '运行中', stopped: '已停止',
    degraded: '已降级', failed: '异常', unknown: '待检测'};
  const actions = {install: '安装', upgrade: '更新', stop: '停止', restart: '重启', uninstall: '卸载',
    rollback: '回滚', backup: '备份配置', configure: '保存并启动'};
  const outcomes = {queued: '正在排队', running: '正在处理', succeeded: '已完成', failed: '失败',
    cancelled: '已取消', interrupted: '已中断'};
  const stages = {release: '读取官方发行信息', download: '下载安装包', check: '校验安装包', extract: '解包', write: '校验并写入'};
  const direction = {inbound: '入站', outbound: '出站', transport: '传输'};
  const jobs = new Map();
  const submitting = new Set();
  const results = new Map();
  const serviceStates = new Map();
  let category = '', selected = '', selectedTab = 0, detail, tabData, catalogRequest = 0, detailRequest = 0;
  let categories = {}, adapterStates = {}, offset = 0, listTimer;
  let logSource = '', logLevel = '', logOffset = 0;

  function node(tag, value, className) {
    const el = document.createElement(tag);
    if (value != null) el.textContent = value;
    if (className) el.className = className;
    return el;
  }

  function button(label, handler, disabled = false, className = 'secondary') {
    const el = node('button', label, className);
    el.type = 'button';
    el.disabled = disabled;
    el.addEventListener('click', handler);
    return el;
  }

  function link(label, href, className = '') {
    const el = node('a', label, className);
    el.href = href;
    return el;
  }

  const display = value => value == null || value === '' ? '待检测' : value;
  const date = stamp => stamp == null ? '待验证' : new Date(stamp * 1000).toLocaleString();
  const title = item => item.display_name_zh.replace(/\s/g, '').toLowerCase() === item.display_name_en.replace(/\s/g, '').toLowerCase() ? item.display_name_en
    : `${item.display_name_zh} · ${item.display_name_en}`;
  const busy = id => jobs.has(id) || submitting.has(id);
  const config = (item, instance = '') => window.hopworldComponentProfile(item, instance);
  const pending = job => ['queued', 'running'].includes(job.status);

  function facts(pairs) {
    const dl = node('dl', null, 'v1-definitions');
    for (const [label, value] of pairs) {
      const row = node('div');
      row.append(node('dt', label), node('dd', display(value)));
      dl.append(row);
    }
    return dl;
  }

  function listOf(items) {
    const list = node('ul');
    list.append(...items.map(item => node('li', item)));
    return list;
  }

  function setOptions(select, items, empty) {
    const value = select.value;
    select.replaceChildren(new Option(empty, ''), ...items.map(([key, label]) => new Option(label, key)));
    select.value = items.some(([key]) => key === value) ? value : '';
  }

  function openDetail(item, tab = 0) {
    if (selected === item.component_id) return selectTab(tab, true);
    location.hash = `cores/${item.component_id}${tab ? '/' + tab : ''}`;
  }

  function card(item) {
    const runtime = item.runtime;
    const active = runtime.service_state === 'running';
    const id = item.component_id;
    const state = runtime.service_state;
    const previous = serviceStates.get(id);
    serviceStates.set(id, state);
    const el = node('article', null, 'card v1-component-card');
    const header = node('div', null, 'v1-core-head');
    const logos = {K1: 'sing', K2: 'xray', K3: 'meta', K4: 'hysteria', K5: 'ss', K6: 'tuic'};
    const mark = node('span', /^K\d$/.test(id) ? id : item.display_name_en.slice(0, 2).toUpperCase(),
      'v1-component-mark v1-core-logo' + (logos[id] ? ' ' + logos[id] : ''));
    mark.setAttribute('aria-hidden', 'true');
    const heading = node('div');
    const name = node('h2');
    name.append(link(title(item), '#cores/' + id, 'v1-component-heading-link'));
    heading.append(name, node('p', categories[item.category] || id, 'field-hint'));
    const status = node('span', states[state] || '待检测', 'v1-status');
    const tone = {running: 'running', stopped: 'stopped', degraded: 'stopped', failed: 'stopped', not_installed: 'not_installed'}[state];
    if (tone) status.dataset.state = tone;
    header.append(mark, heading, status);
    const toolbar = node('div', null, 'v1-component-actions');
    toolbar.append(link('了解详情', '#cores/' + id, 'v1-component-link'));
    if (id === 'K7') {
      toolbar.append(link('接入与上游', '#net-wireguard', 'v1-component-link'));
    } else if (runtime.installed) {
      toolbar.append(button('配置', () => config(item), busy(id)));
      if (active) toolbar.append(button('停止', () => confirmJob(item, 'stop'), busy(id)));
      else toolbar.append(button('启动', () => config(item), busy(id)));
    } else {
      toolbar.append(button('安装', () => confirmJob(item, 'install'), busy(id) || !item.requirements?.install_allowed));
    }
    if (Object.hasOwn(states, previous) && Object.hasOwn(states, state) &&
        previous !== 'unknown' && state !== 'unknown' && previous !== state && !byId('catalog').closest('[hidden]')) {
      window.hopworldTheme?.motion?.flashCoreStatus?.(status, document);
    }
    const runtimeLine = node('p', (adapterStates[item.adapter_status] || '待检测') + ' · ' + (runtime.installed_version || '版本未读取'), 'v1-component-meta');
    el.append(header, node('p', item.summary_zh, 'v1-component-summary'), facts(Object.entries(item.technical_summary)), runtimeLine,
      node('p', runtime.latest_probe_at == null ? runtime.evidence : `本机探测 · ${date(runtime.latest_probe_at)}`, 'field-hint'));
    if (item.requirements?.reason) el.append(node('p', item.requirements.reason, 'field-hint'));
    if (results.has(id)) el.append(node('p', results.get(id), 'field-hint'));
    el.append(toolbar);
    return el;
  }

  async function loadList(append = false) {
    const sequence = ++catalogRequest;
    if (!append) offset = 0;
    byId('more').disabled = true;
    const query = new URLSearchParams({offset, limit: 50, category, q: byId('query').value,
      state: byId('state').value, adapter_status: byId('adapter').value, platform: byId('platform').value});
    byId('list-status').textContent = '正在读取组件目录…';
    try {
      const response = await call(prefix + '?' + query);
      if (sequence !== catalogRequest || selected) return;
      categories = response.categories;
      adapterStates = response.adapter_states;
      const labels = {catalog: '目录组件', installed: '本机已安装', running: '运行中', abnormal: '异常'};
      const metricIcons = {catalog: ['layers', 'blue'], installed: ['package', 'violet'], running: ['play', 'cyan'], abnormal: ['triangle-alert', 'violet']};
      byId('counts').replaceChildren(...Object.entries(labels).map(([key, label]) => {
        const metric = node('div', null, 'v1-metric');
        const [icon, tone] = metricIcons[key];
        const mark = node('span', null, 'icon-box ' + tone);
        mark.setAttribute('aria-hidden', 'true');
        window.hopworldIcons?.mount(mark, icon, 24);
        const details = node('div');
        details.append(node('span', label), node('strong', response.counts[key]));
        metric.append(mark, details);
        return metric;
      }));
      if (!byId('categories').children.length) {
        for (const [key, label] of [['', '全部'], ...Object.entries(categories)]) {
          const control = button(label, () => {
            category = key;
            for (const item of byId('categories').children) {
              item.setAttribute('aria-pressed', String(item === control));
            }
            void loadList();
          });
          control.setAttribute('aria-pressed', String(key === category));
          byId('categories').append(control);
        }
      }
      if (byId('adapter').options.length <= 1) setOptions(byId('adapter'), Object.entries(adapterStates), '全部状态');
      if (byId('platform').options.length <= 1) setOptions(byId('platform'), response.platforms.map(os => [os, os === 'Darwin' ? 'macOS' : os]), '全部平台');
      if (!append) byId('cards').replaceChildren();
      byId('cards').append(...response.items.map(card));
      offset += response.items.length;
      byId('more').hidden = offset >= response.total;
      byId('list-status').textContent = response.total ? `共 ${response.total} 个组件` : '没有符合筛选条件的组件';
    } catch (error) {
      if (sequence === catalogRequest) byId('list-status').textContent = error.message;
    } finally {
      if (sequence === catalogRequest) byId('more').disabled = false;
    }
  }

  function intro(item) {
    const site = link('官方项目', item.official.project_url);
    const docs = link('官方文档', item.official.docs_url);
    const license = link('许可证来源', item.official.license_source);
    for (const anchor of [site, docs, license]) { anchor.target = '_blank'; anchor.rel = 'noopener noreferrer'; }
    const sources = node('div', null, 'v1-component-actions');
    sources.append(site, docs, license);
    return [node('p', item.summary_zh), node('p', item.description_zh),
      node('h3', '适用场景'), listOf(item.use_cases), node('h3', '平台支持'), node('p', item.platform_notes),
      listOf(item.platform_support.map(row => `${row.os} / ${row.arch} · ${{server: '服务端', node: '组网节点', client: '客户端'}[row.role]} · 待验证`)),
      node('h3', '功能限制'), listOf(item.limitations), node('h3', '官方资料'), sources,
      node('p', item.official.license_id === 'verify_release' ? '许可证待锁定发行版核验' : item.official.license_id, 'field-hint')];
  }

  function protocol(item, data) {
    const labels = ['协议', '方向', '传输', '版本约束', '能力', '证据'];
    const table = node('table', null, 'v1-table');
    table.setAttribute('role', 'table');
    const head = node('thead');
    const headings = node('tr');
    for (const label of labels) {
      const th = node('th', label); th.scope = 'col'; headings.append(th);
    }
    head.append(headings);
    const body = node('tbody');
    for (const row of data.capabilities) {
      const found = data.evidence.find(evidence => evidence.capability_key === row.name && evidence.direction === row.direction);
      const tr = node('tr');
      const state = {unknown: '未知', supported: '支持', unsupported: '不支持'}[found?.status || row.capability_status];
      tr.setAttribute('role', 'row');
      const fields = [row.name, direction[row.direction], row.transport, row.version_constraint, state,
        found ? `${found.evidence_ref} · ${date(found.probe_at)}` : `待验证 · ${row.source}`];
      for (const [index, field] of fields.entries()) {
        const cell = node('td');
        cell.setAttribute('role', 'cell');
        const label = node('span', labels[index], 'v1-component-cell-label');
        label.setAttribute('aria-hidden', 'true');
        cell.append(label, node('span', field));
        tr.append(cell);
      }
      body.append(tr);
    }
    table.append(head, body);
    const wrap = node('div', null, 'v1-table-wrap v1-component-capabilities');
    wrap.tabIndex = 0;
    wrap.setAttribute('aria-label', '协议能力矩阵');
    wrap.append(table);
    return [node('p', item.protocol_notes), ...(data.capabilities.length ? [wrap] : []), node('h3', '安全机制'),
      facts([['加密', item.security.encryption], ['认证', item.security.authentication], ['密钥管理', item.security.key_management],
        ['运行后端', item.system_requirements.backend_types.join(' / ')], ['安装版本', item.runtime.installed_version]])];
  }

  function installation(item, {requirements, instances, logs}) {
    const {runtime} = item;
    const check = requirements.preflight;
    const ops = node('div', null, 'v1-component-actions');
    const installed = runtime.installed === true;
    const active = runtime.service_state === 'running';
    const id = item.component_id;
    ops.append(button(installed ? '更新' : '安装', () => confirmJob(item, installed ? 'upgrade' : 'install'),
      !check.install_allowed || busy(id)));
    if (id === 'K7') {
      ops.append(link('管理 WireGuard 接口与 Peer', '#net-wireguard', 'v1-component-link'));
    } else if (item.managed) {
      ops.append(button('配置 / 启动', () => config(item), !installed || busy(id)),
        button('停止全部实例', () => confirmJob(item, 'stop'), !active || busy(id)),
        button('重启', () => confirmJob(item, 'restart'), !active || busy(id)),
        button('备份配置', () => confirmJob(item, 'backup'), !runtime.config_ready || busy(id)),
        button('卸载', () => confirmJob(item, 'uninstall'), active || runtime.install_source !== 'router_bin' || busy(id)));
    }
    const installationInfo = [
      node('p', item.runtime_notes),
      facts([['本机环境', `${requirements.host.os} · ${requirements.host.arch}`],
        ['运行状态', states[runtime.service_state]], ['版本', runtime.installed_version],
        ['安装来源', {router_bin: 'Router 安装目录', external_binary: '外部二进制'}[runtime.install_source]],
        ['依赖', requirements.dependencies.join('；')], ['权限', requirements.permissions.join('；')],
        ['端口', requirements.ports.join('；')], ['预检结果', check.reason || '当前主机符合下载条件']]),
      ops, node('h3', id === 'K7' ? 'WireGuard 接口' : '发布实例'),
    ];
    if (instances.length) {
      const list = node('ul');
      for (const instance of instances) {
        const li = node('li', `${instance.id} · ${states[instance.state]}${instance.port ? ' · 端口 ' + instance.port : ''}`);
        if (id !== 'K7' && !instance.id.endsWith(':legacy')) {
          const controls = node('div', null, 'v1-component-actions');
          controls.append(button('配置实例', () => config(item, instance.instance), !installed || busy(id)));
          if (instance.instance) controls.append(button('停止实例', () => confirmJob(item, 'stop', {instance: instance.instance}),
            instance.state !== 'running' || busy(id)));
          li.append(controls);
        }
        list.append(li);
      }
      installationInfo.push(list);
    } else installationInfo.push(node('p', id === 'K7' ? '未发现 WireGuard 接口' : item.managed ? '未发现发布实例' : check.reason));
    if (logs.rollback_revisions.length) {
      const select = node('select');
      select.setAttribute('aria-label', '回滚到安装前的版本');
      for (const record of logs.rollback_revisions) {
        select.add(new Option(`${actions[record.action]} · ${date(record.ended_at)}`, record.job_id));
      }
      const row = node('div', null, 'v1-component-actions');
      row.append(select, button('回滚所选任务', () => confirmJob(item, 'rollback', {revision_id: select.value}), active || busy(id)));
      installationInfo.push(node('h3', '安装回滚'), row);
    }
    return installationInfo;
  }

  function monitoring(data) {
    const {traffic} = data;
    return [facts([['服务状态', states[data.service_state]], ['PID', data.pid],
      ['启动时间', data.started_at == null ? null : date(data.started_at)],
      ['CPU', data.cpu == null ? null : data.cpu + ' %'], ['内存', data.memory == null ? null : data.memory + ' B'],
      ['TCP 监听', data.ports?.tcp.join(', ') || (data.ports ? '无' : null)],
      ['UDP 监听', data.ports?.udp.join(', ') || (data.ports ? '无' : null)],
      ['今日已采集流量', traffic?.total_bytes == null ? null : traffic.total_bytes + ' B'],
      ['运行态来源', data.evidence], ['采样时间', data.latest_probe_at == null ? null : date(data.latest_probe_at)]]),
      ...(data.peers || []).map(peer => node('p',
        `${peer.allowed_ips.join(', ')} · 握手 ${peer.observed?.last_handshake_at || '—'} · 接收 ${peer.observed?.rx_bytes ?? '—'} B · 发送 ${peer.observed?.tx_bytes ?? '—'} B`)),
      ...(data.traffic_sampled_at ? [node('p', '流量采样时间 · ' + date(data.traffic_sampled_at), 'field-hint')] : []),
      ...Object.entries(data.metric_capabilities || {}).map(([key, metric]) => node('p',
        `${{cpu: 'CPU', memory: '内存', traffic: '流量'}[key] || key} · ${metric.source} · ${metric.unit} · ${metric.interval === 'on_request' ? '按请求采样' : metric.interval + ' 秒采样'}`, 'field-hint')),
      ...(data.traffic_history?.length ? [node('h3', '最近 12 个有记录的 5 分钟流量时段'),
        listOf(data.traffic_history.map(point => `${date(point.timestamp)} · ${point.total_bytes} B${point.estimated ? ' · 估算' : ''}`))] : []),
      button('刷新运行监控', () => void loadDetail(false, false))];
  }

  function logs(data) {
    const controls = node('div', null, 'v1-component-actions');
    const source = node('select');
    source.setAttribute('aria-label', '日志来源');
    setOptions(source, [['process', '进程'], ['audit', '组件任务与审计'], ['legacy_update', '旧版安装与更新']], '所有来源');
    source.value = logSource;
    const level = node('select');
    level.setAttribute('aria-label', '日志级别');
    setOptions(level, [['fatal', '严重'], ['error', '错误'], ['warn', '警告'], ['info', '信息'], ['debug', '调试']], '所有级别');
    level.value = logLevel;
    const change = () => {
      logSource = source.value; logLevel = level.value; logOffset = 0; void selectTab(4);
    };
    source.addEventListener('change', change);
    level.addEventListener('change', change);
    controls.append(source, level, button('导出本页日志', () => {
      const url = URL.createObjectURL(new Blob([JSON.stringify(data.items, null, 2)], {type: 'application/json'}));
      const anchor = link('', url);
      anchor.download = selected + '-logs.json';
      anchor.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    }, !data.items.length));
    const lines = listOf(data.items.map(item => [item.at != null && date(item.at), item.level,
      item.action && (actions[item.action] || item.action), item.status && (outcomes[item.status] || item.status),
      item.message, item.actor, item.request_id].filter(Boolean).join(' · ')));
    const paging = node('div', null, 'v1-component-actions');
    paging.append(button('上一页', () => { logOffset -= 25; void selectTab(4); }, logOffset === 0),
      button('下一页', () => { logOffset += 25; void selectTab(4); }, logOffset + 25 >= data.total));
    return [controls, data.items.length ? lines : node('p', '暂无符合条件的日志'), paging];
  }

  function drawTab() {
    const render = [intro, protocol, installation, (_, data) => monitoring(data), (_, data) => logs(data)];
    byId('tab-panel').replaceChildren(...render[selectedTab](detail, tabData));
  }

  async function selectTab(index, focus = false) {
    selectedTab = index;
    if (!detail) return;
    const sequence = ++detailRequest;
    const id = selected;
    const el = byId('tab-panel');
    for (const [number, tab] of Array.from(byId('tabs').children).entries()) {
      const current = index === number;
      tab.tabIndex = current ? 0 : -1;
      tab.setAttribute('aria-selected', String(current));
      tab.setAttribute('aria-pressed', String(current));
      if (current) { el.setAttribute('aria-labelledby', tab.id); if (focus) tab.focus(); }
    }
    el.replaceChildren(node('p', '正在读取…', 'field-hint'));
    try {
      const path = endpoint(id);
      let data;
      if (index === 1) data = await call(path + '/capabilities');
      if (index === 2) {
        const [requirements, instances, logs] = await Promise.all([call(path + '/requirements'),
          call(path + '/instances'), call(path + '/logs?limit=1')]);
        data = {requirements, instances: instances.items, logs};
      }
      if (index === 3) data = await call(path + '/metrics');
      if (index === 4) data = await call(path + '/logs?' + new URLSearchParams({source: logSource, level: logLevel, offset: logOffset, limit: 25}));
      if (sequence === detailRequest) { tabData = data; drawTab(); }
    } catch (error) {
      if (sequence === detailRequest) el.replaceChildren(node('p', error.message),
        button('重试', () => void selectTab(selectedTab)));
    }
  }

  async function loadDetail(focus = false, reset = true) {
    const id = selected;
    const sequence = ++detailRequest;
    if (reset) {
      detail = null;
      byId('detail-title').textContent = '正在读取组件…';
      byId('detail-meta').textContent = '';
      byId('evidence').textContent = '';
      byId('tab-panel').replaceChildren();
      byId('tabs').hidden = true;
    }
    try {
      const item = await call(endpoint(id));
      if (sequence !== detailRequest) return;
      detail = item;
      byId('detail-title').textContent = title(item);
      byId('detail-meta').textContent = `${item.component_id} · ${categories[item.category] || item.category_label} · ${item.adapter_label}`;
      const adapter = item.adaptation;
      byId('evidence').textContent = adapter.verified_at
        ? `${adapter.platform} / ${adapter.arch} · ${adapter.tested_version} · ${date(adapter.verified_at)} · ${adapter.evidence}`
        : adapter.evidence;
      byId('tabs').hidden = false;
      if (focus) byId('detail-title').focus();
      drawJob(id);
      await selectTab(selectedTab);
    } catch (error) {
      if (sequence === detailRequest) {
        byId('detail-title').textContent = '无法读取组件';
        byId('tab-panel').replaceChildren(node('p', error.message), button('重试', () => void loadDetail()));
      }
    }
  }

  function describe(job) {
    const result = job.result;
    return [actions[job.action], outcomes[job.status], stages[result.stage], result.total > 0 &&
      `${Math.min(100, Math.floor(result.received * 100 / result.total))}%`,
    result.version, result.filename, result.message].filter(Boolean).join(' · ');
  }

  function drawJob(id) {
    if (!id || id !== selected) return;
    const job = jobs.get(id);
    byId('job-status').textContent = job ? describe(job) : results.get(id) || '';
    byId('job-cancel').hidden = !(job && ['install', 'upgrade'].includes(job.action) && pending(job) && job.result.stage !== 'write');
  }

  async function follow(id, job) {
    while (pending(job)) {
      jobs.set(id, job);
      drawJob(id);
      await new Promise(resolve => setTimeout(resolve, 750));
      job = await call('/api/v1/component-jobs/' + job.job_id);
    }
    return job;
  }

  async function submit(id, path, data, onAccepted) {
    if (busy(id)) return;
    submitting.add(id);
    results.set(id, '正在提交任务…');
    drawJob(id);
    try {
      const request_id = globalThis.crypto?.randomUUID?.() ||
        Array.from(crypto.getRandomValues(new Uint8Array(16)), n => n.toString(16).padStart(2, '0')).join('');
      const job = await call(path, {request_id, confirm: true, ...data});
      onAccepted?.();
      const final = await follow(id, job);
      results.set(id, describe(final));
      if (final.status === 'succeeded') window.hopworldComponentUpdated?.();
    } catch (error) {
      results.set(id, error.message);
    } finally {
      submitting.delete(id);
      jobs.delete(id);
      if (selected === id) {
        drawJob(id);
        void loadDetail(false, false);
      } else if (!selected && !byId('catalog').closest('[data-v1-view]').hidden) void loadList();
    }
  }

  function confirmJob(item, action, extra = {}) {
    const id = item.component_id;
    const message = {
      install: '将使用 Router 的官方发行源，校验后写入内核安装目录。',
      upgrade: '将下载并校验发行包。运行中的服务在下次重启后加载新版本。',
      stop: '将中断所选发布连接，并停止发布对应订阅与自动恢复。',
      restart: '重新启动内核进程时，现有连接会中断。',
      uninstall: '将移除 Router 安装目录中的二进制文件。请确认已停用相关发布。',
      rollback: '将校验并恢复所选安装任务开始前的二进制文件。',
      backup: '将配置备份写入 Router 数据目录的私有备份目录。',
    }[action];
    window.hopworldOpenConfirm(actions[action] + ' ' + title(item), message, actions[action], () => {
      openDetail(item, 2);
      void submit(id, endpoint(id) + '/jobs', {action, ...extra});
    });
  }

  async function configure(id, profile, instance, onAccepted) {
    const path = endpoint(id) + '/configs/';
    const checked = await call(path + 'validate', {profile, instance});
    const preview = `配置字段已通过校验。监听端口 ${profile.port}，${profile.public_listener ? '公网监听' : '本机监听'} · ${profile.egress === 'fixed' ? '固定上游' : '本机直连'}。应用时检查${checked.pending.join('、')}。`;
    window.hopworldOpenConfirm('确认应用发布配置', preview, '应用并启动', () => {
      const item = {component_id: id};
      openDetail(item, 2);
      void submit(id, path + 'apply', {profile, instance}, onAccepted);
    });
  }

  function show(id, tab = 0) {
    const catalogOpen = id === 'catalog';
    const detailOpen = Boolean(id) && !catalogOpen;
    const changed = (detailOpen ? id : '') !== selected || catalogOpen !== !byId('catalog').hidden;
    selected = detailOpen ? id : '';
    byId('ops').hidden = catalogOpen || detailOpen;
    byId('catalog').hidden = !catalogOpen;
    byId('detail').hidden = !detailOpen;
    if (catalogOpen) {
      ++detailRequest;
      if (changed) byId('query').focus();
      void loadList();
      return;
    }
    if (!detailOpen) {
      ++detailRequest;
      return;
    }
    if (changed) { logOffset = 0; logSource = logLevel = ''; }
    selectedTab = Number.isInteger(tab) && tab >= 0 && tab < tabs.length ? tab : 0;
    void loadDetail(changed);
  }

  for (const [index, label] of tabs.entries()) {
    const tab = button(label, () => void selectTab(index));
    tab.id = 'v1-component-tab-' + index;
    tab.setAttribute('role', 'tab');
    tab.setAttribute('aria-controls', 'v1-component-tab-panel');
    byId('tabs').append(tab);
  }
  byId('tabs').addEventListener('keydown', event => {
    const moves = {ArrowLeft: (selectedTab + tabs.length - 1) % tabs.length,
      ArrowRight: (selectedTab + 1) % tabs.length, Home: 0, End: tabs.length - 1};
    if (!Object.hasOwn(moves, event.key)) return;
    event.preventDefault();
    void selectTab(moves[event.key], true);
  });
  byId('query').addEventListener('input', () => {
    clearTimeout(listTimer);
    listTimer = setTimeout(() => void loadList(), 200);
  });
  for (const id of ['state', 'adapter', 'platform', 'refresh']) {
    byId(id).addEventListener(id === 'refresh' ? 'click' : 'change', () => void loadList());
  }
  byId('more').addEventListener('click', () => void loadList(true));
  byId('job-cancel').addEventListener('click', async () => {
    const job = jobs.get(selected);
    if (!job) return;
    byId('job-cancel').disabled = true;
    try { await call('/api/v1/component-jobs/' + job.job_id + '/cancel', {}); }
    catch (error) { byId('job-status').textContent = error.message; }
    finally { byId('job-cancel').disabled = false; }
  });
  byId('open').addEventListener('click', () => { location.hash = 'cores/catalog'; });
  setOptions(byId('state'), Object.entries(states), '全部状态');
  setOptions(byId('adapter'), [], '全部状态');
  setOptions(byId('platform'), [], '全部平台');
  window.hopworldComponents = {show, configure};
})();
