/* LLM Gateway Console —— 前端逻辑（无框架，原生 JS + ECharts） */
(function () {
  'use strict';

  var API = {
    overview: '/api/overview',
    disk: '/api/disk',
    models: '/api/models',
    modelBackup: '/api/models/backup',
    modelBackups: '/api/models/backups',
    modelRestore: '/api/models/restore',
    keys: '/api/keys',
    keyCreate: '/api/keys/create',
    keyAction: '/api/keys/action',
    usage: '/api/usage',
    logs: '/api/logs',
    logSources: '/api/logs/sources',
    cfgScan: '/api/config/scan',
    cfgApply: '/api/config/apply',
    alerts: '/api/alerts',
    alertSave: '/api/alerts/save',
    alertTest: '/api/alerts/test',
    alertCheck: '/api/alerts/check',
    alertEvents: '/api/alerts/events',
    alertStats: '/api/alerts/stats',
    publicCfg: '/api/config/public',
    health: '/api/health',
    me: '/api/auth/me',
    login: '/api/auth/login',
    logout: '/api/auth/logout',
    changePw: '/api/auth/password',
    users: '/api/users',
    userCreate: '/api/users/create',
    userAction: '/api/users/action'
  };

  var state = {
    view: 'overview',
    keys: [],
    keyClients: [],
    usage: null,
    rules: [],
    cfg: null,
    charts: {},
    timer: null,
    dashboards: [],
    currentDash: 0,
    me: null,
    users: [],
    keyCat: 'personal',
    keysData: null,
    usageCat: 'all',
    usageRange: 'today',
    selKey: '',
    logSource: 'gateway',
    logPage: 1,
    logCat: '',
    logTotalPages: 1,
    logRange: '1h',
    logSources: [],
    logSizes: {},
    logHint: '',
    cfgData: null,
    cfgOpen: {},
    cfgGroup: '',
    cfgCat: 'security',
    portsOpen: false,
    alRange: 'today',
    alLevel: 'all',
    alType: 'all',
    alWin: null,
    alSeq: 0,
    alTimer: null,
    alBound: false
  };

  var COLORS = ['#3d7eff', '#56c271', '#f5a742', '#a374ff', '#3fc7d4',
                '#f2555a', '#8b93a1', '#e879b8', '#7ad0a8', '#c9a227'];

  /* ---------------- 基础工具 ---------------- */
  function $(id) { return document.getElementById(id); }

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  function num(v, d) {
    if (v == null || isNaN(v)) return '—';
    var n = Number(v);
    return n.toLocaleString('zh-CN', { maximumFractionDigits: d == null ? 0 : d });
  }

  function bytes(v) {
    if (v == null || isNaN(v)) return '—';
    var n = Number(v);
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
    if (n < 1073741824) return (n / 1048576).toFixed(1) + ' MB';
    return (n / 1073741824).toFixed(2) + ' GB';
  }

  function toast(msg, kind) {
    var el = document.createElement('div');
    el.className = 'toast ' + (kind || '');
    el.textContent = msg;
    $('toastWrap').appendChild(el);
    setTimeout(function () { el.remove(); }, 3600);
  }

  function modal(title, html) {
    $('modalTitle').textContent = title;
    $('modalBody').innerHTML = html;
    $('modal').classList.add('show');
  }

  function api(url, opt) {
    opt = opt || {};
    return fetch(url, {
      method: opt.method || 'GET',
      headers: opt.body ? { 'Content-Type': 'application/json' } : {},
      body: opt.body ? JSON.stringify(opt.body) : undefined,
      credentials: 'same-origin',
      cache: 'no-store'
    }).then(function (r) {
      if (r.status === 401) {
        location.replace('/login');
        return { ok: false, error: '未登录或会话已过期', need_login: true };
      }
      return r.json().catch(function () { return { ok: false, error: 'HTTP ' + r.status }; });
    });
  }

  /* ---------------- 视图切换 ---------------- */
  var VIEWS = ['overview', 'keys', 'usage', 'logs', 'config', 'monitor', 'alertlog', 'alerts', 'settings'];

  function hashView() {
    var h = (location.hash || '').replace(/^#\/?/, '');
    return VIEWS.indexOf(h) >= 0 ? h : 'overview';
  }

  function switchView(name) {
    // 只读用户为只读角色，不允许进入设置页（含 URL 直接跳转）
    if (name === 'settings' && state.me && state.me.role === 'group') {
      name = 'overview';
    }
    state.view = name;
    // 告警页 30s 轮询只在当前视图运行，离开即停
    if (name !== 'alertlog') stopAlertTimer();
    // 地址栏带 hash，刷新/收藏/分享都能定位到同一个模块
    if (location.hash.replace(/^#\/?/, '') !== name) {
      try { history.replaceState(null, '', '#' + name); } catch (e) { location.hash = name; }
    }
    document.querySelectorAll('.nav-item').forEach(function (el) {
      el.classList.toggle('active', el.dataset.view === name);
    });
    document.querySelectorAll('.view').forEach(function (el) {
      el.classList.toggle('active', el.id === 'view-' + name);
    });
    var titles = {
      overview: '概览', keys: 'Key 管理', usage: '使用统计', logs: '日志审计',
      config: '配置中心', disk: '磁盘', model: '换模型',
      monitor: '监控大屏', alertlog: '告警', alerts: '告警设置', settings: '设置'
    };
    $('crumb').textContent = titles[name] || name;

    if (name === 'overview') loadOverview();
    if (name === 'keys') loadKeys();
    if (name === 'usage') loadUsage();
    if (name === 'logs') initLogs();
    if (name === 'config') loadConfig();
    if (name === 'disk') loadDisk();
    if (name === 'model') loadModelPage();
    if (name === 'monitor') initMonitor();
    if (name === 'alertlog') initAlertLog();
    if (name === 'alerts') loadAlerts();
    if (name === 'settings') loadSettings();

    setTimeout(resizeCharts, 80);
  }

  /* ---------------- 状态灯 ---------------- */
  function setPill(id, ok, text) {
    var el = $(id);
    if (!el) return;
    el.classList.remove('ok', 'bad');
    el.classList.add(ok ? 'ok' : 'bad');
    if (text) el.lastChild.textContent = text;
  }

  function refreshHealth() {
    api(API.health).then(function (r) {
      var demoPill = $('pillDemo');
      if (demoPill) demoPill.hidden = !(r && r.demo);
      if (!r || !r.ok) {
        setPill('pillSSH', false, 'SSH');
        return;
      }
      setPill('pillSSH', r.node && r.node.ok, 'SSH');
      $('verText').textContent = 'v' + (r.version || '—');
    }).catch(function () {
      setPill('pillSSH', false, 'SSH');
    });
  }

  /* ---------------- 概览 ---------------- */

  /* ------------------------------------------------ 概览 · 预警汇总 */
  function loadOvAlerts() {
    var bar = $('ovAlertBar');
    if (!bar) return;
    api('/api/alerts/stats').then(function (st) {
      api('/api/alerts/events?limit=3').then(function (ev) {
        renderOvAlerts(bar, st || {}, ev || {});
      });
    });
  }

  function renderOvAlerts(bar, st, ev) {
    var firing = st.firing || 0;
    var lv = st.by_level || {};
    var rows = ev.rows || [];
    var col = st.collector || {};
    var cls = firing > 0 ? ((lv.P0 || 0) > 0 ? 'crit' : 'warn') : 'ok';
    var text = firing > 0
      ? '当前 ' + firing + ' 条未处理告警（P0 ' + (lv.P0 || 0) + ' · P1 ' + (lv.P1 || 0) + ' · P2 ' + (lv.P2 || 0) + '）'
      : '当前无未处理告警';

    var html = '<div class="ova-main ' + cls + '">' +
      '<span class="ova-dot"></span>' +
      '<span class="ova-text">' + text + '</span>' +
      '<span class="ova-meta">今日 ' + (st.total || 0) + ' 条 · 已恢复 ' +
        (st.resolved || 0) + ' 条 · 采集器 ' + (col.running ? '运行中' : '未运行') + '</span>' +
      '<span class="ova-link" id="ovaGo">查看告警 →</span>' +
      '</div>';

    if (rows.length) {
      html += '<div class="ova-list">' + rows.slice(0, 3).map(function (r) {
        var d = (r.detail || '').replace(/\s+/g, ' ');
        return '<div class="ova-item">' +
          '<span class="lv ' + String(r.level || 'P2').toLowerCase() + '">' + esc(r.level || '') + '</span>' +
          '<span class="ova-ts">' + esc((r.ts || '').slice(5, 16)) + '</span>' +
          '<span class="ova-name">' + esc(r.name || '') + '</span>' +
          '<span class="ova-detail">' + esc(d.slice(0, 70)) + '</span>' +
          '</div>';
      }).join('') + '</div>';
    }
    bar.innerHTML = html;
    var go = $('ovaGo');
    if (go) go.addEventListener('click', function () { switchView('alertlog'); });
  }


  /* ------------------------------------------------ 概览 · 运行态摘要 */
  function loadOvRuntime() {
    api('/api/overview/runtime').then(function (r) { renderOvRuntime(r || {}); });
  }

  function renderOvRuntime(r) {
    var box = $('ovRuntime');
    if (!box) return;
    if (!r.ok) {
      box.innerHTML = '<div class="kv-row"><span class="kv-k">状态</span>' +
        '<span class="kv-v bad">' + esc(r.error || '加载失败') + '</span></div>';
      return;
    }
    var c = r.container || {};
    var th = $('ovRtTime');
    if (th) th.textContent = '更新于 ' + esc((r.time || '').slice(11));

    var rows = [
      ['运行状态', c.running ? '<span class="ok">运行中</span>' : '<span class="bad">已停止</span>'],
      ['容器状态', esc(c.status || '-')],
      ['启动于', esc(c.started_at || '-')],
      ['重启次数', (c.restart_count == null ? '-' : c.restart_count)],
      ['镜像', '<span class="mono">' + esc(c.image || '-') + '</span>'],
      ['网络模式', c.host_network ? 'host（与主机共用网卡）' : 'bridge'],
      ['服务模型', esc((r.served || []).join(' / ') || '-')],
      ['Docker', esc(r.docker || '-')],
      ['nginx', esc(r.nginx || '-')]
    ];
    box.innerHTML = rows.map(function (x) {
      return '<div class="kv-row"><span class="kv-k">' + x[0] +
        '</span><span class="kv-v">' + x[1] + '</span></div>';
    }).join('');

    var pbox = $('ovPorts');
    if (pbox) {
      var ps = r.ports || [];
      pbox.innerHTML = ps.map(function (p) {
        return '<div class="kv-row"><span class="kv-k mono">' + p.port +
          '</span><span class="kv-v">' + esc(p.svc || '') +
          ' <span class="muted">' + esc(p.addr || '') + '</span></span></div>';
      }).join('');
      var h = $('ovPortHint');
      if (h) h.textContent = '共 ' + (r.port_total || 0) + ' 个监听端口';
    }

    var cbox = $('ovCmd');
    if (cbox) cbox.textContent = r.cmd || '(未取到)';
  }

  function loadOverview() {
    loadOvAlerts();
    loadOvRuntime();
    api(API.overview).then(function (r) {
      if (!r || !r.ok) { toast('概览加载失败：' + (r && r.error || ''), 'bad'); return; }
      renderOverview(r);
    });
  }


  /* ------------------------------------ 概览 · 监控/容量 + 业务/Key */
  function pct1(v) { return (v == null) ? '-' : (v * 1).toFixed(1) + '%'; }
  function ratioPct(v) { return (v == null) ? '-' : (v * 100).toFixed(1) + '%'; }

  function kvRows(box, rows) {
    if (!box) return;
    box.innerHTML = rows.map(function (x) {
      return '<div class="kv-row"><span class="kv-k">' + x[0] +
        '</span><span class="kv-v">' + x[1] + '</span></div>';
    }).join('');
  }

  function renderOvSummary(r) {
    var m = r.metrics || {};
    var p = m.prom || {};
    var g9 = m.node || {};
    var gw = m.gateway || {};
    var u = r.usage || {};
    var k = r.keys || {};

    var latTxt = g9.ok
      ? '<span class="ok">正常</span> <span class="muted">SSH ' + (g9.latency_ms || 0) + ' ms</span>'
      : '<span class="bad">不可达</span>';
    var upTxt = (p.prom_up == 7)
      ? '<span class="ok">7 / 7</span>'
      : '<span class="bad">' + (p.prom_up == null ? '—' : p.prom_up) + ' / 7</span>';
    var gwTxt = (gw.status === 200)
      ? '<span class="ok">200</span> <span class="muted">' + (gw.ms || 0) + ' ms</span>'
      : '<span class="bad">' + (gw.status || '失败') + '</span>';

    kvRows($('ovMonitor'), [
      ['SSH 隧道', latTxt],
      ['网关', gwTxt],
      ['监控抓取', upTxt],
      ['KV 缓存', ratioPct(p.kv_cache)],
      ['并发请求', (p.req_running == null ? '—' : p.req_running) +
        ' <span class="muted">排队 ' + (p.req_waiting == null ? '—' : p.req_waiting) + '</span>'],
      ['磁盘占用', pct1(p.node_disk_pct)],
      ['CPU / 内存', pct1(p.node_cpu_pct) + ' <span class="muted">/ ' + pct1(p.node_mem_pct) + '</span>']
    ]);

    var okRate = (u.fail_rate == null) ? '—'
      : (100 - u.fail_rate).toFixed(2) + '%';
    var okCls = (u.fail_rate != null && u.fail_rate > 5) ? 'bad' : 'ok';
    kvRows($('ovBusiness'), [
      ['今日请求', (u.requests == null ? '—' : u.requests)],
      ['成功率', '<span class="' + okCls + '">' + okRate + '</span>'],
      ['平均 / P95', (u.avg_rt == null ? '—' : u.avg_rt.toFixed(2)) + ' s / ' +
        (u.p95_rt == null ? '—' : u.p95_rt.toFixed(2)) + ' s'],
      ['活跃 Key', '<b>' + (k.used || 0) + '</b> <span class="muted">/ ' +
        (k.count || 0) + '</span>'],
      ['未使用 Key', '<span class="' + ((k.unused || 0) > 0 ? 'warn' : 'ok') + '">' +
        (k.unused || 0) + '</span>'],
      ['Top 使用者', '<span class="muted" id="ovTop3">加载中…</span>']
    ]);

    api('/api/usage?range=today').then(function (uu) {
      var bk = (uu && uu.by_key) || [];
      var top = bk.filter(function (x) { return (x.requests || 0) > 0; }).slice(0, 3);
      var el = $('ovTop3');
      if (!el) return;
      el.innerHTML = top.length
        ? top.map(function (x) {
            return '<b>' + esc(x.name || x.key) + '</b> <span class="muted">' +
              x.requests + '</span>';
          }).join(' · ')
        : '今日暂无请求';
    });
  }

  function renderOverview(r) {
    var m = r.metrics || {};
    var p = m.prom || {};
    var k = r.keys || {};
    var u = r.usage || {};
    var cap = r.capacity || {};

    renderOvSummary(r);
    setPill('pillGW', (m.gateway && m.gateway.status === 200), '网关');
    setPill('pillPROM', p.gpu_count != null, '监控');

    var cards = [
      { label: 'CPU 使用率', value: num(p.node_cpu_pct, 1), unit: '%', cls: pctCls(p.node_cpu_pct),
        sub: '1 分钟负载 ' + num(p.node_load1, 1) },
      { label: '内存使用率', value: num(p.node_mem_pct, 1), unit: '%', cls: pctCls(p.node_mem_pct),
        sub: '根分区 ' + num(p.disk_root, 1) + '%' },
      { label: '磁盘使用率', value: num(p.disk_root, 1), unit: '%',
        cls: (p.disk_root || 0) >= 85 ? 'c-red' : ((p.disk_root || 0) >= 70 ? 'c-orange' : 'c-green'),
        sub: 'data1 ' + num(p.disk_data1, 1) + '% · data2 ' + num(p.disk_data2, 1) + '% · 剩 ' + num(p.disk_root_free_gb, 0) + 'G' },
      { label: '真实负载', value: cap ? num(cap.real_load, 1) : '—', unit: '%',
        cls: pctCls(cap && cap.real_load),
        sub: '带宽 ' + num(p.gpu_mem_copy_avg, 0) + '% · KV ' + num(cap && cap.kv_pct, 1) + '%' },
      { label: '显存使用率', value: memPct(p), unit: '%', cls: pctCls(parseFloat(memPct(p))),
        sub: '权重+KV实际 ' + num(p.mem_real_gb, 1) + ' G · 含预分配 99%' },
      { label: 'GPU 在线', value: num(p.gpu_count), unit: '/ 8', cls: p.gpu_count >= 8 ? 'c-green' : 'c-red',
        sub: 'XID 错误 ' + num(p.xid_total) },
      { label: '最高温度', value: num(p.gpu_temp_max, 0), unit: '°C', cls: tempCls(p.gpu_temp_max),
        sub: '平均 ' + num(p.gpu_temp_avg, 1) + ' °C' },
      { label: '整机功耗', value: num(p.gpu_power_sum, 0), unit: 'W', cls: 'c-orange',
        sub: '8 卡合计' },
      { label: 'KV 缓存', value: p.kv_cache != null ? (p.kv_cache * 100).toFixed(1) : '—', unit: '%', cls: 'c-purple',
        sub: '运行 ' + num(p.req_running) + ' / 排队 ' + num(p.req_waiting) },
      { label: '人员接入', value: num(k.personal), unit: '人', cls: 'c-cyan',
        sub: '应用 ' + num(k.app) + ' 个 · 共 ' + num(k.count) + ' Key' },
      { label: '请求总数', value: num(u.requests), unit: '',
        sub: '失败 ' + num(u.fail) + '（' + num(u.fail_rate, 1) + '%）' },
      { label: '平均耗时', value: num(u.avg_rt, 3), unit: 's', cls: 'c-cyan',
        sub: 'P95 ' + num(u.p95_rt, 3) + ' s' },
      { label: '平均输出长度', value: p.avg_gen_tokens != null ? Math.round(p.avg_gen_tokens) : '—',
        unit: 'tokens', cls: 'c-purple',
        sub: (p.avg_gen_tokens ? ('约 ' + Math.round(p.avg_gen_tokens / 1.5) + ' 汉字') : '暂无') +
             (p.p99_gen_tokens ? (' · 估计最高 ' + Math.round(p.p99_gen_tokens).toLocaleString()) : '') },
      { label: '平均输入长度', value: p.avg_prompt_tokens != null ? Math.round(p.avg_prompt_tokens) : '—',
        unit: 'tokens', cls: 'c-purple',
        sub: (p.avg_prompt_tokens ? ('约 ' + (p.avg_prompt_tokens / 15000).toFixed(1) + ' 万字') : '暂无') +
             (p.p99_prompt_tokens ? (' · 估计最高 ' + Math.round(p.p99_prompt_tokens).toLocaleString()) : '') },
      { label: '上下文长度', value: cap && cap.context_len ? (cap.context_len / 1000000).toFixed(0) : '1',
        unit: 'M tokens', cls: 'c-cyan',
        sub: (cap && cap.context_len ? Math.round(cap.context_len).toLocaleString() : '1,048,576') +
             ' tokens · 约 ' + (cap && cap.context_len ? Math.round(cap.context_len / 15000) : 70) + ' 万字' },
      { label: '并发余量', value: cap ? num(cap.headroom) : '—', unit: '并发',
        cls: cap && cap.gpu_bottleneck ? 'c-orange' : 'c-green',
        sub: cap ? ('当前 ' + num(cap.running) + ' · 估上限 ' + num(cap.est_max_concurrency)) : '估算中' }
    ];

    $('ovCards').innerHTML = cards.map(function (c) {
      return '<div class="card ' + (c.cls || '') + '">' +
        '<div class="card-label">' + esc(c.label) + '</div>' +
        '<div class="card-value">' + esc(c.value) + '<span class="card-unit">' + esc(c.unit || '') + '</span></div>' +
        '<div class="card-sub">' + esc(c.sub || '') + '</div></div>';
    }).join('');

    $('gpuHint').textContent = (m.time || '');
    renderGpuChart(p);
    renderGpuEach(p);
    renderCapacity(r);
    if (u.by_hour) renderTrendChart(u.by_hour);
    if (u.by_status) renderStatusChart(u.by_status);
  }

  /* 每卡指标拆成两栏：显存带宽负载 / 显存占用（DCGM 的 GPU_UTIL 不可信） */
  function renderGpuEach(p) {
    var load = p.gpu_load_each || [];
    var mem = p.gpu_mem_each || [];

    var boxL = $('ovGpuLoad');
    if (boxL) {
      if (!load.length) {
        boxL.innerHTML = '<div class="muted" style="font-size:11px;padding:6px 0">未取到数据</div>';
      } else {
        boxL.innerHTML = load.map(function (x) {
          var v = Math.max(0, Math.min(100, x.load || 0));
          return '<div class="gpu-bar-row">' +
            '<span class="gpu-bar-label">GPU ' + esc(x.gpu) + '</span>' +
            '<span class="gpu-bar-track"><i class="gpu-bar-fill bar-util" style="width:' + v + '%"></i></span>' +
            '<span class="gpu-bar-val">' + v.toFixed(0) + '%</span></div>';
        }).join('');
      }
    }

    var boxM = $('ovGpuMem');
    if (boxM) {
      if (!mem.length) {
        boxM.innerHTML = '<div class="muted" style="font-size:11px;padding:6px 0">未取到数据</div>';
      } else {
        boxM.innerHTML = mem.map(function (x) {
          var v = Math.max(0, Math.min(100, x.pct || 0));
          return '<div class="gpu-bar-row">' +
            '<span class="gpu-bar-label">GPU ' + esc(x.gpu) + '</span>' +
            '<span class="gpu-bar-track"><i class="gpu-bar-fill bar-mem" style="width:' + v + '%"></i></span>' +
            '<span class="gpu-bar-val">' + v.toFixed(0) + '%</span></div>';
        }).join('');
      }
    }
  }

  /* 容量值着色：只给数字上色，单位（% 个 次 s tok/s）保持原色；
     无数字的状态词（如“运行宽松”）整体上色 */
  function capVal(v, cls) {
    var s = String(v == null ? '—' : v);
    var tone = cls || 'ok';
    if (!/\d/.test(s)) {
      return '<span class="stat ' + tone + '">' + esc(s) + '</span>';
    }
    return s.replace(/(\d[\d,.]*)/g,
      '<span class="num ' + tone + '">$1</span>');
  }

  /* 接入容量评估：10 项横排（5 列 × 2 行），全部用真实负载口径 */
  function renderCapacity(r) {
    var box = $('ovCapacity');
    if (!box) return;
    var c = r.capacity || {};
    var k = r.keys || {};
    var u = r.usage || {};
    var prom = (r.metrics && r.metrics.prom) || {};
    var est = c.est_max_concurrency || 0;
    var run = c.running || 0;
    var head = c.headroom || 0;
    var perKey = c.avg_req_per_key || 0;
    var realLoad = c.real_load;
    var bottleneck = !!c.gpu_bottleneck;
    var moreUsers = head > 0 ? Math.floor(head / 0.5) : 0;
    // 百分比类指标超过 90% 判红，其余数字统一标绿表示健康
    var hotLoad = (realLoad || 0) >= 90;
    var hotKv = (c.kv_pct || 0) >= 90;
    var hotConc = (c.conc_pct || 0) >= 90;
    // 空闲时 KV 会降到 0，此时并发上限无法外推：按「数据不足」处理，
    // 不显示 0、也不标红，避免被误读成"没有余量了"
    var estUnknown = !est;
    var capUnknown = !moreUsers;

    var items = [
      { k: '真实负载',
        v: realLoad == null ? '—' : num(realLoad, 1) + '%',
        cls: hotLoad ? 'bad' : 'ok',
        s: '带宽 ' + num(c.memcopy_pct, 1) + '% · 显存 ' + num(c.kv_pct, 1) +
           '% · 并发 ' + num(c.conc_pct, 1) + '%' },
      { k: '当前接入', cls: 'ok',
        v: num(k.personal) + ' 人 · ' + num(k.app) + ' 应用',
        s: '共 ' + num(k.count) + ' Key' },
      { k: '请求量', cls: 'ok',
        v: num(u.requests) + ' 次',
        s: '人均 ' + num(perKey, 0) + ' 次' },
      { k: '当前并发', cls: hotConc ? 'bad' : 'ok',
        v: num(run) + ' 个请求',
        s: '排队 ' + num(prom.req_waiting) },
      { k: '估算并发上限', cls: estUnknown ? '' : (hotKv ? 'bad' : 'ok'),
        v: estUnknown ? '—' : num(est) + ' 个',
        s: estUnknown ? '暂无可用数据'
          : (c.est_basis === 'peak6h'
              ? ('空闲时按 6h 峰值 KV ' + num(c.kv_peak_6h, 1) + '% 估算')
              : ('按当前 KV ' + num(c.kv_pct, 1) + '% 外推')) },
      { k: '剩余并发余量',
        cls: estUnknown ? '' : (head > 0 ? 'ok' : 'bad'),
        v: estUnknown ? '—' : (head ? num(head) + ' 个' : '0'),
        s: estUnknown ? '暂无法估算' : (head ? '仍有较大空间' : '已到估算上限') },
      { k: '可再接入（粗算）',
        cls: capUnknown ? '' : 'ok',
        v: capUnknown ? '—' : '约 ' + num(moreUsers) + ' 人',
        s: capUnknown ? '暂无法估算' : '按人均 0.5 并发' },
      { k: '实时吞吐', cls: 'ok',
        v: num(c.gen_tps, 0) + ' tok/s',
        s: '上限约 ' + (c.est_max_tps ? num(c.est_max_tps, 0) : '—') +
           ' · 输入 ' + num(c.prompt_tps, 0) },
      { k: '响应延迟', cls: 'ok',
        v: '首字 ' + num(c.ttft_p95, 2) + ' s',
        s: '出字 ' + num((c.tpot_p95 || 0) * 1000, 0) + ' ms/字' },
      { k: '负载判定',
        v: bottleneck ? '接近瓶颈' : '运行宽松',
        cls: bottleneck ? 'bad' : 'ok',
        s: 'DCGM 显示 ' + num(c.dcgm_util, 0) + '% 属正常，不代表满载' },
    ];

    box.innerHTML = items.map(function (x) {
      return '<div class="cap-item">' +
        '<div class="cap-k">' + x.k + '</div>' +
        '<div class="cap-v">' + capVal(x.v, x.cls) + '</div>' +
        '<div class="cap-s">' + (x.s || '') + '</div></div>';
    }).join('');

    var hint = $('ovCapHint');
    if (hint) hint.textContent = '';
  }

  /* 百分比配色：≥80 红，≥60 橙，其余绿 */
  function pctCls(v) {
    var n = Number(v);
    if (!isFinite(n) || n <= 0) return '';
    if (n >= 80) return 'c-red';
    if (n >= 60) return 'c-orange';
    return 'c-green';
  }

  /* 显存使用率：取每卡明细的平均；无明细时给 — */
  function memPct(p) {
    // 优先用后端算的真实占用（权重 + KV 实际用量），
    // 因为 DCGM 的 FB_USED 把预分配的整块 KV 池也算进去了，显示 99% 会误导。
    if (p.mem_real_pct != null) return Number(p.mem_real_pct).toFixed(1);
    var each = p.gpu_mem_each || [];
    if (!each.length) return '—';
    var s = 0;
    for (var i = 0; i < each.length; i++) s += (each[i].pct || 0);
    return ((s / each.length)).toFixed(1);
  }

  function tempCls(t) {
    if (t == null) return '';
    if (t >= 80) return 'c-red';
    if (t >= 70) return 'c-orange';
    return 'c-green';
  }

  function ensureChart(id) {
    if (!window.echarts) return null;
    if (!state.charts[id]) {
      var el = $(id);
      if (!el) return null;
      state.charts[id] = echarts.init(el, null, { renderer: 'canvas' });
    }
    return state.charts[id];
  }

  function baseGrid() {
    return { left: 46, right: 18, top: 26, bottom: 30 };
  }

  function axisStyle() {
    return {
      axisLine: { lineStyle: { color: '#2a2f38' } },
      axisLabel: { color: '#8b93a1', fontSize: 10 },
      splitLine: { lineStyle: { color: '#22262d' } }
    };
  }

  function renderTrendChart(byHour) {
    var c = ensureChart('chartTrend');
    if (!c) return;
    var xs = byHour.map(function (h) { return (h.hour || '').slice(5); });
    var okv = byHour.map(function (h) { return h.requests - h.fail; });
    var fv = byHour.map(function (h) { return h.fail; });
    c.setOption({
      backgroundColor: 'transparent',
      tooltip: { trigger: 'axis', backgroundColor: '#232a34', borderColor: '#353b46', textStyle: { color: '#d7dae0', fontSize: 11 } },
      legend: { data: ['成功', '失败'], right: 10, top: 0, textStyle: { color: '#8b93a1', fontSize: 11 }, itemWidth: 10, itemHeight: 10 },
      grid: baseGrid(),
      xAxis: Object.assign({ type: 'category', data: xs }, axisStyle()),
      yAxis: Object.assign({ type: 'value' }, axisStyle()),
      series: [
        { name: '成功', type: 'bar', stack: 't', data: okv, itemStyle: { color: '#3d7eff' }, barMaxWidth: 18 },
        { name: '失败', type: 'bar', stack: 't', data: fv, itemStyle: { color: '#f2555a' }, barMaxWidth: 18 }
      ]
    }, true);
  }

  function renderStatusChart(byStatus) {
    var c = ensureChart('chartStatus');
    if (!c) return;
    var data = Object.keys(byStatus).map(function (k) {
      var color = k.charAt(0) === '2' ? '#56c271' : (k.charAt(0) === '4' ? '#f5a742' : '#f2555a');
      return { name: 'HTTP ' + k, value: byStatus[k], itemStyle: { color: color } };
    });
    if (!data.length) data = [{ name: '暂无数据', value: 1, itemStyle: { color: '#2a2f38' } }];
    c.setOption({
      backgroundColor: 'transparent',
      tooltip: { trigger: 'item', backgroundColor: '#232a34', borderColor: '#353b46', textStyle: { color: '#d7dae0', fontSize: 11 } },
      legend: { orient: 'vertical', right: 8, top: 'center', textStyle: { color: '#8b93a1', fontSize: 11 }, itemWidth: 10, itemHeight: 10 },
      series: [{
        type: 'pie', radius: ['46%', '70%'], center: ['38%', '50%'],
        avoidLabelOverlap: true,
        label: { color: '#8b93a1', fontSize: 11, formatter: '{b}\n{d}%' },
        labelLine: { lineStyle: { color: '#353b46' } },
        data: data
      }]
    }, true);
  }

  function renderGpuChart(p) {
    var c = ensureChart('chartGpu');
    if (!c) return;
    var labels = ['GPU0', 'GPU1', 'GPU2', 'GPU3', 'GPU4', 'GPU5', 'GPU6', 'GPU7'];
    c.setOption({
      backgroundColor: 'transparent',
      tooltip: { trigger: 'axis', backgroundColor: '#232a34', borderColor: '#353b46', textStyle: { color: '#d7dae0', fontSize: 11 } },
      legend: { data: ['温度 °C', '功耗 ×10 W'], right: 10, top: 0, textStyle: { color: '#8b93a1', fontSize: 11 }, itemWidth: 10, itemHeight: 10 },
      grid: baseGrid(),
      xAxis: Object.assign({ type: 'category', data: labels }, axisStyle()),
      yAxis: Object.assign({ type: 'value' }, axisStyle()),
      series: [
        {
          name: '温度 °C', type: 'bar', barMaxWidth: 22,
          data: labels.map(function () { return p.gpu_temp_avg ? +p.gpu_temp_avg.toFixed(1) : 0; }),
          itemStyle: { color: '#f5a742', borderRadius: [3, 3, 0, 0] }
        },
        {
          name: '功耗 ×10 W', type: 'line', smooth: true, symbolSize: 6,
          data: labels.map(function () { return p.gpu_power_sum ? +(p.gpu_power_sum / 8 / 10).toFixed(1) : 0; }),
          itemStyle: { color: '#3d7eff' }, lineStyle: { width: 2 }
        }
      ]
    }, true);
  }

  function resizeCharts() {
    Object.keys(state.charts).forEach(function (k) {
      try { state.charts[k].resize(); } catch (e) {}
    });
  }

  /* ---------------- Key 管理 ---------------- */
  function loadKeys() {
    var tbody = $('keyTable').querySelector('tbody');
    tbody.innerHTML = '<tr><td colspan="10" class="loading">加载中…</td></tr>';
    // 两个请求必须都回来再渲染：客户端明细若晚于 Key 列表返回，
    // 「客户端」列会显示成「—」（数据未就绪），看起来像没生效。
    Promise.all([
      api(API.keys),
      api('/api/keys/clients?days=7').catch(function () { return { ok: false }; })
    ]).then(function (arr) {
      var r = arr[0], c = arr[1];
      if (r && r.ok) state.keysData = r;
      if (c && c.ok) state.keyClients = c.items || [];
      if (!r || !r.ok) {
        tbody.innerHTML = '<tr><td colspan="10" class="loading">加载失败：' +
          esc(r && r.error || '') + '</td></tr>';
        return;
      }
      state.keys = r.keys || [];
      renderKeys(r);
    });
  }

  /* 客户端接入：把 (key, ua, ip) 明细按 Key 前 11 位归组 */
  function clientsOf(keyMasked) {
    var fp = String(keyMasked || '').slice(0, 11);
    var all = state.keyClients || [];
    var out = [];
    for (var i = 0; i < all.length; i++) {
      if (all[i].key === fp) out.push(all[i]);
    }
    return out;
  }

  var KIND_CLASS = { interface: 'kc-if', client: 'kc-cl', cli: 'kc-cli', unknown: 'kc-unk' };
  // 四类客户端标签的含义，鼠标悬停与底部说明共用
  var KIND_TIP = {
    interface: '程序通过 SDK 或 HTTP 库调用（AsyncOpenAI / python-httpx / Go-http-client / okhttp）。属正常生产接入。',
    client: '桌面或图形界面的 AI 工具（ChatBox / Cherry Studio / NextChat 等）。个人使用需确认是否授权。',
    cli: '命令行工具手工测试（curl / Python-urllib / wget）。偶发正常；高频说明有人绕过系统直接调。',
    unknown: 'UA 无法识别（空 UA 或自定义标识，如 pl）。需关注，可能是套壳工具或改写过 UA。'
  };

  function clientsCell(k) {
    var list = clientsOf(k.key_fp);
    if (!list.length) return '<span class="muted">—</span>';
    var kinds = {};
    for (var i = 0; i < list.length; i++) kinds[list[i].kind] = 1;
    var n = Object.keys(kinds).length;
    return '<span class="kc-toggle" data-key="' + esc(k.name) + '">' +
      '<b>' + n + '</b> 种 / ' + list.length + ' 行 <span class="kc-caret">▾</span></span>';
  }

  function toggleKeyClients(name, tr) {
    var next = tr.nextElementSibling;
    if (next && next.classList.contains('kc-detail')) {
      // 收起：连续删除所有明细行
      while (next && next.classList.contains('kc-detail')) {
        var n2 = next.nextElementSibling;
        next.parentNode.removeChild(next);
        next = n2;
      }
      return;
    }
    var k = null;
    for (var i = 0; i < (state.keys || []).length; i++) {
      if (state.keys[i].name === name) { k = state.keys[i]; break; }
    }
    if (!k) return;
    var list = clientsOf(k.key_fp);
    var denied = k.deny_pairs || [];
    var frag = document.createDocumentFragment();
    list.forEach(function (it) {
      var isDenied = denied.some(function (p) {
        return p.ua === it.fp && p.ip === it.ip;
      });
      var tr2 = document.createElement('tr');
      tr2.className = 'kc-detail';
      tr2.innerHTML =
        '<td class="kc-ind"></td>' +
        '<td></td>' +
        '<td></td>' +
        '<td><span class="kc-kind ' + (KIND_CLASS[it.kind] || 'kc-unk') +
          '" title="' + esc(KIND_TIP[it.kind] || '') + '">' +
          esc(it.kind_label) + '</span></td>' +
        '<td class="kc-ua" title="' + esc(it.ua) + '">' + esc(it.fp) + '</td>' +
        '<td class="kc-ip mono">' + esc(it.ip) + '</td>' +
        '<td class="muted">' + esc((it.last || '').slice(5, 16)) + '</td>' +
        '<td class="right kc-cnt">' + it.count + ' 次</td>' +
        '<td class="right">' + (isDenied
          ? '<span class="kc-tag kc-unk">已封禁</span>'
          : '') + '</td>' +
        '<td class="right">' + (isDenied
          ? '<button class="btn btn-sm" data-undeny="' + esc(name) + '" data-ua="' + esc(it.fp) +
            '" data-ip="' + esc(it.ip) + '">解除</button>'
          : '<button class="btn btn-sm btn-danger" data-deny="' + esc(name) + '" data-ua="' + esc(it.fp) +
            '" data-ip="' + esc(it.ip) + '">禁用</button>') + '</td>';
      frag.appendChild(tr2);
    });

    // 底部说明：解释四类标签含义，避免"接口接入/命令行/未知"看起来像系统故障
    var helpTr = document.createElement('tr');
    helpTr.className = 'kc-detail';
    helpTr.innerHTML = '<td colspan="10" class="kc-help-cell">' +
      '<b>标签说明</b>　' +
      '<span class="kc-kind kc-if">接口接入</span> 程序通过 SDK/HTTP 库调用（AsyncOpenAI、python-httpx、Go-http-client），属正常生产接入　·　' +
      '<span class="kc-kind kc-cl">客户端工具</span> 桌面 AI 工具（ChatBox、Cherry Studio 等），个人使用需确认是否授权　·　' +
      '<span class="kc-kind kc-cli">命令行</span> 手工 curl/urllib 测试，偶发正常、高频说明有人绕过系统直接调　·　' +
      '<span class="kc-kind kc-unk">未知</span> UA 无法识别（空 UA 或自定义标识如 pl），需核实来源' +
      '</td>';
    frag.appendChild(helpTr);

    tr.parentNode.insertBefore(frag, tr.nextSibling);
  }

  /* 最后使用：优先取 nginx 日志，其次本地留存，最后回退 api_keys.json */
  function lastCell(k) {
    var t = k.last_active || '';
    if (!t) return '<span class="muted">未使用</span>';

    var n = k.log_requests || 0;
    var src = k.source;
    var tip, badge;
    if (src === 'log') {
      tip = '来源：nginx 访问日志（本次扫描），' + n + ' 次请求';
      badge = '<span class="src-badge">日志</span>';
    } else if (src === 'hist') {
      tip = '来源：本地留存的历史最大值（该记录已滚出日志）' + (n ? '，' + n + ' 次请求' : '');
      badge = '<span class="src-badge">留存</span>';
    } else {
      tip = '来源：api_keys.json（日志中未出现该 Key）';
      badge = '<span class="src-badge src-badge-old">记录</span>';
    }
    return '<span title="' + esc(tip) + '">' + esc(t) + '</span> ' + badge;
  }

  var CAT_LABEL = { personal: '个人使用', app: '应用接入' };

  function catTag(cat) {
    if (cat === 'personal') return ' <span class="tag tag-p2">个人</span>';
    if (cat === 'app') return ' <span class="tag tag-on">应用</span>';
    return '';
  }

  function syncKeyTabs() {
    var wrap = $('keyTabs');
    if (!wrap) return;
    wrap.querySelectorAll('.subtab').forEach(function (b) {
      b.classList.toggle('active', b.dataset.cat === state.keyCat);
    });
    var sel = $('newKeyCategory');
    if (sel && state.keyCat !== 'all') sel.value = state.keyCat;
  }

  function renderKeys(r) {
    var showOff = $('showDisabled').checked;
    var cat = state.keyCat;

    // tab 计数
    var c = r.categories || {};
    $('tabNumPersonal').textContent = (c.personal && c.personal.count) || 0;
    $('tabNumApp').textContent = (c.app && c.app.count) || 0;
    $('tabNumAll').textContent = r.count || 0;

    var list = (r.keys || []).filter(function (k) {
      if (!showOff && !k.enabled) return false;
      if (cat === 'all') return true;
      return (k.category || 'app') === cat;
    });

    list.sort(function (a, b) {
      var ao = a.owner ? 0 : 1, bo = b.owner ? 0 : 1;
      if (ao !== bo) return ao - bo;
      return String(a.owner || a.name).localeCompare(String(b.owner || b.name), 'zh');
    });

    $('keyListTitle').textContent = 'API Key 列表' +
      (cat === 'all' ? '' : ' · ' + CAT_LABEL[cat]);

    var sub = cat === 'all' ? r : (c[cat] || { count: 0, enabled: 0, used: 0 });
    var subUnused = (sub.count || 0) - (sub.used || 0);
    $('keySummary').textContent =
      '共 ' + (sub.count || 0) + ' 个 · 启用 ' + (sub.enabled || 0) +
      ' · 已用 ' + (sub.used || 0) + ' · 未用 ' + subUnused +
      (cat === 'all'
        ? '　｜　个人 ' + ((c.personal && c.personal.count) || 0) +
          ' · 应用 ' + ((c.app && c.app.count) || 0)
        : '');

    $('tabHint').textContent = cat === 'personal'
      ? '人用 Key，一人一个，按使用人归属'
      : (cat === 'app' ? '系统对接用 Key，按应用名归属' : '两类合计');

    var tbody = $('keyTable').querySelector('tbody');
    if (!list.length) {
      tbody.innerHTML = '<tr><td colspan="9" class="loading">暂无 Key</td></tr>';
      return;
    }

    tbody.innerHTML = list.map(function (k) {
      var n = esc(k.name);
      var owner = k.owner
        ? esc(k.owner)
        : '<span class="muted">待指定</span>';
      var kc = k.category || 'app';
      var catCell = kc === 'personal'
        ? '<span class="tag tag-p2">个人</span>'
        : '<span class="tag tag-on">应用</span>';
      return '<tr data-name="' + n + '">' +
        '<td class="owner-cell" data-owner="' + esc(k.owner || '') + '" title="点击修改使用人">' +
          owner + '</td>' +
        '<td class="company-cell" data-company="' + esc(k.company || '') + '" title="点击修改所属公司">' +
          (k.company ? esc(k.company) : '<span class="muted">—</span>') + '</td>' +
        '<td><strong>' + n + '</strong></td>' +
        '<td class="mono">' + esc(k.key_masked) + '</td>' +
        '<td class="cat-cell" data-cat="' + kc + '" title="点击切换分类">' + catCell + '</td>' +
        '<td>' + (k.enabled ? '<span class="tag tag-on">启用</span>' : '<span class="tag tag-off">已禁用</span>') + '</td>' +
        '<td class="muted">' + esc(k.created || '—') + '</td>' +
        '<td class="muted">' + lastCell(k) + '</td>' +
        '<td class="kc-cell">' + clientsCell(k) + '</td>' +
        '<td class="muted">' + esc(k.note || '') + '</td>' +
        '<td class="right"><div class="actions">' +
          '<button class="btn btn-sm" data-act="' + (k.enabled ? 'disable' : 'enable') + '">' +
            (k.enabled ? '禁用' : '启用') + '</button>' +
          '<button class="btn btn-sm" data-act="rotate">重置</button>' +
          '<button class="btn btn-sm btn-danger" data-act="delete">删除</button>' +
        '</div></td></tr>';
    }).join('');

    tbody.querySelectorAll('button[data-act]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var name = btn.closest('tr').dataset.name;
        var act = btn.dataset.act;
        doKeyAction(name, act);
      });
    });

    tbody.querySelectorAll('.kc-toggle').forEach(function (el) {
      el.addEventListener('click', function (e) {
        e.stopPropagation();
        toggleKeyClients(el.dataset.key, el.closest('tr'));
      });
    });

    // 用覆盖式绑定（tbody.onclick 而非 addEventListener），避免重复渲染时叠加监听
    tbody.onclick = function (e) {
      var b = e.target.closest ? e.target.closest('button[data-deny],button[data-undeny]') : null;
      if (!b) return;
      e.stopPropagation();
      var isDeny = b.hasAttribute('data-deny');
      var name = b.dataset.deny || b.dataset.undeny;
      var ua = b.dataset.ua || '';
      var ip = b.dataset.ip || '';
      if (isDeny) {
        if (!confirm('确定封禁「' + ua + ' @ ' + ip + '」？\n\n只封这一条接入，同一 Key 的其他客户端和 IP 不受影响，可随时解除。')) {
          return;
        }
      }
      api('/api/keys/deny', {
        method: 'POST',
        body: { name: name, ua: ua, ip: ip, action: isDeny ? 'add' : 'remove' }
      }).then(function (r) {
        if (!r || !r.ok) {
          toast((isDeny ? '封禁' : '解除') + '失败：' + ((r && r.error) || ''), 'bad');
          return;
        }
        toast(isDeny ? ('已封禁「' + ua + ' @ ' + ip + '」') : '已解除', 'ok');
        loadKeys();
      });
    };

    tbody.querySelectorAll('.cat-cell').forEach(function (td) {
      td.addEventListener('click', function () {
        var row = td.closest('tr');
        var name = row.dataset.name;
        var cur = td.dataset.cat || 'app';
        var next = cur === 'personal' ? 'app' : 'personal';
        api(API.keyAction, { method: 'POST',
          body: { name: name, action: 'set_category', category: next } })
          .then(function (res) {
            if (!res || !res.ok) { toast('切换失败：' + (res && res.error || ''), 'bad'); return; }
            toast('「' + name + '」已移到' + (next === 'personal' ? '个人使用' : '应用接入'), 'ok');
            loadKeys();
          });
      });
    });

    tbody.querySelectorAll('.company-cell').forEach(function (td) {
      td.addEventListener('click', function () {
        var row = td.closest('tr');
        var name = row.dataset.name;
        var cur = td.dataset.company || '';
        var v = prompt('设置「' + name + '」的所属公司（留空则清空）：', cur);
        if (v === null) return;
        v = v.trim();
        api(API.keyAction, { method: 'POST',
          body: { name: name, action: 'set_company', company: v } })
          .then(function (res) {
            if (!res || !res.ok) {
              toast('修改失败：' + (res && res.error || ''), 'bad');
              return;
            }
            toast(v ? ('所属公司已更新为「' + v + '」') : '所属公司已清空', 'ok');
            loadKeys();
          });
      });
    });

    tbody.querySelectorAll('.owner-cell').forEach(function (td) {
      td.addEventListener('click', function () {
        var row = td.closest('tr');
        var name = row.dataset.name;
        var cur = td.dataset.owner || '';
        var v = prompt('设置「' + name + '」的使用人（留空取消）：', cur);
        if (v === null) return;
        v = v.trim();
        if (!v) { toast('使用人不能为空', 'bad'); return; }
        api(API.keyAction, { method: 'POST', body: { name: name, action: 'set_owner', owner: v } })
          .then(function (res) {
            if (!res || !res.ok) { toast('修改失败：' + (res && res.error || ''), 'bad'); return; }
            toast('使用人已更新为「' + v + '」', 'ok');
            loadKeys();
          });
      });
    });
  }

  function doKeyAction(name, action) {
    var labels = { enable: '启用', disable: '禁用', rotate: '重置', delete: '删除' };
    if (action === 'delete') {
      if (!confirm('确定删除 Key「' + name + '」？该操作会导致使用此 Key 的客户端立即无法调用。')) return;
    }
    if (action === 'rotate') {
      if (!confirm('确定重置 Key「' + name + '」？旧 Key 将立即失效。')) return;
    }
    var btnLabel = labels[action] || action;
    api(API.keyAction, { method: 'POST', body: { name: name, action: action } })
      .then(function (r) {
        if (!r || !r.ok) { toast(btnLabel + '失败：' + (r && r.error || ''), 'bad'); return; }
        if (r.key) {
          modal('新 Key 已生成（仅显示一次）',
            '<div>名称：<strong>' + esc(r.name) + '</strong></div>' +
            '<div style="margin-top:8px">完整 Key：</div><code>' + esc(r.key) + '</code>' +
            '<div class="muted" style="font-size:12px">请立即复制保存。关闭后无法再次查看。</div>');
        } else {
          toast(btnLabel + '成功', 'ok');
        }
        loadKeys();
      });
  }

  /* ---------------- 使用统计 ---------------- */
  function loadUsage(force) {
    var tbody = $('usageTable').querySelector('tbody');
    tbody.innerHTML = '<tr><td colspan="11" class="loading">加载中…</td></tr>';
    var q = '?range=' + encodeURIComponent(state.usageRange) +
            '&cat=' + encodeURIComponent(state.usageCat) +
            (force ? '&force=1' : '');
    // 自定义区间优先（两个输入框任一有值就带上）
    var uf = $('usageFrom') ? $('usageFrom').value : '';
    var ut = $('usageTo') ? $('usageTo').value : '';
    if (uf) q += '&from=' + encodeURIComponent(uf);
    if (ut) q += '&to=' + encodeURIComponent(ut);
    api(API.usage + q).then(function (r) {
      if (!r || !r.ok) {
        tbody.innerHTML = '<tr><td colspan="11" class="loading">加载失败：' + esc(r && r.error || '') + '</td></tr>';
        return;
      }
      state.usage = r;
      syncUsageFilters();
      renderUsage(r);
    });
  }


  /* 失败列：数字 + 失败状态码分布（499/4xx/5xx 一眼区分） */
  function failCell(k) {
    var n = k.fail || 0;
    if (!n) return '0';
    var st = k.by_status || {};
    var codes = Object.keys(st).filter(function (s) {
      return parseInt(s, 10) >= 400;
    }).sort(function (a, b) { return st[b] - st[a]; });
    var all = codes.map(function (s) { return s + '×' + st[s]; }).join('  ');
    var shown = codes.slice(0, 2).map(function (s) { return s + '×' + st[s]; }).join(' ');
    if (codes.length > 2) shown += ' +' + (codes.length - 2);
    return '<span class="fail-n">' + n + '</span>' +
      (shown ? '<span class="fail-codes" title="失败状态码分布：' + esc(all || '') + '">' +
        esc(shown) + '</span>' : '');
  }

  /* 迷你趋势图：inline SVG，比给每行建 ECharts 实例轻得多 */
  function sparkline(vals, fails, tip) {
    var n = (vals || []).length;
    if (!n) return '<span class="spark-empty">—</span>';
    var W = 146, H = 34, P = 4;
    var max = 1, i;
    for (i = 0; i < n; i++) if (vals[i] > max) max = vals[i];
    var x0 = P, x1 = W - P;
    var stepX = n > 1 ? (x1 - x0) / (n - 1) : 0;
    var pts = [];
    var lastX = x0, lastY = H - P;
    for (i = 0; i < n; i++) {
      var x = x0 + i * stepX;
      var y = H - P - (vals[i] / max) * (H - P * 2);
      pts.push(x.toFixed(1) + ',' + y.toFixed(1));
      lastX = x; lastY = y;
    }
    var area = (x0 + ',' + (H - P) + ' ' + pts.join(' ') + ' ' +
                lastX.toFixed(1) + ',' + (H - P));
    var dots = '';
    for (i = 0; i < n; i++) {
      if (!fails || !fails[i]) continue;
      var cy = (H - P - (vals[i] / max) * (H - P * 2)).toFixed(1);
      dots += '<circle cx="' + (x0 + i * stepX).toFixed(1) + '" cy="' + cy +
              '" r="2" fill="#f2555a"/>';
    }
    var peak = Math.max.apply(null, vals);
    return '<svg class="spark" viewBox="0 0 ' + W + ' ' + H + '" preserveAspectRatio="none">' +
      '<title>' + esc(tip || '') + '</title>' +
      '<line x1="' + x0 + '" y1="' + (H - P) + '" x2="' + x1 + '" y2="' + (H - P) +
        '" stroke="#2a2f38" stroke-width="1"/>' +
      '<polygon points="' + area + '" fill="rgba(61,126,255,.20)"/>' +
      '<polyline points="' + pts.join(' ') + '" fill="none" stroke="#4d8dff"' +
      ' stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round"/>' +
      dots +
      (peak > 0 ? '<circle cx="' + lastX.toFixed(1) + '" cy="' + lastY.toFixed(1) +
        '" r="2.2" fill="#4d8dff"/>' : '') +
      '</svg>';
  }

  function syncUsageFilters() {
    var wrap = $('usageTabs');
    if (wrap) {
      wrap.querySelectorAll('.subtab').forEach(function (b) {
        b.classList.toggle('active', b.dataset.cat === state.usageCat);
      });
    }
    var rg = $('rangeGroup');
    if (rg) {
      rg.querySelectorAll('.range-btn').forEach(function (b) {
        b.classList.toggle('active', b.dataset.range === state.usageRange);
      });
    }
  }

  function renderUsage(r) {
    var t = r.total || {};
    var catLabel = r.cat_label || '全部';
    var rangeLabel = r.range_label || '';

    $('usageTableTitle').textContent = '按 Key 统计 · ' + catLabel + ' · ' + rangeLabel;
    $('usageHint').textContent = '扫描 ' + num(r.scanned_lines) + ' 行 · ' + (r.time || '');
    $('usageHint').title = '数据源：nginx 访问日志（含轮转文件）。'
      + '「最后使用」与 Key 管理同源；api_keys.json 的 last_used 仅作兜底。';

    var cv = r.covered || {};
    $('usageCovered').textContent = (cv.from && cv.to)
      ? '日志覆盖 ' + cv.from + ' ~ ' + cv.to
      : '';

    var cards = [
      { label: '请求总数', value: num(t.requests), cls: '' },
      { label: '成功率', value: t.requests ? (100 - (t.fail_rate || 0)).toFixed(1) : '—', unit: '%', cls: 'c-green' },
      { label: '上行流量', value: bytes(t.rx_bytes), cls: 'c-cyan' },
      { label: '下行流量', value: bytes(t.tx_bytes), cls: 'c-purple' },
      { label: '平均耗时', value: num(t.avg_rt, 3), unit: 's', cls: '' },
      { label: '无 Key 请求', value: num(t.unkeyed), cls: 'c-orange' }
    ];
    $('usageCards').innerHTML = cards.map(function (c) {
      return '<div class="card ' + (c.cls || '') + '">' +
        '<div class="card-label">' + esc(c.label) + '</div>' +
        '<div class="card-value">' + esc(c.value) + '<span class="card-unit">' + esc(c.unit || '') + '</span></div></div>';
    }).join('');

    var rows = r.by_key || [];
    var buckets = r.buckets || [];
    var spanTxt = buckets.length > 1
      ? buckets[0].label + ' ~ ' + buckets[buckets.length - 1].label
      : rangeLabel;

    var tbody = $('usageTable').querySelector('tbody');
    if (!rows.length) {
      tbody.innerHTML = '<tr><td colspan="11" class="loading">' +
        '暂无按 Key 的数据<br>' +
        '<span class="muted" style="font-size:11px">需要在 nginx 的 log_format 中加入 key 字段后才会产生</span></td></tr>';
      state.selKey = '';
    } else {
      // 首行总计：/api/usage 的汇总在 r.total 里，与各 Key 行同一口径
      var t = r.total || {};
      var lastAt = '';
      var nBucket = buckets.length;
      var totSeries = new Array(nBucket).fill(0);
      var totFail = new Array(nBucket).fill(0);
      for (var i3 = 0; i3 < rows.length; i3++) {
        var s3 = rows[i3].series || [];
        var f3 = rows[i3].series_fail || [];
        for (var b3 = 0; b3 < nBucket; b3++) {
          totSeries[b3] += (s3[b3] || 0);
          totFail[b3] += (f3[b3] || 0);
        }
        var lt = rows[i3].last || '';
        if (lt > lastAt) lastAt = lt;
      }
      var totTip = '所有 Key 合计\n' + spanTxt + '\n共 ' + num(t.requests) +
        ' 次请求，峰值 ' + Math.max.apply(null, totSeries.concat([0])) + ' 次/时段' +
        (t.fail ? '，失败 ' + num(t.fail) + ' 次' : '');
      var totalRow = '<tr class="usage-total">' +
        '<td><strong>总计</strong><div class="mono muted">' + rows.length + ' 个 Key' +
          (t.unkeyed ? ' · 另有 ' + num(t.unkeyed) + ' 次未带 Key' : '') +
        '</div></td>' +
        '<td class="spark-cell">' + sparkline(totSeries, totFail, totTip) + '</td>' +
        '<td class="right"><strong>' + num(t.requests) + '</strong></td>' +
        '<td class="right">' + num(t.ok) + '</td>' +
        '<td class="right">' + num(t.fail) + '</td>' +
        '<td class="right">' + num(t.fail_rate, 1) + '%</td>' +
        '<td class="right">' + num(t.avg_rt, 3) + ' s</td>' +
        '<td class="right">' + num(t.p95_rt, 3) + ' s</td>' +
        '<td class="right">' + bytes(t.rx_bytes) + '</td>' +
        '<td class="right">' + bytes(t.tx_bytes) + '</td>' +
        '<td class="muted">' + esc(lastAt || '—') + '</td></tr>';

      tbody.innerHTML = totalRow + rows.map(function (k) {
        var peak = Math.max.apply(null, k.series || [0]);
        var tip = k.name + '\n' + spanTxt + '\n共 ' + k.requests +
          ' 次请求，峰值 ' + peak + ' 次/时段' +
          (k.fail ? '，失败 ' + k.fail + ' 次' : '');
        return '<tr data-key="' + esc(k.key) + '">' +
          '<td><strong>' + esc(k.name) + '</strong>' + catTag(k.category) +
            '<div class="mono muted">' + esc(k.key) + '</div></td>' +
          '<td class="spark-cell">' + sparkline(k.series, k.series_fail, tip) + '</td>' +
          '<td class="right">' + num(k.requests) + '</td>' +
          '<td class="right">' + num(k.ok) + '</td>' +
          '<td class="right">' + failCell(k) + '</td>' +
          '<td class="right">' + num(k.fail_rate, 1) + '%</td>' +
          '<td class="right">' + num(k.avg_rt, 3) + ' s</td>' +
          '<td class="right">' + num(k.p95_rt, 3) + ' s</td>' +
          '<td class="right">' + bytes(k.rx_bytes) + '</td>' +
          '<td class="right">' + bytes(k.tx_bytes) + '</td>' +
          '<td class="muted">' + esc(k.last || '—') + '</td></tr>';
      }).join('');

      tbody.querySelectorAll('tr[data-key]').forEach(function (tr) {
        tr.addEventListener('click', function () {
          var k = tr.dataset.key;
          state.selKey = (state.selKey === k) ? '' : k;
          markUsageRow();
          if (state.selKey) renderKeyDetail(); else renderKeyShare(rows, r);
        });
      });
    }

    // 选中项在新数据里不存在则清空
    if (state.selKey && !rows.some(function (k) { return k.key === state.selKey; })) {
      state.selKey = '';
    }
    markUsageRow();
    if (state.selKey) renderKeyDetail(); else renderKeyShare(rows, r);
  }

  function markUsageRow() {
    var tbody = $('usageTable').querySelector('tbody');
    if (!tbody) return;
    tbody.querySelectorAll('tr[data-key]').forEach(function (tr) {
      tr.classList.toggle('sel', tr.dataset.key === state.selKey);
    });
  }

  function curKey() {
    var rows = (state.usage && state.usage.by_key) || [];
    for (var i = 0; i < rows.length; i++) {
      if (rows[i].key === state.selKey) return rows[i];
    }
    return null;
  }

  /* 各 Key 请求占比（默认视图） */
  function renderKeyShare(rows) {
    var r = state.usage || {};
    $('keyShareTitle').textContent = '各 Key 请求占比';
    $('keyShareHint').textContent = '点击表格中任意 Key 查看明细 · ' + (r.range_label || '');
    $('btnKeyShareBack').style.display = 'none';
    $('keyDetailStats').classList.remove('show');
    $('keyDetailStats').innerHTML = '';
    $('keyDetailExtra').classList.remove('show');
    $('chartKeyShare').style.height = '';

    var c = ensureChart('chartKeyShare');
    if (!c) return;
    var data = rows.slice(0, 10).map(function (k, i) {
      return { name: k.name, value: k.requests, itemStyle: { color: COLORS[i % COLORS.length] } };
    });
    if (!data.length) data = [{ name: '暂无数据', value: 1, itemStyle: { color: '#2a2f38' } }];
    c.setOption({
      backgroundColor: 'transparent',
      tooltip: { trigger: 'item', backgroundColor: '#232a34', borderColor: '#353b46', textStyle: { color: '#d7dae0', fontSize: 11 } },
      legend: { orient: 'vertical', right: 10, top: 'center', textStyle: { color: '#8b93a1', fontSize: 11 }, itemWidth: 10, itemHeight: 10 },
      series: [{
        type: 'pie', radius: ['45%', '70%'], center: ['36%', '50%'],
        label: { color: '#8b93a1', fontSize: 11, formatter: '{b}\n{d}%' },
        labelLine: { lineStyle: { color: '#353b46' } },
        data: data
      }]
    }, true);
    setTimeout(function () { try { c.resize(); } catch (e) {} }, 60);
  }

  /* 横条列表：{名称: 数值} -> 若干行「名称 + 占比条 + 数值」 */
  function barList(obj, opt) {
    opt = opt || {};
    var keys = Object.keys(obj || {});
    if (!keys.length) return '<div class="muted" style="font-size:11px">暂无数据</div>';
    if (opt.limit) keys = keys.slice(0, opt.limit);
    var top = 0;
    keys.forEach(function (k) { if (obj[k] > top) top = obj[k]; });
    top = top || 1;
    return keys.map(function (k) {
      var cls = '';
      if (opt.byStatus) {
        var c = String(k).charAt(0);
        cls = c === '5' ? ' err' : (c === '4' ? ' warn' : '');
      }
      return '<div class="bl-row" title="' + esc(k) + '：' + num(obj[k]) + '">' +
        '<span class="bl-k">' + esc(opt.label ? opt.label(k) : k) + '</span>' +
        '<span class="bl-bar"><i class="' + cls + '" style="width:' +
          (obj[k] / top * 100).toFixed(1) + '%"></i></span>' +
        '<span class="bl-v">' + num(obj[k]) + '</span></div>';
    }).join('');
  }

  /* 24 小时活跃分布（纯 div 柱条，不建图表实例） */
  function hourBars(hist) {
    var max = 1;
    (hist || []).forEach(function (v) { if (v > max) max = v; });
    var bars = (hist || []).map(function (v, i) {
      var h = Math.max(2, Math.round(v / max * 100));
      return '<i class="' + (v ? 'on' : '') + '" style="height:' + h +
        '%" title="' + i + ':00 – ' + i + ':59 · ' + v + ' 次"></i>';
    }).join('');
    return '<div class="hb">' + bars + '</div>' +
      '<div class="hb-x"><span>00</span><span>06</span><span>12</span>' +
      '<span>18</span><span>23</span></div>';
  }

  /* 单个 Key 的明细：趋势 + 关键指标 + 状态码/路径/来源/时段 + 最近请求 */
  function renderKeyDetail() {
    var k = curKey();
    if (!k) { renderKeyShare((state.usage && state.usage.by_key) || []); return; }
    var r = state.usage || {};
    var buckets = r.buckets || [];

    $('keyShareTitle').textContent = 'Key 明细 · ' + k.name;
    $('keyShareHint').textContent = (k.category === 'personal' ? '个人使用' : '应用接入') +
      ' · ' + (r.range_label || '') + ' · 再点一次该行可取消';
    $('btnKeyShareBack').style.display = '';

    var st = k.by_status || {};
    var stTxt = Object.keys(st).sort(function (a, b) { return st[b] - st[a]; }).slice(0, 4)
      .map(function (s) { return s + '×' + st[s]; }).join('  ') || '—';
    var uaTxt = Object.keys(k.top_ua || {}).slice(0, 1).join('') || '—';
    var meth = k.by_method || {};
    var methTxt = Object.keys(meth).map(function (m) { return m + ' ' + num(meth[m]); })
      .join(' / ') || '—';
    var activeHours = (k.hour_hist || []).filter(function (v) { return v > 0; }).length;

    var items = [
      { k: '请求数', v: num(k.requests) },
      { k: '成功 / 失败', v: num(k.ok) + ' / ' + num(k.fail), bad: k.fail > 0 },
      { k: '失败率', v: num(k.fail_rate, 1) + '%', bad: k.fail_rate > 0 },
      { k: '平均耗时', v: num(k.avg_rt, 3) + ' s' },
      { k: 'P50', v: num(k.p50_rt, 3) + ' s' },
      { k: 'P90', v: num(k.p90_rt, 3) + ' s' },
      { k: 'P95', v: num(k.p95_rt, 3) + ' s' },
      { k: 'P99', v: num(k.p99_rt, 3) + ' s' },
      { k: '最大耗时', v: num(k.max_rt, 3) + ' s' },
      { k: '慢请求 ≥30s', v: num(k.slow), bad: k.slow > 0 },
      { k: '上行 / 下行', v: bytes(k.rx_bytes) + ' / ' + bytes(k.tx_bytes) },
      { k: '平均请求体', v: bytes(k.avg_reqlen) },
      { k: '平均响应体', v: bytes(k.avg_sent) },
      { k: '最大请求体', v: bytes(k.max_reqlen) },
      { k: '大请求 ≥100K', v: num(k.big) },
      { k: '方法', v: esc(methTxt) },
      { k: '活跃时段', v: activeHours + ' 个整点' },
      { k: '首次请求', v: esc(k.first || '—') },
      { k: '最后请求', v: esc(k.last || '—') },
      { k: '状态码', v: stTxt, wide: true },
      { k: '主要客户端', v: esc(uaTxt), wide: true }
    ];
    $('keyDetailStats').innerHTML = items.map(function (it) {
      return '<div class="kd-item' + (it.wide ? ' wide' : '') + '">' +
        '<span class="kd-k">' + esc(it.k) + '</span>' +
        '<span class="kd-v' + (it.bad ? ' bad' : '') + '">' + it.v + '</span></div>';
    }).join('');
    $('keyDetailStats').classList.add('show');
    $('chartKeyShare').style.height = '260px';

    // ---- 下钻卡片 ----
    $('kdStatus').innerHTML = barList(st, { byStatus: true, limit: 8,
      label: function (s) { return s; } });
    $('kdUri').innerHTML = barList(k.by_uri || {}, { limit: 6 });
    $('kdIp').innerHTML = barList(k.by_ip || {}, { limit: 5 });
    $('kdHours').innerHTML = hourBars(k.hour_hist || []);

    var hh = k.hour_hist || [];
    var peakH = 0;
    hh.forEach(function (v, i) { if (v > hh[peakH]) peakH = i; });
    $('kdHoursTitle').innerHTML = '24 小时活跃分布' +
      (hh[peakH] ? ' <span class="muted">峰值 ' + peakH + ':00（' + hh[peakH] + ' 次）</span>' : '');

    var recent = k.recent || [];
    $('kdRecentHint').textContent = recent.length
      ? '（最近 ' + recent.length + ' 条，共 ' + num(k.requests) + ' 次）' : '';
    var tb = $('kdRecent').querySelector('tbody');
    tb.innerHTML = recent.length ? recent.map(function (x) {
      var cls = x.st >= 500 ? 'lv-ERROR' : (x.st >= 400 ? 'lv-WARN' : 'lv-INFO');
      return '<tr>' +
        '<td class="log-ts">' + esc(x.ts || '—') + '</td>' +
        '<td><span class="lv-badge ' + cls + '">' + esc(x.st) + '</span></td>' +
        '<td class="right">' + num(x.rt, 3) + ' s</td>' +
        '<td class="right">' + bytes(x.len) + '</td>' +
        '<td class="mono">' + esc(x.uri || '') + '</td>' +
        '<td class="mono">' + esc(x.ip || '') + '</td>' +
        '<td class="mono muted">' + esc(x.ua || '') + '</td></tr>';
    }).join('') : '<tr><td colspan="7" class="muted" style="padding:14px">暂无样本</td></tr>';
    $('keyDetailExtra').classList.add('show');

    var c = ensureChart('chartKeyShare');
    if (!c) return;
    var labels = buckets.map(function (b) { return b.label; });
    var vals = k.series || [];
    var fails = k.series_fail || [];
    c.setOption({
      backgroundColor: 'transparent',
      grid: { left: 52, right: 40, top: 30, bottom: 34 },
      tooltip: {
        trigger: 'axis',
        backgroundColor: '#232a34', borderColor: '#353b46',
        textStyle: { color: '#d7dae0', fontSize: 11 },
        axisPointer: { type: 'line', lineStyle: { color: '#3a4150' } }
      },
      legend: { right: 10, top: 4, textStyle: { color: '#8b93a1', fontSize: 11 }, itemWidth: 10, itemHeight: 10 },
      xAxis: {
        type: 'category', data: labels,
        axisLine: { lineStyle: { color: '#2a2f38' } },
        axisLabel: { color: '#8b93a1', fontSize: 10, interval: Math.max(0, Math.ceil(labels.length / 10) - 1) },
        axisTick: { show: false }
      },
      yAxis: [
        { type: 'value', name: '请求数', nameTextStyle: { color: '#5f6773', fontSize: 10 },
          axisLine: { show: false }, axisLabel: { color: '#8b93a1', fontSize: 10 },
          splitLine: { lineStyle: { color: '#22262d' } } },
        { type: 'value', name: '失败', nameTextStyle: { color: '#5f6773', fontSize: 10 },
          axisLine: { show: false }, axisLabel: { color: '#8b93a1', fontSize: 10 },
          splitLine: { show: false }, minInterval: 1 }
      ],
      series: [
        { name: '请求数', type: 'bar', barMaxWidth: 18, data: vals,
          itemStyle: { color: '#3d7eff', borderRadius: [2, 2, 0, 0] } },
        { name: '失败', type: 'line', yAxisIndex: 1, data: fails, smooth: true,
          symbol: 'circle', symbolSize: 5,
          lineStyle: { color: '#f2555a', width: 1.6 }, itemStyle: { color: '#f2555a' } }
      ]
    }, true);
    setTimeout(function () { try { c.resize(); } catch (e) {} }, 60);
  }

  /* ---------------- 日志审计 ---------------- */
  function initLogs() {
    if (!state.logSources.length) {
      loadLogSources();
      return;
    }
    renderLogTabs();
    loadLogs();
  }

  function loadLogSources() {
    api(API.logSources).then(function (r) {
      if (!r || !r.ok) {
        $('logStat').innerHTML = '<span class="bad">日志源加载失败：' +
          esc(r && r.error || '') + '</span>';
        return;
      }
      state.logSources = r.sources || [];
      state.logSources.push({id: 'loginips', name: '登录 IP',
        desc: '按来源 IP 汇总 sshd 登录：成功/失败次数、涉及账号、首次与末次时间。只读展示，与告警判定解耦。',
        cols: 'loginips'});
      state.logSizes = r.sizes || {};
      state.logHint = r.hint || '';
      renderLogTabs();
      if (!r.available) {
        $('logStat').innerHTML = '<span class="warn">' + esc(state.logHint) + '</span>';
        return;
      }
      loadLogs();
    });
  }

  function renderLogTabs() {
    var wrap = $('logTabs');
    if (!wrap) return;
    // 只读用户看不到网关日志（含全部 Key 指纹与调用路径）
    var isGroup = !!(state.me && state.me.role === 'group');
    var srcs = state.logSources.filter(function (s) {
      return isGroup ? (s.id !== 'gateway' && s.id !== 'gateway_err') : true;
    });
    var tabsHtml = srcs.map(function (s) {
      var sz = state.logSizes[s.id];
      return '<button class="subtab' + (s.id === state.logSource ? ' active' : '') +
        '" data-src="' + esc(s.id) + '">' + esc(s.name) +
        '<span class="subtab-num">' + (sz == null ? '—' : fmtSize(sz)) + '</span></button>';
    }).join('');

    // 网关日志才有 Key 分类，加「全部 / 个人 / 应用」筛选
    if (state.logSource === 'gateway') {
      tabsHtml += '<span style="display:inline-flex;gap:4px;margin-left:10px;padding-left:10px;border-left:1px solid #2a2f3a">' +
        ['', 'personal', 'app'].map(function (c) {
          var label = c === '' ? '全部' : (c === 'personal' ? '个人' : '应用');
          return '<button class="cat-btn' + (state.logCat === c ? ' active' : '') +
            '" data-cat="' + c + '">' + label + '</button>';
        }).join('') + '</span>';
    }
    wrap.innerHTML = tabsHtml;

    wrap.querySelectorAll('.cat-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        state.logCat = btn.dataset.cat || '';
        state.logPage = 1;
        renderLogTabs();
        loadLogs();
      });
    });
    wrap.querySelectorAll('.subtab').forEach(function (btn) {
      btn.addEventListener('click', function () {
        if (!btn.dataset.src) return;               // 防御：非日志源按钮不处理
        if (btn.dataset.src === state.logSource) return;
        state.logSource = btn.dataset.src;
        state.logCat = '';                          // 切源后重置分类筛选
        syncLogSourceMeta();
        renderLogTabs();
        loadLogs();
      });
    });
    syncLogSourceMeta();
  }

  function syncLogSourceMeta() {
    var s = null;
    for (var i = 0; i < state.logSources.length; i++) {
      if (state.logSources[i].id === state.logSource) { s = state.logSources[i]; break; }
    }
    if (!s) return;
    var ex = $('logExclude');
    // 子模块自带默认排除（syslog 的 filebeat）；切换时同步，不覆盖用户手填
    var cur = ex.value.trim();
    if (s.default_exclude) {
      if (!cur || cur === state._lastDefaultExclude) ex.value = s.default_exclude;
      state._lastDefaultExclude = s.default_exclude;
    } else if (cur && cur === state._lastDefaultExclude) {
      ex.value = '';
      state._lastDefaultExclude = '';
    }
    var sz = state.logSizes[s.id] || 0;
    $('logDesc').innerHTML = '<b>' + esc(s.name) + '</b> · ' + esc(s.desc) +
      ' · 当前文件 ' + fmtSize(sz) +
      (s.default_exclude ? ' · 默认排除 <code>' + esc(s.default_exclude) + '</code>' : '');
  }

  function fmtSize(n) {
    if (!n) return '0 B';
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (n / 1024).toFixed(0) + ' KB';
    if (n < 1073741824) return (n / 1048576).toFixed(1) + ' MB';
    return (n / 1073741824).toFixed(2) + ' GB';
  }

  function hl(text, q) {
    var s = esc(text);
    if (!q) return s;
    var qq = esc(q).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    try {
      return s.replace(new RegExp('(' + qq + ')', 'gi'), '<mark>$1</mark>');
    } catch (e) {
      return s;
    }
  }

  function logCols() {
    for (var i = 0; i < state.logSources.length; i++) {
      if (state.logSources[i].id === state.logSource) return state.logSources[i].cols;
    }
    return 'plain';
  }


  /* ---------------------------------------------------- 登录 IP 聚合 */
  function ipSource(ip) {
    if (ip === '127.0.0.1' || ip === '::1') return {label: '本机', cls: 'local'};
    if (ip.indexOf('10.') === 0 || ip.indexOf('192.168.') === 0 ||
        ip.indexOf('172.') === 0) return {label: '内网', cls: 'ops'};
    return {label: '外部', cls: 'ext'};
  }

  function loadLoginIPs() {
    var tbody = $('logIPsTable').querySelector('tbody');
    tbody.innerHTML = '<tr><td colspan="9" class="loading">加载中…</td></tr>';
    api('/api/logs/loginips?range=' + encodeURIComponent(state.logRange)).then(function (r) {
      if (!r || !r.ok) {
        tbody.innerHTML = '<tr><td colspan="9" class="bad">加载失败：' +
          esc((r && r.error) || '') + '</td></tr>';
        $('logStat').innerHTML = '';
        return;
      }
      var items = r.items || [];
      var t = r.totals || {};
      $('logStat').innerHTML = '来源 IP <b>' + items.length + '</b> 个 · 成功 <b>' +
        (t.ok || 0) + '</b> · 失败 <b>' + (t.fail || 0) + '</b> · 无效用户 <b>' +
        (t.invalid || 0) + '</b> · 扫描 ' + (r.scanned || 0) + ' 行（' +
        ((r.files || []).join(' + ') || '-') + '）';
      if (!items.length) {
        tbody.innerHTML = '<tr><td colspan="9" class="loading">该时间段内没有登录记录</td></tr>';
        return;
      }
      tbody.innerHTML = items.map(function (it) {
        var src = ipSource(it.ip);
        var users = Object.keys(it.users || {}).map(function (u) {
          return u + ' ×' + it.users[u];
        }).join('、');
        var failCls = it.fail ? '<span class="bad">' + it.fail + '</span>' : '0';
        var invCls = it.invalid ? '<span class="bad">' + it.invalid + '</span>' : '0';
        return '<tr>' +
          '<td class="log-ts"><span class="mono">' + esc(it.ip) + '</span>' +
            (it.test
              ? '<div class="kc-tag kc-unk" title="RFC 5737 测试网段，人为构造，随下周日志轮转自动消失">测试假数据，下周自动消失</div>'
              : '') + '</td>' +
          '<td><span class="ip-src ' + src.cls + '">' + esc(src.label) + '</span></td>' +
          '<td class="right">' + (it.ok || 0) + '</td>' +
          '<td class="right">' + failCls + '</td>' +
          '<td class="right">' + invCls + '</td>' +
          '<td class="log-extra">' + esc(users) + '</td>' +
          '<td class="log-ts">' + esc(it.first) + '</td>' +
          '<td class="log-ts">' + esc(it.last) + '</td>' +
          '<td>' + (it.last_kind === 'login_ok'
            ? '<span class="ok">成功</span>' : '<span class="bad">失败</span>') + '</td>' +
          '</tr>';
      }).join('');
    });
  }

  function loadLogs() {
    if (!state.logSource) state.logSource = 'gateway';   // 兜底，避免 undefined
    var isIPs = state.logSource === 'loginips';
    if ($('logTablePanel')) $('logTablePanel').style.display = isIPs ? 'none' : '';
    if ($('logIPsPanel')) $('logIPsPanel').style.display = isIPs ? '' : 'none';
    if (isIPs) { loadLoginIPs(); return; }
    var tbody = $('logTable').querySelector('tbody');
    var head = $('logTable').querySelector('thead tr');
    var cols = logCols();
    head.innerHTML = cols === 'gateway'
      ? '<th class="log-ts">时间</th><th class="log-lv">级别</th>' +
        '<th class="log-owner">使用人 / 应用</th><th class="log-lv">状态</th>' +
        '<th class="log-extra">Key</th><th class="log-extra">耗时</th><th>请求</th>'
      : '<th class="log-ts">时间</th><th class="log-lv">级别</th>' +
        '<th class="log-prog">来源</th><th>内容</th>';
    var ncol = cols === 'gateway' ? 7 : 4;
    tbody.innerHTML = '<tr><td colspan="' + ncol + '" class="loading">检索中…</td></tr>';

    var perPage = parseInt($('logLimit').value, 10) || 20;
    var p = {
      source: state.logSource,
      range: state.logRange,
      q: $('logQ').value.trim(),
      exclude: $('logExclude').value.trim(),
      level: $('logLevel').value,
      limit: perPage,
      offset: Math.max(0, (state.logPage - 1) * perPage),
      order: $('logAsc').checked ? 'asc' : 'desc'
    };
    var f = $('logFrom').value, t = $('logTo').value;
    if (f) p.from = f;
    if (t) p.to = t;

    var qs = Object.keys(p).map(function (k) {
      return k + '=' + encodeURIComponent(p[k]);
    }).join('&');

    api(API.logs + '?' + qs).then(function (r) {
      if (!r || !r.ok) {
        tbody.innerHTML = '<tr><td colspan="' + ncol +
          '" class="log-empty">检索失败：' + esc(r && r.error || '') + '</td></tr>';
        $('logStat').innerHTML = '';
        return;
      }
      renderLogs(r, cols);
    });
  }

  function updateLogPager(r) {
    var pager = $('logPager'), info = $('logPageInfo');
    if (!pager || !info) return;
    var perPage = parseInt($('logLimit').value, 10) || 20;
    var hits = Number(r.hits || 0);
    var pages = Math.max(1, Math.ceil(hits / perPage));
    state.logTotalPages = pages;
    if (state.logPage > pages) state.logPage = pages;
    info.textContent = state.logPage + ' / ' + pages +
      '（共 ' + hits.toLocaleString() + ' 条）';
    $('btnLogPrev').disabled = state.logPage <= 1;
    $('btnLogNext').disabled = state.logPage >= pages;
    pager.style.display = hits > 0 ? '' : 'none';
  }

  function renderLogs(r, cols) {
    updateLogPager(r);
    var rows = r.rows || [];
    // 个人/应用筛选：未登记的 Key 归入「应用」
    if (state.logCat) {
      rows = rows.filter(function (x) {
        var c = x.key_category || 'app';
        return c === state.logCat;
      });
    }
    var tbody = $('logTable').querySelector('tbody');
    var q = r.q || '';

    if (!rows.length) {
      tbody.innerHTML = '<tr><td colspan="' + (cols === 'gateway' ? 7 : 4) +
        '" class="log-empty">该时段没有命中记录<br>' +
        '<span class="muted" style="font-size:11px">换个时间范围或关键字试试；' +
        '系统日志默认排除了 filebeat</span></td></tr>';
    } else if (cols === 'gateway') {
      tbody.innerHTML = rows.map(function (x) {
        var e = x.extra || {};
        var st = e.status || '';
        var stCls = st >= 500 ? 'lv-ERROR' : (st >= 400 ? 'lv-WARN' : 'lv-INFO');
        var who;
        if (x.key_known) {
          var full = (x.key_owner || x.key_name) +
            (x.key_name && x.key_name !== x.key_owner ? ' · ' + x.key_name : '') +
            (x.key_category === 'app' ? '（应用）' : '（个人）');
          who = '<span title="' + esc(full) + '"><strong>' +
            esc(x.key_owner || x.key_name) + '</strong>' + catTag(x.key_category) +
            (x.key_name && x.key_name !== x.key_owner
              ? '<span class="mono muted"> ' + esc(x.key_name) + '</span>' : '') + '</span>';
        } else if (e.key) {
          who = '<span class="tag tag-off">未登记</span>';
        } else {
          who = '<span class="muted">—</span>';
        }
        return '<tr>' +
          '<td class="log-ts">' + esc(x.ts || '—') + '</td>' +
          '<td><span class="lv-badge lv-' + esc(x.level) + '">' + esc(x.level) + '</span></td>' +
          '<td class="log-owner">' + who + '</td>' +
          '<td><span class="lv-badge ' + stCls + '">' + esc(st) + '</span></td>' +
          '<td class="log-extra" title="' + esc(e.key || '') + '">' +
            hl(e.key || '—', q) + '</td>' +
          '<td class="log-extra">' + esc(e.rt ? e.rt + ' s' : '—') + '</td>' +
          '<td class="log-msg" title="' + esc(x.msg || '') + '">' +
            esc(x.desc || '') +
            '<span class="muted"> · ' + esc(e.ip || '') + '</span></td></tr>';
      }).join('');
    } else {
      tbody.innerHTML = rows.map(function (x) {
        return '<tr>' +
          '<td class="log-ts">' + esc(x.ts || '—') + '</td>' +
          '<td><span class="lv-badge lv-' + esc(x.level) + '">' + esc(x.level) + '</span></td>' +
          '<td class="log-prog" title="' + esc(x.program || '') + '">' +
            hl(x.program || '—', q) + '</td>' +
          '<td class="log-msg" title="' + esc(x.msg || '') + '">' +
            esc(x.desc || x.msg || '') + '</td></tr>';
      }).join('');
    }

    var parts = [];
    if ((r.matched_keys || []).length) {
      parts.push('<span><span class="k">按 Key</span> <span class="v">' +
        esc(r.matched_keys.join('、')) + '</span></span>');
    }
    parts.push('<span><span class="k">命中</span> <span class="v">' + num(r.hits) + '</span> 行</span>');
    parts.push('<span><span class="k">显示</span> <span class="v">' + rows.length + '</span> 行</span>');
    if (r.hits > rows.length) {
      parts.push('<span class="warn">已按时间' + (r.order === 'asc' ? '正序' : '倒序') +
        '截取 ' + rows.length + ' 条，收窄时间或关键字可看更全</span>');
    }
    if (r.truncated) parts.push('<span class="warn">扫描超时/达上限被截断</span>');
    parts.push('<span><span class="k">扫描</span> <span class="v">' + fmtSize(r.scanned) + '</span></span>');
    parts.push('<span><span class="k">用时</span> <span class="v">' + num(r.elapsed_ms) + '</span> ms</span>');
    parts.push('<span><span class="k">区间</span> <span class="v">' +
      esc(r.range_label || '') + '</span></span>');
    if (r.oldest) {
      parts.push('<span><span class="k">实际扫到</span> <span class="v">' +
        esc(r.oldest) + '</span></span>');
    }
    if ((r.files || []).length) {
      parts.push('<span><span class="k">文件</span> <span class="v">' +
        r.files.length + '</span> 个</span>');
    }
    parts.push('<span class="k">' + esc(r.time || '') + '</span>');
    // 顶部摘要放最前（人话化后的关键数字）
    var st2 = r.stats || {};
    var pre = '';
    if (st2.total) {
      var errN = Number(st2.error || 0);
      var secN = Number(st2.security || 0);
      pre = '<span><span class="k">共</span> <span class="v">' +
        Number(st2.total).toLocaleString() + '</span> 条</span>' +
        '<span><span class="k">本页</span> <span class="v">' + (st2.page_total || 0) + '</span></span>' +
        '<span><span class="k">本页异常</span> <span class="v" style="color:' +
        (errN ? '#f2555a' : '#56c271') + '">' + errN + '</span></span>' +
        '<span><span class="k">本页安全事件</span> <span class="v" style="color:' +
        (secN ? '#f2555a' : '#56c271') + '">' + secN + '</span></span>';
      if (st2.rt_avg) {
        pre += '<span><span class="k">平均耗时</span> <span class="v">' +
          st2.rt_avg + ' 秒</span></span>';
      }
    }
    $('logStat').innerHTML = pre + parts.join('');
    tbody.parentNode.parentNode.scrollTop = 0;
  }

  /* ---------------- 换模型向导（开发中，仅 ①-③ 可用） ---------------- */
  var WIZ = {
    step: 1,
    models: [],
    selected: null,
    cur: {
      name: 'example-model-1017',
      params: {
        'tensor-parallel-size': 8,
        'max-model-len': 1048576,
        'gpu-memory-utilization': 0.92,
        'max-num-seqs': 128,
        'max-num-batched-tokens': 16384,
        'block-size': 64,
        'tokenizer-mode': '',
        'reasoning-parser': '',
        'tool-call-parser': '',
      }
    }
  };

  // 模型 → 参数模板（当前只预置两个；换新模型需在此补齐）
  var MODEL_TPL = {
    'example-model-1017': {
      'tensor-parallel-size': 8, 'max-model-len': 1048576,
      'gpu-memory-utilization': 0.92, 'max-num-seqs': 128,
      'max-num-batched-tokens': 16384, 'block-size': 64,
      'tokenizer-mode': '', 'reasoning-parser': '',
      'tool-call-parser': '', 'trust-remote-code': true,
      'enable-expert-parallel': true,
    }
  };

  function loadModelPage() {
    WIZ.step = 1;
    WIZ.selected = null;
    renderWizSteps();
    var body = $('wizBody');
    body.innerHTML = '<div class="loading">正在扫描模型目录…</div>';
    api(API.models).then(function (r) {
      if (!r || !r.ok) {
        body.innerHTML = '<div class="muted">扫描失败：' + esc((r && r.error) || '未知') + '</div>';
        return;
      }
      WIZ.models = r.items || [];
      $('wizHint').textContent = '共 ' + WIZ.models.length + ' 个模型 · 采集于 ' + (r.time || '');
      renderWizStep1();
    });
  }

  function renderWizSteps() {
    document.querySelectorAll('#wizSteps .step').forEach(function (el) {
      var n = Number(el.dataset.step);
      el.classList.toggle('active', n === WIZ.step);
      el.classList.toggle('done', n < WIZ.step);
      el.classList.toggle('locked', n >= 4);
    });
    $('wizPrev').disabled = WIZ.step <= 1;
    var next = $('wizNext');
    if (WIZ.step >= 3) {
      next.textContent = '后续步骤开发中';
      next.disabled = true;
    } else {
      next.textContent = '下一步 →';
      next.disabled = WIZ.step === 1 && !WIZ.selected;
    }
  }

  function renderWizStep1() {
    $('wizTitle').textContent = '① 选择目标模型';
    var items = WIZ.models || [];
    var statusHtml = '<div class="panel" style="margin-bottom:14px;padding:14px 16px;background:#f8fafc">' +
      '<div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:8px">' +
        '<span style="font-size:13px;font-weight:600">当前运行状态</span>' +
        '<span><button class="btn btn-sm" id="btnBackupNow">备份</button> ' +
        '<button class="btn btn-sm btn-danger" id="btnOpenRestore">还原</button></span>' +
      '</div>' +
      '<div style="font-size:12px;color:#6b7280;line-height:1.8">' +
        '<div><b style="color:#111827">' + esc(WIZ.cur.name) + '</b>' +
        '　启动于 ' + esc(WIZ.cur.started || '未知') +
        '　重启 ' + (WIZ.cur.restarts != null ? WIZ.cur.restarts : '?') + ' 次</div>' +
        '<div id="lastBackupLine">最近备份：查询中…</div>' +
      '</div></div>';
    if (!items.length) {
      $('wizBody').innerHTML = '<div class="muted">/data1/models/ 下没有找到模型目录</div>';
      return;
    }
    $('wizBody').innerHTML = '<div id="curStatusBox">' + statusHtml + '</div>' +
      items.map(function (m) {
      var isCur = (m.name === WIZ.cur.name);
      var fitTag = m.fits
        ? '<span class="mp-tag ok">显存可容纳</span>'
        : '<span class="mp-tag bad">显存放不下</span>';
      var curTag = isCur ? '<span class="mp-tag cur">当前使用</span>' : '';
      var tplTag = MODEL_TPL[m.name]
        ? '<span class="mp-tag ok">参数模板已就绪</span>'
        : '<span class="mp-tag">参数模板待补</span>';
      return '<div class="model-pick' + (WIZ.selected === m.name ? ' selected' : '') +
        '" data-name="' + esc(m.name) + '">' +
        '<div class="mp-head"><span class="mp-name">' + esc(m.name) + '</span>' +
          curTag + fitTag + tplTag + '</div>' +
        '<div class="mp-meta">' +
          '大小 ' + (m.size_gb || '?') + ' GB（单卡 ' + (m.per_card_gb || '?') + ' GB）· ' +
          '架构 ' + esc(m.arch || '未知') + ' · ' +
          '层数 ' + (m.num_layers || '?') + ' · ' +
          '原生上下文 ' + (m.max_pos ? (m.max_pos / 1024).toFixed(0) + 'K' : '未知') +
        '</div>' +
        '<div class="mp-meta">' +
          (m.has_config ? '✅ config.json ' : '❌ 缺 config.json ') +
          (m.has_tokenizer ? '· ✅ tokenizer ' : '· ❌ 缺 tokenizer ') +
          (m.has_index ? '· ✅ 分片索引' : '· ⚠️ 无分片索引') +
        '</div></div>';
    }).join('');

    bindBackupButtons();

    document.querySelectorAll('#wizBody .model-pick').forEach(function (el) {
      el.addEventListener('click', function () {
        WIZ.selected = el.dataset.name;
        renderWizStep1();
        renderWizSteps();
      });
    });
  }

  function fmtBackupTime(b) {
    var c = (b && b.created) || '';
    // 兼容历史错误数据：created 里残留 %Y-%m-%d 字样时，改用 backup_id 解析
    if (c.indexOf('%') >= 0 || !c) {
      var m = /^(\d{4})(\d{2})(\d{2})_(\d{2})(\d{2})(\d{2})$/.exec((b && b.backup_id) || '');
      if (m) return m[1] + '-' + m[2] + '-' + m[3] + ' ' + m[4] + ':' + m[5] + ':' + m[6];
      return (b && b.backup_id) || '未知';
    }
    return c;
  }

  function bindBackupButtons() {
    var b1 = $('btnBackupNow');
    if (b1) b1.addEventListener('click', doBackup);
    var b2 = $('btnOpenRestore');
    if (b2) b2.addEventListener('click', openRestoreDialog);
    loadBackupHint();
  }

  function loadBackupHint() {
    var el = $('lastBackupLine');
    if (!el) return;
    api(API.modelBackups).then(function (r) {
      if (!r || !r.ok || !(r.items || []).length) {
        el.textContent = '最近备份：暂无（建议先做一次）';
        return;
      }
      var b = r.items[0];
      el.innerHTML = '最近备份：<b>' + esc(fmtBackupTime(b)) + '</b>' +
        '（' + b.files + ' 个文件，' + b.size_kb + ' KB）　共 ' +
        (r.count || 0) + ' 份';
    });
  }

  function doBackup() {
    var btn = $('btnBackupNow');
    if (btn) { btn.disabled = true; btn.textContent = '备份中…'; }
    api(API.modelBackup, { method: 'POST', body: {} }).then(function (r) {
      if (btn) { btn.disabled = false; btn.textContent = '备份'; }
      if (!r || !r.ok) {
        toast('备份失败：' + ((r && r.error) || '未知'), 'bad');
        return;
      }
      var b = r.backup || {};
      modal('✅ 备份完成',
        '<div style="line-height:2;font-size:13px">' +
        '<div>备份 ID：<b>' + esc(b.backup_id) + '</b></div>' +
        '<div>路径：<code style="font-size:12px">' + esc(b.path) + '</code></div>' +
        '<div>文件：' + (b.files || []).length + ' 个，共 ' + b.size_kb + ' KB</div>' +
        '<div style="margin-top:8px;color:#6b7280">' +
        '恢复命令：<br><code style="font-size:11px">bash ' + esc(b.path) + '/restore.sh</code></div>' +
        '</div>');
      loadBackupHint();
    });
  }

  function openRestoreDialog() {
    api(API.modelBackups).then(function (r) {
      if (!r || !r.ok) { toast('获取备份列表失败', 'bad'); return; }
      var items = r.items || [];
      if (!items.length) { toast('暂无备份，请先点「备份」', 'bad'); return; }
      var rows = items.map(function (b, i) {
        return '<label style="display:flex;align-items:center;gap:8px;padding:8px 0;' +
          'border-bottom:1px solid #eee;font-size:13px;cursor:pointer">' +
          '<input type="radio" name="rst" value="' + esc(b.backup_id) + '"' +
            (i === 0 ? ' checked' : '') + '>' +
          '<span><b>' + esc(fmtBackupTime(b)) + '</b>' +
          '　' + b.files + ' 文件　' + b.size_kb + ' KB' +
          (b.has_restore ? '' : '　<span class="tag tag-off">缺 restore.sh</span>') +
          '</span></label>';
      }).join('');

      modal('⚠️ 一键还原（高危操作）',
        '<div style="background:#fef2f2;border-left:4px solid #dc2626;padding:10px 12px;' +
        'margin-bottom:12px;font-size:12px;line-height:1.8;color:#991b1b">' +
        '<b>此操作会：</b><br>' +
        '· 停止当前运行的容器<br>' +
        '· 按备份恢复 .env 与 compose<br>' +
        '· 重建容器，<b>停机 20-40 分钟</b><br>' +
        '· 期间所有 API 请求失败<br>' +
        '· 恢复前会自动备份当前状态（可再回滚）</div>' +
        '<div style="max-height:200px;overflow:auto;margin-bottom:12px">' + rows + '</div>' +
        '<div style="font-size:12px;margin-bottom:6px">请输入所选备份 ID 确认：</div>' +
        '<input class="input" id="rstConfirm" placeholder="例如 20261120_171500" ' +
        'style="width:100%;margin-bottom:8px">' +
        '<div id="rstMsg" style="font-size:12px;color:#dc2626;min-height:16px"></div>' +
        '<div style="text-align:right;margin-top:14px">' +
        '<button class="btn" id="btnCancelRestore">取消</button> ' +
        '<button class="btn btn-danger" id="btnDoRestore">确认还原</button></div>');

      var bc = $('btnCancelRestore');
      if (bc) bc.addEventListener('click', function () { $('modal').classList.remove('show'); });
      var bd = $('btnDoRestore');
      if (bd) bd.addEventListener('click', submitRestore);
    });
  }

  function submitRestore() {
    var sel = document.querySelector('input[name="rst"]:checked');
    var txt = ($('rstConfirm') && $('rstConfirm').value.trim()) || '';
    var msg = $('rstMsg');
    if (!sel) { if (msg) msg.textContent = '请选择要还原的备份'; return; }
    if (txt !== sel.value) {
      if (msg) msg.textContent = '确认文字与备份 ID 不一致';
      return;
    }
    if (msg) msg.textContent = '正在执行还原，请勿关闭页面（预计 20-40 分钟）…';
    api(API.modelRestore, { method: 'POST',
      body: { backup_id: sel.value, confirm: txt } }).then(function (r) {
      if (!r || !r.ok) {
        if (msg) msg.textContent = '还原失败：' + ((r && r.error) || '未知');
        return;
      }
      modal('还原完成', '<div style="line-height:1.9;font-size:13px">' +
        '<div>备份 ID：<b>' + esc(r.backup_id) + '</b></div>' +
        '<div>返回码：' + r.returncode + '</div>' +
        '<div style="margin-top:8px;color:#6b7280;font-size:12px;white-space:pre-wrap">' +
        esc((r.output_tail || '').slice(-400)) + '</div></div>');
    });
  }

  function renderWizStep2() {
    $('wizTitle').textContent = '② 参数确认（当前值 → 新值）';
    var tpl = MODEL_TPL[WIZ.selected];
    if (!tpl) {
      $('wizBody').innerHTML =
        '<div class="dev-banner" style="margin:0"><span class="ico">⚠️</span>' +
        '<span>该模型尚未配置参数模板<span class="sub">' +
        '需先在代码里补充 MODEL_TPL，否则不知道 tokenizer/parser 该填什么</span></span></div>';
      return;
    }
    var keys = {};
    Object.keys(WIZ.cur.params).forEach(function (k) { keys[k] = 1; });
    Object.keys(tpl).forEach(function (k) { keys[k] = 1; });
    var rows = Object.keys(keys).map(function (k) {
      var o = WIZ.cur.params[k];
      var n = tpl[k];
      var changed = String(o) !== String(n);
      var fmt = function (v) {
        if (v === undefined || v === null) return '<span class="muted">（将移除）</span>';
        if (v === true) return '开启';
        if (v === false) return '关闭';
        return esc(String(v));
      };
      return '<tr class="' + (changed ? 'changed' : '') + '">' +
        '<td><code>' + esc('--' + k) + '</code></td>' +
        '<td class="old">' + fmt(o) + '</td>' +
        '<td class="new">' + fmt(n) + '</td>' +
        '<td>' + (changed ? '<span class="tag tag-p2">需改</span>' : '<span class="muted">不变</span>') +
        '</td></tr>';
    }).join('');
    $('wizBody').innerHTML =
      '<table class="kv-table"><thead><tr>' +
      '<th style="width:32%">参数</th><th style="width:24%">当前值</th>' +
      '<th style="width:24%">新值</th><th>变更</th></tr></thead>' +
      '<tbody>' + rows + '</tbody></table>' +
      '<div class="muted" style="margin-top:12px;font-size:12px">' +
      '黄色高亮行表示切换时必须修改的参数。' +
      '<b>tokenizer-mode / reasoning-parser / tool-call-parser 都是模型专用参数</b>，' +
      '换模型时必须改成对应值或清空，否则启动失败。</div>';
  }

  function renderWizStep3() {
    $('wizTitle').textContent = '③ 前置检查';
    var m = (WIZ.models || []).filter(function (x) { return x.name === WIZ.selected; })[0] || {};
    var check = [];
    var perCard = m.per_card_gb || 0;
    var avail = 79.6 * 0.92;
    check.push({
      name: '显存容量',
      pass: m.fits,
      detail: '模型单卡 ' + perCard + ' GB，可用 ' + avail.toFixed(1) + ' GB',
      tip: m.fits ? '放得下' : '放不下，需换更小的模型或加卡'
    });
    check.push({
      name: '权重完整性',
      pass: m.has_config && m.has_tokenizer,
      detail: 'config.json ' + (m.has_config ? '✅' : '❌') +
              ' / tokenizer ' + (m.has_tokenizer ? '✅' : '❌'),
      tip: (m.has_config && m.has_tokenizer) ? '必需文件齐全' : '缺关键文件，启动会失败'
    });
    check.push({
      name: '参数模板',
      pass: !!MODEL_TPL[m.name],
      detail: MODEL_TPL[m.name] ? '已配置' : '未配置',
      tip: MODEL_TPL[m.name] ? '可直接生成 .env' : '需先补充模板'
    });
    var ctx = m.max_pos || 0;
    check.push({
      name: '上下文长度',
      pass: !!ctx,
      detail: ctx ? '模型原生 ' + (ctx / 1024).toFixed(0) + 'K' : '未知',
      tip: ctx && ctx < 1048576 ? '当前配置 1M 超过原生上限，需下调' : '可直接沿用'
    });

    var rows = check.map(function (c) {
      return '<tr><td><b>' + esc(c.name) + '</b></td>' +
        '<td>' + (c.pass ? '<span class="tag tag-on">通过</span>'
                          : '<span class="tag tag-off">不通过</span>') + '</td>' +
        '<td class="muted">' + esc(c.detail) + '</td>' +
        '<td class="muted">' + esc(c.tip) + '</td></tr>';
    }).join('');
    $('wizBody').innerHTML =
      '<table class="kv-table"><thead><tr>' +
      '<th style="width:20%">检查项</th><th style="width:12%">结果</th>' +
      '<th style="width:34%">说明</th><th>建议</th></tr></thead>' +
      '<tbody>' + rows + '</tbody></table>' +
      '<div class="dev-banner" style="margin-top:16px;margin-bottom:0">' +
      '<span class="ico">🔒</span><span>后续步骤 ④-⑥ 需平台获得容器执行权限' +
      '<span class="sub">④备份 → ⑤重建容器（停机 20-40 分钟）→ ⑥健康检查与回滚</span></span></div>';
  }

  function renderWizStep(n) {
    WIZ.step = n;
    renderWizSteps();
    if (n === 1) renderWizStep1();
    else if (n === 2) renderWizStep2();
    else if (n === 3) renderWizStep3();
  }

  if (document.getElementById('wizNext')) {
    document.getElementById('wizNext').addEventListener('click', function () {
      if (WIZ.step < 3) renderWizStep(WIZ.step + 1);
    });
    document.getElementById('wizPrev').addEventListener('click', function () {
      if (WIZ.step > 1) renderWizStep(WIZ.step - 1);
    });
  }

  /* ---------------- 磁盘（每个分区独立监控） ---------------- */
  function diskPctCls(p) {
    if (p == null) return '';
    if (p >= 85) return 'c-red';
    if (p >= 70) return 'c-orange';
    return 'c-green';
  }

  function diskStatus(p) {
    if (p >= 92) return '<span class="bad">严重不足</span>';
    if (p >= 85) return '<span class="warn">需清理</span>';
    if (p >= 70) return '<span class="muted">偏高</span>';
    return '<span class="ok">正常</span>';
  }

  function loadDisk() {
    api(API.disk).then(function (r) {
      if (!r || !r.ok) {
        $('diskCards').innerHTML =
          '<div class="card"><div class="card-label">磁盘数据加载失败</div>' +
          '<div class="card-value" style="font-size:14px">' + esc((r && r.error) || '未知错误') +
          '</div></div>';
        return;
      }
      renderDisk(r);
    });
  }

  function renderDisk(r) {
    var items = r.items || [];

    $('diskCards').innerHTML = items.map(function (d) {
      var cls = diskPctCls(d.pct);
      return '<div class="card ' + cls + '">' +
        '<div class="card-label">' + esc(d.mountpoint) + '</div>' +
        '<div class="card-value">' + d.pct.toFixed(1) +
          '<span class="card-unit">%</span></div>' +
        '<div class="card-sub">已用 ' + d.used_gb + ' G / 共 ' + d.total_gb + ' G · 剩 ' +
          d.avail_gb + ' G</div>' +
        '<div class="card-sub mono" style="font-size:10px">' + esc(d.fstype) + '</div></div>';
    }).join('') || '<div class="card"><div class="card-label">无磁盘数据</div>' +
      '<div class="card-value" style="font-size:14px">node_exporter 未返回分区信息</div></div>';

    var tbody = $('diskTableBody');
    if (tbody) {
      tbody.innerHTML = items.map(function (d) {
        return '<tr>' +
          '<td><strong>' + esc(d.mountpoint) + '</strong></td>' +
          '<td class="muted">' + esc(d.fstype) + '</td>' +
          '<td class="muted mono" style="font-size:11px">' + esc(d.device) + '</td>' +
          '<td class="right">' + d.total_gb + ' G</td>' +
          '<td class="right">' + d.used_gb + ' G</td>' +
          '<td class="right">' + d.avail_gb + ' G</td>' +
          '<td class="right ' + diskPctCls(d.pct) + '"><strong>' +
            d.pct.toFixed(1) + '%</strong></td>' +
          '<td>' + diskStatus(d.pct) + '</td></tr>';
      }).join('') || '<tr><td colspan="8" class="loading">暂无数据</td></tr>';
    }

    var hint = $('diskHint');
    if (hint && r.time) hint.textContent = '数据来自 node_exporter · 采集于 ' + r.time;
  }

  /* ---------------- 配置中心（只读） ---------------- */
  var CFG_ST = { ok: '正常', warn: '偏离基线', risk: '风险', pending: '待生效', info: '参考' };

  function loadConfig(force) {
    $('cfgChecks').innerHTML = '<div class="loading">盘点中…（读取 .env / nginx / unit / sysctl / 容器命令行）</div>';
    api(API.cfgScan + (force ? '?force=1' : '')).then(function (r) {
      if (!r || !r.ok) {
        $('cfgCards').innerHTML = '';
        $('cfgChecks').innerHTML = '<div class="log-empty">盘点失败：' + esc(r && r.error || '') +
          (r && r.hint ? '<br><span class="muted">' + esc(r.hint) + '</span>' : '') + '</div>';
        return;
      }
      state.cfgData = r;
      renderConfig(r);
    });
  }

  function renderConfig(r) {
    var st = r.stats || {};
    $('cfgTime').textContent = '采集于 ' + (r.collected_at || r.time || '');

    var cards = [
      { label: '配置项', value: num(st.total), cls: '' },
      { label: '偏离基线', value: num(st.warn), cls: 'c-orange' },
      { label: '待生效', value: num(st.pending), cls: 'c-purple' },
      { label: '安全风险', value: num(st.checks_risk), cls: 'c-red' },
      { label: '检查告警', value: num(st.checks_warn), cls: 'c-orange' }
    ];
    $('cfgCards').innerHTML = cards.map(function (c) {
      return '<div class="card ' + c.cls + '"' +
        (c.tip ? ' title="' + esc(c.tip) + '"' : '') + '>' +
        '<div class="card-label">' + esc(c.label) + '</div>' +
        '<div class="card-value">' + esc(c.value) + '</div></div>';
    }).join('');

    var checks = r.checks || [];
    $('cfgChecks').innerHTML = checks.map(function (c) {
      return '<div class="cfg-check">' +
        '<span class="cfg-dot ' + esc(c.level) + '"></span>' +
        '<div class="cfg-check-body">' +
          '<div class="cfg-check-t">' + esc(c.title) + '</div>' +
          '<div class="cfg-check-d">' + esc(c.detail) + '</div>' +
          (c.hint ? '<div class="cfg-check-h">' + esc(c.hint) + '</div>' : '') +
        '</div></div>';
    }).join('');
    $('cfgCheckHint').textContent = checks.length + ' 项检查 · 风险 ' +
      num(st.checks_risk) + ' / 告警 ' + num(st.checks_warn);

    renderCfgTabs(r);
    renderCfgCats(r);
    renderCfgItems(r);

    // 容器运行态 / 监听端口 / 命令行已移至「概览」页，此处不再渲染
  }


  /* ------------------------------------- 配置中心 · 文件存储检查 / 备份检查 */
  function hideCfgSpecial() {
    if ($('cfgCats')) $('cfgCats').style.display = '';
    if ($('cfgItems')) $('cfgItems').style.display = '';
    if ($('cfgStoragePanel')) $('cfgStoragePanel').style.display = 'none';
    if ($('cfgBackupPanel')) $('cfgBackupPanel').style.display = 'none';
  }

  function showCfgSpecial(which) {
    if ($('cfgCats')) $('cfgCats').style.display = 'none';
    if ($('cfgItems')) $('cfgItems').style.display = 'none';
    $('cfgStoragePanel').style.display = which === 'storage' ? '' : 'none';
    $('cfgBackupPanel').style.display = which === 'backup' ? '' : 'none';
    if (which === 'storage') loadCfgStorage();
    if (which === 'backup') loadCfgBackup();
  }

  function loadCfgStorage() {
    var box = $('cfgStoragePanel');
    box.innerHTML = '<div class="loading" style="padding:20px">检查中…</div>';
    api('/api/checks/storage').then(function (r) {
      if (!r || !r.ok) {
        box.innerHTML = '<div class="bad" style="padding:16px">检查失败：' + esc(r && r.error || '') + '</div>';
        return;
      }
      var s = r.summary || {};
      var html = '<div class="chk-bar">' +
        '<span>检查项 <span class="n">' + (s.total || 0) + '</span></span>' +
        '<span class="chk-badge ok">合格 ' + (s.ok || 0) + '</span>' +
        ((s.warn || 0) ? '<span class="chk-badge warn">需关注 ' + s.warn + '</span>' : '') +
        ((s.bad || 0) ? '<span class="chk-badge bad">有风险 ' + s.bad + '</span>' : '') +
        '<span class="sp">检查于 ' + esc(r.server_time || '') + ' · 数据源 node</span></div>' +
        '<table class="chk-table"><thead><tr>' +
        '<th>检查项</th><th>配置文件 / 位置</th><th>记录用户输入</th>' +
        '<th>证据（实际配置片段）</th><th>结论</th></tr></thead><tbody>';
      (r.items || []).forEach(function (it) {
        var risk = it.risk || 'ok';
        var rec = it.records === 'yes'
          ? '<span class="chk-badge bad">是</span>'
          : '<span class="chk-badge ok">否</span>';
        var txt = risk === 'ok' ? '合格' : (risk === 'warn' ? '需关注' : '有风险');
        html += '<tr class="chk-row-' + risk + '">' +
          '<td class="name">' + esc(it.name) + '</td>' +
          '<td class="path">' + esc(it.path) + '</td>' +
          '<td>' + rec + '</td>' +
          '<td class="ev">' + esc(it.evidence || '') + '</td>' +
          '<td><span class="chk-badge ' + risk + '">' + txt + '</span></td></tr>';
      });
      box.innerHTML = html + '</tbody></table>';
    });
  }

  function loadCfgBackup() {
    var box = $('cfgBackupPanel');
    box.innerHTML = '<div class="loading" style="padding:20px">检查中…</div>';
    api('/api/checks/backup').then(function (r) {
      if (!r || !r.ok) {
        box.innerHTML = '<div class="bad" style="padding:16px">检查失败：' + esc(r && r.error || '') + '</div>';
        return;
      }
      var s = r.summary || {};
      var html = '<div class="chk-bar">' +
        '<span>配置项 <span class="n">' + (s.total || 0) + '</span></span>' +
        '<span class="chk-badge ok">node 存在 ' + (s.exists || 0) + '</span>' +
        '<span class="chk-badge ' + ((s.backed_up || 0) ? 'ok' : 'bad') + '">已备份 ' +
          (s.backed_up || 0) + '</span>' +
        '<span class="chk-badge ' + ((s.missing || 0) ? 'warn' : 'ok') + '">未备份 ' +
          (s.missing || 0) + '</span>' +
        '<button class="btn btn-primary btn-sm" id="btnRunBackup">立即备份到 146</button>' +
        '<span class="sp">目标目录 ' + esc(r.backup_root || '') +
          (r.backup_dir ? ' · 最新 ' + esc(r.backup_dir) : ' · 尚无备份') + '</span></div>' +
        '<table class="chk-table"><thead><tr>' +
        '<th>文件</th><th>node 位置</th><th>优先级</th><th>存在</th>' +
        '<th>已备份到 146</th><th>大小</th><th>源文件更新</th></tr></thead><tbody>';
      (r.items || []).forEach(function (it) {
        var bk = it.no_file
          ? '<span class="chk-badge no">无需备份</span>'
          : (it.backup
            ? '<span class="chk-badge ok">已备份</span>'
            : '<span class="chk-badge bad">未备份</span>');
        var ex = it.exists
          ? '<span class="chk-badge ok">有</span>'
          : '<span class="chk-badge bad">缺失</span>';
        var sz = it.size ? (it.size < 1024 ? it.size + ' B' : (it.size / 1024).toFixed(1) + ' KB') : '—';
        html += '<tr class="' + (it.backup ? '' : 'chk-row-warn') + '">' +
          '<td class="name">' + esc(it.name) + '</td>' +
          '<td class="path">' + esc(it.path) + '</td>' +
          '<td><span class="prio ' + esc(it.priority || '') + '">' + esc(it.priority || '') + '</span></td>' +
          '<td>' + ex + '</td>' +
          '<td>' + bk + '</td>' +
          '<td class="muted">' + sz + '</td>' +
          '<td class="muted">' + esc(it.mtime || '—') + '</td></tr>';
      });
      box.innerHTML = html + '</tbody></table>';
      var btn = $('btnRunBackup');
      if (btn) btn.addEventListener('click', function () {
        btn.disabled = true; btn.textContent = '备份中…';
        api('/api/checks/backup/run', { method: 'POST', body: {} }).then(function (res) {
          if (!res || !res.ok) {
            toast('备份失败：' + ((res && res.error) || ''), 'bad');
            btn.disabled = false; btn.textContent = '立即备份到 146'; return;
          }
          toast('已备份 ' + res.saved + ' 个文件到 ' + res.dir, 'ok');
          loadCfgBackup();
        });
      });
    });
  }

  function renderCfgTabs(r) {
    var groups = r.groups || [];
    if (!state.cfgGroup) {
      var first = groups.filter(function (g) {
        return (g.items || []).some(function (x) { return x.editable; });
      })[0];
      state.cfgGroup = first ? first.id : (groups[0] && groups[0].id);
    }
    var tabs = groups.map(function (g) {
      var n = (g.items || []).filter(function (x) { return x.editable; }).length;
      return '<button class="subtab' + (g.id === state.cfgGroup ? ' active' : '') +
        '" data-g="' + esc(g.id) + '">' + esc(g.name) +
        '<span class="subtab-num">' + (n ? n + ' 可改' : g.items.length + ' 项') +
        '</span></button>';
    }).join('');
    tabs += '<button class="subtab' + (state.cfgGroup === '_storage' ? ' active' : '') +
      '" data-g="_storage">文件存储检查</button>';
    tabs += '<button class="subtab' + (state.cfgGroup === '_backup' ? ' active' : '') +
      '" data-g="_backup">备份检查</button>';
    $('cfgTabs').innerHTML = tabs;
    $('cfgTabs').querySelectorAll('.subtab').forEach(function (b) {
      b.addEventListener('click', function () {
        state.cfgGroup = b.dataset.g;
        renderCfgTabs(r);
        if (state.cfgGroup === '_storage') { showCfgSpecial('storage'); return; }
        if (state.cfgGroup === '_backup') { showCfgSpecial('backup'); return; }
        hideCfgSpecial();
        renderCfgCats(r);
        renderCfgItems(r);
      });
    });
  }

  function curCfgGroup(r) {
    var groups = r.groups || [];
    for (var i = 0; i < groups.length; i++) {
      if (groups[i].id === state.cfgGroup) return groups[i];
    }
    return groups[0];
  }

  function renderCfgCats(r) {
    var g = curCfgGroup(r);
    if (!g) return;
    var sec = (g.items || []).filter(function (x) { return x.cat === 'security'; });
    var perf = (g.items || []).filter(function (x) { return x.cat === 'perf'; });
    var mk = function (id, name, arr) {
      var can = arr.filter(function (x) { return x.editable; }).length;
      return '<button class="cfg-cat' + (state.cfgCat === id ? ' active' : '') +
        '" data-cat="' + id + '">' + name +
        '<b>' + arr.length + '</b>' + (can ? '<i>可改 ' + can + '</i>' : '') + '</button>';
    };
    $('cfgCats').innerHTML = mk('security', '安全配置', sec) + mk('perf', '性能配置', perf);
    $('cfgCats').querySelectorAll('.cfg-cat').forEach(function (b) {
      b.addEventListener('click', function () {
        state.cfgCat = b.dataset.cat;
        renderCfgCats(r);
        renderCfgItems(r);
      });
    });
  }

  function cfgHistory(it) {
    var hist = it.history || [];
    var body = hist.length ? hist.map(function (h) {
      return '<div class="cfg-hist-item">' +
        '<div class="cfg-hist-ts">' + esc(h.ts) + '</div>' +
        '<div class="cfg-hist-u">' + esc(h.user || '—') + '</div>' +
        '<div class="cfg-hist-v">' + esc(h.old || '—') + ' → ' + esc(h.new || '') + '</div>' +
        '</div>';
    }).join('') : '<div class="cfg-hist-none">暂无修改</div>';
    var title = '修改记录' + (hist.length > 3
      ? '<span class="cfg-hist-n">共 ' + hist.length + ' 条</span>' : '');
    return '<div class="cfg-history"><div class="cfg-hist-t">' + title + '</div>' +
      '<div class="cfg-hist-list">' + body + '</div></div>';
  }

  function cfgCard(it, effect) {
    var editable = !!it.editable;
    var st = esc(it.status);
    var ctrl;
    if (editable) {
      var spec = it.control || {};
      if (spec.type === 'select') {
        ctrl = '<select class="input" data-in>' + spec.options.map(function (o) {
          return '<option value="' + esc(o) + '"' +
            (String(o) === String(it.value) ? ' selected' : '') + '>' + esc(o) + '</option>';
        }).join('') + '</select>';
      } else {
        ctrl = '<input class="input" data-in value="' + esc(it.value) + '"' +
          (spec.placeholder ? ' placeholder="' + esc(spec.placeholder) + '"' : '') + '>';
      }
    }
    var main =
      '<div class="cfg-item-main">' +
      '<div class="cfg-item-head">' +
        '<span class="cfg-item-name">' + esc(it.label) + '</span>' +
        '<code class="cfg-item-key">' + esc(it.key) + '</code>' +
        '<span class="sp"></span>' +
        '<span class="st-badge st-' + st + '">' + esc(CFG_ST[it.status] || it.status) + '</span>' +
      '</div>' +
      '<div class="cfg-item-desc">' + esc(it.desc || '') + '</div>' +
      '<div class="cfg-item-meta">' +
        '<span>当前 <b>' + esc(it.value || '—') + '</b></span>' +
        (it.baseline
          ? '<span>推荐 <b class="rec">' + esc(it.baseline) + '</b></span>' : '') +
        (it.live && it.status === 'pending'
          ? '<span>容器实际 <b>' + esc(it.live) + '</b></span>' : '') +
        '<span>生效 <b>' + esc(effect || '') + '</b></span>' +
      '</div>' +
      (it.baseline_why
        ? '<div class="cfg-rec"><span class="k">为什么推荐 ' +
          esc(it.baseline) + '</span>' + esc(it.baseline_why) + '</div>' : '') +
      (it.impact ? '<div class="cfg-item-impact"><span class="k">影响</span>' +
        esc(it.impact) + '</div>' : '') +
      (editable
        ? '<div class="cfg-edit">' + ctrl +
          '<button class="btn btn-primary btn-sm" data-apply>执行</button>' +
          (it.baseline && String(it.value) !== String(it.baseline)
            ? '<button class="btn btn-ghost btn-sm" data-reset>用推荐值</button>' : '') +
          '<span class="hint">改完点执行，需二次确认</span></div>'
        : '<div class="cfg-why">' + esc(it.why || '只读展示') + '</div>') +
      '</div>';

    return '<div class="cfg-item' + (editable ? ' editable' : '') +
      '" data-key="' + esc(it.key) + '">' + main + cfgHistory(it) + '</div>';
  }

  function renderCfgItems(r) {
    var g = curCfgGroup(r);
    if (!g) { $('cfgItems').innerHTML = ''; return; }
    $('cfgItemHint').textContent = g.source + ' · ' + g.effect;
    var items = (g.items || []).filter(function (x) {
      return (x.cat || 'perf') === state.cfgCat;
    });
    if (!items.length) {
      $('cfgItems').innerHTML = '<div class="cfg-empty">该分组下没有' +
        (state.cfgCat === 'security' ? '安全' : '性能') + '类配置</div>';
      return;
    }
    $('cfgItems').innerHTML = items.map(function (it) {
      return cfgCard(it, g.effect);
    }).join('');

    $('cfgItems').querySelectorAll('.cfg-item.editable').forEach(function (box) {
      var btn = box.querySelector('[data-apply]');
      var input = box.querySelector('[data-in]');
      if (!btn || !input) return;
      btn.addEventListener('click', function () {
        var it = null;
        (state.cfgData && state.cfgData.groups || []).forEach(function (gg) {
          (gg.items || []).forEach(function (x) {
            if (x.key === box.dataset.key) it = x;
          });
        });
        if (input.value.trim() === '') { toast('请填写值', 'bad'); return; }
        cfgConfirm(box.dataset.key, it ? it.label : box.dataset.key,
                   it ? it.value : '', input.value.trim());
      });
      var rst = box.querySelector('[data-reset]');
      if (rst) {
        rst.addEventListener('click', function () {
          var it = null;
          (state.cfgData && state.cfgData.groups || []).forEach(function (gg) {
            (gg.items || []).forEach(function (x) {
              if (x.key === box.dataset.key) it = x;
            });
          });
          if (it && it.baseline) input.value = it.baseline;
        });
      }
    });
  }

  /* 二次确认：必须手输「确认执行」，带成功/失败反馈 */
  function cfgConfirm(key, label, oldVal, newVal) {
    var mask = document.createElement('div');
    mask.className = 'modal show';
    mask.innerHTML =
      '<div class="modal-box cfg-confirm">' +
        '<div class="modal-title">确认执行变更</div>' +
        '<div class="modal-body">' +
          '<div class="cf-row"><span class="cf-k">参数</span><span class="cf-v">' +
            esc(label) + ' <code class="cf-code">' + esc(key) + '</code></span></div>' +
          '<div class="cf-row"><span class="cf-k">变更</span><span class="cf-v">' +
            esc(oldVal || '—') + ' <span class="cf-arrow">→</span> ' +
            '<b class="cf-new">' + esc(newVal) + '</b></span></div>' +
          '<div class="cf-note">流程：备份 → 写入 → <code class="cf-code">nginx -t</code>' +
            ' 校验 → reload。校验不通过会自动还原，线上不受影响。</div>' +
          '<div class="cf-tip">请输入 <b>确认执行</b> 四个字以继续</div>' +
          '<input class="input cf-input" placeholder="确认执行" autocomplete="off">' +
          '<div class="cf-msg"></div>' +
        '</div>' +
        '<div class="modal-foot">' +
          '<button class="btn btn-ghost" data-x>取消</button>' +
          '<button class="btn btn-danger" data-ok disabled>确认执行</button>' +
        '</div>' +
      '</div>';
    document.body.appendChild(mask);

    var input = mask.querySelector('.cf-input');
    var okBtn = mask.querySelector('[data-ok]');
    var msg = mask.querySelector('.cf-msg');
    var done = false;

    function close() { if (mask.parentNode) mask.parentNode.removeChild(mask); }
    input.focus();
    input.addEventListener('input', function () {
      okBtn.disabled = input.value.trim() !== '确认执行';
    });
    mask.querySelector('[data-x]').addEventListener('click', close);
    mask.addEventListener('click', function (e) {
      if (e.target === mask && !done) close();
    });
    input.addEventListener('keydown', function (e) {
      if (e.key === 'Escape') close();
      if (e.key === 'Enter' && !okBtn.disabled) okBtn.click();
    });
    okBtn.addEventListener('click', function () {
      okBtn.disabled = true;
      okBtn.textContent = '执行中…';
      input.disabled = true;
      msg.className = 'cf-msg';
      msg.textContent = '正在备份并校验，通常 1 秒内返回…';
      api(API.cfgApply, { method: 'POST', body: { key: key, value: newVal } })
        .then(function (r) {
          if (!r || !r.ok) {
            msg.className = 'cf-msg bad';
            msg.textContent = '✕ 执行失败：' + (r && r.error || '未知错误');
            okBtn.textContent = '重试';
            okBtn.disabled = false;
            input.disabled = false;
            return;
          }
          done = true;
          msg.className = 'cf-msg ok';
          if (r.noop) {
            msg.textContent = '✓ 值未变化，未做任何操作';
          } else {
            msg.textContent = '✓ 执行成功：' + (r.old || '—') + ' → ' + r.new +
              '，耗时 ' + (r.elapsed_ms || 0) + ' ms' +
              (r.user ? '，操作人 ' + r.user : '');
          }
          setTimeout(function () { close(); loadConfig(true); }, 1500);
        });
    });
  }

  /* ---------------- 监控大屏 ---------------- */
  function initMonitor() {
    api(API.publicCfg).then(function (r) {
      if (!r || !r.ok) return;
      state.cfg = r;
      state.dashboards = r.dashboards || [];
      renderDashTabs();
      loadDash(0);
    });
  }

  function renderDashTabs() {
    var wrap = $('dashTabs');
    wrap.innerHTML = state.dashboards.map(function (d, i) {
      return '<div class="tab' + (i === 0 ? ' active' : '') + '" data-i="' + i + '">' + esc(d.title) + '</div>';
    }).join('');
    wrap.querySelectorAll('.tab').forEach(function (el) {
      el.addEventListener('click', function () {
        wrap.querySelectorAll('.tab').forEach(function (x) { x.classList.remove('active'); });
        el.classList.add('active');
        loadDash(Number(el.dataset.i));
      });
    });
  }

  function grafanaUrl(d) {
    var g = (state.cfg && state.cfg.grafana) || {};
    var base = (g.url || '').replace(/\/$/, '');
    var mode = g.embed_mode || 'kiosk';
    var rf = g.refresh || '30s';
    return base + '/d/' + encodeURIComponent(d.uid) + '?' + mode +
      '&refresh=' + encodeURIComponent(rf) + '&from=now-3h&to=now&theme=dark';
  }

  function loadDash(i) {
    var d = state.dashboards[i];
    if (!d) return;
    state.currentDash = i;
    $('grafanaFrame').src = grafanaUrl(d);
  }

  /* ---------------- 告警 ---------------- */
  function loadAlerts() {
    api(API.alerts).then(function (r) {
      if (!r || !r.ok) { toast('告警配置加载失败', 'bad'); return; }
      state.rules = r.rules || [];
      renderRules();
      var smtp = r.smtp || {};
      var hook = r.webhook || {};
      $('smtpEnabled').checked = !!smtp.enabled;
      $('smtpHost').value = smtp.host || '';
      $('smtpPort').value = smtp.port || 465;
      $('smtpUser').value = smtp.user || '';
      $('smtpTo').value = (smtp.to || []).join(',');
      $('hookEnabled').checked = !!hook.enabled;
      $('hookType').value = hook.type || 'wecom';
      $('hookUrl').value = hook.url || '';
    });
  }

  function renderRules() {
    var tbody = $('ruleTable').querySelector('tbody');
    if (!state.rules.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="loading">暂无规则</td></tr>';
      return;
    }
    tbody.innerHTML = state.rules.map(function (r, i) {
      var lv = (r.level || 'P2').toLowerCase();
      return '<tr data-i="' + i + '">' +
        '<td><input type="checkbox" class="rule-en" ' + (r.enabled !== false ? 'checked' : '') + '></td>' +
        '<td><input class="input input-wide rule-name" value="' + esc(r.name || '') + '"></td>' +
        '<td><span class="mono">' + esc(r.metric || '') + '</span></td>' +
        '<td><span class="mono">' + esc((r.op || '>') + ' ' + (r.value == null ? '' : r.value)) + '</span></td>' +
        '<td><span class="tag tag-' + lv + '">' + esc(r.level || 'P2') + '</span></td>' +
        '<td class="right"><button class="btn btn-sm btn-danger rule-del">删除</button></td></tr>';
    }).join('');

    tbody.querySelectorAll('.rule-del').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var i = Number(btn.closest('tr').dataset.i);
        state.rules.splice(i, 1);
        renderRules();
      });
    });
  }

  function collectRules() {
    var out = [];
    $('ruleTable').querySelectorAll('tbody tr[data-i]').forEach(function (tr) {
      var i = Number(tr.dataset.i);
      var base = state.rules[i] || {};
      out.push(Object.assign({}, base, {
        enabled: tr.querySelector('.rule-en').checked,
        name: tr.querySelector('.rule-name').value.trim()
      }));
    });
    return out;
  }

  /* ---------------- 告警（事件流） ---------------- */
  var AL_COLOR = { P0: '#e24b4a', P1: '#ef9f27', P2: '#85b7eb' };
  var AL_LEVEL_NAME = { P0: 'P0 严重', P1: 'P1 警告', P2: 'P2 提示' };
  var AL_TYPE_NAME = { resource: '资源', security: '安全', channel: '通道' };
  var AL_RANGE_NAME = { today: '今日', '1h': '1 小时', '6h': '6 小时', '24h': '24 小时', '7d': '7 天' };
  var AL_LIMIT = 200;   // 列表最多显示条数
  var AL_FETCH = 1000;  // 拉取上限（趋势图按返回行聚合）

  function pad2(n) { return n < 10 ? '0' + n : String(n); }
  function dtStr(d) {
    return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate()) +
      ' ' + pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds());
  }
  function parseDt(s) {
    if (!s) return null;
    var v = String(s).replace('T', ' ');
    if (v.length === 16) v += ':00';
    var d = new Date(v.replace(' ', 'T'));
    return isNaN(d.getTime()) ? null : d;
  }
  function hms() {
    var d = new Date();
    return pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds());
  }

  // 当前查询窗口：自定义时间优先，否则用快捷区间
  function alWindow() {
    var now = new Date();
    var cf = parseDt($('alFrom').value);
    var ct = parseDt($('alTo').value);
    var from, to, label, near = false;
    if (cf || ct) {
      to = ct || now;
      from = cf || new Date(to.getTime() - 86400000);
      label = '所选时段';
    } else if (state.alRange === 'today') {
      from = new Date(now.getFullYear(), now.getMonth(), now.getDate());
      to = now;
      label = '今日';
    } else {
      var ms = { '1h': 3600000, '6h': 21600000, '24h': 86400000, '7d': 604800000 }[state.alRange] || 86400000;
      from = new Date(now.getTime() - ms);
      to = now;
      label = AL_RANGE_NAME[state.alRange] || '';
      near = true;
    }
    if (from > to) { var tmp = from; from = to; to = tmp; }
    return { from: dtStr(from), to: dtStr(to), label: label, near: near };
  }

  function bindAlertLog() {
    if (state.alBound) return;
    state.alBound = true;

    var rg = $('alRangeGroup');
    rg.querySelectorAll('.range-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        state.alRange = btn.dataset.range;
        rg.querySelectorAll('.range-btn').forEach(function (b) {
          b.classList.toggle('active', b === btn);
        });
        $('alFrom').value = '';
        $('alTo').value = '';
        loadAlertLog();
      });
    });

    ['alFrom', 'alTo'].forEach(function (id) {
      $(id).addEventListener('change', function () {
        if (!$('alFrom').value && !$('alTo').value) return;
        rg.querySelectorAll('.range-btn').forEach(function (b) { b.classList.remove('active'); });
        loadAlertLog();
      });
    });

    $('btnAlClearTime').addEventListener('click', function () {
      $('alFrom').value = '';
      $('alTo').value = '';
      rg.querySelectorAll('.range-btn').forEach(function (b) {
        b.classList.toggle('active', b.dataset.range === state.alRange);
      });
      loadAlertLog();
    });

    var lf = $('alLevelFilter');
    lf.querySelectorAll('.range-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        state.alLevel = btn.dataset.lv;
        lf.querySelectorAll('.range-btn').forEach(function (b) {
          b.classList.toggle('active', b === btn);
        });
        loadAlertLog();
      });
    });

    var tf = $('alTypeFilter');
    tf.querySelectorAll('.range-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        state.alType = btn.dataset.tp;
        tf.querySelectorAll('.range-btn').forEach(function (b) {
          b.classList.toggle('active', b === btn);
        });
        loadAlertLog();
      });
    });

    $('btnAlRefresh').addEventListener('click', function () { loadAlertLog(); });
  }

  function initAlertLog() {
    bindAlertLog();
    loadAlertLog();
    startAlertTimer();
  }

  function startAlertTimer() {
    stopAlertTimer();
    state.alTimer = setInterval(function () {
      if (state.view === 'alertlog') loadAlertLog(true);
    }, 30000);
  }

  function stopAlertTimer() {
    if (state.alTimer) { clearInterval(state.alTimer); state.alTimer = null; }
  }

  function loadAlertLog(silent) {
    var w = alWindow();
    state.alWin = w;
    var seq = ++state.alSeq;
    var base = 'from=' + encodeURIComponent(w.from) + '&to=' + encodeURIComponent(w.to);
    var evq = base + '&limit=' + AL_FETCH;
    if (state.alLevel !== 'all') evq += '&level=' + encodeURIComponent(state.alLevel);
    if (state.alType !== 'all') evq += '&type=' + encodeURIComponent(state.alType);

    var tbody = $('alTable').querySelector('tbody');
    if (!silent) tbody.innerHTML = '<tr><td colspan="5" class="loading">加载中…</td></tr>';

    // 趋势图要按全量事件聚合，不能受列表的级别/类型筛选影响
    var filtered = state.alLevel !== 'all' || state.alType !== 'all';
    var reqs = [
      api(API.alertEvents + '?' + evq),
      api(API.alertStats + '?' + base)
    ];
    if (filtered) reqs.push(api(API.alertEvents + '?' + base + '&limit=' + AL_FETCH));

    Promise.all(reqs).then(function (res) {
      if (seq !== state.alSeq) return;   // 已被更新的请求取代
      var ev = res[0], st = res[1];
      var seriesRows = filtered
        ? ((res[2] && res[2].ok && res[2].rows) || ev.rows || [])
        : (ev.rows || []);

      if (!ev || !ev.ok) {
        tbody.innerHTML = '<tr><td colspan="5" class="al-empty">告警事件加载失败：' +
          esc((ev && ev.error) || '未知错误') + '</td></tr>';
        $('alListHint').textContent = '';
        if (!silent) toast('告警事件加载失败', 'bad');
        return;
      }
      if (!st || !st.ok) {
        if (!silent) toast('告警统计加载失败', 'bad');
        st = { total: ev.total || 0, by_level: {}, by_type: {},
               firing: 0, resolved: 0, collector: {} };
      }

      renderAlertCards(st, w);
      renderAlertCollector(st.collector || {});
      state.alLastCheck = (st.collector || {}).last_run || '';
      renderAlertTrend(seriesRows, w);
      renderAlertLevels(st.by_level || {}, st.total || 0);
      renderAlertRows(ev, w);
      $('alUpdated').textContent = '最后刷新 ' + hms();
      $('alCollector').title = st.collector && st.collector.last_run
        ? '最后检查 ' + st.collector.last_run +
          ((st.collector.last_error || '') ? ' · 错误：' + st.collector.last_error : '')
        : '采集器状态未知';
    }).catch(function () {
      if (seq !== state.alSeq) return;
      tbody.innerHTML = '<tr><td colspan="5" class="al-empty">请求失败，请稍后重试</td></tr>';
    });
  }

  function renderAlertCards(st, w) {
    var lv = st.by_level || {};
    var tp = st.by_type || {};
    var cards = [
      { label: w.label + '告警总数', value: num(st.total), unit: '条', cls: '',
        sub: '资源 ' + num(tp.resource || 0) + ' · 安全 ' + num(tp.security || 0) +
             (tp.channel ? ' · 通道 ' + num(tp.channel) : '') },
      { label: 'P0 严重', value: num(lv.P0 || 0), unit: '条', cls: 'al-p0',
        sub: 'P1 ' + num(lv.P1 || 0) + ' · P2 ' + num(lv.P2 || 0) },
      { label: '未处理', value: num(st.firing || 0), unit: '条', cls: 'al-firing',
        sub: (st.firing ? '仍未恢复，需人工确认' : '当前没有未恢复事件') },
      { label: '已恢复', value: num(st.resolved || 0), unit: '条', cls: 'al-resolved',
        sub: '触发后已自动恢复' }
    ];
    $('alCards').innerHTML = cards.map(function (c) {
      return '<div class="card ' + c.cls + '">' +
        '<div class="card-label">' + esc(c.label) + '</div>' +
        '<div class="card-value">' + esc(c.value) +
          '<span class="card-unit">' + esc(c.unit) + '</span></div>' +
        '<div class="card-sub">' + esc(c.sub) + '</div></div>';
    }).join('');
  }

  function renderAlertCollector(col) {
    var el = $('alCollector');
    var label = el.querySelector('span');
    var running = !!col.running;
    el.className = 'al-collector ' + (running ? 'ok' : 'bad');
    if (label) {
      label.textContent = running
        ? '采集器运行中' + (col.interval ? ' · ' + col.interval + 's' : '')
        : '采集器未运行';
    }
  }

  function alHourBuckets(from, to) {
    var f = parseDt(from), t = parseDt(to);
    if (!f || !t || t < f) return [];
    var cur = new Date(f.getFullYear(), f.getMonth(), f.getDate(), f.getHours());
    var end = new Date(t.getFullYear(), t.getMonth(), t.getDate(), t.getHours());
    var out = [], guard = 0;
    while (cur <= end && guard < 2000) {
      out.push({
        key: cur.getFullYear() + '-' + pad2(cur.getMonth() + 1) + '-' +
             pad2(cur.getDate()) + ' ' + pad2(cur.getHours()),
        label: pad2(cur.getMonth() + 1) + '-' + pad2(cur.getDate()) + ' ' +
               pad2(cur.getHours()) + ':00',
        P0: 0, P1: 0, P2: 0
      });
      cur = new Date(cur.getTime() + 3600000);
      guard++;
    }
    return out;
  }

  function renderAlertTrend(rows, w) {
    var c = ensureChart('chartAlertTrend');
    if (!c) return;

    var buckets = alHourBuckets(w.from, w.to);
    var idx = {};
    buckets.forEach(function (b, i) { idx[b.key] = i; });
    var counted = 0;
    rows.forEach(function (r) {
      var i = idx[(r.ts || '').slice(0, 13)];
      if (i == null) return;
      var lv = (r.level === 'P0' || r.level === 'P1') ? r.level : 'P2';
      buckets[i][lv]++;
      counted++;
    });

    $('alTrendHint').textContent = counted
      ? '按小时聚合 · ' + counted + ' 条事件' + (rows.length >= AL_FETCH ? '（前 ' + AL_FETCH + ' 条）' : '')
      : '所选时段无告警';

    if (!buckets.length) {
      c.clear();
      return;
    }

    function series(lv) {
      return {
        name: lv, type: 'bar', stack: 'lv', barMaxWidth: 18,
        itemStyle: { color: AL_COLOR[lv] },
        data: buckets.map(function (b) { return b[lv]; })
      };
    }

    c.setOption({
      backgroundColor: 'transparent',
      tooltip: {
        trigger: 'axis', axisPointer: { type: 'shadow' },
        backgroundColor: '#232a34', borderColor: '#353b46',
        textStyle: { color: '#d7dae0', fontSize: 11 }
      },
      legend: {
        data: ['P0', 'P1', 'P2'], right: 10, top: 0,
        textStyle: { color: '#8b93a1', fontSize: 11 },
        itemWidth: 10, itemHeight: 10
      },
      grid: { left: 38, right: 24, top: 26, bottom: 34 },
      xAxis: Object.assign({
        type: 'category', data: buckets.map(function (b) { return b.label; })
      }, axisStyle(), {
        axisLabel: { color: '#8b93a1', fontSize: 10, hideOverlap: true }
      }),
      yAxis: Object.assign({ type: 'value', minInterval: 1 }, axisStyle()),
      series: [series('P0'), series('P1'), series('P2')]
    }, true);
  }

  function renderAlertLevels(byLevel, total) {
    var n = total || 0;
    $('alLevelHint').textContent = n ? '共 ' + n + ' 条' : '暂无数据';

    if (!n) {
      $('alLevels').innerHTML = '<div class="al-levels-empty">所选时段没有告警事件</div>';
      return;
    }

    $('alLevels').innerHTML = ['P0', 'P1', 'P2'].map(function (lv) {
      var cnt = byLevel[lv] || 0;
      var pct = n ? cnt / n * 100 : 0;
      return '<div class="al-lv">' +
        '<div class="al-lv-top">' +
          '<span class="al-lv-name"><i class="al-lv-dot" style="background:' +
            AL_COLOR[lv] + '"></i>' + esc(AL_LEVEL_NAME[lv]) + '</span>' +
          '<span class="al-lv-num">' + num(cnt) + ' 条 · ' +
            pct.toFixed(pct >= 10 ? 0 : 1) + '%</span>' +
        '</div>' +
        '<div class="al-lv-bar"><div class="al-lv-fill" style="width:' +
          (pct > 0 ? Math.max(pct, 1) : 0) + '%;background:' + AL_COLOR[lv] + '">' +
        '</div></div></div>';
    }).join('');
  }

  function renderAlertRows(ev, w) {
    var rows = ev.rows || [];
    var total = ev.total == null ? rows.length : ev.total;
    var shown = rows.slice(0, AL_LIMIT);
    var tbody = $('alTable').querySelector('tbody');
    var filtered = state.alLevel !== 'all' || state.alType !== 'all';

    var hint = ['共 ' + num(total) + ' 条'];
    if (shown.length < total) hint.push('仅显示前 ' + AL_LIMIT + ' 条，请缩小时间范围');
    else if (filtered) hint.push('已按筛选条件过滤');
    $('alListHint').textContent = hint.join(' · ');

    if (!shown.length) {
      var last = (state.alLastCheck || '').slice(11);
      if (filtered) {
        tbody.innerHTML = '<tr><td colspan="5" class="al-empty">' +
          '当前筛选条件下没有告警事件<br>' +
          '<span class="muted">换个级别或类型试试，或点上方「全部」恢复</span></td></tr>';
      } else {
        tbody.innerHTML = '<tr><td colspan="5" class="al-empty">' +
          '<b>' + esc((w.near ? '近 ' : '') + w.label) + '</b>无告警，采集正常' +
          (last ? '（最后检查 ' + esc(last) + '）' : '') + '<br>' +
          '<span class="muted">阈值未触发，系统运行平稳</span></td></tr>';
      }
      return;
    }

    tbody.innerHTML = shown.map(function (r) {
      var lv = (r.level === 'P0' || r.level === 'P1') ? r.level : 'P2';
      var firing = r.status !== 'resolved';
      var sub = (AL_TYPE_NAME[r.type] || r.type || '—') +
        (r.rule_id ? ' · ' + r.rule_id : '') +
        (r.source ? ' · ' + r.source : '');
      // 人工标记「已处理」优先于采集器的自动恢复，两者语义不同
      var humanDone = !!r.process_resolved;
      var stateText = humanDone ? '已处理' : (firing ? '未处理' : '已恢复');
      var stateCls = (humanDone || !firing) ? 'resolved' : 'firing';
      var tip = firing
        ? '触发于 ' + (r.ts || '')
        : '触发于 ' + (r.ts || '') + ' · 恢复于 ' + (r.resolved_ts || '—') +
          (r.duration_sec ? ' · 持续 ' + alDur(r.duration_sec) : '');
      return '<tr class="al-row-' + lv.toLowerCase() + '">' +
        '<td class="al-ts">' + esc(r.ts || '—') + '</td>' +
        '<td><span class="tag tag-' + lv.toLowerCase() + '">' + esc(lv) + '</span></td>' +
        '<td><div class="al-title">' + esc(r.name || r.rule_id || '未命名告警') + '</div>' +
          '<div class="al-sub">' + esc(sub) + '</div></td>' +
        '<td class="al-detail">' + esc(r.detail || '—') + '</td>' +
        '<td class="right"><span class="al-state ' + stateCls +
          '" title="' + esc(tip) + '">' + stateText + '</span></td>' +
        '<td class="right">' +
          '<button class="btn btn-sm btn-ghost al-handle" data-id="' + esc(r.id || '') +
          '" data-name="' + esc(r.name || r.rule_id || '') +
          '" data-sol="' + esc((r.solution || '').slice(0, 400)) +
          '" data-proc="' + esc(r.process || '') + '">' +
          (r.process ? '已记录' : (r.solution ? '处置' : '记录')) + '</button>' +
        '</td></tr>';
    }).join('');

    // 处置：先看推荐方案，再填处理过程（存 alert_process.json，不动事件日志）
    tbody.querySelectorAll('.al-handle').forEach(function (btn) {
      btn.addEventListener('click', function (e) {
        e.stopPropagation();
        var id = btn.dataset.id;
        if (!id) { toast('该事件缺少 ID，无法记录', 'bad'); return; }
        var sol = btn.dataset.sol || '（该规则未配置推荐处置步骤）';
        var cur = btn.dataset.proc || '';
        alert('【推荐处置步骤】\n\n' + sol);
        var text = prompt('填写处理过程（留空则清除记录）：', cur);
        if (text === null) return;
        var done = false;
        if (text) {
          done = confirm('是否同时标记为「已处理」？\n\n确定 = 标记已处理\n取消 = 仅记录过程（状态仍显示未处理）');
        }
        api('/api/alerts/process', {
          method: 'POST',
          body: { id: id, process: text, resolved: done }
        }).then(function (r) {
          if (!r || !r.ok) { toast('保存失败：' + ((r && r.error) || ''), 'bad'); return; }
          toast(text ? (done ? '已记录并标记为已处理' : '处理过程已保存') : '已清除处理记录', 'ok');
          loadAlertLog();
        });
      });
    });
  }

  function alDur(sec) {
    var n = Number(sec) || 0;
    if (n < 60) return n + ' 秒';
    if (n < 3600) return Math.round(n / 60) + ' 分钟';
    return Math.floor(n / 3600) + ' 小时 ' + Math.round((n % 3600) / 60) + ' 分';
  }

  /* ---------------- 初始化 ---------------- */
  function bind() {
    document.querySelectorAll('.nav-item').forEach(function (el) {
      el.addEventListener('click', function () { switchView(el.dataset.view); });
    });

    var logoutBtn = $('btnLogout');
    if (logoutBtn) logoutBtn.addEventListener('click', logout);

    $('btnRefresh').addEventListener('click', function () {
      toast('正在刷新…');
      refreshHealth();
      if (state.view === 'overview') loadOverview();
      if (state.view === 'keys') loadKeys();
      if (state.view === 'usage') loadUsage();
      if (state.view === 'logs') loadLogs();
      if (state.view === 'config') loadConfig(true);
      if (state.view === 'alertlog') loadAlertLog();
      if (state.view === 'alerts') loadAlerts();
    });

    $('modalClose').addEventListener('click', function () { $('modal').classList.remove('show'); });

    $('btnCreateKey').addEventListener('click', function () {
      var owner = $('newKeyOwner').value.trim();
      var name = $('newKeyName').value.trim();
      var note = $('newKeyNote').value.trim();
      var category = $('newKeyCategory').value;
      if (!name) { toast('请填写 Key 名称', 'bad'); return; }
      if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$/.test(name)) {
        toast('Key 名称只能用英文、数字、点、下划线、短横线；中文请填上面的「使用人」', 'bad');
        return;
      }
      if (!owner) { toast('请填写使用人或应用名', 'bad'); return; }
      api(API.keyCreate, { method: 'POST',
        body: { name: name, note: note, owner: owner, category: category,
                company: $('newKeyCompany').value.trim() } })
        .then(function (r) {
          if (!r || !r.ok) { toast('创建失败：' + (r && r.error || ''), 'bad'); return; }
          $('newKeyOwner').value = '';
          $('newKeyCompany').value = '';
          $('newKeyName').value = '';
          $('newKeyNote').value = '';
          // 切到新建所在的分类，方便马上看到
          state.keyCat = category;
          syncKeyTabs();
          modal('新 Key 已创建（仅显示一次）',
            '<div>分类：<strong>' + (category === 'personal' ? '个人使用' : '应用接入') + '</strong></div>' +
            '<div>使用人 / 应用：<strong>' + esc(r.owner || '') + '</strong></div>' +
            (r.company ? '<div>所属公司：<strong>' + esc(r.company) + '</strong></div>' : '') +
            '<div>名称：<strong>' + esc(r.name) + '</strong></div>' +
            '<div style="margin-top:8px">完整 Key：</div><code>' + esc(r.key) + '</code>' +
            '<div class="muted" style="font-size:12px">请立即复制保存。关闭后无法再次查看。</div>');
          loadKeys();
        });
    });

    // 分类 tab
    $('keyTabs').querySelectorAll('.subtab').forEach(function (btn) {
      btn.addEventListener('click', function () {
        state.keyCat = btn.dataset.cat;
        syncKeyTabs();
        // 数据已在 state.keysData，切换分类只是前端过滤，无需重新请求
        if (state.keysData) {
          renderKeys(state.keysData);
        } else {
          loadKeys();
        }
      });
    });

    // 新建时默认落在当前 tab 的分类
    $('newKeyCategory').addEventListener('focus', function () {
      if (state.keyCat !== 'all') $('newKeyCategory').value = state.keyCat;
    });

    // ---- 使用统计：分类 tab ----
    $('usageTabs').querySelectorAll('.subtab').forEach(function (btn) {
      btn.addEventListener('click', function () {
        state.usageCat = btn.dataset.cat;
        syncUsageFilters();
        loadUsage();
      });
    });

    // ---- 使用统计：时间范围 ----
    $('rangeGroup').querySelectorAll('.range-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        state.usageRange = btn.dataset.range;
        // 点快捷按钮 = 放弃自定义区间
        if ($('usageFrom')) $('usageFrom').value = '';
        if ($('usageTo')) $('usageTo').value = '';
        syncUsageFilters();
        loadUsage();
      });
    });

    if ($('btnUsageApply')) $('btnUsageApply').addEventListener('click', function () {
      loadUsage();
    });
    $('btnUsageRefresh').addEventListener('click', function () {
      loadUsage(true);
    });

    // 从 Key 明细返回占比
    $('btnKeyShareBack').addEventListener('click', function () {
      state.selKey = '';
      markUsageRow();
      renderKeyShare((state.usage && state.usage.by_key) || []);
    });

    // ---- 日志审计 ----
    $('logRangeGroup').querySelectorAll('.range-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        state.logRange = btn.dataset.range;
        $('logFrom').value = '';
        $('logTo').value = '';
        $('logRangeGroup').querySelectorAll('.range-btn').forEach(function (b) {
          b.classList.toggle('active', b.dataset.range === state.logRange);
        });
        loadLogs();
      });
    });

    $('btnLogSearch').addEventListener('click', function () {
      state.logPage = 1;
      loadLogs();
    });
    if ($('btnLogPrev')) $('btnLogPrev').addEventListener('click', function () {
      if (state.logPage > 1) { state.logPage--; loadLogs(); }
    });
    if ($('btnLogNext')) $('btnLogNext').addEventListener('click', function () {
      if (state.logPage < state.logTotalPages) { state.logPage++; loadLogs(); }
    });
    if ($('logLimit')) $('logLimit').addEventListener('change', function () {
      state.logPage = 1;
      loadLogs();
    });
    $('btnLogRefresh').addEventListener('click', function () { state.logPage = 1; loadLogs(); });
    $('logQ').addEventListener('keydown', function (e) {
      if (e.key === 'Enter') loadLogs();
    });
    $('logExclude').addEventListener('keydown', function (e) {
      if (e.key === 'Enter') loadLogs();
    });
    $('logLevel').addEventListener('change', function () { loadLogs(); });
    $('logLimit').addEventListener('change', function () { loadLogs(); });
    $('logAsc').addEventListener('change', function () { loadLogs(); });
    $('logFrom').addEventListener('change', function () { loadLogs(); });
    $('logTo').addEventListener('change', function () { loadLogs(); });
    $('btnLogClearTime').addEventListener('click', function () {
      $('logFrom').value = '';
      $('logTo').value = '';
      $('logRangeGroup').querySelectorAll('.range-btn').forEach(function (b) {
        b.classList.toggle('active', b.dataset.range === state.logRange);
      });
      loadLogs();
    });

    $('showDisabled').addEventListener('change', function () {
      api(API.keys).then(function (r) { if (r && r.ok) renderKeys(r); });
    });

    $('autoRefresh').addEventListener('change', function () {
      if (this.checked) startTimer(); else stopTimer();
    });

    $('btnNewTab').addEventListener('click', function () {
      var d = state.dashboards[state.currentDash];
      if (d) window.open(grafanaUrl(d), '_blank');
    });

    $('btnSaveRules').addEventListener('click', function () {
      var rules = collectRules();
      api(API.alertSave, { method: 'POST', body: { rules: rules } })
        .then(function (r) {
          if (!r || !r.ok) { toast('保存失败：' + (r && r.error || ''), 'bad'); return; }
          toast('规则已保存（' + r.count + ' 条）', 'ok');
          loadAlerts();
        });
    });

    $('btnCheckNow').addEventListener('click', function () {
      api(API.alertCheck, { method: 'POST', body: {} }).then(function (r) {
        if (!r || !r.ok) { toast('检查失败：' + (r && r.error || ''), 'bad'); return; }
        if (!r.fired || !r.fired.length) { toast('当前无告警触发', 'ok'); return; }
        modal('触发 ' + r.fired.length + ' 条告警',
          r.fired.map(function (f) {
            return '<div><span class="tag tag-' + (f.level || 'p2').toLowerCase() + '">' +
              esc(f.level) + '</span> ' + esc(f.name) +
              ' <span class="muted">（' + esc(f.metric) + ' = ' + esc(String(f.actual)) + '）</span></div>';
          }).join(''));
        if (r.channels) {
          toast(r.channels.map(function (c) {
            return c.channel + (c.ok ? ' 成功' : ' 失败');
          }).join(' / '), r.channels.every(function (c) { return c.ok; }) ? 'ok' : 'bad');
        }
      });
    });

    $('btnSaveChannels').addEventListener('click', function () {
      var to = $('smtpTo').value.split(',').map(function (s) { return s.trim(); }).filter(Boolean);
      var body = {
        smtp: {
          enabled: $('smtpEnabled').checked,
          host: $('smtpHost').value.trim(),
          port: Number($('smtpPort').value || 465),
          ssl: true,
          user: $('smtpUser').value.trim(),
          password: $('smtpPass').value,
          sender: $('smtpUser').value.trim(),
          to: to
        },
        webhook: {
          enabled: $('hookEnabled').checked,
          type: $('hookType').value,
          url: $('hookUrl').value.trim()
        }
      };
      api('/api/alerts/channels', { method: 'POST', body: body }).then(function (r) {
        if (!r || !r.ok) { toast('保存失败：' + (r && r.error || ''), 'bad'); return; }
        $('smtpPass').value = '';
        toast('通知通道已保存', 'ok');
      });
    });

    $('btnTestAlert').addEventListener('click', function () {
      $('testResult').innerHTML = '发送中…';
      api(API.alertTest, { method: 'POST', body: {} }).then(function (r) {
        if (!r || !r.ok) {
          $('testResult').innerHTML = '<span class="bad">失败：' + esc(r && r.error || '') + '</span>';
          return;
        }
        $('testResult').innerHTML = (r.channels || []).map(function (c) {
          return '<div class="' + (c.ok ? 'ok' : 'bad') + '">' + esc(c.channel) +
            (c.ok ? ' 发送成功' : ' 失败：' + esc(c.error || '')) + '</div>';
        }).join('');
      });
    });

    $('btnAddRule').addEventListener('click', function () {
      state.rules.push({
        id: 'rule_' + Date.now(), name: '新规则', metric: 'gpu_temp_max',
        op: '>', value: 85, level: 'P1', enabled: true, cooldown: 1800
      });
      renderRules();
    });

    $('btnSettings').addEventListener('click', function () { switchView('settings'); });
    $('btnChangePw').addEventListener('click', changePassword);
    $('btnAddUser').addEventListener('click', addUser);
    $('btnLogout').addEventListener('click', logout);
    $('pwNew2').addEventListener('keydown', function (ev) {
      if (ev.key === 'Enter') changePassword();
    });

    window.addEventListener('resize', resizeCharts);
  }

  /* ---------------- 设置与账号 ---------------- */
  function loadMe() {
    return api(API.me).then(function (r) {
      if (!r || !r.ok) return null;
      state.me = r;

      var el = $('whoami');
      var roleTxt = r.role === 'admin' ? ' · 管理员'
        : (r.role === 'group' ? ' · 只读用户'
        : (r.role === 'observer' ? ' · 观察员' : ' · 只读'));
      el.textContent = r.user + roleTxt;
      el.classList.toggle('admin', r.role === 'admin');

      // 只读用户：只读权限，隐藏「设置」入口；日志默认落到系统日志
      if (r.role === 'group') {
        var setNav = document.querySelector('.nav-item[data-view="settings"]');
        if (setNav) setNav.style.display = 'none';
        if (state.logSource === 'gateway' || state.logSource === 'gateway_err') {
          state.logSource = 'auth';
        }
        // Key 管理 / 使用统计：只保留「应用接入」，个人使用与全部一并隐藏
        state.keyCat = 'app';
        state.usageCat = 'app';
        ['keyTabs', 'usageTabs'].forEach(function (id) {
          var wrap = $(id);
          if (!wrap) return;
          wrap.querySelectorAll('.subtab').forEach(function (b) {
            if (b.dataset.cat !== 'app') b.style.display = 'none';
          });
        });
        // loadMe 是异步的，可能在页面已渲染后才返回：
        // 已进入这两个模块时按新分类重载一次，避免先闪出个人 Key。
        if (state.view === 'keys') loadKeys();
        if (state.view === 'usage') loadUsage();
      }

      $('setUser').textContent = r.user || '—';
      $('setRole').textContent = r.role === 'admin' ? '管理员'
        : (r.role === 'observer' ? '观察员（只读）'
        : (r.role === 'group' ? '只读用户（只读）' : '只读'));
      $('setLastLogin').textContent = r.last_login || '—';

      $('addUserBox').style.display = r.is_admin ? '' : 'none';
      $('viewerNote').style.display = r.is_admin ? 'none' : '';
      return r;
    });
  }

  function loadSettings() {
    loadMe().then(function (me) {
      if (me && me.is_admin) loadUsers();
    });
  }

  function loadUsers() {
    return api(API.users).then(function (r) {
      if (!r || !r.ok) {
        var tb = $('userTable').querySelector('tbody');
        tb.innerHTML = '<tr><td colspan="5" class="loading">' +
          esc((r && r.error) || '加载失败') + '</td></tr>';
        return;
      }
      state.users = r.users || [];
      renderUsers(r);
    });
  }

  function renderUsers(r) {
    var list = r.users || [];
    $('userSummary').textContent = '共 ' + list.length + ' 个 · 管理员 ' +
      list.filter(function (u) { return u.role === 'admin'; }).length;

    var tbody = $('userTable').querySelector('tbody');
    if (!list.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="loading">暂无账号</td></tr>';
      return;
    }

    tbody.innerHTML = list.map(function (u) {
      var self = u.user === r.current;
      return '<tr data-user="' + esc(u.user) + '">' +
        '<td><strong>' + esc(u.user) + '</strong>' +
          (self ? ' <span class="tag tag-p2">当前</span>' : '') + '</td>' +
        '<td>' + (u.role === 'admin'
          ? '<span class="tag tag-p1">管理员</span>'
          : (u.role === 'observer'
            ? '<span class="tag tag-p2">观察员</span>'
            : (u.role === 'group'
              ? '<span class="tag tag-p2">只读用户</span>'
              : '<span class="tag tag-off">只读</span>'))) + '</td>' +
        '<td>' + (u.enabled
          ? '<span class="tag tag-on">启用</span>'
          : '<span class="tag tag-off">已禁用</span>') + '</td>' +
        '<td class="muted">' + esc(u.last_login || '—') + '</td>' +
        '<td class="right"><div class="actions">' +
          '<button class="btn btn-sm" data-act="reset">重置密码</button>' +
          (self ? '' :
            '<button class="btn btn-sm" data-act="' + (u.enabled ? 'disable' : 'enable') + '">' +
              (u.enabled ? '禁用' : '启用') + '</button>' +
            '<button class="btn btn-sm btn-danger" data-act="delete">删除</button>') +
        '</div></td></tr>';
    }).join('');

    tbody.querySelectorAll('button[data-act]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var user = btn.closest('tr').dataset.user;
        doUserAction(user, btn.dataset.act);
      });
    });
  }

  function doUserAction(user, act) {
    if (act === 'reset') {
      var pw = window.prompt('为「' + user + '」设置新密码（至少 8 位）：', '');
      if (pw === null) return;
      if (pw.length < 8) { toast('密码至少 8 位', 'bad'); return; }
      api(API.userAction, { method: 'POST',
        body: { user: user, action: 'reset', password: pw } })
        .then(function (r) {
          if (!r || !r.ok) { toast('重置失败：' + ((r && r.error) || ''), 'bad'); return; }
          toast('已重置「' + user + '」的密码', 'ok');
          loadUsers();
        });
      return;
    }

    if (act === 'delete') {
      if (!window.confirm('确认删除账号「' + user + '」？该操作不可撤销。')) return;
    }

    api(API.userAction, { method: 'POST', body: { user: user, action: act } })
      .then(function (r) {
        if (!r || !r.ok) { toast('操作失败：' + ((r && r.error) || ''), 'bad'); return; }
        var names = { delete: '已删除', enable: '已启用', disable: '已禁用' };
        toast((names[act] || '已完成') + '「' + user + '」', 'ok');
        loadUsers();
      });
  }

  function changePassword() {
    var oldPw = $('pwOld').value;
    var newPw = $('pwNew').value;
    var newPw2 = $('pwNew2').value;

    if (!oldPw) { toast('请输入原密码', 'bad'); $('pwOld').focus(); return; }
    if ((newPw || '').length < 8) { toast('新密码至少 8 位', 'bad'); $('pwNew').focus(); return; }
    if (newPw !== newPw2) { toast('两次输入的新密码不一致', 'bad'); $('pwNew2').focus(); return; }

    var btn = $('btnChangePw');
    btn.disabled = true;
    api(API.changePw, { method: 'POST', body: { old_password: oldPw, new_password: newPw } })
      .then(function (r) {
        btn.disabled = false;
        if (!r || !r.ok) { toast('修改失败：' + ((r && r.error) || ''), 'bad'); return; }
        $('pwOld').value = '';
        $('pwNew').value = '';
        $('pwNew2').value = '';
        toast('密码已更新，下次登录请使用新密码', 'ok');
      });
  }

  function addUser() {
    var user = $('newUserName').value.trim();
    var pw = $('newUserPw').value;
    var role = $('newUserRole').value;
    var hint = $('addUserHint');

    if (!user) { hint.className = 'settings-hint bad'; hint.textContent = '请填写账号'; return; }
    if ((pw || '').length < 8) { hint.className = 'settings-hint bad'; hint.textContent = '密码至少 8 位'; return; }

    var btn = $('btnAddUser');
    btn.disabled = true;
    api(API.userCreate, { method: 'POST', body: { user: user, password: pw, role: role } })
      .then(function (r) {
        btn.disabled = false;
        if (!r || !r.ok) {
          hint.className = 'settings-hint bad';
          hint.textContent = '添加失败：' + ((r && r.error) || '');
          return;
        }
        hint.className = 'settings-hint ok';
        hint.textContent = '已添加账号「' + user + '」（' +
          (role === 'admin' ? '管理员' : '只读') + '），请把密码告知对方';
        $('newUserName').value = '';
        $('newUserPw').value = '';
        loadUsers();
      });
  }

  function logout() {
    if (!window.confirm('确认退出登录？')) return;
    api(API.logout, { method: 'POST', body: {} }).then(function () {
      location.replace('/login');
    });
  }

  function startTimer() {
    stopTimer();
    state.timer = setInterval(function () {
      if (state.view === 'overview') loadOverview();
    }, 30000);
  }
  function stopTimer() {
    if (state.timer) { clearInterval(state.timer); state.timer = null; }
  }

  function tick() {
    var d = new Date();
    var p = function (n) { return n < 10 ? '0' + n : String(n); };
    $('clock').textContent = p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds());
  }

  function init() {
    bind();
    setInterval(tick, 1000);
    tick();
    loadMe();
    refreshHealth();

    var start = hashView();
    switchView(start);
    startTimer();

    window.addEventListener('hashchange', function () {
      if (hashView() !== state.view) switchView(hashView());
    });

    api(API.publicCfg).then(function (r) {
      // 侧边栏的 Grafana 入口已移除，此绑定保留为空值保护，避免元素缺失时报错
      var gl = $('grafanaLink');
      if (gl && r && r.ok && r.grafana && r.grafana.url) {
        gl.addEventListener('click', function () {
          window.open(r.grafana.url, '_blank');
        });
      }
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
