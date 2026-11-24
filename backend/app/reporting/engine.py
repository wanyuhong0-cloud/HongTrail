"""自包含 HTML 报告引擎（第三批 UI 升级版）。

结构：
- 四种报告类型（综合/安全审计/流量统计/攻击分析）× 可勾选模块，全部复用已有分析数据；
- 左侧分级目录（自动生成、滚动高亮、可折叠）+ 顶部关键结论；
- 仪表盘式核心指标卡片；模块默认精简（TOP 8 条）、按需展开全部；
- 风险等级统一色彩（高危红/可疑橙/待确认黄/一般蓝灰/正常绿）；
- 安全��明：全量内容走 JSON 数据块 + textContent 渲染，hash-CSP（无 unsafe-inline），
  数据块转义 </、<!--、U+2028/29；图表全部内嵌，离线双击可打开。
"""
import base64
import hashlib
import html
import json
import time
from pathlib import Path

from ..core.db import connect
from ..core.filters import SensitiveFilter, mask_ip, mask_url
from ..engine.rawread import RawReader

ECHARTS_PATH = Path(__file__).parent / "echarts.min.js"

GROUP_ORDER = ["概览", "访问分析", "安全审计", "结论与附录"]

# 模块定义：id, 标题, 分组, 默认展开
MODULES = [
    ("overview", "核心指标概览", "概览", True),
    ("trend", "访问趋势", "访问分析", True),
    ("status", "HTTP 状态码分析", "访问分析", False),
    ("methods", "请求方法统计", "访问分析", False),
    ("top_ip", "IP 访问排行", "访问分析", False),
    ("top_url", "URL 访问排行", "访问分析", False),
    ("top_ua", "User-Agent 分析", "访问分析", False),
    ("top_referer", "Referer 来源分析", "访问分析", False),
    ("cross", "交叉分析", "访问分析", False),
    ("sec_overview", "安全事件统计", "安全审计", True),
    ("sec_sources", "攻击来源分析", "安全审计", False),
    ("sec_details", "高风险与可疑行为详情", "安全审计", False),
    ("sec_evidence", "原始日志证据", "安全审计", False),
    ("risk_summary", "风险总结与处理建议", "结论与附录", True),
    ("parse_quality", "解析质量与附录", "结论与附录", False),
]

MODULE_TITLES = {m[0]: m[1] for m in MODULES}
MODULE_GROUPS = {m[0]: m[2] for m in MODULES}
MODULE_OPEN = {m[0]: m[3] for m in MODULES}

REPORT_TYPES = {
    "full": {
        "name": "综合访问日志分析报告",
        "modules": [m[0] for m in MODULES],
    },
    "security": {
        "name": "安全风险审计报告",
        "modules": ["overview", "sec_overview", "sec_sources", "sec_details",
                    "sec_evidence", "cross", "risk_summary", "parse_quality"],
    },
    "traffic": {
        "name": "访问流量统计报告",
        "modules": ["overview", "trend", "status", "methods", "top_ip",
                    "top_url", "top_ua", "top_referer", "cross", "parse_quality"],
    },
    "attack": {
        "name": "攻击行为及异常访问分析报告",
        "modules": ["overview", "sec_overview", "sec_sources", "sec_details",
                    "sec_evidence", "cross", "risk_summary"],
    },
}


def json_safe(obj) -> str:
    s = json.dumps(obj, ensure_ascii=False, default=str)
    s = s.replace("</", "<\\/").replace("<!--", "<\\u0021--")
    s = s.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    return s


def _sha256_b64(content: str) -> str:
    return base64.b64encode(hashlib.sha256(content.encode("utf-8")).digest()).decode()


APP_JS = r"""
(function () {
  var D = JSON.parse(document.getElementById('report-data').textContent);
  var H = D.header, S = D.summary;
  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = String(text);
    return e;
  }
  function fmtTs(ms) {
    if (!ms) return '-';
    var d = new Date(ms), p = function (n) { return (n < 10 ? '0' : '') + n; };
    return d.getUTCFullYear() + '-' + p(d.getUTCMonth() + 1) + '-' + p(d.getUTCDate()) +
      ' ' + p(d.getUTCHours()) + ':' + p(d.getUTCMinutes()) + ':' + p(d.getUTCSeconds());
  }
  function fmtBytes(n) {
    if (n == null) return '-';
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
    if (n < 1073741824) return (n / 1048576).toFixed(1) + ' MB';
    return (n / 1073741824).toFixed(2) + ' GB';
  }
  var SEV = { high: ['高风险', 'sev-high'], suspicious: ['可疑', 'sev-susp'],
              undetermined: ['待确认', 'sev-undet'], info: ['一般', 'sev-info'],
              ok: ['正常', 'sev-ok'] };
  function sevTag(sev) {
    var m = SEV[sev] || [sev, 'sev-info'];
    return el('span', 'tag ' + m[1], m[0]);
  }
  function table(headers, rows, opts) {
    opts = opts || {};
    var initial = opts.initial || 8;
    var wrap = el('div', 'tblwrap');
    var t = el('table', 'rt');
    var thead = el('thead'), trh = el('tr');
    headers.forEach(function (h) { trh.appendChild(el('th', null, h)); });
    thead.appendChild(trh); t.appendChild(thead);
    var tb = el('tbody'); t.appendChild(tb);
    var rendered = 0;
    function addRow(r) {
      var tr = el('tr');
      r.forEach(function (c) {
        var td;
        if (c && typeof c === 'object' && c.tag) { td = el('td'); td.appendChild(sevTag(c.tag)); }
        else if (c && typeof c === 'object') {
          td = el('td', c.cls || null, c.text);
          if (c.title) td.title = c.title;
        } else { td = el('td', null, c == null ? '-' : c); }
        tr.appendChild(td);
      });
      tb.appendChild(tr);
      rendered += 1;
    }
    function renderChunk(n) {
      var end = Math.min(rows.length, rendered + n);
      for (var i = rendered; i < end; i++) addRow(rows[i]);
      if (rendered < rows.length) {
        btn.textContent = '展开更多（已显示 ' + rendered + ' / 共 ' + rows.length + ' 条）';
      } else {
        btn.textContent = '收起';
      }
    }
    for (var i = 0; i < Math.min(initial, rows.length); i++) addRow(rows[i]);
    wrap.appendChild(t);
    var btn = el('button', 'more');
    if (rows.length > initial) {
      btn.textContent = '展开更多（共 ' + rows.length + ' 条）';
      btn.addEventListener('click', function () {
        if (rendered < rows.length) { renderChunk(100); }
        else {
          while (tb.firstChild) tb.removeChild(tb.firstChild);
          rendered = 0;
          for (var j = 0; j < Math.min(initial, rows.length); j++) addRow(rows[j]);
          btn.textContent = '展开更多（共 ' + rows.length + ' 条）';
        }
      });
      wrap.appendChild(btn);
    }
    return wrap;
  }
  var chartBuilders = {}, chartClicks = {}, chartInsts = [];
  function makeChart(domId, builder, onClick) {
    chartBuilders[domId] = builder;
    if (onClick) chartClicks[domId] = onClick;
  }
  function initChart(domId) {
    var b = chartBuilders[domId]; if (!b) return;
    var dom = document.getElementById(domId);
    if (!dom || dom.getAttribute('data-inited')) return;
    dom.setAttribute('data-inited', '1');
    var inst = echarts.init(dom);
    inst.setOption(b());
    if (chartClicks[domId]) inst.on('click', chartClicks[domId]);
    chartInsts.push(inst);
  }
  window.addEventListener('resize', function () {
    chartInsts.forEach(function (c) { try { c.resize(); } catch (e) {} });
  });
  var AXIS = { axisLabel: { color: '#5f7288' },
               splitLine: { lineStyle: { color: 'rgba(95,114,136,0.16)' } } };
  function cards(items) {
    var g = el('div', 'cards');
    items.forEach(function (it) {
      var c = el('div', 'kpi');
      c.appendChild(el('div', 'kpi-l', it[0]));
      var v = el('div', 'kpi-v', it[1]); if (it[2]) v.style.color = it[2];
      c.appendChild(v);
      if (it[3]) c.appendChild(el('div', 'kpi-s', it[3]));
      g.appendChild(c);
    });
    return g;
  }
  function sectionBody(id) { return document.getElementById('body-' + id); }
  function emptyNote(parent, text) {
    parent.appendChild(el('div', 'note', text || '暂无数据'));
  }

  // ---------- 各模块渲染 ----------
  var R = {};
  R.overview = function (body, d) {
    var cl = d.classes || {}, sec = d.security || {}, parse = d.parse || {};
    body.appendChild(cards([
      ['总请求数（PV）', S.pv, null, '解析成功行数'],
      ['独立 IP（UV）', S.uv, null, '按客户端 IP 去重'],
      ['总流量（响应）', fmtBytes(d.traffic_bytes), null, '实际记录字节合计'],
      ['不同 URL', S.durl, null, '完整 URL 去重'],
      ['不同 UA', S.dua, null, 'User-Agent 去重'],
      ['Referer 来源数', d.referer_count != null ? d.referer_count : '—', null, '去重 Referer 数']
    ]));
    var g2 = cards([
      ['2xx 成功', (cl.s2xx || 0) + ' · ' + (cl.s2xx_pct || 0) + '%', '#68d391'],
      ['3xx 重定向', (cl.s3xx || 0) + ' · ' + (cl.s3xx_pct || 0) + '%', '#63b3ed'],
      ['4xx 客户端错误', (cl.s4xx || 0) + ' · ' + (cl.s4xx_pct || 0) + '%', '#f6ad55'],
      ['5xx 服务端错误', (cl.s5xx || 0) + ' · ' + (cl.s5xx_pct || 0) + '%', '#fc8181'],
      ['404 数量', (d.code404 ? d.code404.cnt : 0) + ' · ' +
        (d.code404 ? d.code404.pct : 0) + '%', '#f6ad55'],
      ['解析成功率', (parse.rate != null ? parse.rate : '-') + '%', '#4fd1c5',
       '成功 ' + (parse.success || 0).toLocaleString() + ' / 异常 ' + (parse.errors || 0)]
    ]);
    g2.style.marginTop = '10px';
    body.appendChild(g2);
    var row = el('div', 'row3');
    var c1 = el('div'); c1.appendChild(el('h4', null, '状态码分布'));
    var ch1 = el('div', 'chart'); ch1.style.height = '230px'; ch1.id = 'ch-dash-status';
    c1.appendChild(ch1);
    var c2 = el('div'); c2.appendChild(el('h4', null, '请求方法分布'));
    var ch2 = el('div', 'chart'); ch2.style.height = '230px'; ch2.id = 'ch-dash-method';
    c2.appendChild(ch2);
    var c3 = el('div'); c3.appendChild(el('h4', null, '安全风险等级分布'));
    var ch3 = el('div', 'chart'); ch3.style.height = '230px'; ch3.id = 'ch-dash-sev';
    c3.appendChild(ch3);
    row.appendChild(c1); row.appendChild(c2); row.appendChild(c3);
    body.appendChild(row);
    body.appendChild(el('div', 'note',
      '统计口径：PV=解析成功行数；UV=独立客户端 IP 数；状态占比分母为有状态码的响应总数；' +
      '所有时间为 UTC。解析成功 ' + (parse.success || 0).toLocaleString() +
      ' 行、异常 ' + (parse.errors || 0) + ' 行。完整统计口径见「解析质量与附录」。'));
    makeChart('ch-dash-status', function () {
      var items = (d.status_top || []);
      return { tooltip: { trigger: 'item' },
        legend: { textStyle: { color: '#5f7288' }, bottom: 0 },
        series: [{ type: 'pie', radius: ['40%', '66%'],
          label: { color: '#5f7288', formatter: '{b}: {c}' },
          data: items.map(function (s) { return { name: String(s.status), value: s.cnt }; }) }] };
    });
    makeChart('ch-dash-method', function () {
      return { tooltip: { trigger: 'axis' }, grid: { left: 50, right: 10, top: 16, bottom: 24 },
        xAxis: { type: 'category', ...AXIS,
                 data: (d.methods || []).map(function (m) { return m.method; }) },
        yAxis: { type: 'value', ...AXIS },
        series: [{ type: 'bar', barMaxWidth: 34, itemStyle: { color: '#63b3ed' },
                   data: (d.methods || []).map(function (m) { return m.cnt; }) }] };
    });
    makeChart('ch-dash-sev', function () {
      return { tooltip: { trigger: 'item' },
        legend: { textStyle: { color: '#5f7288' }, bottom: 0 },
        series: [{ type: 'pie', radius: ['40%', '66%'],
          label: { color: '#5f7288', formatter: '{b}: {c}' },
          data: [
            { name: '高风险', value: sec.high || 0, itemStyle: { color: '#fc8181' } },
            { name: '可疑', value: sec.suspicious || 0, itemStyle: { color: '#f6ad55' } },
            { name: '待确认', value: sec.undetermined || 0, itemStyle: { color: '#ecc94b' } },
            { name: '一般', value: sec.info || 0, itemStyle: { color: '#63b3ed' } }
          ].filter(function (x) { return x.value > 0; }) }] };
    });
  };
  R.trend = function (body, d) {
    var hourly = d.hourly || [], daily = d.daily || [];
    if (!hourly.length && !daily.length) { emptyNote(body); return; }
    var secByHour = {};
    (d.sec || []).forEach(function (s) { secByHour[s.bucket] = s.cnt; });
    var secEvents = d.sec_events || [];
    var bar = el('div', 'dt-bar');
    var bH = el('button', 'more', '按小时');
    var bD = el('button', 'more', '按天');
    bar.appendChild(bH); bar.appendChild(bD);
    bar.appendChild(el('span', 'note',
      '时间为 UTC；可滚轮缩放、拖动平移；点击折线/柱形查看该时段明细'));
    body.appendChild(bar);
    var div = el('div', 'chart'); div.id = 'ch-trend'; div.style.height = '300px';
    body.appendChild(div);
    var detail = el('div', 'drill'); body.appendChild(detail);
    var mode = d.default_mode === 'day' ? 'day' : 'hour';
    function bucketLabel(b) {
      var s = fmtTs(b);
      return mode === 'day' ? s.slice(0, 10) : s.slice(5, 13);
    }
    function dayOf(b) { return Math.floor(b / 86400000) * 86400000; }
    function pts() { return mode === 'day' ? daily : hourly; }
    function secCount(b) {
      if (mode === 'hour') return secByHour[b] || 0;
      var day = dayOf(b), n = 0;
      for (var k in secByHour) {
        if (dayOf(parseInt(k, 10)) === day) n += secByHour[k];
      }
      return n;
    }
    function option() {
      var ps = pts();
      return {
        tooltip: { trigger: 'axis' },
        legend: { textStyle: { color: '#5f7288' }, top: 0 },
        grid: { left: 56, right: 48, top: 34, bottom: 66 },
        dataZoom: [{ type: 'inside' }, { type: 'slider', height: 16, bottom: 26,
          borderColor: 'rgba(95,114,136,0.25)', textStyle: { color: '#5f7288' } }],
        xAxis: { type: 'category', ...AXIS,
                 data: ps.map(function (p) { return bucketLabel(p.bucket); }) },
        yAxis: [{ type: 'value', ...AXIS },
                { type: 'value', ...AXIS, name: '事件' }],
        series: [
          { name: '请求', type: 'line', smooth: true, showSymbol: false,
            areaStyle: { opacity: 0.1 },
            data: ps.map(function (p) { return p.requests; }) },
          { name: '4xx', type: 'line', smooth: true, showSymbol: false,
            data: ps.map(function (p) { return p.s4xx; }) },
          { name: '5xx', type: 'line', smooth: true, showSymbol: false,
            data: ps.map(function (p) { return p.s5xx; }) },
          { name: '安全事件', type: 'bar', yAxisIndex: 1, barMaxWidth: 12,
            itemStyle: { color: '#fc8181' },
            data: ps.map(function (p) { return secCount(p.bucket); }) }
        ]
      };
    }
    function showBucket(p) {
      while (detail.firstChild) detail.removeChild(detail.firstChild);
      detail.appendChild(el('h4', null, '时段明细：' + fmtTs(p.bucket) +
        (mode === 'day' ? '（UTC 当日）' : ' ~ ' + fmtTs(p.bucket + 3599999).slice(11, 16) + ' UTC')));
      detail.appendChild(table(['指标', '数值'], [
        ['请求数', fmtInt(p.requests)],
        ['4xx', fmtInt(p.s4xx)],
        ['5xx', fmtInt(p.s5xx)],
        ['安全事件', secCount(p.bucket)]
      ], { initial: 4 }));
      var evs = secEvents.filter(function (e) {
        return mode === 'day' ? dayOf(e.t) === dayOf(p.bucket)
                              : Math.floor(e.t / 3600000) * 3600000 === p.bucket;
      }).slice(0, 20);
      if (evs.length) {
        detail.appendChild(el('h4', null, '该时段安全事件（前 20 条）'));
        detail.appendChild(table(['时间（UTC）', '事件类型', '等级', '来源 IP', '命中'],
          evs.map(function (e) {
            return [fmtTs(e.t).slice(5, 16), e.type, { tag: e.sev }, e.ip, e.hits];
          }), { initial: 10 }));
      }
    }
    function setMode(m) {
      mode = m;
      bH.classList.toggle('on', m === 'hour');
      bD.classList.toggle('on', m === 'day');
      while (detail.firstChild) detail.removeChild(detail.firstChild);
      var ch = echarts.getInstanceByDom(document.getElementById('ch-trend'));
      if (ch) ch.setOption(option(), true);
    }
    bH.addEventListener('click', function () { setMode('hour'); });
    bD.addEventListener('click', function () { setMode('day'); });
    bH.classList.toggle('on', mode === 'hour');
    bD.classList.toggle('on', mode === 'day');
    makeChart('ch-trend', option, function (params) {
      if (params.componentType !== 'series') return;
      var p = pts()[params.dataIndex];
      if (p) showBucket(p);
    });
    if (d.hourly_truncated) {
      body.appendChild(el('div', 'note',
        '按小时数据点过多（共 ' + fmtInt(d.hourly_total) + ' 个），报告仅保留前 ' +
        fmtInt(hourly.length) + ' 个；完整趋势请切换到「按天」或在软件中查看。'));
    }
  };
  R.status = function (body, d) {
    if (!d.items || !d.items.length) { emptyNote(body); return; }
    body.appendChild(table(['状态码', '次数', '占比'],
      d.items.map(function (s) {
        var cls = (s.status >= 500) ? 'sev-high' : (s.status >= 400 ? 'sev-susp' : 'sev-ok');
        return [{ text: s.status, cls: cls }, s.cnt, s.pct + '%'];
      }), { initial: 10 }));
  };
  R.methods = function (body, d) {
    if (!d.items || !d.items.length) { emptyNote(body); return; }
    body.appendChild(table(['方法', '次数', '占比'],
      d.items.map(function (m) {
        return [m.method, m.cnt, (m.pct != null ? m.pct : '') + '%'];
      }), { initial: 10 }));
  };
  function fmtInt(n) {
    return (n == null) ? '-' : Number(n).toLocaleString('en-US');
  }
  function copyText(t) {
    try { navigator.clipboard.writeText(t); return true; } catch (e) {}
    try {
      var ta = document.createElement('textarea');
      ta.value = t; ta.style.position = 'fixed'; ta.style.opacity = '0';
      document.body.appendChild(ta); ta.select();
      var ok = document.execCommand('copy'); ta.remove(); return ok;
    } catch (e) { return false; }
  }
  function downloadText(name, text) {
    var blob = new Blob(['\ufeff' + text], { type: 'text/csv;charset=utf-8' });
    var a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = name;
    document.body.appendChild(a);
    a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 0);
  }
  function cellText(c) {
    if (c == null) return '';
    if (typeof c === 'object') return c.text != null ? String(c.text) : (c.tag || '');
    return String(c);
  }
  function numOf(c) {
    var s = cellText(c).replace(/,/g, '');
    if (!s) return null;
    var n = parseFloat(s);
    return isNaN(n) ? null : n;
  }
  function dataTable(headers, rows, opts) {
    opts = opts || {};
    var wrap = el('div', 'dt');
    var bar = el('div', 'dt-bar');
    var q = el('input', 'dt-q');
    q.type = 'search';
    q.placeholder = opts.searchHint || '搜索…';
    bar.appendChild(q);
    var sel = el('select', 'dt-size');
    [10, 20, 50].forEach(function (n) {
      var o = el('option', null, '每页 ' + n + ' 条');
      o.value = String(n);
      if (n === (opts.pageSize || 10)) o.selected = true;
      sel.appendChild(o);
    });
    bar.appendChild(sel);
    var filterSel = null;
    if (opts.filters && opts.filters.length) {
      filterSel = el('select', 'dt-size');
      opts.filters.forEach(function (f, i) {
        var o = el('option', null, f.label);
        o.value = String(i);
        filterSel.appendChild(o);
      });
      bar.appendChild(filterSel);
    }
    var btnCopy = el('button', 'more', '复制本页');
    var btnCsv = el('button', 'more', '导出 CSV');
    bar.appendChild(btnCopy);
    bar.appendChild(btnCsv);
    wrap.appendChild(bar);
    var tw = el('div', 'tblwrap');
    var t = el('table', 'rt'), thead = el('thead'), trh = el('tr'), tbody = el('tbody');
    var sortState = { col: -1, dir: -1 };
    headers.forEach(function (h, i) {
      var th = el('th', 'sortable', h);
      th.title = '点击排序';
      th.addEventListener('click', function () {
        if (sortState.col === i) sortState.dir = -sortState.dir;
        else { sortState.col = i; sortState.dir = -1; }
        page = 1;
        render();
      });
      trh.appendChild(th);
    });
    thead.appendChild(trh);
    t.appendChild(thead);
    t.appendChild(tbody);
    tw.appendChild(t);
    wrap.appendChild(tw);
    var info = el('div', 'dt-info');
    wrap.appendChild(info);
    var pager = el('div', 'dt-bar');
    var prev = el('button', 'more', '上一页');
    var next = el('button', 'more', '下一页');
    pager.appendChild(prev);
    pager.appendChild(next);
    wrap.appendChild(pager);
    var page = 1, filtered = [];
    function sortVal(r, col) {
      var n = numOf(r[col]);
      return n != null ? n : cellText(r[col]).toLowerCase();
    }
    function render() {
      var qv = (q.value || '').trim().toLowerCase();
      var ffn = null;
      if (filterSel && opts.filters) {
        var fi = parseInt(filterSel.value, 10) || 0;
        ffn = (opts.filters[fi] || {}).test || null;
      }
      filtered = rows.filter(function (r) {
        if (ffn && !ffn(r)) return false;
        if (!qv) return true;
        for (var i2 = 0; i2 < r.length; i2++) {
          if (cellText(r[i2]).toLowerCase().indexOf(qv) >= 0) return true;
        }
        return false;
      });
      if (sortState.col >= 0) {
        var col = sortState.col, dir = sortState.dir;
        filtered = filtered.slice().sort(function (a2, b2) {
          var x = sortVal(a2, col), y = sortVal(b2, col);
          if (x < y) return -dir;
          if (x > y) return dir;
          return 0;
        });
      }
      var ps = parseInt(sel.value, 10) || 10;
      var pages = Math.max(1, Math.ceil(filtered.length / ps));
      if (page > pages) page = pages;
      while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
      var start = (page - 1) * ps;
      filtered.slice(start, start + ps).forEach(function (r, i3) {
        var tr = el('tr', opts.onRow ? 'dt-row clickable' : 'dt-row');
        if (opts.rank) tr.appendChild(el('td', 'dt-rank', start + i3 + 1));
        r.forEach(function (c) {
          var td;
          if (c && typeof c === 'object' && c.tag) {
            td = el('td'); td.appendChild(sevTag(c.tag));
          } else if (c && typeof c === 'object') {
            td = el('td', c.cls || null, c.text);
            if (c.title) td.title = c.title;
          } else td = el('td', null, c == null ? '-' : c);
          tr.appendChild(td);
        });
        if (opts.onRow) {
          tr.addEventListener('click', function () { opts.onRow(r, rows.indexOf(r)); });
        }
        tbody.appendChild(tr);
      });
      info.textContent = '共 ' + filtered.length + ' 条' + (qv ? '（已筛选）' : '') +
        ' · 第 ' + page + ' / ' + pages + ' 页';
      prev.disabled = page <= 1;
      next.disabled = page >= pages;
    }
    q.addEventListener('input', function () { page = 1; render(); });
    sel.addEventListener('change', function () { page = 1; render(); });
    if (filterSel) filterSel.addEventListener('change', function () { page = 1; render(); });
    prev.addEventListener('click', function () { if (page > 1) { page -= 1; render(); } });
    next.addEventListener('click', function () { page += 1; render(); });
    btnCopy.addEventListener('click', function () {
      var ps = parseInt(sel.value, 10) || 10;
      var start = (page - 1) * ps;
      var lines = [headers.join('\t')];
      filtered.slice(start, start + ps).forEach(function (r) {
        lines.push(r.map(cellText).join('\t'));
      });
      btnCopy.textContent = copyText(lines.join('\n')) ? '已复制本页' : '复制失败';
      setTimeout(function () { btnCopy.textContent = '复制本页'; }, 1500);
    });
    btnCsv.addEventListener('click', function () {
      var lines = [headers.map(function (h) { return '"' + h + '"'; }).join(',')];
      filtered.forEach(function (r) {
        lines.push(r.map(function (c) {
          return '"' + cellText(c).replace(/"/g, '""') + '"';
        }).join(','));
      });
      downloadText(opts.csvName || 'table.csv', lines.join('\r\n'));
    });
    render();
    return wrap;
  }

  function topRenderer(label, dim) {
    return function (body, d) {
      if (!d.items || !d.items.length) { emptyNote(body); return; }
      var headers = [label, '请求数', '占比', '4xx', '5xx'];
      if (d.show_bytes) headers.push('流量');
      if (dim === 'ip') headers.push('安全事件');
      if (dim === 'url') headers.push('关联事件');
      var rows = d.items.map(function (it) {
        var cells = [{ text: it.label, title: it.label }, fmtInt(it.requests),
                     (it.pct != null ? it.pct : 0) + '%', fmtInt(it.s4xx), fmtInt(it.s5xx)];
        if (d.show_bytes) cells.push(fmtBytes(it.bytes_out));
        if (dim === 'ip') {
          var rk = it.risk || {};
          if (rk.events) {
            var nm = SEV[rk.worst] ? SEV[rk.worst][0] : rk.worst;
            cells.push({ text: nm + ' · ' + rk.events + ' 个 / ' + fmtInt(rk.hits) + ' 次',
                         cls: 'risk-' + (rk.worst === 'suspicious' ? 'susp' : rk.worst) });
          } else cells.push('—');
        }
        if (dim === 'url') {
          var evs = it.risk_events || [];
          cells.push(evs.length ? evs.map(function (x) {
            return x.type + '×' + x.c;
          }).join('；') : '—');
        }
        return cells;
      });
      var panel = el('div', 'drill');
      var filters = null;
      if (dim === 'ip') {
        filters = [
          { label: '全部', test: function () { return true; } },
          { label: '仅有安全事件', test: function (r) { return cellText(r[r.length - 1]) !== '—'; } },
          { label: '仅高风险', test: function (r) {
            return cellText(r[r.length - 1]).indexOf('高风险') === 0; } }
        ];
      }
      body.appendChild(dataTable(headers, rows, {
        rank: true, searchHint: '搜索 ' + label + '…', filters: filters,
        csvName: 'top_' + dim + '.csv',
        onRow: function (r, idx) { showDrill(d.items[idx]); }
      }));
      body.appendChild(panel);
      body.appendChild(el('div', 'note',
        '口径：按请求数降序取前 ' + d.items.length + ' 条（共 ' + fmtInt(d.total) + ' 个' +
        label + '）；占比＝该值请求数 / PV；点击行可查看关联安全事件与 URL，' +
        '复制值后到软件「原始日志检索」继续下钻。'));
      function showDrill(it) {
        if (!it) return;
        while (panel.firstChild) panel.removeChild(panel.firstChild);
        var head = el('div', 'dt-bar');
        head.appendChild(el('h4', null, '下钻：' + it.label));
        var bCopy = el('button', 'more', '复制该值');
        bCopy.addEventListener('click', function () {
          bCopy.textContent = copyText(it.label) ? '已复制' : '复制失败';
          setTimeout(function () { bCopy.textContent = '复制该值'; }, 1200);
        });
        head.appendChild(bCopy);
        panel.appendChild(head);
        var stat = [['请求数', fmtInt(it.requests)], ['占比', it.pct + '%'],
                    ['4xx / 5xx', fmtInt(it.s4xx) + ' / ' + fmtInt(it.s5xx)]];
        if (d.show_bytes) stat.push(['流量', fmtBytes(it.bytes_out)]);
        if (it.risk) stat.push(['事件 / 命中', it.risk.events + ' 个 / ' +
                                fmtInt(it.risk.hits) + ' 次']);
        panel.appendChild(table(['指标', '数值'], stat, { initial: 6 }));
        if (dim === 'ip' && it.events && it.events.length) {
          panel.appendChild(el('h4', null, '该 IP 关联的安全事件'));
          panel.appendChild(table(['事件类型', '等级', '命中'],
            it.events.map(function (x) { return [x.type, { tag: x.severity }, x.hits]; }),
            { initial: 8 }));
        }
        if (dim === 'ip' && it.urls && it.urls.length) {
          panel.appendChild(el('h4', null, '该 IP 访问最多的 URL（前 3）'));
          panel.appendChild(table(['URL', '请求数'],
            it.urls.map(function (x) { return [{ text: x.url, title: x.url }, fmtInt(x.c)]; }),
            { initial: 3 }));
        }
        if (dim === 'url' && it.risk_events && it.risk_events.length) {
          panel.appendChild(el('h4', null, '该 URL 关联的安全事件类型'));
          panel.appendChild(table(['事件类型', '命中次数'],
            it.risk_events.map(function (x) { return [x.type, x.c]; }), { initial: 8 }));
        }
        if (dim === 'ua' || dim === 'referer') {
          panel.appendChild(el('div', 'note',
            '该维度不参与安全规则匹配；如需查看具体请求，复制该值后在软件「原始日志检索」中筛选。'));
        }
        panel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      }
    };
  }
  R.top_ip = topRenderer('IP', 'ip');
  R.top_url = topRenderer('URL', 'url');
  R.top_ua = topRenderer('User-Agent', 'ua');
  R.top_referer = topRenderer('Referer', 'referer');

  R.cross = function (body, d) {
    if (!d.groups || !d.groups.length) {
      emptyNote(body, '数据不足以生成交叉分析。'); return;
    }
    body.appendChild(el('div', 'note',
      '交叉分析均由服务端聚合查询生成（每组限前 30 条）；点击左侧维度值可复制，' +
      '粘贴到软件「原始日志检索」可继续下钻。'));
    d.groups.forEach(function (g) {
      body.appendChild(el('h4', null, g.title));
      var rows = g.rows.map(function (r) {
        return [{ text: r.l1, title: '点击复制：' + r.l1, cls: 'copyable' },
                r.l2, r.c, r.extra || ''];
      });
      var wrap = table([g.l1, g.l2, '次数', '备注'], rows, { initial: 8 });
      wrap.querySelectorAll('td.copyable').forEach(function (td) {
        td.addEventListener('click', function () { copyText(td.textContent); });
      });
      body.appendChild(wrap);
    });
  };
  R.sec_overview = function (body, d) {
    if (!d.total) { emptyNote(body, '未检测到安全事件。'); return; }
    body.appendChild(cards([
      ['安全事件', d.total], ['高风险', d.high || 0, '#fc8181'],
      ['可疑', d.suspicious || 0, '#f6ad55'], ['待确认', d.undetermined || 0, '#ecc94b'],
      ['一般', d.info || 0, '#63b3ed']
    ]));
    var row = el('div', 'row2');
    var c1 = el('div');
    var types = Object.keys(d.by_type || {});
    if (types.length) {
      c1.appendChild(el('h4', null, '事件类型分布'));
      c1.appendChild(table(['类型', '事件数'],
        types.map(function (k) { return [k, d.by_type[k]]; }), { initial: 8 }));
    }
    row.appendChild(c1); body.appendChild(row);
    if (d.timeline && d.timeline.length) {
      var tl = el('div', 'chart'); tl.id = 'ch-sec-tl'; tl.style.height = '220px';
      tl.style.marginTop = '10px';
      body.appendChild(el('h4', null, '攻击事件时间线（UTC，按小时；点击柱形查看该小时事件）'));
      body.appendChild(tl);
      var tlDetail = el('div', 'drill');
      body.appendChild(tlDetail);
      makeChart('ch-sec-tl', function () {
        return { tooltip: { trigger: 'axis' }, grid: { left: 50, right: 20, top: 20, bottom: 30 },
          xAxis: { type: 'category', ...AXIS,
                   data: d.timeline.map(function (p) { return fmtTs(p.bucket).slice(5, 16); }) },
          yAxis: { type: 'value', ...AXIS },
          series: [{ type: 'bar', barMaxWidth: 26, itemStyle: { color: '#fc8181' },
                     data: d.timeline.map(function (p) { return p.cnt; }) }] };
      }, function (params) {
        var p = d.timeline[params.dataIndex];
        if (!p) return;
        while (tlDetail.firstChild) tlDetail.removeChild(tlDetail.firstChild);
        tlDetail.appendChild(el('h4', null, '时段明细：' + fmtTs(p.bucket) +
          ' ~ ' + fmtTs(p.bucket + 3599999).slice(11, 16) + ' UTC，共 ' + p.cnt + ' 个事件'));
        var evs = (d.timeline_events || []).filter(function (e) {
          return Math.floor(e.t / 3600000) * 3600000 === p.bucket;
        }).slice(0, 30);
        if (evs.length) {
          tlDetail.appendChild(table(['时间（UTC）', '事件类型', '等级', '来源 IP', '命中'],
            evs.map(function (e) {
              return [fmtTs(e.t).slice(5, 16), e.type, { tag: e.sev }, e.ip, e.hits];
            }), { initial: 10 }));
        } else {
          tlDetail.appendChild(el('div', 'note', '该时段的明细事件超出报告内嵌上限（300 条），请到软件安全审计页下钻。'));
        }
      });
    }
  };
  R.sec_sources = function (body, d) {
    if (!d.items || !d.items.length) { emptyNote(body); return; }
    body.appendChild(table(['来源 IP', '事件数', '命中数', '最高风险'],
      d.items.map(function (it) {
        return [{ text: it.ip, title: it.ip }, it.events, it.hits, { tag: it.worst }];
      }), { initial: 8 }));
  };
  R.sec_details = function (body, d) {
    if (!d.events || !d.events.length) { emptyNote(body, '未检测到安全事件。'); return; }
    var meta = d.meta || {};
    body.appendChild(el('div', 'note', d.note ||
      '事件按「来源 IP + 主导类型」合并去重；展开可见规则、评分与证据。'));
    body.appendChild(cards([
      ['事件总数', meta.total != null ? meta.total : d.events.length],
      ['高风险', meta.high || 0, '#fc8181'],
      ['可疑', meta.suspicious || 0, '#f6ad55'],
      ['待确认', meta.undetermined || 0, '#ecc94b'],
      ['一般', meta.info || 0, '#63b3ed'],
      ['含原始样例', meta.with_raw || 0, '#4fd1c5']
    ]));
    var bar = el('div', 'dt-bar');
    var bOpen = el('button', 'more', '全部展开');
    var bClose = el('button', 'more', '全部收起');
    bar.appendChild(bOpen); bar.appendChild(bClose);
    bar.appendChild(el('span', 'note',
      '列表默认仅展示摘要；证据在首次展开时才构造，避免一次性渲染大量原始内容。'));
    body.appendChild(bar);
    var list = el('div');
    body.appendChild(list);
    var more = el('button', 'more');
    list.appendChild(more);
    var state = [];
    var shown = 0, CHUNK = 20;

    function makeCard(ev) {
      var card = el('div', 'evt');
      var head = el('div', 'evt-head');
      head.appendChild(sevTag(ev.severity));
      head.appendChild(el('span', 'evt-title', ev.event_type + ' · ' + ev.ip));
      head.appendChild(el('span', 'evt-meta', '命中 ' + fmtInt(ev.hit_count) + ' 次 · ' +
        fmtTs(ev.first_ts).slice(5, 16) + ' ~ ' + fmtTs(ev.last_ts).slice(5, 16)));
      var toggle = el('button', 'more', '展开证据');
      head.appendChild(toggle);
      card.appendChild(head);

      var sum = el('div', 'evt-sum');
      if (ev.description) sum.appendChild(el('div', 'note', ev.description));
      if (ev.advice) {
        var adv = el('div', 'evt-advice');
        adv.textContent = '处理建议：' + ev.advice;
        sum.appendChild(adv);
      }
      sum.appendChild(el('div', 'note',
        '同一 IP 共 ' + ((ev.related && ev.related.same_ip_events) || 0) + ' 个事件 / ' +
        fmtInt((ev.related && ev.related.same_ip_hits) || 0) + ' 次命中' +
        (ev.has_raw ? ' · 含原始日志样例' : ' · 无原始样例')));
      card.appendChild(sum);

      var detail = null;
      function build() {
        if (detail) return detail;
        detail = el('div', 'evt-body');
        detail.style.display = 'none';
        if (ev.rules && ev.rules.length) {
          detail.appendChild(el('h4', null, '命中规则'));
          detail.appendChild(table(['规则', '类别', '命中', '贡献分'],
            ev.rules.map(function (r) { return [r.name, r.category, r.count, r.contribution]; }),
            { initial: 6 }));
        }
        if (ev.basis) {
          detail.appendChild(el('h4', null, '规则依据与评分'));
          detail.appendChild(el('div', 'note',
            '综合评分 ' + ev.basis.score + '（高风险 ≥10 / 可疑 ≥5 / 记录 ≥2）；多类别关联：' +
            (ev.basis.bonuses && ev.basis.bonuses.multi_category ? '是' : '否') +
            '；行为命中：' + (ev.basis.bonuses && ev.basis.bonuses.behavior_hit ? '是' : '否') +
            '；命中响应 200：' + (ev.basis.bonuses && ev.basis.bonuses.evidence_200 ? '是' : '否')));
          if (ev.basis.note) detail.appendChild(el('div', 'note', ev.basis.note));
        }
        if (ev.evidence && ev.evidence.length) {
          detail.appendChild(el('h4', null, '命中证据（已脱敏）'));
          var rows = [];
          ev.evidence.forEach(function (g) {
            g.samples.forEach(function (s) {
              rows.push([g.rule_name || g.rule_key,
                         { text: s.url, title: s.url }, s.status,
                         s.file_name ? (s.file_name + ':' + s.line_no) : '-']);
            });
          });
          detail.appendChild(table(['规则', 'URL', '状态码', '文件:行号'], rows, { initial: 6 }));
        }
        if (ev.raw_lines && ev.raw_lines.length) {
          detail.appendChild(el('h4', null, '原始日志样例（脱敏）'));
          ev.raw_lines.forEach(function (ln) { detail.appendChild(el('div', 'raw', ln)); });
        } else {
          detail.appendChild(el('div', 'note',
            '该事件未包含原始日志样例（非高风险/可疑，或全区样例预算 40 行已用完）。'));
        }
        if (ev.related && ev.related.urls && ev.related.urls.length) {
          detail.appendChild(el('h4', null, '关联行为（同 IP 访问最多的 URL）'));
          detail.appendChild(table(['URL', '请求数'],
            ev.related.urls.map(function (x) {
              return [{ text: x.url, title: x.url }, fmtInt(x.c)];
            }), { initial: 3 }));
        }
        return detail;
      }
      function setOpen(open) {
        var b2 = build();
        if (b2.parentNode !== card) card.appendChild(b2);
        b2.style.display = open ? 'block' : 'none';
        toggle.textContent = open ? '收起' : '展开证据';
        card.classList.toggle('dt-open', open);
        st.isOpen = open;
      }
      toggle.addEventListener('click', function () {
        var open = detail && detail.parentNode && detail.style.display !== 'none';
        setOpen(!open);
      });
      var st = { setOpen: setOpen, isOpen: false };
      state.push(st);
      return card;
    }

    function renderMore(n) {
      var end = Math.min(d.events.length, shown + n);
      for (var i = shown; i < end; i++) list.insertBefore(makeCard(d.events[i]), more);
      shown = end;
      more.textContent = '加载更多事件（已显示 ' + shown + ' / 共 ' + d.events.length + ' 条）';
      more.style.display = shown < d.events.length ? '' : 'none';
    }
    more.addEventListener('click', function () {
      renderMore(CHUNK);
    });
    bOpen.addEventListener('click', function () {
      if (shown < d.events.length) renderMore(d.events.length - shown);
      state.forEach(function (s) { s.setOpen(true); });
    });
    bClose.addEventListener('click', function () {
      state.forEach(function (s) { s.setOpen(false); });
    });
    renderMore(CHUNK);
    if (meta.truncated) {
      body.appendChild(el('div', 'note',
        '事件数量超过报告内嵌上限（' + (meta.cap || 200) + ' 条），此处展示评分最高的前 ' +
        d.events.length + ' 条；完整事件请到软件「安全审计」查看。'));
    }
  };
  R.sec_evidence = function (body, d) {
    if (!d.lines || !d.lines.length) { emptyNote(body); return; }
    body.appendChild(el('div', 'note',
      '以下为高风险/可疑事件的原始日志样例（按脱敏配置处理后），完整命中明细可在软件' +
      '「安全审计」中逐条下钻。'));
    d.lines.forEach(function (ln) {
      var row = el('div', 'evd');
      row.appendChild(el('span', 'evd-meta', ln.event_type + ' · ' + ln.ip));
      row.appendChild(el('div', 'raw', ln.text));
      body.appendChild(row);
    });
  };
  R.risk_summary = function (body, d) {
    if (d.notes && d.notes.length) {
      var ul = el('ul', 'risklist');
      d.notes.forEach(function (n) { ul.appendChild(el('li', null, n)); });
      body.appendChild(ul);
    } else {
      body.appendChild(el('div', 'note', '未检测到明显攻击特征，访问行为总体正常。'));
    }
    body.appendChild(el('div', 'note', d.advice_default));
  };
  R.parse_quality = function (body, d) {
    body.appendChild(table(['项目', '数值'], [
      ['源文件数', d.files],
      ['解析成功行数', fmtInt(d.pv)],
      ['解析错误行数', fmtInt(d.errors)],
      ['错误类型', d.error_text],
      ['时区', d.timezone || 'UTC']
    ], { initial: 10 }));
    if (d.files_note) body.appendChild(el('div', 'note', d.files_note));
    var scope = (H && H.scope) || [];
    if (scope.length) {
      body.appendChild(el('h4', null, '统计口径说明（与软件总览一致）'));
      var ul = el('ul', 'risklist');
      scope.forEach(function (s) { ul.appendChild(el('li', null, s)); });
      body.appendChild(ul);
    }
    body.appendChild(el('div', 'note',
      '报告与软件页面使用同一分析库与同一聚合口径；若两侧时间范围或脱敏设置不同，数字会有差异，' +
      '对比时请确认筛选条件一致。'));
  };

  // ---------- 顶部信息与目录 ----------
  document.getElementById('r-title').textContent = H.report_name;
  document.getElementById('r-type').textContent = H.type_name;
  document.getElementById('r-project').textContent = '项目：' + (H.project_name || '-');
  document.getElementById('r-range').textContent = '数据范围：' + fmtTs(H.time_min) +
    ' ~ ' + fmtTs(H.time_max) + ' UTC';
  document.getElementById('r-gen').textContent = '生成时间：' + H.generated_at +
    ' · ' + H.tool + ' · 本地分析，未联网上传';
  document.getElementById('r-mask').textContent = '脱敏：' + H.mask_note;

  // 关键结论
  if (D.findings && D.findings.length) {
    var fl = document.getElementById('findings');
    var ul2 = el('ul');
    D.findings.forEach(function (f) { ul2.appendChild(el('li', null, f)); });
    fl.appendChild(ul2);
  }

  // 目录
  var toc = document.getElementById('toc');
  var byGroup = {};
  (D.sections || []).forEach(function (s) {
    (byGroup[s.group] = byGroup[s.group] || []).push(s);
  });
  D.groups.forEach(function (g) {
    if (!byGroup[g]) return;
    var gt = el('div', 'toc-g', g);
    toc.appendChild(gt);
    byGroup[g].forEach(function (s) {
      var a = el('a', 'toc-i');
      a.href = '#sec-' + s.id;
      a.setAttribute('data-target', 'sec-' + s.id);
      a.textContent = s.title;
      if (s.badge) {
        var b = el('span', 'toc-badge' + (s.badge_cls ? ' ' + s.badge_cls : ''), s.badge);
        a.appendChild(b);
      }
      toc.appendChild(a);
    });
  });

  // 渲染模块
  var main = document.getElementById('content');
  (D.sections || []).forEach(function (s) {
    var sec = el('section', 'mod');
    sec.id = 'sec-' + s.id;
    var head = el('div', 'mod-head');
    var h2 = el('h2', null, s.title);
    head.appendChild(h2);
    if (s.badge) head.appendChild(sevTag2(s.badge, s.badge_cls));
    var btn = el('button', 'more mod-toggle');
    head.appendChild(btn);
    sec.appendChild(head);
    var body = el('div', 'mod-body');
    body.id = 'body-' + s.id;
    sec.appendChild(body);
    main.appendChild(sec);
    var data = (D.d || {})[s.id] || {};
    if (R[s.id]) R[s.id](body, data);
    else emptyNote(body);
    var isOpen = !!s.open;
    body.style.display = isOpen ? 'block' : 'none';
    btn.textContent = isOpen ? '收起' : '展开';
    btn.addEventListener('click', function () {
      var open = body.style.display !== 'none';
      body.style.display = open ? 'none' : 'block';
      btn.textContent = open ? '展开' : '收起';
      if (!open) {
        body.querySelectorAll('.chart').forEach(function (c) { initChart(c.id); });
        syncToc();
      }
    });
    sec.setAttribute('data-open', isOpen ? '1' : '0');
  });

  function sevTag2(sev, cls) {
    var m = SEV[sev];
    return el('span', 'tag ' + (cls || (m ? m[1] : 'sev-info')), m ? m[0] : sev);
  }

  // 初始化可见图表
  (D.sections || []).forEach(function (s) {
    if (!s.open) return;
    var body = sectionBody(s.id);
    if (body) body.querySelectorAll('.chart').forEach(function (c) { initChart(c.id); });
  });

  // 目录高亮
  var tocLinks = Array.prototype.slice.call(document.querySelectorAll('.toc-i'));
  var secEls = Array.prototype.slice.call(document.querySelectorAll('section.mod'));
  function syncToc() {
    var pos = window.scrollY + 120, cur = null;
    secEls.forEach(function (s) { if (s.offsetTop <= pos) cur = s.id; });
    tocLinks.forEach(function (a) {
      a.classList.toggle('active', a.getAttribute('data-target') === cur);
    });
  }
  window.addEventListener('scroll', syncToc, { passive: true });
  tocLinks.forEach(function (a) {
    a.addEventListener('click', function (e) {
      e.preventDefault();
      var t = document.getElementById(a.getAttribute('data-target'));
      if (!t) return;
      var body = t.querySelector('.mod-body');
      if (body && body.style.display === 'none') {
        body.style.display = 'block';
        var b = t.querySelector('.mod-toggle');
        if (b) b.textContent = '收起';
        body.querySelectorAll('.chart').forEach(function (c) { initChart(c.id); });
      }
      window.scrollTo({ top: t.offsetTop - 90, behavior: 'smooth' });
      syncToc();
    });
  });
  var tocToggle = document.getElementById('toc-toggle');
  if (tocToggle) {
    tocToggle.addEventListener('click', function () {
      document.body.classList.toggle('toc-collapsed');
      tocToggle.textContent = document.body.classList.contains('toc-collapsed') ? '»' : '«';
    });
  }
  window.addEventListener('beforeprint', function () {
    document.querySelectorAll('section.mod').forEach(function (s) {
      var b = s.querySelector('.mod-body');
      if (!b) return;
      b.style.display = 'block';
      var btn = s.querySelector('.mod-toggle');
      if (btn) btn.textContent = '收起';
      b.querySelectorAll('.chart').forEach(function (c) {
        initChart(c.id);
        var inst = echarts.getInstanceByDom(c);
        if (inst) inst.resize();
      });
    });
    document.querySelectorAll('.evt').forEach(function (card) {
      var t = card.querySelector('.evt-head button');
      if (t && t.textContent === '展开证据') t.click();
    });
    syncToc();
  });
  syncToc();
})();
"""

HTML_SHELL = r"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="__CSP__">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__</title>
<style>
:root { --bg:#f2f5f9; --bg2:#e8edf3; --panel:#ffffff; --panel2:#f4f7fb; --border:#d4dce6;
  --text:#24334a; --dim:#5f7288; --accent:#0d9488; --accent2:#2563eb;
  --high:#dc2626; --susp:#b45309; --undet:#92700a; --info:#2563eb; --ok:#16a34a; }
* { box-sizing:border-box; }
html { scroll-behavior:smooth; }
body { margin:0; background:var(--bg); color:var(--text);
  font-family:"Segoe UI","Microsoft YaHei",system-ui,sans-serif; font-size:13px; }
.layout { display:grid; grid-template-columns:250px minmax(0, 1fr); gap:20px; width:100%;
  max-width:none; margin:0 auto; padding:20px 24px; }
@media (min-width: 1700px) { .layout { padding:24px 36px; } }
body.toc-collapsed .layout { grid-template-columns:44px minmax(0, 1fr); }
aside.toc-wrap { position:sticky; top:16px; align-self:start; max-height:calc(100vh - 32px);
  overflow:auto; background:var(--bg2); border:1px solid var(--border); border-radius:10px;
  padding:10px; }
body.toc-collapsed aside.toc-wrap { padding:6px; }
body.toc-collapsed .toc, body.toc-collapsed .toc-g { display:none; }
.toc-toggle { width:24px; height:24px; padding:0; font-size:14px; line-height:1;
  background:var(--panel2); border:1px solid var(--border); color:var(--dim); border-radius:6px;
  cursor:pointer; margin-bottom:6px; }
.toc-g { color:var(--dim); font-size:11px; margin:10px 0 4px; letter-spacing:1px; }
.toc { display:flex; flex-direction:column; }
.toc-i { display:flex; align-items:center; justify-content:space-between; gap:6px;
  color:var(--text); text-decoration:none; padding:6px 8px; border-radius:6px; font-size:12.5px;
  border-left:3px solid transparent; }
.toc-i:hover { background:rgba(99,179,237,0.08); }
.toc-i.active { background:rgba(79,209,197,0.1); border-left-color:var(--accent);
  color:var(--accent); }
.toc-badge { font-size:10.5px; padding:0 6px; border-radius:8px; color:#06201e;
  background:var(--accent2); }
.toc-badge.sev-high { background:var(--high); color:#2b0a0a; }
.toc-badge.sev-susp { background:var(--susp); color:#2b1a05; }
main { min-width:0; }
h1 { font-size:22px; margin:0; color:var(--accent); }
.hd { background:var(--panel); border:1px solid var(--border); border-radius:10px;
  padding:16px 18px; margin-bottom:14px; }
.hd .meta { color:var(--dim); font-size:12px; margin-top:3px; }
.chip { display:inline-block; background:rgba(79,209,197,0.12); color:var(--accent);
  border:1px solid rgba(79,209,197,0.35); border-radius:20px; font-size:11px;
  padding:1px 10px; margin-left:8px; vertical-align:middle; }
.findings { background:linear-gradient(180deg, rgba(79,209,197,0.08), transparent);
  border:1px solid var(--border); border-left:4px solid var(--accent); border-radius:10px;
  padding:12px 16px; margin-bottom:14px; }
.findings h3 { margin:0 0 6px; font-size:13px; color:var(--accent); }
.findings ul { margin:0; padding-left:18px; color:var(--text); line-height:1.8; }
section.mod { background:var(--panel); border:1px solid var(--border); border-radius:10px;
  margin-bottom:14px; overflow:hidden; }
.mod-head { display:flex; align-items:center; gap:10px; padding:12px 16px;
  border-bottom:1px solid var(--border); }
.mod-head h2 { font-size:14px; margin:0; flex:1; }
.mod-body { padding:14px 16px; }
h4 { font-size:12px; color:var(--dim); margin:12px 0 6px; }
.cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(130px,1fr)); gap:10px; }
.kpi { background:var(--panel2); border:1px solid var(--border); border-radius:8px;
  padding:10px 12px; }
.kpi-l { color:var(--dim); font-size:11.5px; }
.kpi-v { font-size:20px; font-weight:700; color:var(--accent); margin-top:3px; }
.kpi-s { color:var(--dim); font-size:11px; }
.row2 { display:grid; grid-template-columns:1fr 1fr; gap:14px; }
.row3 { display:grid; grid-template-columns:repeat(3, minmax(0, 1fr)); gap:14px; margin-top:12px; }
@media (max-width:1200px) { .row3 { grid-template-columns:1fr; } }
td.copyable { cursor:copy; color:var(--accent2); }
@media (max-width:980px) { .layout { grid-template-columns:1fr; } aside.toc-wrap {
  position:static; max-height:none; } .row2 { grid-template-columns:1fr; } }
.chart { width:100%; height:260px; }
.tblwrap { overflow:auto; }
table.rt { width:100%; border-collapse:collapse; font-size:12px; }
.rt th, .rt td { padding:7px 9px; border-bottom:1px solid var(--border); text-align:left;
  vertical-align:top; }
.rt th { color:var(--dim); background:var(--panel2); position:sticky; top:0; z-index:1;
  font-weight:600; white-space:nowrap; }
.rt tbody tr:hover { background:rgba(99,179,237,0.06); }
.rt td { max-width:420px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
.rt td:last-child { white-space:normal; }
button.more { margin-top:8px; background:var(--panel2); color:var(--accent2);
  border:1px solid var(--border); border-radius:6px; padding:3px 10px; font-size:11.5px;
  cursor:pointer; }
button.more:hover { border-color:var(--accent2); }
.tag { display:inline-block; padding:0 8px; border-radius:10px; font-size:11px;
  border:1px solid var(--border); }
.tag.sev-high { color:var(--high); border-color:var(--high); background:rgba(252,129,129,0.1); }
.tag.sev-susp { color:var(--susp); border-color:var(--susp); background:rgba(246,173,85,0.1); }
.tag.sev-undet { color:var(--undet); border-color:var(--undet); background:rgba(236,201,75,0.1); }
.tag.sev-info { color:var(--info); border-color:var(--info); background:rgba(99,179,237,0.1); }
.tag.sev-ok { color:var(--ok); border-color:var(--ok); background:rgba(104,211,145,0.08); }
.note { color:var(--dim); font-size:12px; line-height:1.7; margin:6px 0; }
.evt { border:1px solid var(--border); border-radius:8px; margin:10px 0;
  background:var(--panel2); }
.evt-head { display:flex; align-items:center; gap:10px; padding:10px 12px; flex-wrap:wrap; }
.evt-title { font-weight:600; }
.evt-meta { color:var(--dim); font-size:11.5px; flex:1; }
.evt-body { padding:0 12px 12px; }
.raw { background:#f7f9fc; border:1px solid var(--border); border-radius:6px; padding:8px;
  font-family:Consolas,monospace; font-size:11.5px; white-space:pre-wrap; word-break:break-all;
  color:#24334a; margin:4px 0; }
.evd { border:1px solid var(--border); border-radius:8px; padding:10px; margin:8px 0;
  background:var(--panel2); }
.evd-meta { color:var(--dim); font-size:11.5px; }
ul.risklist { margin:6px 0; padding-left:18px; line-height:1.9; }
.dt { margin:4px 0 6px; }
.dt-bar { display:flex; gap:8px; align-items:center; flex-wrap:wrap; margin:6px 0; }
.dt-q { background:var(--panel2); border:1px solid var(--border); color:var(--text);
  border-radius:6px; padding:4px 8px; font-size:12px; flex:1; min-width:160px; max-width:300px; }
.dt-size { background:var(--panel2); border:1px solid var(--border); color:var(--text);
  border-radius:6px; padding:4px 6px; font-size:12px; }
.dt-info { color:var(--dim); font-size:11.5px; margin:2px 0 6px; }
.dt-rank { color:var(--dim); width:44px; }
th.sortable { cursor:pointer; user-select:none; }
th.sortable:hover { color:var(--accent); }
tr.dt-row.clickable { cursor:pointer; }
tr.dt-row.clickable:hover { background:rgba(79,209,197,0.08); }
.drill { margin-top:10px; }
.risk-high { color:var(--high); } .risk-susp { color:var(--susp); }
.risk-undet { color:var(--undet); } .risk-info { color:var(--info); }
button.more.on { border-color:var(--accent); color:var(--accent); }
.evt-sum { padding:0 12px 10px; }
.evt-sum .note { margin:3px 0; }
.evt-advice { color:#4a5a70; font-size:12px; margin:2px 0; }
.evt.dt-open { border-color:rgba(99,179,237,0.55); }
/* 与桌面端统一：字号层级、间距、圆角与表格密度 */
body { font-size:13.5px; line-height:1.6; letter-spacing:0.01em; }
.layout { padding:22px 26px; }
.hd, .findings, section.mod { border-radius:10px; }
.hd { padding:18px 20px; }
h1 { font-size:21px; line-height:1.35; }
.mod-head { padding:13px 18px; }
.mod-head h2 { font-size:14px; }
.mod-body { padding:16px 18px; }
h4 { font-size:12px; margin:14px 0 6px; }
.cards { gap:12px; }
.kpi { border-radius:8px; padding:12px 14px; }
.kpi-v { font-size:21px; }
.rt { font-size:12.5px; }
.rt th, .rt td { padding:8px 10px; }
button.more { padding:4px 11px; border-radius:6px; }
.note { font-size:11.5px; line-height:1.7; }
footer { color:var(--dim); text-align:center; font-size:11.5px; padding:14px 0 4px; }
@media print {
  body { background:#fff; color:#111; }
  aside.toc-wrap { display:none; }
  .layout { grid-template-columns:1fr; padding:0; }
  .hd, .findings, section.mod, .kpi, .evt, .evd { background:#fff !important;
    color:#111 !important; border-color:#bbb !important; }
  .hd h1, .findings h3, .kpi-v, h4 { color:#111 !important; }
  .hd .meta, .kpi-l, .kpi-s, .note, .evt-meta, .evt-sum .note, .dt-info { color:#333 !important; }
  .findings ul, .risklist, .evt-advice { color:#111 !important; }
  .findings { border-left:4px solid #666 !important; }
  .mod-head { border-color:#ccc; background:#f2f2f2; }
  .mod-head h2 { color:#111; }
  .cards { grid-template-columns:repeat(3, minmax(0, 1fr)) !important; }
  .kpi { border-color:#ccc; }
  .tag { color:#111 !important; border-color:#888 !important; background:#fff !important; }
  .rt th { background:#efefef; color:#111; }
  .rt td, .rt th { border-color:#ccc; }
  .rt td { white-space:normal !important; }
  .raw { background:#f7f7f7; color:#111; border-color:#ccc; }
  .chart { background:#fff; break-inside:avoid; }
  .chart canvas { filter:brightness(0.72) saturate(1.15); }
  .risk-high { color:#b91c1c !important; }
  .risk-susp { color:#b45309 !important; }
  .risk-undet { color:#92700a !important; }
  .risk-info { color:#1d4ed8 !important; }
  .evt, .evd { break-inside:avoid; }
  .evt-body, .mod-body { display:block !important; }
  button, .dt-q, .dt-size, .toc-toggle { display:none !important; }
  a { color:#111; }
  footer { color:#555; }
}
</style>
</head>
<body>
<div class="layout">
  <aside class="toc-wrap">
    <button class="toc-toggle" id="toc-toggle" title="折叠目录">«</button>
    <div class="toc" id="toc"></div>
  </aside>
  <main>
    <div class="hd">
      <h1 id="r-title"></h1>
      <div class="meta"><span class="chip" id="r-type"></span></div>
      <div class="meta" id="r-project"></div>
      <div class="meta" id="r-range"></div>
      <div class="meta" id="r-gen"></div>
      <div class="meta" id="r-mask"></div>
    </div>
    <div class="findings" id="findings"><h3>关键结论</h3></div>
    <div id="content"></div>
    <footer>本报告由 HongTrail LogAnalyzer 本地生成（未联网上传）· 报告内容按脱敏配置处理</footer>
  </main>
</div>
<script type="application/json" id="report-data">__DATA__</script>
<script>__ECHARTS__</script>
<script>__APP__</script>
</body>
</html>
"""


def _mask_opts(cfg, params):
    base = dict(cfg.get("sensitive_defaults") or {})
    base.update(params.get("mask") or {})
    return base, params.get("mask") or {}


def _resolve_modules(params):
    rtype = params.get("report_type") or "full"
    if rtype not in REPORT_TYPES:
        rtype = "full"
    default = list(REPORT_TYPES[rtype]["modules"])
    chosen = params.get("modules")
    if chosen:
        enabled = [m for m in MODULES if m[0] in set(chosen) and m[0] in default
                   or (m[0] in set(chosen) and m[0] in MODULE_TITLES)]
        # 允许用户选择类型内模块之外的模块（自定义组合），但保持固定顺序
        enabled_ids = [m[0] for m in MODULES if m[0] in set(chosen)]
    else:
        enabled_ids = default
    return rtype, enabled_ids


def generate_report(cfg, filter_override, task_row, params) -> dict:
    t0 = time.time()
    tid = task_row["id"]
    rtype, enabled = _resolve_modules(params)
    mask_base, mask_applied = _mask_opts(cfg, params)
    mf = SensitiveFilter(mask_base)

    mask_bits = ["IP " + {"none": "不脱敏", "partial": "部分掩码",
                          "full": "完全掩码"}.get(mf.ip_mode, mf.ip_mode)]
    if mf.conf.get("url_param_mask", True):
        mask_bits.append("URL 敏感参数掩码")

    conn = connect(cfg.db_path, readonly=True)
    conn.row_factory = __import__("sqlite3").Row
    raw_reader = RawReader(cfg)
    data_modules = {}
    raw_read_errors = []
    try:
        t = dict(task_row)
        lo, hi = params.get("from_ts"), params.get("to_ts")
        conds, qparams = ["task_id=?"], [tid]
        if lo:
            conds.append("bucket>=?"); qparams.append(int(lo))
        if hi:
            conds.append("bucket<=?"); qparams.append(int(hi))
        pv = conn.execute(
            f"SELECT COALESCE(SUM(requests),0) FROM agg_time WHERE {' AND '.join(conds)}",
            qparams).fetchone()[0]
        uv_cond, uv_params = "", [tid]
        if lo:
            uv_cond += " AND last_ts>=?"; uv_params.append(int(lo))
        if hi:
            uv_cond += " AND first_ts<=?"; uv_params.append(int(hi))
        uv = conn.execute("SELECT COUNT(*) FROM agg_ip WHERE task_id=?" + uv_cond,
                          uv_params).fetchone()[0]
        dua = conn.execute("SELECT COUNT(*) FROM agg_ua WHERE task_id=?", (tid,)).fetchone()[0]
        durl = conn.execute("SELECT COUNT(*) FROM agg_url WHERE task_id=?", (tid,)).fetchone()[0]
        status_rows = conn.execute(
            "SELECT status, cnt FROM agg_status WHERE task_id=? ORDER BY cnt DESC",
            (tid,)).fetchall()
        d4xx = sum(r[1] for r in status_rows if r[0] and 400 <= r[0] < 500)
        d5xx = sum(r[1] for r in status_rows if r[0] and r[0] >= 500)
        methods = [{"method": r[0], "cnt": r[1]} for r in conn.execute(
            "SELECT method, cnt FROM agg_method WHERE task_id=? ORDER BY cnt DESC", (tid,))]
        errors = conn.execute(
            "SELECT COALESCE(SUM(error_line_count),0) FROM source_files WHERE task_id=?",
            (tid,)).fetchone()[0]
        file_count = conn.execute(
            "SELECT COUNT(*) FROM source_files WHERE task_id=?", (tid,)).fetchone()[0]
        files_note = "; ".join(f"{r[0]}（{r[1]}，{r[2]} 行）" for r in conn.execute(
            "SELECT file_name, format_key, line_count FROM source_files WHERE task_id=?",
            (tid,)))
        error_reasons = conn.execute(
            "SELECT reason, COUNT(*) c FROM parse_errors WHERE task_id=? GROUP BY reason"
            " ORDER BY c DESC LIMIT 6", (tid,)).fetchall()

        # 安全事件（一次性取汇总，供多个模块复用）
        ev_rows = conn.execute(
            "SELECT e.*, di.value ip FROM security_events e"
            " LEFT JOIN dict_ips di ON di.id=e.ip_id WHERE e.task_id=?"
            " ORDER BY CASE e.severity WHEN 'high' THEN 0 WHEN 'suspicious' THEN 1"
            " WHEN 'undetermined' THEN 2 ELSE 3 END, e.hit_count DESC",
            (tid,)).fetchall()
        by_sev, by_type, by_hour, ip_agg = {}, {}, {}, {}
        ip_events = {}
        sev_rank = {"high": 3, "suspicious": 2, "undetermined": 1, "info": 0}
        for e in ev_rows:
            by_sev[e["severity"]] = by_sev.get(e["severity"], 0) + 1
            by_type[e["event_type"]] = by_type.get(e["event_type"], 0) + 1
            if e["first_ts"]:
                b = (e["first_ts"] // 3600000) * 3600000
                by_hour[b] = by_hour.get(b, 0) + 1
            lst = ip_events.setdefault(e["ip_id"], [])
            if len(lst) < 8:
                lst.append({"type": e["event_type"], "severity": e["severity"],
                            "hits": e["hit_count"] or 0})
            agg = ip_agg.setdefault(e["ip_id"], {"events": 0, "hits": 0, "worst": "info"})
            agg["events"] += 1
            agg["hits"] += e["hit_count"] or 0
            if sev_rank.get(e["severity"], 0) > sev_rank.get(agg["worst"], 0):
                agg["worst"] = e["severity"]

        en = set(enabled)
        total_status = sum(r[1] for r in status_rows) or 0
        class_counts = {f"s{i}xx": 0 for i in range(1, 6)}
        for r in status_rows:
            if r[0]:
                cls = int(r[0]) // 100
                if 1 <= cls <= 5:
                    class_counts[f"s{cls}xx"] += r[1]
        class_pct = {k: (round(v * 100.0 / total_status, 1) if total_status else 0)
                     for k, v in class_counts.items()}
        code404 = next((r[1] for r in status_rows if r[0] == 404), 0)
        pct404 = round(code404 * 100.0 / total_status, 1) if total_status else 0
        traffic_bytes = conn.execute(
            f"SELECT COALESCE(SUM(bytes_out),0) FROM agg_time WHERE {' AND '.join(conds)}",
            qparams).fetchone()[0]
        referer_count = conn.execute(
            "SELECT COUNT(*) FROM agg_referer WHERE task_id=?", (tid,)).fetchone()[0]
        method_total = sum(m["cnt"] for m in methods) or 0
        methods_pct = [{"method": m["method"], "cnt": m["cnt"],
                        "pct": round(m["cnt"] * 100.0 / method_total, 1)}
                       for m in methods]
        parse_success_rate = round(pv * 100.0 / max(pv + errors, 1), 2)

        # ---------- overview（综合仪表盘） ----------
        if "overview" in en:
            data_modules["overview"] = {
                "traffic_bytes": traffic_bytes,
                "referer_count": referer_count,
                "classes": {**class_counts,
                            **{k + "_pct": class_pct[k] for k in class_pct}},
                "code404": {"cnt": code404, "pct": pct404},
                "methods": methods_pct[:8],
                "method_total": method_total,
                "status_top": [{"status": r[0], "cnt": r[1]} for r in status_rows[:8]],
                "security": {"total": len(ev_rows),
                             "high": by_sev.get("high", 0),
                             "suspicious": by_sev.get("suspicious", 0),
                             "undetermined": by_sev.get("undetermined", 0),
                             "info": by_sev.get("info", 0)},
                "parse": {"success": pv, "errors": errors,
                          "rate": parse_success_rate},
            }

        # ---------- trend（小时/天两种粒度；安全事件时间线） ----------
        if "trend" in en:
            hourly = [{"bucket": r[0], "requests": r[1], "s4xx": r[2], "s5xx": r[3]}
                      for r in conn.execute(
                          "SELECT bucket, SUM(requests), SUM(s4xx), SUM(s5xx) FROM agg_time"
                          " WHERE task_id=? GROUP BY bucket ORDER BY bucket", (tid,))]
            daily_map = {}
            for p in hourly:
                day = (p["bucket"] // 86400000) * 86400000
                d0 = daily_map.setdefault(day, {"bucket": day, "requests": 0,
                                                "s4xx": 0, "s5xx": 0})
                d0["requests"] += p["requests"] or 0
                d0["s4xx"] += p["s4xx"] or 0
                d0["s5xx"] += p["s5xx"] or 0
            sec_map = {}
            for e in ev_rows:
                if e["first_ts"]:
                    b = (e["first_ts"] // 3600000) * 3600000
                    sec_map[b] = sec_map.get(b, 0) + 1
            hourly_cap = 2000
            data_modules["trend"] = {
                "hourly": hourly[:hourly_cap],
                "daily": [daily_map[k] for k in sorted(daily_map)],
                "hourly_total": len(hourly),
                "hourly_truncated": len(hourly) > hourly_cap,
                "default_mode": "hour" if len(hourly) <= 800 else "day",
                "sec": [{"bucket": b, "cnt": c} for b, c in sorted(sec_map.items())],
                "sec_events": [{"t": e["first_ts"], "type": e["event_type"],
                                "sev": e["severity"],
                                "ip": mask_ip(e["ip"], mf.ip_mode),
                                "hits": e["hit_count"] or 0}
                               for e in ev_rows if e["first_ts"]][:300],
            }

        # ---------- status / methods ----------
        if "status" in en:
            total_s = sum(r[1] for r in status_rows) or 1
            data_modules["status"] = {"items": [
                {"status": r[0], "cnt": r[1], "pct": round(r[1] * 100 / total_s, 1)}
                for r in status_rows]}
        if "methods" in en:
            data_modules["methods"] = {"items": methods_pct}

        # ---------- TOP 排行的关联数据（下钻用，限 TOP20） ----------
        ip_urls_rel = {}
        if "top_ip" in en or "sec_details" in en:
            top20 = [r[0] for r in conn.execute(
                "SELECT ip_id FROM agg_ip WHERE task_id=? ORDER BY requests DESC LIMIT 20",
                (tid,)).fetchall()]
            if top20:
                marks = ",".join("?" * len(top20))
                try:
                    for rr in conn.execute(
                            f"SELECT ip_id, url, c FROM ("
                            f" SELECT r.ip_id, du.value url, COUNT(*) c,"
                            f" ROW_NUMBER() OVER (PARTITION BY r.ip_id"
                            f" ORDER BY COUNT(*) DESC) rn"
                            f" FROM records r JOIN dict_urls du ON du.id=r.url_id"
                            f" WHERE r.task_id=? AND r.ip_id IN ({marks})"
                            f" GROUP BY r.ip_id, r.url_id) WHERE rn<=3", [tid] + top20):
                        ip_urls_rel.setdefault(rr[0], []).append(
                            {"url": mask_url(rr[1], mf.conf.get("url_param_mask", True)),
                             "c": rr[2]})
                except Exception:
                    pass
        url_events_rel = {}
        if "top_url" in en or "sec_details" in en:
            top20u = [r[0] for r in conn.execute(
                "SELECT url_id FROM agg_url WHERE task_id=? ORDER BY requests DESC LIMIT 20",
                (tid,)).fetchall()]
            if top20u:
                marks = ",".join("?" * len(top20u))
                try:
                    for rr in conn.execute(
                            f"SELECT url_id, event_type, c FROM ("
                            f" SELECT r.url_id, se.event_type, COUNT(*) c,"
                            f" ROW_NUMBER() OVER (PARTITION BY r.url_id"
                            f" ORDER BY COUNT(*) DESC) rn"
                            f" FROM security_event_hits h"
                            f" JOIN security_events se ON se.id=h.event_id"
                            f" JOIN records r ON r.id=h.record_id"
                            f" WHERE h.task_id=? AND r.url_id IN ({marks})"
                            f" GROUP BY r.url_id, se.event_type) WHERE rn<=3",
                            [tid] + top20u):
                        url_events_rel.setdefault(rr[0], []).append(
                            {"type": rr[1], "c": rr[2]})
                except Exception:
                    pass

        # ---------- top 排行 ----------
        def top(dim, limit=50):
            agg, k, dt = {"ip": ("agg_ip", "ip_id", "dict_ips"),
                          "url": ("agg_url", "url_id", "dict_urls"),
                          "ua": ("agg_ua", "ua_id", "dict_uas"),
                          "referer": ("agg_referer", "referer_id", "dict_referers")}[dim]
            full = dim in ("ip", "url")
            cols = ("a.requests, a.s4xx, a.s5xx, a.bytes_out" if full
                    else "a.requests, 0 AS s4xx, 0 AS s5xx, 0 AS bytes_out")
            out = []
            for r in conn.execute(
                    f"SELECT {cols}, a.{k} oid, d.value label FROM {agg} a"
                    f" JOIN {dt} d ON d.id=a.{k} WHERE a.task_id=?"
                    f" ORDER BY a.requests DESC LIMIT ?", (tid, limit)):
                label = r["label"]
                if dim == "ip":
                    label = mask_ip(label, mf.ip_mode)
                if dim in ("url", "referer"):
                    label = mask_url(label, mf.conf.get("url_param_mask", True))
                item = {"oid": r["oid"], "label": label, "requests": r["requests"],
                        "s4xx": r["s4xx"], "s5xx": r["s5xx"],
                        "bytes_out": r["bytes_out"],
                        "pct": round((r["requests"] or 0) * 100.0 / (pv or 1), 2)}
                if dim == "ip":
                    risk = ip_agg.get(r["oid"]) or {}
                    item["risk"] = {"events": risk.get("events", 0),
                                    "hits": risk.get("hits", 0),
                                    "worst": risk.get("worst", "ok")}
                    item["events"] = ip_events.get(r["oid"], [])
                    item["urls"] = ip_urls_rel.get(r["oid"], [])
                if dim == "url":
                    item["risk_events"] = url_events_rel.get(r["oid"], [])
                out.append(item)
            return out

        for dim, key in (("ip", "top_ip"), ("url", "top_url"),
                         ("ua", "top_ua"), ("referer", "top_referer")):
            if key in en:
                data_modules[key] = {
                    "items": top(dim), "show_bytes": dim in ("ip", "url"),
                    "dim": dim, "cap": 50,
                    "total": {"ip": uv, "url": durl, "ua": dua,
                              "referer": referer_count}[dim]}

        # ---------- 交叉分析（服务端聚合，均限行数） ----------
        if "cross" in en:
            def _rows(sql, args):
                try:
                    return conn.execute(sql, args).fetchall()
                except Exception:
                    return []

            def _hm(bucket):
                return time.strftime("%m-%d %H:00", time.gmtime(bucket / 1000))

            groups = []
            rows = _rows(
                "SELECT status, method, COUNT(*) c FROM records WHERE task_id=?"
                " GROUP BY status, method ORDER BY c DESC LIMIT 30", (tid,))
            if rows:
                groups.append({"key": "status_method", "title": "状态码 × 请求方法",
                               "l1": "状态码", "l2": "方法",
                               "rows": [{"l1": str(r[0]), "l2": r[1], "c": r[2]}
                                        for r in rows]})
            rows = _rows(
                "SELECT r.status, di.value, COUNT(*) c FROM records r"
                " JOIN dict_ips di ON di.id=r.ip_id WHERE r.task_id=?"
                " GROUP BY r.status, r.ip_id ORDER BY c DESC LIMIT 30", (tid,))
            if rows:
                groups.append({"key": "status_ip", "title": "状态码 × IP",
                               "l1": "状态码", "l2": "IP",
                               "rows": [{"l1": str(r[0]),
                                         "l2": mask_ip(r[1], mf.ip_mode), "c": r[2]}
                                        for r in rows]})
            rows = _rows(
                "SELECT r.status, du.value, COUNT(*) c FROM records r"
                " JOIN dict_urls du ON du.id=r.url_id WHERE r.task_id=?"
                " GROUP BY r.status, r.url_id ORDER BY c DESC LIMIT 30", (tid,))
            if rows:
                groups.append({"key": "status_url", "title": "状态码 × URL",
                               "l1": "状态码", "l2": "URL",
                               "rows": [{"l1": str(r[0]),
                                         "l2": mask_url(r[1], mf.conf.get("url_param_mask", True)),
                                         "c": r[2]} for r in rows]})
            # IP 维度限定 TOP20 来源，避免全量笛卡尔积
            top_ip_ids = [r[0] for r in conn.execute(
                "SELECT ip_id FROM agg_ip WHERE task_id=? ORDER BY requests DESC LIMIT 20",
                (tid,)).fetchall()]
            if top_ip_ids:
                marks = ",".join("?" * len(top_ip_ids))
                rows = _rows(
                    f"SELECT di.value, du.value, COUNT(*) c FROM records r"
                    f" JOIN dict_ips di ON di.id=r.ip_id"
                    f" JOIN dict_urls du ON du.id=r.url_id"
                    f" WHERE r.task_id=? AND r.ip_id IN ({marks})"
                    f" GROUP BY r.ip_id, r.url_id ORDER BY c DESC LIMIT 30",
                    [tid] + top_ip_ids)
                if rows:
                    groups.append({"key": "ip_url", "title": "IP × URL（TOP IP 范围内）",
                                   "l1": "IP", "l2": "URL",
                                   "rows": [{"l1": mask_ip(r[0], mf.ip_mode),
                                             "l2": mask_url(r[1], mf.conf.get("url_param_mask", True)),
                                             "c": r[2]} for r in rows]})
                rows = _rows(
                    f"SELECT di.value, dua.value, COUNT(*) c FROM records r"
                    f" JOIN dict_ips di ON di.id=r.ip_id"
                    f" JOIN dict_uas dua ON dua.id=r.ua_id"
                    f" WHERE r.task_id=? AND r.ip_id IN ({marks})"
                    f" GROUP BY r.ip_id, r.ua_id ORDER BY c DESC LIMIT 30",
                    [tid] + top_ip_ids)
                if rows:
                    groups.append({"key": "ip_ua", "title": "IP × UA（TOP IP 范围内）",
                                   "l1": "IP", "l2": "User-Agent",
                                   "rows": [{"l1": mask_ip(r[0], mf.ip_mode),
                                             "l2": r[1], "c": r[2]} for r in rows]})
            rows = _rows(
                "SELECT di.value, se.severity, COUNT(*) c, SUM(se.hit_count)"
                " FROM security_events se LEFT JOIN dict_ips di ON di.id=se.ip_id"
                " WHERE se.task_id=? GROUP BY se.ip_id, se.severity"
                " ORDER BY SUM(se.hit_count) DESC LIMIT 30", (tid,))
            if rows:
                sev_text = {"high": "高风险", "suspicious": "可疑",
                            "undetermined": "待确认", "info": "一般"}
                groups.append({"key": "sec_ip", "title": "安全事件 × IP",
                               "l1": "来源 IP", "l2": "风险等级",
                               "rows": [{"l1": mask_ip(r[0], mf.ip_mode),
                                         "l2": sev_text.get(r[1], r[1]),
                                         "c": r[2], "extra": f"命中 {r[3] or 0}"}
                                        for r in rows]})
            rows = _rows(
                "SELECT du.value, se.event_type, COUNT(*) c FROM security_event_hits h"
                " JOIN security_events se ON se.id=h.event_id"
                " JOIN records r ON r.id=h.record_id"
                " JOIN dict_urls du ON du.id=r.url_id"
                " WHERE h.task_id=? GROUP BY r.url_id, se.event_type"
                " ORDER BY c DESC LIMIT 30", (tid,))
            if rows:
                groups.append({"key": "sec_url", "title": "安全事件 × URL",
                               "l1": "目标 URL", "l2": "事件类型",
                               "rows": [{"l1": mask_url(r[0], mf.conf.get("url_param_mask", True)),
                                         "l2": r[1], "c": r[2]} for r in rows]})
            rows = _rows(
                "SELECT (ts/3600000)*3600000 b, (status/100)*100 cls, COUNT(*) c"
                " FROM records WHERE task_id=? AND ts IS NOT NULL AND status IS NOT NULL"
                " GROUP BY b, cls ORDER BY c DESC LIMIT 30", (tid,))
            if rows:
                groups.append({"key": "hour_status", "title": "时间段 × 状态码分类",
                               "l1": "时段（UTC）", "l2": "状态码分类",
                               "rows": [{"l1": _hm(r[0]), "l2": f"{int(r[1]) // 100}xx",
                                         "c": r[2]} for r in rows]})
            rows = _rows(
                "SELECT (ts/3600000)*3600000 b, method, COUNT(*) c FROM records"
                " WHERE task_id=? AND ts IS NOT NULL GROUP BY b, method"
                " ORDER BY c DESC LIMIT 30", (tid,))
            if rows:
                groups.append({"key": "hour_method", "title": "时间段 × 请求方法",
                               "l1": "时段（UTC）", "l2": "方法",
                               "rows": [{"l1": _hm(r[0]), "l2": r[1], "c": r[2]}
                                        for r in rows]})
            data_modules["cross"] = {"groups": groups}

        # ---------- 安全模块 ----------
        if "sec_overview" in en:
            data_modules["sec_overview"] = {
                "total": len(ev_rows), "high": by_sev.get("high", 0),
                "suspicious": by_sev.get("suspicious", 0),
                "undetermined": by_sev.get("undetermined", 0),
                "info": by_sev.get("info", 0),
                "by_type": by_type,
                "timeline": [{"bucket": b, "cnt": c} for b, c in sorted(by_hour.items())],
                "timeline_events": [{"t": e["first_ts"], "type": e["event_type"],
                                     "sev": e["severity"],
                                     "ip": mask_ip(e["ip"], mf.ip_mode),
                                     "hits": e["hit_count"] or 0}
                                    for e in ev_rows if e["first_ts"]][:300]}

        if "sec_sources" in en:
            tops = sorted(ip_agg.items(),
                          key=lambda kv: (-sev_rank.get(kv[1]["worst"], 0), -kv[1]["hits"]))[:15]
            items = []
            for ip_id, agg in tops:
                r = conn.execute("SELECT value FROM dict_ips WHERE id=?", (ip_id,)).fetchone()
                items.append({"ip": mask_ip(r[0] if r else None, mf.ip_mode),
                              "events": agg["events"], "hits": agg["hits"],
                              "worst": agg["worst"]})
            data_modules["sec_sources"] = {"items": items}

        if "sec_details" in en:
            events_out = []
            raw_budget = 40
            detail_cap = 200
            for e in ev_rows:
                if len(events_out) >= detail_cap:
                    break
                is_key = e["severity"] in ("high", "suspicious")
                evidence = json.loads(e["evidence_json"] or "[]")
                basis_w = json.loads(e["basis_json"] or "{}")
                basis = basis_w.get("basis", {})
                raw_lines = []
                if is_key and raw_budget > 0:
                    for grp in evidence:
                        for s in grp.get("samples", []):
                            if raw_budget <= 0:
                                break
                            rid = s.get("record_id")
                            if rid is None:
                                continue
                            rec = conn.execute(
                                "SELECT r.line_offset, r.line_len, r.line_no,"
                                " sf.encoding, sf.original_path, sf.is_gz, sf.size_bytes,"
                                " sf.mtime_utc, sf.sha256 FROM records r"
                                " JOIN source_files sf ON sf.id=r.file_id"
                                " WHERE r.id=?", (rid,)).fetchone()
                            if rec is None:
                                continue
                            try:
                                raw = raw_reader.read_line(
                                    dict(rec), rec["line_offset"], rec["line_len"],
                                    rec["line_no"])
                                raw_lines.append(mf.mask_line(raw, e["ip"])[:500])
                                raw_budget -= 1
                            except Exception as ex:
                                raw_read_errors.append(
                                    f"record {rid}: {type(ex).__name__} {ex}")
                                continue
                for grp in evidence:
                    for s in grp.get("samples", []):
                        if not s.get("record_id"):
                            continue
                        info = conn.execute(
                            "SELECT r.line_no, sf.file_name FROM records r"
                            " JOIN source_files sf ON sf.id=r.file_id WHERE r.id=?",
                            (s["record_id"],)).fetchone()
                        if info:
                            s["file_name"], s["line_no"] = info["file_name"], info["line_no"]
                rule_rows = []
                for c in basis.get("contributions", []):
                    rr = conn.execute(
                        "SELECT name, category FROM security_rules WHERE rule_key=?",
                        (c["rule_key"],)).fetchone()
                    rule_rows.append({
                        "name": rr["name"] if rr else c.get("rule_name", c["rule_key"]),
                        "category": rr["category"] if rr else c.get("category"),
                        "count": c["count"], "contribution": c["contribution"]})
                evidence_out = [{
                    "rule_key": g.get("rule_key"),
                    "rule_name": g.get("rule_name", g.get("rule_key")),
                    "samples": [{"url": mask_url(s.get("url"),
                                                 mf.conf.get("url_param_mask", True)),
                                 "status": s.get("status"),
                                 "file_name": s.get("file_name"),
                                 "line_no": s.get("line_no")}
                                for s in g.get("samples", [])]
                } for g in evidence]
                ip_meta = ip_agg.get(e["ip_id"], {})
                events_out.append({
                    "severity": e["severity"], "event_type": e["event_type"],
                    "ip": mask_ip(e["ip"], mf.ip_mode), "hit_count": e["hit_count"],
                    "first_ts": e["first_ts"], "last_ts": e["last_ts"],
                    "description": basis_w.get("description", ""),
                    "advice": basis_w.get("advice", ""),
                    "rules": rule_rows, "basis": basis,
                    "evidence": evidence_out, "raw_lines": raw_lines,
                    "has_raw": bool(raw_lines),
                    "related": {"urls": ip_urls_rel.get(e["ip_id"], []),
                                "same_ip_events": ip_meta.get("events", 0),
                                "same_ip_hits": ip_meta.get("hits", 0)}})
            data_modules["sec_details"] = {
                "events": events_out,
                "meta": {"total": len(ev_rows), "shown": len(events_out),
                         "high": by_sev.get("high", 0),
                         "suspicious": by_sev.get("suspicious", 0),
                         "undetermined": by_sev.get("undetermined", 0),
                         "info": by_sev.get("info", 0),
                         "with_raw": sum(1 for x in events_out if x["raw_lines"]),
                         "cap": detail_cap,
                         "truncated": len(ev_rows) > len(events_out)},
                "note": (f"安全事件总数 {len(ev_rows)} 个（高风险 {by_sev.get('high', 0)}、"
                         f"可疑 {by_sev.get('suspicious', 0)}、待确认 "
                         f"{by_sev.get('undetermined', 0)}、一般 {by_sev.get('info', 0)}）。"
                         "事件按「来源 IP + 主导事件类型」合并去重，每条代表一个 IP 上的"
                         "一类攻击行为，命中次数为合并后的累计命中；同一 IP 的不同攻击类别"
                         "会分别计为事件。因此「事件总数」与「含原始日志样例的事件数」不是"
                         "同一口径：下方列出全部事件摘要，其中高风险/可疑事件附带命中规则、"
                         "评分与原始样例（样例全区预算 40 行，受额度的样例会在展开时提示）；"
                         "待确认/一般事件仅含规则命中与判断依据，不做原始行回读。")}


        if "sec_evidence" in en:
            lines = []
            budget = 24
            for e in ev_rows:
                if e["severity"] not in ("high", "suspicious"):
                    continue
                evidence = json.loads(e["evidence_json"] or "[]")
                for grp in evidence:
                    for s in grp.get("samples", []):
                        if budget <= 0:
                            break
                        rid = s.get("record_id")
                        if not rid:
                            continue
                        rec = conn.execute(
                            "SELECT r.line_offset, r.line_len, r.line_no, sf.encoding,"
                            " sf.original_path, sf.is_gz, sf.size_bytes, sf.mtime_utc,"
                            " sf.sha256 FROM records r JOIN source_files sf"
                            " ON sf.id=r.file_id WHERE r.id=?", (rid,)).fetchone()
                        if rec is None:
                            continue
                        try:
                            raw = raw_reader.read_line(dict(rec), rec["line_offset"],
                                                       rec["line_len"], rec["line_no"])
                            lines.append({"event_type": e["event_type"],
                                          "ip": mask_ip(e["ip"], mf.ip_mode),
                                          "text": mf.mask_line(raw, e["ip"])[:500]})
                            budget -= 1
                        except Exception:
                            continue
                    if budget <= 0:
                        break
                if budget <= 0:
                    break
            data_modules["sec_evidence"] = {"lines": lines}

        if "risk_summary" in en:
            cat_names = {"sqli": "SQL 注入", "xss": "XSS", "cmdi": "命令执行",
                         "traversal": "路径穿越", "lfi": "文件包含/SSRF",
                         "webshell": "WebShell", "ssrf": "SSRF",
                         "sensitive": "敏感文件探测", "scan": "扫描探测",
                         "rce_known": "已知组件漏洞利用", "scan_tool": "扫描工具 UA",
                         "method_anomaly": "异常 HTTP 方法", "static_post": "静态资源 POST",
                         "protocol_anomaly": "协议异常", "url_anomaly": "超长 URL",
                         "rate": "高频请求", "post_burst": "批量 POST",
                         "login_burst": "登录接口异常", "ua_rotation": "UA 轮换",
                         "err_burst": "服务端错误触发"}
            notes = []
            type_hits = {}
            for e in ev_rows:
                if e["severity"] in ("high", "suspicious"):
                    type_hits[e["event_type"]] = \
                        type_hits.get(e["event_type"], 0) + (e["hit_count"] or 0)
            for k, v in sorted(type_hits.items(), key=lambda kv: -kv[1])[:6]:
                notes.append(f"检测到{cat_names.get(k, k)}类特征（命中 {v} 次），"
                             f"建议核查对应接口与来源 IP。")
            high_ips = sorted({mask_ip(e["ip"], mf.ip_mode) for e in ev_rows
                               if e["severity"] == "high"})
            if high_ips:
                notes.append("高风险来源 IP：" + "、".join(high_ips[:10]) +
                             (" 等" if len(high_ips) > 10 else "") + "。")
            if not notes:
                notes.append("未检测到明显攻击特征，访问行为总体正常。")
            data_modules["risk_summary"] = {
                "notes": notes,
                "advice_default": ("通用建议：1) 对高风险来源 IP 核实业务归属并评估封禁；"
                                   "2) 核对被探测路径的响应与应用日志，确认是否存在真实漏洞；"
                                   "3) 后台与敏感接口限制访问来源；4) 保持 WAF/网关规则更新；"
                                   "5) 本报告仅为 Web 访问日志维度结论，主机取证请结合系统日志"
                                   "与文件完整性检查。")}

        if "parse_quality" in en:
            data_modules["parse_quality"] = {
                "files": file_count, "pv": pv, "errors": errors,
                "files_note": files_note, "timezone": "UTC",
                "error_text": "，".join(f"{r[0]}×{r[1]}" for r in error_reasons) or "无"}

        # ---------- 汇总与结论（全部由实际统计生成；阈值为分析提示，不是定性结论） ----------
        sev_names = {"high": "高风险", "suspicious": "可疑",
                     "undetermined": "待确认", "info": "一般"}
        findings = [
            f"共分析 {file_count} 个日志文件，解析 {pv:,} 条请求"
            f"（解析成功率 {parse_success_rate}%），独立 IP {uv:,} 个，"
            f"不同 URL {durl:,} 个、UA {dua:,} 个，响应总流量 {traffic_bytes / 1048576:.1f} MB。"
        ]
        if total_status:
            if pct404 >= 10:
                findings.append(
                    f"404 占全部状态响应 {pct404}%（{code404:,} 次），占比较高，"
                    f"值得关注是否存在扫描、探测、路径枚举或监控程序；"
                    f"高占比不等于攻击，需结合来源 IP、URL、时间分布与 UA 判断。")
            elif class_pct.get("s4xx", 0) >= 20:
                findings.append(
                    f"4xx 占全部状态响应 {class_pct['s4xx']}%，建议核查错误链接、"
                    f"鉴权失败或批量探测等情况。")
            if class_pct.get("s5xx", 0) >= 5:
                findings.append(
                    f"5xx 占 {class_pct['s5xx']}%，建议检查服务端异常日志与接口稳定性。")
        if methods_pct:
            top_m = methods_pct[0]
            if top_m["pct"] >= 80:
                hint = ("可能为健康检查/负载均衡探测，建议核对其来源 IP 与 URL 是否集中于健康检查路径。"
                        if top_m["method"] in ("HEAD", "OPTIONS")
                        else "请求方法高度集中，建议结合来源与路径判断是否为单一客户端或自动化流量。")
                findings.append(f"{top_m['method']} 请求占比 {top_m['pct']}%，{hint}")
        top_ip_row = conn.execute(
            "SELECT di.value, a.requests FROM agg_ip a JOIN dict_ips di ON di.id=a.ip_id"
            " WHERE a.task_id=? ORDER BY a.requests DESC LIMIT 1", (tid,)).fetchone()
        if top_ip_row:
            findings.append(
                f"请求量最大的来源 IP 为 {mask_ip(top_ip_row[0], mf.ip_mode)}"
                f"（{top_ip_row[1]:,} 次），建议核对其归属与行为。")
        top_url_row = conn.execute(
            "SELECT du.value, a.requests FROM agg_url a JOIN dict_urls du ON du.id=a.url_id"
            " WHERE a.task_id=? ORDER BY a.requests DESC LIMIT 1", (tid,)).fetchone()
        if top_url_row:
            findings.append(
                f"访问量最大的 URL 为 {mask_url(top_url_row[0], mf.conf.get('url_param_mask', True))}"
                f"（{top_url_row[1]:,} 次）。")
        top_ua_row = conn.execute(
            "SELECT dua.value, a.requests FROM agg_ua a JOIN dict_uas dua ON dua.id=a.ua_id"
            " WHERE a.task_id=? ORDER BY a.requests DESC LIMIT 1", (tid,)).fetchone()
        if top_ua_row:
            findings.append(f"使用最多的 UA 为「{top_ua_row[0][:80]}」（{top_ua_row[1]:,} 次）。")
        hour_rows = conn.execute(
            "SELECT bucket, SUM(requests) FROM agg_time WHERE task_id=?"
            " GROUP BY bucket ORDER BY bucket", (tid,)).fetchall()
        if len(hour_rows) >= 4:
            vals = [r[1] for r in hour_rows if r[1]]
            if vals:
                peak = max(vals)
                avg = sum(vals) / len(vals)
                if peak >= avg * 2 and peak >= 100:
                    peak_bucket = next(r[0] for r in hour_rows if r[1] == peak)
                    findings.append(
                        f"请求量最高时段为 "
                        f"{time.strftime('%m-%d %H:00', time.gmtime(peak_bucket / 1000))} UTC"
                        f"（{peak:,} 次，约为平均值的 {peak / avg:.1f} 倍），"
                        f"建议核查该时段的来源与状态码分布。")
        if by_sev.get("high") or by_sev.get("suspicious"):
            findings.append(
                f"检测到安全事件 {len(ev_rows)} 个，其中高风险 {by_sev.get('high', 0)} 个、"
                f"可疑 {by_sev.get('suspicious', 0)} 个；建议优先核实高风险来源 IP 与被探测路径，"
                f"确认是否存在暴露的后台/敏感文件或可被利用的接口。")
        else:
            findings.append("未检测到高风险或可疑安全事件"
                            "（特征命中不等于攻击成功，仍需结合业务核实）。")
        if by_type:
            top_type = max(by_type.items(), key=lambda kv: kv[1])[0]
            findings.append(f"事件类型最多为「{top_type}」（{by_type[top_type]} 个）。")
        if errors:
            findings.append(f"存在 {errors} 行解析错误（成功率 {parse_success_rate}%），"
                            f"详见「解析质量与附录」。")
    finally:
        conn.close()

    sections = []
    scope_lines = [
        "PV：成功解析并入库的请求行数（含 1xx–5xx 响应），解析失败行不计入；",
        "UV：按客户端 IP 去重（同一 IP 多次访问计 1 个）；",
        "URL / UA / Referer：按原始字段值去重；URL 敏感参数按脱敏配置掩码；",
        "状态码 / 请求方法：按响应码、方法计数，占比分母为有状态码/有方法的记录数；",
        "安全事件：按「来源 IP + 主导事件类型」合并去重，命中次数为合并后累计；",
        "风险等级：high 高风险 / suspicious 可疑 / undetermined 待确认 / info 一般，"
        "由规则特征加权评分，不代表攻击成功；",
        "时间与范围：全部时间为 UTC；范围为任务首末记录时间（可按生成参数收窄）；",
        "解析失败：单独统计与展示，不计入访问量、状态码与方法统计；",
        "脱敏：IP、URL 参数与原始日志样例按生成报告时的脱敏配置处理。",
    ]
    for mid, title, group, default_open in MODULES:
        if mid not in enabled:
            continue
        sec = {"id": mid, "title": title, "group": group, "open": default_open}
        if mid == "sec_overview":
            sec["badge"] = str(len(ev_rows)) if "sec_overview" in data_modules else None
            if sec["badge"] == "0":
                sec["badge"] = None
        sections.append({k: v for k, v in sec.items() if v is not None})

    data = {
        "header": {
            "report_name": params.get("report_name") or
                           f"{REPORT_TYPES[rtype]['name']} - 任务 #{tid}",
            "type_name": REPORT_TYPES[rtype]["name"],
            "project_name": params.get("project_name") or t["name"],
            "time_min": t["time_min"], "time_max": t["time_max"],
            "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "tool": "HongTrail LogAnalyzer v1.0.0",
            "mask_note": "；".join(mask_bits) if mask_bits else "未启用",
            "file_count": file_count, "files_note": files_note,
            "timezone": "UTC", "scope": scope_lines,
        },
        "summary": {"pv": pv, "uv": uv, "dua": dua, "durl": durl,
                    "d4xx": d4xx, "d5xx": d5xx, "errors": errors,
                    "events": len(ev_rows), "high": by_sev.get("high", 0),
                    "suspicious": by_sev.get("suspicious", 0),
                    "undetermined": by_sev.get("undetermined", 0),
                    "info": by_sev.get("info", 0)},
        "findings": findings,
        "sections": sections,
        "groups": GROUP_ORDER,
        "d": data_modules,
    }

    echarts_js = ECHARTS_PATH.read_text(encoding="utf-8")
    if "</script" in echarts_js.lower():
        echarts_js = echarts_js.replace("</script", "<\\/script")
    data_json = json_safe(data)
    title = html.escape(data["header"]["report_name"])
    hashes = [_sha256_b64(echarts_js), _sha256_b64(APP_JS)]
    csp = ("default-src 'none'; script-src " +
           " ".join(f"'sha256-{h}'" for h in hashes) +
           "; style-src 'unsafe-inline'; img-src data:")
    page = (HTML_SHELL
            .replace("__CSP__", html.escape(csp, quote=True))
            .replace("__TITLE__", title)
            .replace("__ECHARTS__", echarts_js)
            .replace("__APP__", APP_JS)
            .replace("__DATA__", data_json))

    reports_dir = Path(cfg.reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    safe = "".join(ch for ch in (params.get("report_name") or f"task{tid}")
                   if ch not in '\\/:*?"<>|')[:60] or f"task{tid}"
    fname = f"{tid}_{safe}_{time.strftime('%Y%m%d%H%M%S')}.html"
    out = reports_dir / fname
    out.write_text(page, encoding="utf-8")
    result = {"file": fname, "path": str(out),
              "report_name": data["header"]["report_name"],
              "report_type": rtype, "modules": enabled,
              "mask_applied": mask_applied,
              "elapsed_sec": round(time.time() - t0, 2),
              "size_bytes": out.stat().st_size}
    if raw_read_errors:
        result["raw_read_errors"] = raw_read_errors[:20]
    return result


