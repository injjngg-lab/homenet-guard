/*
 * HomeNet Guard 家网卫士：报告渲染工具。
 *
 * 安全约定：报告中的设备名、横幅、HTTP 标题等内容可能来自局域网中的恶意设备，
 * 因此这里只用 createElement + textContent 构建 DOM，绝不使用 innerHTML。
 *
 * 本文件既可在页面中作为普通脚本加载（挂到 window.HNG），
 * 也可在 Node 中 require（用于 tests/render.test.js 冒烟测试）。
 */
(function (root) {
  'use strict';

  var KIND_LABELS = {
    router: '路由器',
    ont: '光猫',
    camera: '摄像头',
    tv: '电视/盒子',
    speaker: '智能音箱',
    phone: '手机/平板',
    computer: '电脑',
    printer: '打印机',
    nas: 'NAS/存储',
    iot_module: '智能家居',
    game_console: '游戏机',
    this_computer: '本机',
    unknown: '未知设备'
  };

  var SEVERITY_LABELS = { red: '紧急', yellow: '重要', green: '正常', gray: '未检测' };

  var MODULE_LABELS = {
    discovery: '设备发现',
    gateway: '路由器与光猫',
    exposure: '网络暴露面',
    wifi: 'WiFi 安全',
    mitm: '劫持与中间人',
    self_check: '本软件自检'
  };

  function str(v) {
    return v === null || v === undefined ? '' : String(v);
  }

  /** 分数颜色等级：红 <60，琥珀 <85，否则绿。 */
  function scoreLevel(score) {
    var s = Number(score);
    if (!isFinite(s)) s = 0;
    if (s < 60) return 'red';
    if (s < 85) return 'amber';
    return 'green';
  }

  function verdict(counts) {
    if (counts.red > 0) return '发现需要立刻处理的问题';
    if (counts.yellow > 0) return '没有发现入侵迹象，但有需要改进的地方';
    return '本次检测范围内未发现问题';
  }

  function severityCounts(findings) {
    var c = { red: 0, yellow: 0, green: 0, gray: 0 };
    (findings || []).forEach(function (f) {
      if (f && Object.prototype.hasOwnProperty.call(c, f.severity)) c[f.severity] += 1;
    });
    return c;
  }

  function grayNotice(counts) {
    return counts.gray > 0 ? '有 ' + counts.gray + ' 项未能检测（不代表安全）' : '';
  }

  function kindLabel(kind) {
    return KIND_LABELS[kind] || KIND_LABELS.unknown;
  }

  /** 设备类型文字：识别置信度低于 60 且不是本机时加“可能是”。 */
  function deviceTypeText(d) {
    var label = kindLabel(d && d.kind);
    var conf = Number(d && d.confidence) || 0;
    var isSelf = !!(d && (d.is_self || d.kind === 'this_computer'));
    if (conf < 60 && !isSelf) return '可能是' + label;
    return label;
  }

  /** 设备名称（与引擎 display_name 一致的优先级：型号 > 厂商 > 主机名）。 */
  function deviceName(d) {
    if (!d) return '';
    if (d.model) return str(d.model);
    if (d.vendor) return str(d.vendor);
    if (d.hostnames && d.hostnames.length) return str(d.hostnames[0]);
    return '';
  }

  function deviceBadges(d) {
    var b = [];
    if (d && d.is_gateway) b.push({ text: '网关', cls: 'gateway' });
    if (d && d.is_self) b.push({ text: '本机', cls: 'self' });
    if (d && d.is_new) b.push({ text: '新设备', cls: 'new' });
    return b;
  }

  function portText(p) {
    var s = str(p.port);
    if (p.service) s += '/' + str(p.service);
    return s;
  }

  function formatBytes(n) {
    var v = Number(n) || 0;
    if (v < 1024) return v + ' B';
    if (v < 1024 * 1024) return (v / 1024).toFixed(1) + ' KB';
    return (v / 1024 / 1024).toFixed(1) + ' MB';
  }

  function formatTime(s) {
    var t = str(s);
    // RFC3339 → "2026-12-12 12:00:00"，解析失败就原样显示。
    var m = /^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})/.exec(t);
    return m ? m[1] + ' ' + m[2] : t;
  }

  /* ---------- DOM 构建（只用 textContent） ---------- */

  function el(doc, tag, cls, text) {
    var e = doc.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = str(text);
    return e;
  }

  function findingCard(doc, f) {
    var sev = SEVERITY_LABELS[f.severity] ? f.severity : 'gray';
    var card = el(doc, 'article', 'finding sev-' + sev);
    var head = el(doc, 'div', 'finding-head');
    head.appendChild(el(doc, 'span', 'sev-tag sev-' + sev, SEVERITY_LABELS[sev]));
    head.appendChild(el(doc, 'h3', 'finding-title', f.title));
    head.appendChild(el(doc, 'span', 'finding-module', MODULE_LABELS[f.module] || str(f.module)));
    card.appendChild(head);

    var guide = validGuide(f.guide);
    [['发生了什么', f.what], ['有什么风险', f.risk], ['怎么修', f.fix]].forEach(function (pair) {
      var isFix = pair[0] === '怎么修';
      if (!str(pair[1]).trim() && !(isFix && guide)) return;
      var sec = el(doc, 'div', 'finding-sec');
      sec.appendChild(el(doc, 'h4', null, pair[0]));
      if (str(pair[1]).trim()) sec.appendChild(el(doc, 'p', null, pair[1]));
      if (isFix && guide) sec.appendChild(guideBlock(doc, guide));
      card.appendChild(sec);
    });

    var det = el(doc, 'details', 'tech');
    det.appendChild(el(doc, 'summary', null, '技术细节'));
    var meta = el(doc, 'p', 'tech-meta', '规则编号：' + str(f.rule_id) + (f.target ? '　相关设备：' + str(f.target) : ''));
    det.appendChild(meta);
    var ev = f.evidence || [];
    if (ev.length) {
      var ul = el(doc, 'ul', 'evidence');
      ev.forEach(function (e) {
        ul.appendChild(el(doc, 'li', null, e));
      });
      det.appendChild(ul);
    } else {
      det.appendChild(el(doc, 'p', 'muted', '没有附加证据。'));
    }
    card.appendChild(det);
    return card;
  }

  /** 只接受结构正确、至少有一步的教程对象。 */
  function validGuide(g) {
    if (!g || typeof g !== 'object' || !Array.isArray(g.steps) || !g.steps.length) return null;
    return g;
  }

  /** 可折叠的「分步教程」：summary + 编号步骤（ol/li），全部用 textContent。 */
  function guideBlock(doc, g) {
    var det = el(doc, 'details', 'guide');
    det.appendChild(el(doc, 'summary', null, '分步教程' + (g.title ? '：' + str(g.title) : '')));
    if (g.applies_to) det.appendChild(el(doc, 'p', 'guide-applies muted small', '适用：' + str(g.applies_to)));
    var ol = el(doc, 'ol', 'guide-steps');
    g.steps.forEach(function (st) {
      var li = el(doc, 'li');
      li.appendChild(el(doc, 'span', null, st && typeof st === 'object' ? st.text : st));
      if (st && st.note) li.appendChild(el(doc, 'div', 'guide-note muted small', '注意：' + str(st.note)));
      ol.appendChild(li);
    });
    det.appendChild(ol);
    var src = (g.verified ? '' : '未经官方文档逐条核实。') + str(g.source_note);
    if (src) det.appendChild(el(doc, 'p', 'guide-source muted small', src));
    return det;
  }

  function cell(doc, tr, text, cls) {
    var td = el(doc, 'td', cls, text);
    tr.appendChild(td);
    return td;
  }

  function deviceRow(doc, d) {
    var tr = el(doc, 'tr');
    cell(doc, tr, d.ip, 'mono');
    cell(doc, tr, deviceTypeText(d));
    var nameTd = el(doc, 'td');
    var name = deviceName(d);
    nameTd.appendChild(el(doc, 'div', null, name || '—'));
    if (d.vendor && d.vendor !== name) nameTd.appendChild(el(doc, 'div', 'muted small', d.vendor));
    tr.appendChild(nameTd);
    var macTd = el(doc, 'td', 'mono', d.mac || '—');
    if (d.random_mac) macTd.appendChild(el(doc, 'div', 'muted small', '随机地址'));
    tr.appendChild(macTd);
    var portsTd = el(doc, 'td', 'ports');
    var ports = d.open_ports || [];
    if (!ports.length) {
      portsTd.textContent = '无';
    } else {
      ports.forEach(function (p) {
        var chip = el(doc, 'span', 'port', portText(p));
        if (p.banner) chip.title = str(p.banner); // title 属性按纯文本处理
        portsTd.appendChild(chip);
      });
    }
    tr.appendChild(portsTd);
    var badgeTd = el(doc, 'td');
    deviceBadges(d).forEach(function (b) {
      badgeTd.appendChild(el(doc, 'span', 'badge badge-' + b.cls, b.text));
    });
    tr.appendChild(badgeTd);
    return tr;
  }

  function netlogRow(doc, e) {
    var tr = el(doc, 'tr');
    cell(doc, tr, formatTime(e.time), 'mono small');
    cell(doc, tr, e.destination, 'mono');
    cell(doc, tr, e.purpose);
    cell(doc, tr, formatBytes(e.bytes_sent) + ' / ' + formatBytes(e.bytes_received), 'small');
    return tr;
  }

  /* ---------- 一键修复（只用 textContent） ---------- */

  var FIX_STATUS_LABELS = {
    applied: '已修复',
    rolled_back: '已自动还原',
    failed: '失败',
    skipped: '未执行'
  };

  var REQUIRE_LABELS = {
    admin: '需要本机管理员权限',
    router_login: '需要路由器管理密码',
    none: ''
  };

  var UNVERIFIED_ROUTER_NOTE = '此型号的自动修复尚未在真机验证，可能导致断网；已自动备份，可回滚';
  var UNVERIFIED_LOCAL_NOTE = '本机 DNS 自动修复尚未在你的系统上实测验证，可能导致断网；已自动备份，修改后会立即自检，失败会自动还原';

  function isRouterFix(a) {
    return !!(a && a.kind && a.kind.type !== 'local_dns_reset');
  }

  function unverifiedNote(a) {
    if (!a || a.verified_on_real_device) return '';
    return isRouterFix(a) ? UNVERIFIED_ROUTER_NOTE : UNVERIFIED_LOCAL_NOTE;
  }

  /** 报告中所有“支持一键修复”的修复项（按 id 去重，保持报告顺序）。 */
  function collectFixActions(findings) {
    var seen = {};
    var out = [];
    (findings || []).forEach(function (f) {
      var a = f && f.fix_action;
      if (!a || a.supported === false || !a.id || seen[a.id]) return;
      seen[a.id] = true;
      out.push(a);
    });
    return out;
  }

  function pick(actions, ids) {
    return (actions || []).filter(function (a) { return (ids || []).indexOf(a.id) !== -1; });
  }

  function needsRouterLogin(actions, ids) {
    return pick(actions, ids).some(isRouterFix);
  }

  /** 所选项目需要的“尚未真机验证”提示（去重）。为空表示不需要第二次确认。 */
  function unverifiedNotes(actions, ids) {
    var out = [];
    pick(actions, ids).forEach(function (a) {
      var n = unverifiedNote(a);
      if (n && out.indexOf(n) === -1) out.push(n);
    });
    return out;
  }

  /** 结论卡片上的「一键修复」按钮；没有可用修复项时返回 null。 */
  function fixButton(doc, f) {
    var a = f && f.fix_action;
    if (!a || a.supported === false || !a.id) return null;
    var b = el(doc, 'button', 'primary fix-btn', '一键修复');
    b.type = 'button';
    b.setAttribute('data-fix-id', str(a.id));
    return b;
  }

  /** 确认对话框中的一项：复选框（逐项确认）+ 会改什么 + 可能的影响 + 条件。 */
  function fixItem(doc, a, checked) {
    var box = el(doc, 'div', 'fix-item');
    var label = el(doc, 'label', 'check');
    var cb = el(doc, 'input');
    cb.type = 'checkbox';
    cb.checked = !!checked;
    cb.setAttribute('data-fix-id', str(a.id));
    label.appendChild(cb);
    label.appendChild(el(doc, 'strong', null, a.title));
    box.appendChild(label);
    var changes = a.changes || [];
    if (changes.length) {
      box.appendChild(el(doc, 'h4', null, '会改什么'));
      var ul = el(doc, 'ul', 'fix-changes');
      changes.forEach(function (c) { ul.appendChild(el(doc, 'li', null, c)); });
      box.appendChild(ul);
    }
    var side = a.side_effects || [];
    if (side.length) {
      box.appendChild(el(doc, 'h4', null, '可能的影响'));
      var ul2 = el(doc, 'ul', 'fix-side');
      side.forEach(function (c) { ul2.appendChild(el(doc, 'li', null, c)); });
      box.appendChild(ul2);
    }
    var req = REQUIRE_LABELS[a.requires] || '';
    if (req) box.appendChild(el(doc, 'p', 'hint', '条件：' + req));
    return box;
  }

  function fixResultItem(doc, it) {
    var st = FIX_STATUS_LABELS[it.status] ? it.status : 'failed';
    var li = el(doc, 'li', 'fix-result fix-' + st);
    li.appendChild(el(doc, 'span', 'badge fix-badge-' + st, FIX_STATUS_LABELS[st]));
    li.appendChild(el(doc, 'span', null, ' ' + str(it.title)));
    if (it.reason) li.appendChild(el(doc, 'div', 'muted small', it.reason));
    return li;
  }

  /** 修复前 → 修复后 对照行（按规则编号配对）。 */
  function beforeAfterRows(doc, result) {
    var rows = [];
    var after = (result && result.after) || [];
    ((result && result.before) || []).forEach(function (b) {
      var a = null;
      for (var i = 0; i < after.length; i++) {
        if (after[i].rule_id === b.rule_id) { a = after[i]; break; }
      }
      var tr = el(doc, 'tr');
      cell(doc, tr, b.rule_id, 'mono');
      var bs = SEVERITY_LABELS[b.severity] ? b.severity : 'gray';
      cell(doc, tr, SEVERITY_LABELS[bs] + '：' + str(b.title), 'sev-text sev-' + bs);
      if (a) {
        var as = SEVERITY_LABELS[a.severity] ? a.severity : 'gray';
        cell(doc, tr, SEVERITY_LABELS[as] + '：' + str(a.title), 'sev-text sev-' + as);
      } else {
        cell(doc, tr, '（未复查）', 'muted');
      }
      rows.push(tr);
    });
    return rows;
  }

  var api = {
    KIND_LABELS: KIND_LABELS,
    SEVERITY_LABELS: SEVERITY_LABELS,
    MODULE_LABELS: MODULE_LABELS,
    scoreLevel: scoreLevel,
    verdict: verdict,
    severityCounts: severityCounts,
    grayNotice: grayNotice,
    kindLabel: kindLabel,
    deviceTypeText: deviceTypeText,
    deviceName: deviceName,
    deviceBadges: deviceBadges,
    portText: portText,
    formatBytes: formatBytes,
    formatTime: formatTime,
    el: el,
    findingCard: findingCard,
    guideBlock: guideBlock,
    deviceRow: deviceRow,
    netlogRow: netlogRow,
    FIX_STATUS_LABELS: FIX_STATUS_LABELS,
    isRouterFix: isRouterFix,
    unverifiedNote: unverifiedNote,
    collectFixActions: collectFixActions,
    needsRouterLogin: needsRouterLogin,
    unverifiedNotes: unverifiedNotes,
    fixButton: fixButton,
    fixItem: fixItem,
    fixResultItem: fixResultItem,
    beforeAfterRows: beforeAfterRows
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  } else {
    root.HNG = Object.freeze(api);
  }
})(typeof window !== 'undefined' ? window : this);
