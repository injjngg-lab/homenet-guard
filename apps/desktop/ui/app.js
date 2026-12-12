/*
 * HomeNet Guard 家网卫士：界面逻辑。
 * 只通过 window.__TAURI__ 调用本应用的三个后端命令；报告数据只用 textContent 渲染。
 */
(function () {
  'use strict';

  var H = window.HNG;
  var T = window.__TAURI__;
  var $ = function (id) { return document.getElementById(id); };

  var scanning = false;
  var hasReport = false;
  var screenBeforeSettings = 'start';

  function invoke(cmd, args) {
    if (!T || !T.core) return Promise.reject('无法连接到应用后端，请重新打开本软件。');
    return T.core.invoke(cmd, args || {});
  }

  function errText(e) {
    if (typeof e === 'string') return e;
    if (e && typeof e.message === 'string') return e.message;
    return '发生未知错误，请重试。';
  }

  function show(name) {
    ['start', 'progress', 'results', 'settings'].forEach(function (n) {
      $('screen-' + n).hidden = n !== name;
    });
    $('btn-settings').hidden = name === 'settings' || name === 'progress';
    window.scrollTo(0, 0);
  }

  function clearChildren(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function setMsg(node, text, isError) {
    node.textContent = text || '';
    node.hidden = !text;
    node.classList.toggle('is-error', !!isError);
  }

  /* ---------- 起始页 ---------- */

  var confirmBox = $('opt-confirm');
  confirmBox.addEventListener('change', function () {
    $('btn-start').disabled = !confirmBox.checked;
  });

  $('start-form').addEventListener('submit', function (ev) {
    ev.preventDefault();
    if (!confirmBox.checked || scanning) return;
    var pwInput = $('opt-wifi');
    var pw = pwInput.value;
    var routerUserInput = $('opt-router-user');
    var routerPwInput = $('opt-router-pw');
    var routerUser = routerUserInput.value;
    var routerPw = routerPwInput.value;
    // 立即清空输入框，避免密码留在页面上。
    pwInput.value = '';
    routerPwInput.value = '';
    var deep = $('opt-deep').checked;
    var args = {
      deep: deep,
      allowInternet: !$('opt-offline').checked,
      confirmed: true,
      wifiPassword: pw ? pw : null,
      routerUser: routerUser ? routerUser : null,
      routerPassword: routerPw ? routerPw : null,
      tryDefaultRouterPassword: $('opt-router-default').checked
    };
    pw = null;
    routerPw = null;
    startScan(args);
    args.wifiPassword = null;
    args.routerPassword = null;
  });

  function startScan(args) {
    scanning = true;
    setMsg($('start-error'), '');
    $('progress-stage').textContent = '准备中';
    $('progress-bar').value = 0;
    $('progress-pct').textContent = '0%';
    $('progress-hint').textContent = args.deep
      ? '深度体检会扫描全部端口，约需 15 分钟。请保持电脑联网、不要休眠。'
      : '请保持电脑联网，体检期间可以正常使用电脑。';
    show('progress');
    invoke('start_scan', args).then(function (report) {
      scanning = false;
      renderReport(report);
      show('results');
    }, function (e) {
      scanning = false;
      setMsg($('start-error'), errText(e));
      show(hasReport ? 'results' : 'start');
      if (hasReport) setMsg($('export-msg'), '体检未完成：' + errText(e), true);
    });
  }

  if (T && T.event) {
    T.event.listen('scan-progress', function (e) {
      var p = e && e.payload ? e.payload : {};
      var pct = Math.max(0, Math.min(100, Number(p.pct) || 0));
      $('progress-stage').textContent = String(p.stage || '');
      $('progress-bar').value = pct;
      $('progress-pct').textContent = pct + '%';
    });
  }

  /* ---------- 结果页 ---------- */

  function renderReport(r) {
    hasReport = true;
    var findings = r.findings || [];
    var counts = H.severityCounts(findings);

    var score = $('score');
    score.className = 'score lvl-' + H.scoreLevel(r.score);
    $('score-num').textContent = String(Number(r.score) || 0);
    $('verdict').textContent = H.verdict(counts);
    $('meta').textContent = H.formatTime(r.started_at) + ' · 用时 ' + Math.round(Number(r.duration_secs) || 0) +
      ' 秒 · ' + (r.deep_scan ? '深度' : '快速') + '体检 · 发现 ' + (r.devices || []).length + ' 台设备';
    ['red', 'yellow', 'green', 'gray'].forEach(function (s) {
      $('cnt-' + s).textContent = String(counts[s]);
    });
    setMsg($('gray-notice'), H.grayNotice(counts));
    setMsg($('export-msg'), '');

    var fBox = $('tab-findings');
    clearChildren(fBox);
    findings.forEach(function (f) { fBox.appendChild(H.findingCard(document, f)); });
    if (!findings.length) fBox.appendChild(H.el(document, 'p', 'muted', '没有检测结论。'));

    var dBody = $('devices-body');
    clearChildren(dBody);
    (r.devices || []).forEach(function (d) { dBody.appendChild(H.deviceRow(document, d)); });

    var nBody = $('netlog-body');
    clearChildren(nBody);
    var log = r.netlog || [];
    log.forEach(function (e) { nBody.appendChild(H.netlogRow(document, e)); });
    $('netlog-empty').hidden = log.length > 0;
    nBody.parentNode.hidden = log.length === 0;

    var sList = $('scope-list');
    clearChildren(sList);
    (r.out_of_scope || []).forEach(function (s) { sList.appendChild(H.el(document, 'li', null, s)); });

    selectTab('findings');
  }

  function selectTab(name) {
    Array.prototype.forEach.call(document.querySelectorAll('.tab'), function (t) {
      var on = t.getAttribute('data-tab') === name;
      t.classList.toggle('active', on);
      t.setAttribute('aria-selected', on ? 'true' : 'false');
    });
    ['findings', 'devices', 'netlog', 'scope'].forEach(function (n) {
      $('tab-' + n).hidden = n !== name;
    });
  }

  Array.prototype.forEach.call(document.querySelectorAll('.tab'), function (t) {
    t.addEventListener('click', function () { selectTab(t.getAttribute('data-tab')); });
  });

  function exportAs(format) {
    setMsg($('export-msg'), '');
    invoke('export_report', { format: format }).then(function (path) {
      if (path) setMsg($('export-msg'), '报告已保存到：' + path);
    }, function (e) {
      setMsg($('export-msg'), '导出失败：' + errText(e), true);
    });
  }

  $('btn-export-html').addEventListener('click', function () { exportAs('html'); });
  $('btn-export-json').addEventListener('click', function () { exportAs('json'); });
  $('btn-rescan').addEventListener('click', function () {
    setMsg($('start-error'), '');
    show('start');
  });

  /* ---------- 设置 ---------- */

  function resetWipe() {
    $('wipe-step1').hidden = false;
    $('wipe-step2').hidden = true;
  }

  $('btn-settings').addEventListener('click', function () {
    screenBeforeSettings = $('screen-results').hidden ? 'start' : 'results';
    resetWipe();
    setMsg($('wipe-msg'), '');
    show('settings');
  });
  $('btn-settings-back').addEventListener('click', function () {
    show(hasReport ? screenBeforeSettings : 'start');
  });
  $('btn-wipe').addEventListener('click', function () {
    $('wipe-step1').hidden = true;
    $('wipe-step2').hidden = false;
  });
  $('btn-wipe-cancel').addEventListener('click', resetWipe);
  $('btn-wipe-confirm').addEventListener('click', function () {
    var btn = $('btn-wipe-confirm');
    btn.disabled = true;
    invoke('wipe_data').then(function () {
      hasReport = false;
      screenBeforeSettings = 'start';
      resetWipe();
      setMsg($('wipe-msg'), '已清除本机保存的全部数据。');
    }, function (e) {
      setMsg($('wipe-msg'), '清除失败：' + errText(e), true);
    }).then(function () { btn.disabled = false; });
  });

  show('start');
})();
