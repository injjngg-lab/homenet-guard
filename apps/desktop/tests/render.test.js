// 渲染工具冒烟测试：node apps/desktop/tests/render.test.js
// 用一个极简的假 DOM 验证：只用 textContent 渲染、恶意设备内容不会变成元素。
'use strict';
const assert = require('assert');
const path = require('path');
const H = require(path.join(__dirname, '..', 'ui', 'render.js'));
const report = require(path.join(__dirname, 'sample-report.json'));

class FakeEl {
  constructor(tag) { this.tag = tag; this.children = []; this.className = ''; this._text = ''; this.title = ''; }
  appendChild(c) { this.children.push(c); return c; }
  set textContent(v) { this._text = String(v); this.children = []; }
  get textContent() { return this._text + this.children.map((c) => c.textContent).join(''); }
  set innerHTML(_) { throw new Error('innerHTML must not be used'); }
  all() { return [this].concat(...this.children.map((c) => c.all())); }
}
const doc = { createElement: (t) => new FakeEl(t) };

// 纯函数
assert.strictEqual(H.scoreLevel(0), 'red');
assert.strictEqual(H.scoreLevel(59), 'red');
assert.strictEqual(H.scoreLevel(60), 'amber');
assert.strictEqual(H.scoreLevel(84), 'amber');
assert.strictEqual(H.scoreLevel(85), 'green');
assert.strictEqual(H.scoreLevel(100), 'green');

const counts = H.severityCounts(report.findings);
assert.deepStrictEqual(counts, { red: 1, yellow: 1, green: 1, gray: 1 });
assert.strictEqual(H.grayNotice(counts), '有 1 项未能检测（不代表安全）');
assert.strictEqual(H.grayNotice({ gray: 0 }), '');
assert.strictEqual(H.verdict(counts), '发现需要立刻处理的问题');

const [gw, self, cam] = report.devices;
assert.strictEqual(H.deviceTypeText(gw), '路由器');
assert.strictEqual(H.deviceTypeText(self), '本机', '本机即使置信度低也不加“可能是”');
assert.strictEqual(H.deviceTypeText(cam), '可能是摄像头');
assert.deepStrictEqual(H.deviceBadges(gw).map((b) => b.text), ['网关']);
assert.deepStrictEqual(H.deviceBadges(self).map((b) => b.text), ['本机']);
assert.deepStrictEqual(H.deviceBadges(cam).map((b) => b.text), ['新设备']);
assert.strictEqual(H.formatBytes(2048), '2.0 KB');
assert.strictEqual(H.formatTime('2026-12-12T10:01:00+08:00'), '2026-12-12 10:01:00');

// DOM 构建：恶意内容只能以文本出现
const tags = new Set(['article', 'div', 'span', 'h3', 'h4', 'p', 'details', 'summary', 'ul', 'ol', 'li', 'tr', 'td']);
for (const f of report.findings) {
  const card = H.findingCard(doc, f);
  for (const n of card.all()) assert.ok(tags.has(n.tag), 'unexpected element ' + n.tag);
}
const red = H.findingCard(doc, report.findings[0]);
assert.ok(red.className.includes('sev-red'));
assert.ok(red.textContent.includes('发生了什么'));
assert.ok(red.textContent.includes('有什么风险'));
assert.ok(red.textContent.includes('怎么修'));
assert.ok(red.textContent.includes("<script>alert('pwn')</script>"), '证据原样作为文本显示');
assert.ok(red.textContent.includes('EXP-TELNET'));
// 分步教程：可折叠 details.guide，编号步骤为 ol > li，内容只以文本出现
const guide = red.all().find((n) => n.tag === 'details' && n.className === 'guide');
assert.ok(guide, '红色项有「分步教程」折叠块');
assert.ok(guide.children[0].tag === 'summary' && guide.textContent.includes('分步教程：关闭摄像头的 telnet'));
const ol = guide.all().find((n) => n.tag === 'ol');
assert.ok(ol, '步骤用有序列表');
assert.strictEqual(ol.children.length, 3);
assert.ok(ol.children.every((li) => li.tag === 'li'));
assert.ok(guide.textContent.includes('<img src=x onerror=alert(2)>'), '步骤文字原样作为文本显示');
assert.ok(!guide.all().some((n) => n.tag === 'img'));
assert.ok(guide.textContent.includes('注意：升级时不要断电。'));
assert.ok(guide.textContent.includes('适用：网络摄像头（通用）'));
assert.ok(guide.textContent.includes('未经官方文档逐条核实'));
assert.ok(!H.findingCard(doc, report.findings[1]).all().some((n) => n.className === 'guide'), '没有教程时不显示');
// 只有教程、没有 fix 文本时也显示“怎么修”
const onlyGuide = H.findingCard(doc, Object.assign({}, report.findings[0], { fix: '' }));
assert.ok(onlyGuide.textContent.includes('怎么修'));
// 结构异常的 guide 被忽略，不抛错
assert.ok(!H.findingCard(doc, Object.assign({}, report.findings[0], { guide: { steps: 'x' } })).all().some((n) => n.className === 'guide'));

const gray = H.findingCard(doc, report.findings[2]);
assert.ok(!gray.textContent.includes('怎么修'), '空字段不显示');

const row = H.deviceRow(doc, cam);
for (const n of row.all()) assert.ok(['tr', 'td', 'div', 'span'].includes(n.tag), 'unexpected element ' + n.tag);
assert.ok(row.textContent.includes('<img src=x onerror=alert(1)>'));
assert.ok(row.textContent.includes('23/telnet'));
assert.ok(row.textContent.includes('可能是摄像头'));

const nl = H.netlogRow(doc, report.netlog[0]);
assert.ok(nl.textContent.includes('223.5.5.5:443'));

console.log('render.test.js: all assertions passed');
