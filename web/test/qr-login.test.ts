// 扫码登录前端纯逻辑单测：fragment 解析、视图分流、自动重建闸门与二维码编码器。
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  canAutoRefresh,
  hasOidcParams,
  hasQrFragment,
  landingView,
  parseQrTicket,
  qrEncode,
  QR_AUTO_REFRESH_LIMIT,
} from '../src/auth-logic.ts';

const TICKET = 'a'.repeat(64);

test('parseQrTicket：优先解析 fragment，兼容 query，拒绝非法票据', () => {
  assert.equal(parseQrTicket(`#qr=${TICKET}`), TICKET);
  assert.equal(parseQrTicket('', `?qr=${TICKET}`), TICKET);
  // fragment 优先于 query，避免两个来源互相覆盖
  assert.equal(parseQrTicket(`#qr=${TICKET}`, `?qr=${'b'.repeat(64)}`), TICKET);
  // 空值、过短、非十六进制、大写都不算扫码入口
  assert.equal(parseQrTicket('#qr='), null);
  assert.equal(parseQrTicket('#qr=abc'), null);
  assert.equal(parseQrTicket(`#qr=${'g'.repeat(64)}`), null);
  assert.equal(parseQrTicket(`#qr=${'A'.repeat(64)}`), null);
  assert.equal(parseQrTicket('#top'), null);
  assert.equal(parseQrTicket(''), null);
  // 其他 fragment 参数不影响解析
  assert.equal(parseQrTicket(`#foo=1&qr=${TICKET}`), TICKET);
});

test('hasQrFragment：只有合法 ticket 才算确认页', () => {
  assert.equal(hasQrFragment('', `#qr=${TICKET}`), true);
  assert.equal(hasQrFragment('', '#qr=bad'), false);
  assert.equal(hasQrFragment('?client_id=x', ''), false);
});

test('landingView：扫码入口优先于 OIDC 与会话状态', () => {
  assert.equal(landingView('', null, `#qr=${TICKET}`), 'qr');
  assert.equal(landingView('?client_id=x', true, `#qr=${TICKET}`), 'qr');
  assert.equal(landingView('', true, '#qr=bad'), 'signed-in');
  assert.equal(landingView('', false, ''), 'login');
  // 保留原有调用形态（不传 hash）
  assert.equal(landingView('', null), 'checking');
});

test('hasOidcParams：扫码 fragment 也视为流程参数，避免误探测会话', () => {
  assert.equal(hasOidcParams('', `#qr=${TICKET}`), true);
  assert.equal(hasOidcParams('', '#qr=bad'), false);
  assert.equal(hasOidcParams('?state='), true);
  assert.equal(hasOidcParams(''), false);
});

test('canAutoRefresh：同一页面生命周期最多自动重建 3 次', () => {
  assert.equal(QR_AUTO_REFRESH_LIMIT, 3);
  assert.equal(canAutoRefresh(0), true);
  assert.equal(canAutoRefresh(2), true);
  assert.equal(canAutoRefresh(3), false);
  assert.equal(canAutoRefresh(4), false);
  assert.equal(canAutoRefresh(-1), false);
  assert.equal(canAutoRefresh(Number.NaN), false);
});

// 参考矩阵由独立实现按相同参数生成（字节模式、纠错等级 L、版本 1、掩码 0），
// 用于防止编码器在重构中被改坏。任何一位不同都意味着扫码结果会变。
const GOLDEN_HELLO = [
  '111111100101101111111',
  '100000100111001000001',
  '101110101101101011101',
  '101110100101001011101',
  '101110100010101011101',
  '100000100000101000001',
  '111111101010101111111',
  '000000001101100000000',
  '111011111111011000100',
  '000100001000001000010',
  '101000100010100011111',
  '110010001010001000010',
  '101001100110101010100',
  '000000001101010100110',
  '111111101001011100111',
  '100000101111110110000',
  '101110101001011100111',
  '101110100010001100110',
  '101110101110100010101',
  '100000101100001010010',
  '111111101100101100111',
];

test('qrEncode：输出与参考实现逐位一致（含格式信息与掩码）', () => {
  const matrix = qrEncode('HELLO', 0);
  assert.ok(matrix);
  assert.equal(matrix.length, 21);
  assert.deepEqual(
    matrix.map((row) => row.map((cell) => (cell ? '1' : '0')).join('')),
    GOLDEN_HELLO
  );
});

test('qrEncode：按字节容量选择版本，超限返回 null', () => {
  const short = qrEncode('HELLO');
  assert.ok(short);
  assert.equal(short.length, 21); // 版本 1

  const url = 'https://auth.example.com/auth#qr=' + '0'.repeat(64);
  const mid = qrEncode(url);
  assert.ok(mid);
  assert.equal(mid.length, 37); // 98 字节 → 版本 5-L

  const max = qrEncode('a'.repeat(271));
  assert.ok(max);
  assert.equal(max.length, 57); // 版本 10-L 上限

  assert.equal(qrEncode('a'.repeat(272)), null);
});

test('qrEncode：保留三个定位图案与静区分隔', () => {
  const matrix = qrEncode('HELLO', 0);
  assert.ok(matrix);
  const size = matrix.length;
  // 左上定位图案：7×7 深色外框、中心 3×3 深色
  for (let i = 0; i < 7; i++) {
    assert.equal(matrix[0][i], true);
    assert.equal(matrix[i][0], true);
  }
  assert.equal(matrix[7][7], false); // 分隔符为浅色
  // 另外两个角同样存在定位图案
  assert.equal(matrix[0][size - 1], true);
  assert.equal(matrix[size - 1][0], true);
  // 定位图案中心是深色模块
  assert.equal(matrix[3][3], true);
  assert.equal(matrix[3][size - 4], true);
  assert.equal(matrix[size - 4][3], true);
});
