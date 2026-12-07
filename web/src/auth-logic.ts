// 登录页纯逻辑：回跳白名单 + 设备名推导 + 裸访问状态页判定。
// 从 public/index.html（改造前）逐条照搬，语义不得改动；单独成模块便于验证。

declare global {
  interface Window {
    __AUTH_CONFIG__?: { allowedRedirectRoots?: string[] };
  }
}

export function allowedRedirectRoots(): string[] {
  const cfg = (typeof window !== 'undefined' && window.__AUTH_CONFIG__) || {};
  return Array.isArray(cfg.allowedRedirectRoots) ? cfg.allowedRedirectRoots : [];
}

export function isAllowedRedirect(u: unknown): boolean {
  if (typeof u !== 'string' || !u) return false;
  if (u.charAt(0) === '/') return u.charAt(1) !== '/' && u.charAt(1) !== '\\';
  let p: URL;
  try {
    p = new URL(u);
  } catch {
    return false;
  }
  if (p.protocol !== 'https:' && p.protocol !== 'http:') return false;
  const h = p.hostname.toLowerCase();
  if (p.origin === location.origin) return true;
  if (h === 'localhost' || h === '127.0.0.1' || h === '[::1]') return true;
  const roots = allowedRedirectRoots();
  for (let i = 0; i < roots.length; i++) {
    const root = String(roots[i] || '').toLowerCase();
    if (root && (h === root || h.slice(-(root.length + 1)) === '.' + root)) return true;
  }
  return false;
}

export function resolveRedirect(): { redirect: string; rejected: boolean } {
  const rawParam = new URLSearchParams(location.search).get('redirect');
  const raw = typeof rawParam === 'string' && rawParam ? rawParam : '/';
  if (!raw.startsWith('/') && !/^https?:\/\//i.test(raw)) return { redirect: '/', rejected: false };
  if (!isAllowedRedirect(raw)) return { redirect: '/', rejected: true };

  let url: URL;
  try {
    url = /^https?:\/\//i.test(raw) ? new URL(raw) : new URL(raw, 'http://placeholder.invalid');
  } catch {
    return { redirect: '/', rejected: false };
  }

  const pathname = url.pathname;
  if (!pathname.endsWith('/') && !/\.[^/]+$/.test(pathname)) {
    url.pathname = pathname + '/';
  }

  return {
    redirect: raw.startsWith('/') ? url.pathname + url.search + url.hash : url.href,
    rejected: false,
  };
}

// 从 User-Agent 推导设备名（浏览器 · 系统），与后端 deviceNameFromUA 同一套规则
export function deviceName(): string {
  const ua = navigator.userAgent || '';
  const name: string[] = [];
  let m: RegExpExecArray | null;
  if ((m = /Edg\/([\d.]+)/.exec(ua))) name.push('Edge ' + m[1]);
  else if (/OPR\//.test(ua) || /Opera/.test(ua)) name.push('Opera');
  else if ((m = /Firefox\/([\d.]+)/.exec(ua))) name.push('Firefox ' + m[1]);
  else if (/SamsungBrowser\//.test(ua)) name.push('Samsung Browser');
  else if (/MicroMessenger\//.test(ua)) name.push('WeChat');
  else if ((m = /CriOS\/([\d.]+)/.exec(ua))) name.push('Chrome ' + m[1]);
  else if ((m = /Chrome\/([\d.]+)/.exec(ua))) name.push('Chrome ' + m[1]);
  else if (/Safari\//.test(ua)) name.push('Safari');
  if (/Windows NT/.test(ua)) name.push('Windows');
  else if (/iPhone|iPad|iPod/.test(ua)) name.push('iOS');
  else if (/Mac OS X/.test(ua)) name.push('macOS');
  else if (/Android/.test(ua)) name.push('Android');
  else if (/CrOS/.test(ua)) name.push('ChromeOS');
  else if (/Linux/.test(ua)) name.push('Linux');
  return name.join(' · ').slice(0, 64);
}

/* ------------------------------------------------------------------ *
 * 扫码登录：URL 判定与纯逻辑
 * ------------------------------------------------------------------ */

/** 手机确认页的 fragment 前缀：/auth#qr=<ticket>。 */
export const QR_HASH_PREFIX = '#qr=';

/** 同一页面生命周期内，二维码过期后允许自动重建的次数上限。 */
export const QR_AUTO_REFRESH_LIMIT = 3;

// 票据形态由后端定义：64 位小写十六进制。非法值视为「不是扫码入口」，
// 避免把 #qr=garbage 误当成确认页而白屏。
const QR_TICKET_RE = /^[a-f0-9]{64}$/;

/**
 * parseQrTicket 从 fragment（优先）或 query 中取出票据。
 *
 * 扫码链接是 `/auth#qr=<ticket>`；fragment 不会发给服务端，所以后端拿不到票据，
 * 只能由前端解析后放进 /api/qr/scan 的 query。
 *
 * @param hash location.hash，例如 `#qr=abc…`
 * @param search location.search，兼容 `?qr=abc…` 的备用形态
 * @returns 合法的 64 位十六进制票据；不存在或格式非法返回 null
 */
export function parseQrTicket(hash: string, search = ''): string | null {
  const fromHash = new URLSearchParams(hash.replace(/^#/, '')).get('qr');
  const candidate = fromHash ?? new URLSearchParams(search).get('qr');
  return candidate && QR_TICKET_RE.test(candidate) ? candidate : null;
}

/**
 * hasQrFragment 判断当前 URL 是否是手机扫码确认入口。
 *
 * 它先于 hasOidcParams 判定：确认页有自己的登录内联流程，不能被「裸访问状态页」
 * 或 OIDC 回跳分流吃掉。
 */
export function hasQrFragment(search: string, hash: string): boolean {
  return parseQrTicket(hash, search) !== null;
}

/**
 * canAutoRefresh 是自动重建次数的闸门。
 *
 * 过期后只有前 `QR_AUTO_REFRESH_LIMIT` 次允许无感重建，之后必须用户手动点
 * 「刷新二维码」——否则一个被遗忘的标签页会整夜轮询。
 *
 * @param refreshes 本页面生命周期内已自动重建的次数
 */
export function canAutoRefresh(refreshes: number): boolean {
  return Number.isFinite(refreshes) && refreshes >= 0 && refreshes < QR_AUTO_REFRESH_LIMIT;
}

/* ------------------------------------------------------------------ *
 * 最小二维码编码器（字节模式，纠错等级 L，版本 1–10）
 *
 * 浏览器没有内建二维码编码 API，而登录页不允许为一张二维码引入新依赖，
 * 所以这里按 ISO/IEC 18004 实现最小子集。容量按需求估算：最长的二维码内容
 * 是 <ISSUER>/auth#qr=<64hex>，版本 10-L 可容纳 271 字节，足够覆盖常见
 * 部署域名；超长时返回 null，由调用方降级为可复制的链接文本。
 *
 * 实现沿用公开的 QR 生成算法结构（逐块 Reed-Solomon + 8 种掩码按标准罚分择优），
 * 不依赖任何运行时。
 * ------------------------------------------------------------------ */

// 纠错等级 L 的分块参数，下标即版本号（0 占位）。数值来自 ISO/IEC 18004 表 9。
const QR_ECC_CODEWORDS_L = [-1, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18];
const QR_ECC_BLOCKS_L = [-1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4];
const QR_MAX_VERSION = 10;

/** 二维码矩阵：true 表示深色模块，外层是行（y），内层是列（x）。 */
export type QrMatrix = boolean[][];

function qrGetBit(x: number, i: number): boolean {
  return ((x >>> i) & 1) !== 0;
}

// qrRawDataModules 是某版本可放数据的模块总数（含纠错码字），公式见标准 §7.4.10。
function qrRawDataModules(ver: number): number {
  let result = (16 * ver + 128) * ver + 64;
  if (ver >= 2) {
    const numAlign = Math.floor(ver / 7) + 2;
    result -= (25 * numAlign - 10) * numAlign - 55;
    if (ver >= 7) result -= 36; // 版本信息区
  }
  return result;
}

// qrDataCodewords 扣除纠错码字后可用于数据的码字数。
function qrDataCodewords(ver: number): number {
  return Math.floor(qrRawDataModules(ver) / 8) - QR_ECC_CODEWORDS_L[ver] * QR_ECC_BLOCKS_L[ver];
}

// qrMultiply 是 GF(2^8) 乘法，本原多项式 0x11D。
function qrMultiply(x: number, y: number): number {
  let z = 0;
  for (let i = 7; i >= 0; i--) {
    z = (z << 1) ^ ((z >>> 7) * 0x11d);
    z ^= ((y >>> i) & 1) * x;
  }
  return z & 0xff;
}

// qrReedSolomonDivisor 生成 degree 次的生成多项式系数。
function qrReedSolomonDivisor(degree: number): number[] {
  const result = new Array<number>(degree).fill(0);
  result[degree - 1] = 1;
  let root = 1;
  for (let i = 0; i < degree; i++) {
    for (let j = 0; j < result.length; j++) {
      result[j] = qrMultiply(result[j], root);
      if (j + 1 < result.length) result[j] ^= result[j + 1];
    }
    root = qrMultiply(root, 0x02);
  }
  return result;
}

// qrReedSolomonRemainder 计算一个数据块的纠错码字。
function qrReedSolomonRemainder(data: number[], divisor: number[]): number[] {
  const result = new Array<number>(divisor.length).fill(0);
  for (const b of data) {
    const factor = b ^ (result.shift() ?? 0);
    result.push(0);
    for (let i = 0; i < result.length; i++) result[i] ^= qrMultiply(divisor[i], factor);
  }
  return result;
}

// qrAppendBits 把 value 的低 len 位按高位在前追加到 bits。
function qrAppendBits(value: number, len: number, bits: number[]): void {
  for (let i = len - 1; i >= 0; i--) bits.push((value >>> i) & 1);
}

// qrAlignmentPositions 返回对齐图案中心坐标；版本 1 没有对齐图案。
function qrAlignmentPositions(ver: number, size: number): number[] {
  if (ver === 1) return [];
  const numAlign = Math.floor(ver / 7) + 2;
  const step = Math.ceil((ver * 4 + 4) / (numAlign * 2 - 2)) * 2;
  const result = [6];
  for (let pos = size - 7; result.length < numAlign; pos -= step) result.splice(1, 0, pos);
  return result;
}

// qrFinderPenalty 统计一段行程历史中符合「1:1:3:1:1 且两侧留白」的次数。
function qrFinderPenaltyCount(runHistory: number[]): number {
  const n = runHistory[1];
  const core =
    n > 0 &&
    runHistory[2] === n &&
    runHistory[3] === n * 3 &&
    runHistory[4] === n &&
    runHistory[5] === n;
  return (
    (core && runHistory[0] >= n * 4 && runHistory[6] >= n ? 1 : 0) +
    (core && runHistory[6] >= n * 4 && runHistory[0] >= n ? 1 : 0)
  );
}

function qrFinderPenaltyAddHistory(runLength: number, runHistory: number[], size: number): void {
  if (runHistory[0] === 0) runLength += size; // 画布外的浅色静区
  runHistory.pop();
  runHistory.unshift(runLength);
}

function qrFinderPenaltyTerminate(
  currentRunColor: boolean,
  currentRunLength: number,
  runHistory: number[],
  size: number
): number {
  if (currentRunColor) {
    qrFinderPenaltyAddHistory(currentRunLength, runHistory, size);
    currentRunLength = 0;
  }
  currentRunLength += size; // 末尾静区
  qrFinderPenaltyAddHistory(currentRunLength, runHistory, size);
  return qrFinderPenaltyCount(runHistory);
}

// qrPenalty 是标准 §7.8.3 的四条罚分规则之和，用于挑选可读性最好的掩码。
function qrPenalty(modules: QrMatrix): number {
  const size = modules.length;
  let result = 0;

  for (let y = 0; y < size; y++) {
    let runColor = false;
    let runX = 0;
    const runHistory = [0, 0, 0, 0, 0, 0, 0];
    for (let x = 0; x < size; x++) {
      if (modules[y][x] === runColor) {
        runX++;
        if (runX === 5) result += 3;
        else if (runX > 5) result++;
      } else {
        qrFinderPenaltyAddHistory(runX, runHistory, size);
        if (!runColor) result += qrFinderPenaltyCount(runHistory) * 40;
        runColor = modules[y][x];
        runX = 1;
      }
    }
    result += qrFinderPenaltyTerminate(runColor, runX, runHistory, size) * 40;
  }

  for (let x = 0; x < size; x++) {
    let runColor = false;
    let runY = 0;
    const runHistory = [0, 0, 0, 0, 0, 0, 0];
    for (let y = 0; y < size; y++) {
      if (modules[y][x] === runColor) {
        runY++;
        if (runY === 5) result += 3;
        else if (runY > 5) result++;
      } else {
        qrFinderPenaltyAddHistory(runY, runHistory, size);
        if (!runColor) result += qrFinderPenaltyCount(runHistory) * 40;
        runColor = modules[y][x];
        runY = 1;
      }
    }
    result += qrFinderPenaltyTerminate(runColor, runY, runHistory, size) * 40;
  }

  for (let y = 0; y < size - 1; y++) {
    for (let x = 0; x < size - 1; x++) {
      const c = modules[y][x];
      if (c === modules[y][x + 1] && c === modules[y + 1][x] && c === modules[y + 1][x + 1]) {
        result += 3;
      }
    }
  }

  let dark = 0;
  for (const row of modules) for (const cell of row) if (cell) dark++;
  const total = size * size;
  const k = Math.ceil(Math.abs(dark * 20 - total * 10) / total) - 1;
  result += k * 10;
  return result;
}

// qrMaskApplies 判断某坐标在给定掩码下是否翻转。
function qrMaskApplies(mask: number, x: number, y: number): boolean {
  switch (mask) {
    case 0:
      return (x + y) % 2 === 0;
    case 1:
      return y % 2 === 0;
    case 2:
      return x % 3 === 0;
    case 3:
      return (x + y) % 3 === 0;
    case 4:
      return (Math.floor(y / 2) + Math.floor(x / 3)) % 2 === 0;
    case 5:
      return ((x * y) % 2) + ((x * y) % 3) === 0;
    case 6:
      return (((x * y) % 2) + ((x * y) % 3)) % 2 === 0;
    default:
      return (((x + y) % 2) + ((x * y) % 3)) % 2 === 0;
  }
}

/**
 * qrEncode 把文本编码为二维码矩阵（纠错等级 L，版本 1–10）。
 *
 * @param text 待编码文本，按 UTF-8 字节数计容量
 * @param forcedMask 可选的固定掩码（0–7），仅测试用来对照参考实现；生产调用省略
 * @returns 深色为 true 的方阵；内容超出所选版本容量时返回 null（调用方降级展示链接）
 */
export function qrEncode(text: string, forcedMask?: number): QrMatrix | null {
  const bytes = new TextEncoder().encode(text);
  let version = 0;
  for (let v = 1; v <= QR_MAX_VERSION; v++) {
    const countBits = v <= 9 ? 8 : 16;
    if (bytes.length < 1 << countBits && 4 + countBits + bytes.length * 8 <= qrDataCodewords(v) * 8) {
      version = v;
      break;
    }
  }
  if (version === 0) return null;

  // 1) 字节模式数据位流 + 终止符 + 填充
  const bits: number[] = [];
  qrAppendBits(0b0100, 4, bits);
  qrAppendBits(bytes.length, version <= 9 ? 8 : 16, bits);
  for (const b of bytes) qrAppendBits(b, 8, bits);
  const capacityBits = qrDataCodewords(version) * 8;
  qrAppendBits(0, Math.min(4, capacityBits - bits.length), bits);
  qrAppendBits(0, (8 - (bits.length % 8)) % 8, bits);
  for (let pad = 0xec; bits.length < capacityBits; pad ^= 0xec ^ 0x11) {
    qrAppendBits(pad, 8, bits);
  }

  const dataCodewords: number[] = [];
  for (let i = 0; i < bits.length; i += 8) {
    let b = 0;
    for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
    dataCodewords.push(b);
  }

  // 2) 分块、纠错、交织
  const numBlocks = QR_ECC_BLOCKS_L[version];
  const blockEccLen = QR_ECC_CODEWORDS_L[version];
  const rawCodewords = Math.floor(qrRawDataModules(version) / 8);
  const numShortBlocks = numBlocks - (rawCodewords % numBlocks);
  const shortBlockLen = Math.floor(rawCodewords / numBlocks);
  const divisor = qrReedSolomonDivisor(blockEccLen);
  const blocks: number[][] = [];
  for (let i = 0, k = 0; i < numBlocks; i++) {
    const dataLen = shortBlockLen - blockEccLen + (i < numShortBlocks ? 0 : 1);
    const dat = dataCodewords.slice(k, k + dataLen);
    k += dataLen;
    const ecc = qrReedSolomonRemainder(dat, divisor);
    // 短块补一个零字节，使所有块的列数一致；交织时跳过这一位。
    if (i < numShortBlocks) dat.push(0);
    blocks.push(dat.concat(ecc));
  }
  const codewords: number[] = [];
  for (let i = 0; i < blocks[0].length; i++) {
    for (let j = 0; j < blocks.length; j++) {
      if (i !== shortBlockLen - blockEccLen || j >= numShortBlocks) codewords.push(blocks[j][i]);
    }
  }

  // 3) 底板：功能图案先占位
  const size = version * 4 + 17;
  const modules: QrMatrix = Array.from({ length: size }, () => new Array<boolean>(size).fill(false));
  const isFunction: boolean[][] = Array.from({ length: size }, () =>
    new Array<boolean>(size).fill(false)
  );
  const setFunction = (x: number, y: number, dark: boolean): void => {
    if (x < 0 || x >= size || y < 0 || y >= size) return;
    modules[y][x] = dark;
    isFunction[y][x] = true;
  };

  const drawFinder = (cx: number, cy: number): void => {
    for (let dy = -4; dy <= 4; dy++) {
      for (let dx = -4; dx <= 4; dx++) {
        const dist = Math.max(Math.abs(dx), Math.abs(dy));
        setFunction(cx + dx, cy + dy, dist !== 2 && dist !== 4);
      }
    }
  };
  const drawAlignment = (cx: number, cy: number): void => {
    for (let dy = -2; dy <= 2; dy++) {
      for (let dx = -2; dx <= 2; dx++) {
        setFunction(cx + dx, cy + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
      }
    }
  };

  for (let i = 0; i < size; i++) {
    setFunction(6, i, i % 2 === 0);
    setFunction(i, 6, i % 2 === 0);
  }
  drawFinder(3, 3);
  drawFinder(size - 4, 3);
  drawFinder(3, size - 4);

  const alignPos = qrAlignmentPositions(version, size);
  for (let i = 0; i < alignPos.length; i++) {
    for (let j = 0; j < alignPos.length; j++) {
      if (
        !(
          (i === 0 && j === 0) ||
          (i === 0 && j === alignPos.length - 1) ||
          (i === alignPos.length - 1 && j === 0)
        )
      ) {
        drawAlignment(alignPos[i], alignPos[j]);
      }
    }
  }

  // 格式信息占位（掩码稍后重画）；格式位参与功能模块判定，必须先标记。
  const drawFormat = (mask: number): void => {
    const data = (1 << 3) | mask; // 纠错等级 L 的两位编码为 01
    let rem = data;
    for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
    const bitsValue = ((data << 10) | rem) ^ 0x5412;
    for (let i = 0; i <= 5; i++) setFunction(8, i, qrGetBit(bitsValue, i));
    setFunction(8, 7, qrGetBit(bitsValue, 6));
    setFunction(8, 8, qrGetBit(bitsValue, 7));
    setFunction(7, 8, qrGetBit(bitsValue, 8));
    for (let i = 9; i < 15; i++) setFunction(14 - i, 8, qrGetBit(bitsValue, i));
    for (let i = 0; i < 8; i++) setFunction(size - 1 - i, 8, qrGetBit(bitsValue, i));
    for (let i = 8; i < 15; i++) setFunction(8, size - 15 + i, qrGetBit(bitsValue, i));
    setFunction(8, size - 8, true); // 固定深色模块
  };
  drawFormat(0);

  if (version >= 7) {
    let rem = version;
    for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
    const bitsValue = (version << 12) | rem;
    for (let i = 0; i < 18; i++) {
      const bit = qrGetBit(bitsValue, i);
      const a = size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      setFunction(a, b, bit);
      setFunction(b, a, bit);
    }
  }

  // 4) 数据按之字形放入非功能模块
  let bitIndex = 0;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5; // 跳过垂直定时线
    for (let vert = 0; vert < size; vert++) {
      for (let j = 0; j < 2; j++) {
        const x = right - j;
        const upward = ((right + 1) & 2) === 0;
        const y = upward ? size - 1 - vert : vert;
        if (!isFunction[y][x] && bitIndex < codewords.length * 8) {
          modules[y][x] = qrGetBit(codewords[bitIndex >>> 3], 7 - (bitIndex & 7));
          bitIndex++;
        }
      }
    }
  }

  // 5) 掩码择优：每种掩码试算，标准罚分最低者胜出
  const applyMask = (mask: number): void => {
    for (let y = 0; y < size; y++) {
      for (let x = 0; x < size; x++) {
        if (!isFunction[y][x] && qrMaskApplies(mask, x, y)) modules[y][x] = !modules[y][x];
      }
    }
  };

  let bestMask = 0;
  let bestPenalty = Number.POSITIVE_INFINITY;
  for (let mask = 0; mask < 8; mask++) {
    applyMask(mask);
    drawFormat(mask);
    const penalty = qrPenalty(modules);
    if (penalty < bestPenalty) {
      bestPenalty = penalty;
      bestMask = mask;
    }
    applyMask(mask); // 撤销，试下一种
  }
  if (forcedMask !== undefined && forcedMask >= 0 && forcedMask < 8) bestMask = forcedMask;
  applyMask(bestMask);
  drawFormat(bestMask);
  return modules;
}


/* ------------------------------------------------------------------ *
 * 裸访问状态页：只有不带 OIDC 参数时才探测会话
 * ------------------------------------------------------------------ */

// 这些参数出现即代表处于 OIDC 流程，必须原样保留现有登录/跳转行为。
// `redirect` 是 /authorize 未登录时下发的入口参数，也算流程参数。
const OIDC_QUERY_PARAMS = ['client_id', 'redirect_uri', 'state', 'redirect'];

export type MeInfo = {
  authenticated: boolean;
  subject?: string;
  displayName?: string;
  createdAt?: number;
  expiresAt?: number;
  remember?: boolean;
};

export type LandingView = 'checking' | 'login' | 'signed-in' | 'qr';

/**
 * hasOidcParams 判断 URL 是否处于 OIDC 流程。
 *
 * QR fragment 也算流程参数：确认页自己处理登录，不能被「已登录状态页」分流。
 * hash 参数可选，保持既有调用点无需修改。
 */
export function hasOidcParams(search: string, hash = ''): boolean {
  if (hasQrFragment(search, hash)) return true;
  const params = new URLSearchParams(search);
  return OIDC_QUERY_PARAMS.some((key) => params.has(key));
}

/**
 * isBareAccess 判断登录页是否「裸访问」。
 *
 * 裸访问指没有可回跳的业务地址：`resolveRedirect()` 把空值或本页 `/` 都归为
 * `REDIRECT`。此时登录成功后不能再拼 `?token=` 跳转（令牌会永久留在地址栏），
 * 而应凭服务端刚下发的 cookie 就地切换成已登录视图。
 *
 * @param redirect resolveRedirect() 得到的回跳目标
 * @returns true 表示裸访问，登录后不跳转
 */
export function isBareAccess(redirect: string): boolean {
  return redirect === '' || redirect === '/';
}

/**
 * staleTokenURL 计算裸访问时清理地址栏遗留 `?token=` 的目标。
 *
 * 只处理裸访问（无 OIDC 参数、无有效 #qr=），避免误伤 /authorize 与扫码确认
 * 流程；只改 URL 显示，不触碰 cookie。调用方拿返回值做 history.replaceState。
 *
 * @param search location.search，例如 `?token=…`
 * @param hash location.hash，原样保留
 * @returns 新的 search+hash；无需清理时返回 null
 */
export function staleTokenURL(search: string, hash: string): string | null {
  if (hasOidcParams(search, hash)) return null;
  const params = new URLSearchParams(search);
  if (!params.has('token')) return null;
  params.delete('token');
  const query = params.toString();
  return (query ? '?' + query : '') + hash;
}

// landingView 是唯一决定渲染哪个视图的纯函数。
// authenticated 为 null/undefined 表示 /api/me 尚未返回。
/**
 * landingView 决定渲染哪个视图。
 *
 * 扫码入口优先级最高（手机确认页），其次是 OIDC 流程（登录表单），最后才按会话
 * 状态在「探测中 / 已登录状态页 / 登录表单」之间选择。
 *
 * @param search location.search
 * @param authenticated /api/me 的结果；null/undefined 表示尚未返回
 * @param hash location.hash，用于识别 #qr=<ticket>
 */
export function landingView(
  search: string,
  authenticated: boolean | null | undefined,
  hash = ''
): LandingView {
  if (hasQrFragment(search, hash)) return 'qr';
  if (hasOidcParams(search)) return 'login';
  if (authenticated === null || authenticated === undefined) return 'checking';
  return authenticated ? 'signed-in' : 'login';
}

// formatDateTime 输出本地时区的 YYYY-MM-DD HH:mm；无效时间返回破折号。
export function formatDateTime(unixSeconds: number | undefined): string {
  if (!unixSeconds || !Number.isFinite(unixSeconds) || unixSeconds <= 0) return '—';
  const d = new Date(unixSeconds * 1000);
  const pad = (n: number) => String(n).padStart(2, '0');
  return (
    d.getFullYear() +
    '-' +
    pad(d.getMonth() + 1) +
    '-' +
    pad(d.getDate()) +
    ' ' +
    pad(d.getHours()) +
    ':' +
    pad(d.getMinutes())
  );
}

// remainingMinutes 向上取整：还剩 11 分 30 秒时显示 12 分钟。
export function remainingMinutes(expiresAt: number | undefined, nowSeconds: number): number {
  if (!expiresAt || !Number.isFinite(expiresAt)) return 0;
  return Math.max(0, Math.ceil((expiresAt - nowSeconds) / 60));
}

// rememberDays 用于"记住我"会话：只显示天数，不显示倒计时。
export function rememberDays(expiresAt: number | undefined, nowSeconds: number): number {
  if (!expiresAt || !Number.isFinite(expiresAt)) return 0;
  return Math.max(0, Math.ceil((expiresAt - nowSeconds) / 86400));
}

// formatExpiry 生成"有效期至"右侧文案。
export function formatExpiry(
  expiresAt: number | undefined,
  remember: boolean,
  nowSeconds: number
): string {
  if (remember) {
    const days = rememberDays(expiresAt, nowSeconds);
    return days > 0 ? days + ' 天内免登录' : '已过期';
  }
  return formatDateTime(expiresAt) + '（还有 ' + remainingMinutes(expiresAt, nowSeconds) + ' 分钟）';
}

// isSessionExpired 只在拿到绝对到期时间时生效。
export function isSessionExpired(
  expiresAt: number | undefined,
  nowSeconds: number
): boolean {
  return !!expiresAt && Number.isFinite(expiresAt) && expiresAt <= nowSeconds;
}
