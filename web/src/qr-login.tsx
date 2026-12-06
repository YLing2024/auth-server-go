/**
 * 扫码登录的前端组件：桌面端的二维码面板与手机端的确认页。
 *
 * 数据流刻意分成两条通道：
 * - SSE 只承载状态字符串（pending/scanned/confirmed/expired），不承载任何凭据；
 * - 会话令牌由 `GET /api/qr/token` 单独领取一次，拿到后交给调用方走既有的
 *   `redirectWithToken`，与动态码登录的后续路径完全一致。
 *
 * 二维码在浏览器本地用 `auth-logic.ts` 的最小编码器生成，不请求外部服务，
 * 也不引入新的依赖。
 */
import { useCallback, useEffect, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import {
  Alert,
  Button,
  Card,
  Checkbox,
  Descriptions,
  Result,
  Space,
  Spin,
  Typography,
  theme,
} from 'antd';
import { canAutoRefresh, qrEncode } from './auth-logic';

/* ------------------------------------------------------------------ *
 * 二维码渲染
 * ------------------------------------------------------------------ */

/**
 * QrCode 把一个字符串画成二维码。
 *
 * 深色模块用内联 SVG 路径绘制，`crispEdges` 保证整数像素对齐，避免缩放发虚。
 * 黑白是扫码识别的功能要求，不是主题色，因此在暗色模式下也保持白底黑码。
 *
 * @param value 二维码内容；超出编码器容量（约 271 字节）时返回 null，由调用方降级
 * @param size 渲染边长（CSS 像素）
 */
export function QrCode({ value, size = 196 }: { value: string; size?: number }) {
  const matrix = qrEncode(value);
  if (!matrix) return null;
  const margin = 4; // 静区 4 模块，标准要求的最小值
  const dim = matrix.length + margin * 2;
  let path = '';
  for (let y = 0; y < matrix.length; y++) {
    for (let x = 0; x < matrix.length; x++) {
      if (matrix[y][x]) path += `M${x + margin} ${y + margin}h1v1h-1z`;
    }
  }
  return (
    <svg
      className="qr-code"
      width={size}
      height={size}
      viewBox={`0 0 ${dim} ${dim}`}
      role="img"
      aria-label="扫码登录二维码"
      shapeRendering="crispEdges"
    >
      <rect width={dim} height={dim} fill="#fff" />
      <path d={path} fill="#000" />
    </svg>
  );
}

/* ------------------------------------------------------------------ *
 * 桌面端：扫码 Tab
 * ------------------------------------------------------------------ */

type QrPanelStatus =
  | 'creating'
  | 'pending'
  | 'scanned'
  | 'confirmed'
  | 'expired'
  | 'disconnected'
  | 'error';

type QrSession = { ticket: string; listenKey: string; qrContent: string };

type QrCreateResponse = {
  ticket?: string;
  listenKey?: string;
  expiresIn?: number;
  qrContent?: string;
  code?: string;
};

type QrTokenResponse = { token?: string; code?: string };

/** sendBeacon 是页面卸载时唯一可靠的注销通道；不支持时退回 keepalive fetch。 */
function closeTicketBeacon(session: { ticket: string; listenKey: string } | null): void {
  if (!session) return;
  const url =
    '/api/qr/close?ticket=' +
    encodeURIComponent(session.ticket) +
    '&listen=' +
    encodeURIComponent(session.listenKey);
  if (typeof navigator !== 'undefined' && typeof navigator.sendBeacon === 'function') {
    navigator.sendBeacon(url);
    return;
  }
  void fetch(url, { method: 'POST', keepalive: true }).catch(() => undefined);
}

type QrLoginPanelProps = {
  /** 拿到桌面的会话令牌后的回调；登录页传入既有的 redirectWithToken。 */
  onToken: (token: string) => void;
};

/**
 * QrLoginPanel 是「扫码」Tab 的内容。
 *
 * 生命周期：挂载时创建票据并连 SSE；过期后按 `canAutoRefresh` 最多自动重建 3 次；
 * 用户手动「刷新/重连」总是允许。组件卸载或 `beforeunload` 时用 sendBeacon 注销
 * 当前票据，SSE 断开本身不删票。
 *
 * @param onToken 领取到令牌后的跳转回调
 */
export function QrLoginPanel({ onToken }: QrLoginPanelProps) {
  const { token } = theme.useToken();
  const [generation, setGeneration] = useState(0);
  const [session, setSession] = useState<QrSession | null>(null);
  const [status, setStatus] = useState<QrPanelStatus>('creating');
  const [detail, setDetail] = useState('');
  const [expiresIn, setExpiresIn] = useState(120);
  const autoRefreshes = useRef(0);
  const sessionRef = useRef<QrSession | null>(null);
  const esRef = useRef<EventSource | null>(null);
  const claimingRef = useRef(false);
  const onTokenRef = useRef(onToken);

  useEffect(() => {
    onTokenRef.current = onToken;
  }, [onToken]);

  const reload = useCallback(() => {
    closeTicketBeacon(sessionRef.current);
    sessionRef.current = null;
    esRef.current?.close();
    esRef.current = null;
    setGeneration((g) => g + 1);
  }, []);

  // 每个 generation 创建一次票据并建立 SSE；清理只关连接，不删票。
  useEffect(() => {
    let disposed = false;
    let current: QrSession | null = null;
    let es: EventSource | null = null;
    claimingRef.current = false;
    setStatus('creating');
    setDetail('');
    setSession(null);
    sessionRef.current = null;

    const expire = (): void => {
      if (disposed) return;
      if (canAutoRefresh(autoRefreshes.current)) {
        autoRefreshes.current += 1;
        setGeneration((g) => g + 1);
        return;
      }
      setStatus('expired');
      setDetail('二维码已过期');
    };

    const claim = async (ticket: string, listenKey: string): Promise<void> => {
      if (claimingRef.current) return;
      claimingRef.current = true;
      try {
        const res = await fetch(
          '/api/qr/token?ticket=' +
            encodeURIComponent(ticket) +
            '&listen=' +
            encodeURIComponent(listenKey),
          { credentials: 'same-origin' }
        );
        const data = (await res.json().catch(() => ({}))) as QrTokenResponse;
        if (disposed) return;
        if (res.ok && data.token) {
          setStatus('confirmed');
          onTokenRef.current(data.token);
          return;
        }
        claimingRef.current = false;
        setStatus('disconnected');
        setDetail(
          res.status === 403
            ? '浏览器环境与生成二维码时不一致，请刷新页面重试'
            : '领取登录凭据失败，请点击重连'
        );
      } catch {
        claimingRef.current = false;
        if (!disposed) {
          setStatus('disconnected');
          setDetail('网络错误，请点击重连');
        }
      }
    };

    const connect = (ticket: string, listenKey: string): void => {
      const source = new EventSource(
        '/api/qr/events?ticket=' + encodeURIComponent(ticket) + '&listen=' + encodeURIComponent(listenKey)
      );
      es = source;
      esRef.current = source;
      source.addEventListener('pending', () => setStatus('pending'));
      source.addEventListener('scanned', () => setStatus('scanned'));
      source.addEventListener('expired', () => {
        source.close();
        expire();
      });
      source.addEventListener('confirmed', () => {
        source.close();
        void claim(ticket, listenKey);
      });
      source.onerror = () => {
        // CONNECTING 是 EventSource 的自动重连，保持现状；只有彻底关闭才提示手动重连。
        if (!disposed && source.readyState === EventSource.CLOSED) {
          setStatus('disconnected');
          setDetail('连接中断，点击重连');
        }
      };
    };

    void (async () => {
      try {
        const res = await fetch('/api/qr/create', {
          method: 'POST',
          credentials: 'same-origin',
        });
        const data = (await res.json().catch(() => ({}))) as QrCreateResponse;
        if (disposed) return;
        if (!res.ok || !data.ticket || !data.listenKey || !data.qrContent) {
          setStatus('error');
          setDetail(
            data.code === 'redis_unavailable'
              ? '登录服务暂时不可用，请稍后重试'
              : res.status === 429
                ? '尝试过于频繁，请稍后再试'
                : '二维码生成失败，请重试'
          );
          return;
        }
        current = { ticket: data.ticket, listenKey: data.listenKey, qrContent: data.qrContent };
        sessionRef.current = current;
        setSession(current);
        setExpiresIn(data.expiresIn ?? 120);
        connect(data.ticket, data.listenKey);
      } catch {
        if (!disposed) {
          setStatus('error');
          setDetail('网络错误，请重试');
        }
      }
    })();

    return () => {
      disposed = true;
      es?.close();
      if (esRef.current === es) esRef.current = null;
      // 故意不删票：SSE 断开可能是网络抖动，浏览器会自动重连。
      current = null;
    };
  }, [generation]);

  // 卸载与关闭页面时显式注销。
  useEffect(
    () => () => {
      closeTicketBeacon(sessionRef.current);
      sessionRef.current = null;
      esRef.current?.close();
      esRef.current = null;
    },
    []
  );
  useEffect(() => {
    const onUnload = (): void => closeTicketBeacon(sessionRef.current);
    window.addEventListener('beforeunload', onUnload);
    return () => window.removeEventListener('beforeunload', onUnload);
  }, []);

  const qr = session ? <QrCode value={session.qrContent} /> : null;

  return (
    <div className="qr-panel">
      <div className="qr-stage">
        {status === 'creating' ? <Spin /> : null}
        {qr}
        {session && !qr ? (
          <Alert
            type="info"
            showIcon={false}
            message="二维码内容过长，请复制链接到手机打开"
            description={
              <Typography.Paragraph copyable style={{ marginBottom: 0, wordBreak: 'break-all' }}>
                {session.qrContent}
              </Typography.Paragraph>
            }
          />
        ) : null}
      </div>

      {status === 'pending' ? (
        <Typography.Text type="secondary" className="qr-hint">
          打开手机相机或扫码工具，扫描二维码并确认
        </Typography.Text>
      ) : null}
      {status === 'scanned' ? (
        <Alert type="success" showIcon={false} message="已扫码，请在手机上确认" />
      ) : null}
      {status === 'confirmed' ? (
        <Alert type="success" showIcon={false} message="登录成功，正在跳转" />
      ) : null}
      {status === 'expired' || status === 'disconnected' || status === 'error' ? (
        <Alert
          type={status === 'expired' ? 'warning' : 'error'}
          showIcon={false}
          message={detail}
          action={
            <Button size="small" onClick={reload}>
              {status === 'expired' ? '刷新二维码' : '重连'}
            </Button>
          }
        />
      ) : null}

      <Typography.Text type="secondary" className="qr-hint">
        二维码 {expiresIn} 秒内有效；也可以切回「动态码」用验证器登录
      </Typography.Text>
      {session ? (
        <Typography.Paragraph className="qr-secret" style={{ color: token.colorTextTertiary }}>
          请勿把二维码截图发给他人
        </Typography.Paragraph>
      ) : null}
    </div>
  );
}

/* ------------------------------------------------------------------ *
 * 手机端：扫码确认页
 * ------------------------------------------------------------------ */

type QrConfirmPhase = 'checking' | 'login' | 'ready' | 'confirming' | 'done' | 'error';

type QrScanResponse = {
  status?: string;
  desktop?: { ua?: string; ip?: string; location?: string };
  expiresIn?: number;
  code?: string;
};

type QrConfirmResponse = { status?: string; code?: string };

type MeResponse = { authenticated?: boolean };

type QrConfirmPageProps = {
  /** fragment 中解析出的票据。 */
  ticket: string;
  /**
   * 未登录时内联渲染的登录表单；登录成功后把令牌交给 onSignedIn，
   * 页面留在原地继续扫码确认，绝不跳走。
   */
  renderLogin: (onSignedIn: (token: string) => void) => ReactNode;
};

/**
 * QrConfirmPage 是手机扫码后的确认页（URL 带 `#qr=<ticket>`）。
 *
 * 它先判断手机是否已登录；未登录时内联展示动态码表单，登录成功仍留在本页。
 * 扫码成功后展示桌面设备画像与风险提示，确认按钮延迟 2 秒才可点击，防止误触。
 *
 * @param ticket 票据
 * @param renderLogin 内联登录表单渲染函数
 */
export function QrConfirmPage({ ticket, renderLogin }: QrConfirmPageProps) {
  const { token } = theme.useToken();
  const [phase, setPhase] = useState<QrConfirmPhase>('checking');
  const [desktop, setDesktop] = useState<{ ua: string; ip: string; location: string } | null>(null);
  const [expiresIn, setExpiresIn] = useState<number | null>(null);
  const [remember, setRemember] = useState(false);
  const [error, setError] = useState('');
  const [canConfirm, setCanConfirm] = useState(false);
  const sessionToken = useRef<string | null>(null);

  const scan = useCallback(
    async (inlineToken?: string) => {
      setPhase('checking');
      setError('');
      const url =
        '/api/qr/scan?ticket=' +
        encodeURIComponent(ticket) +
        (inlineToken ? '&token=' + encodeURIComponent(inlineToken) : '');
      try {
        const res = await fetch(url, { method: 'POST', credentials: 'same-origin' });
        const data = (await res.json().catch(() => ({}))) as QrScanResponse;
        if (res.ok && data.status === 'scanned') {
          sessionToken.current = inlineToken ?? null;
          setDesktop({
            ua: data.desktop?.ua ?? '',
            ip: data.desktop?.ip ?? '',
            location: data.desktop?.location ?? '',
          });
          setExpiresIn(data.expiresIn ?? null);
          setPhase('ready');
          return;
        }
        if (res.status === 401) {
          setPhase('login');
          return;
        }
        if (res.status === 409 && data.code === 'already_confirmed') {
          setPhase('done');
          return;
        }
        setError(
          res.status === 410
            ? '二维码已过期，请回到电脑上刷新后重新扫码'
            : '扫码失败，请重试'
        );
        setPhase('error');
      } catch {
        setError('网络错误，请重试');
        setPhase('error');
      }
    },
    [ticket]
  );

  // 首次进入：先看手机是否已有会话，已登录直接扫码，否则内联登录。
  useEffect(() => {
    let alive = true;
    fetch('/api/me', { credentials: 'same-origin', headers: { Accept: 'application/json' } })
      .then(async (res) => {
        const data = (await res.json().catch(() => ({}))) as MeResponse;
        if (!alive) return;
        if (res.ok && data.authenticated === true) {
          void scan();
        } else {
          setPhase('login');
        }
      })
      .catch(() => {
        if (alive) setPhase('login');
      });
    return () => {
      alive = false;
    };
  }, [scan]);

  // 确认按钮的 2 秒防误触；离开 ready 状态时复位。
  useEffect(() => {
    if (phase !== 'ready') {
      setCanConfirm(false);
      return;
    }
    setCanConfirm(false);
    const timer = window.setTimeout(() => setCanConfirm(true), 2000);
    return () => window.clearTimeout(timer);
  }, [phase]);

  async function confirm(): Promise<void> {
    setPhase('confirming');
    setError('');
    const base = '/api/qr/confirm?ticket=' + encodeURIComponent(ticket);
    const url = sessionToken.current
      ? base + '&token=' + encodeURIComponent(sessionToken.current)
      : base;
    try {
      const res = await fetch(url, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ remember }),
      });
      const data = (await res.json().catch(() => ({}))) as QrConfirmResponse;
      if (res.ok && data.status === 'confirmed') {
        setPhase('done');
        return;
      }
      setError(
        res.status === 410
          ? '二维码已过期，请回到电脑上刷新后重新扫码'
          : res.status === 409
            ? '该二维码状态已变化，请回到电脑查看'
            : '确认失败，请重试'
      );
      setPhase(res.status === 409 || res.status === 410 ? 'error' : 'ready');
    } catch {
      setError('网络错误，请重试');
      setPhase('ready');
    }
  }

  return (
    <div
      className="auth-root"
      style={{ background: token.colorBgLayout, color: token.colorText }}
    >
      <Card className="auth-card" bordered>
        <Typography.Title level={4} style={{ marginTop: 0 }}>
          扫码确认登录
        </Typography.Title>
        <Typography.Text type="secondary" style={{ display: 'block', marginBottom: 20 }}>
          Single Sign-On
        </Typography.Text>

        {phase === 'checking' ? (
          <div className="auth-loading">
            <Spin />
          </div>
        ) : null}

        {phase === 'login' ? (
          <Space direction="vertical" size={16} style={{ width: '100%' }}>
            <Alert
              type="info"
              showIcon={false}
              message="请先用验证器登录，登录后会继续本次扫码确认"
            />
            {renderLogin((inlineToken) => {
              void scan(inlineToken);
            })}
          </Space>
        ) : null}

        {(phase === 'ready' || phase === 'confirming') && desktop ? (
          <Space direction="vertical" size={16} style={{ width: '100%' }}>
            <Alert
              type="warning"
              showIcon={false}
              message="如果不是你本人操作，请拒绝"
            />
            <Descriptions column={1} size="small" bordered>
              <Descriptions.Item label="设备">
                {desktop.ua || '未知设备'}
              </Descriptions.Item>
              <Descriptions.Item label="IP">{desktop.ip || '—'}</Descriptions.Item>
              <Descriptions.Item label="归属地">{desktop.location || '未知'}</Descriptions.Item>
            </Descriptions>
            <Checkbox checked={remember} onChange={(e) => setRemember(e.target.checked)}>
              7 天内免登录
            </Checkbox>
            {error ? <Alert type="error" showIcon={false} message={error} /> : null}
            <Button
              type="primary"
              block
              size="large"
              disabled={!canConfirm || phase === 'confirming'}
              loading={phase === 'confirming'}
              onClick={() => {
                void confirm();
              }}
            >
              {phase === 'confirming'
                ? '确认中…'
                : canConfirm
                  ? '确认登录'
                  : '确认登录（2 秒后可点）'}
            </Button>
            {expiresIn !== null ? (
              <Typography.Text type="secondary" style={{ textAlign: 'center' }}>
                二维码剩余 {expiresIn} 秒
              </Typography.Text>
            ) : null}
          </Space>
        ) : null}

        {phase === 'done' ? (
          <Result status="success" title="已确认" subTitle="已确认，请回到电脑继续" />
        ) : null}

        {phase === 'error' ? (
          <Space direction="vertical" size={16} style={{ width: '100%' }}>
            <Alert type="error" showIcon={false} message={error} />
            <Button
              block
              onClick={() => {
                void scan(sessionToken.current ?? undefined);
              }}
            >
              重新检测
            </Button>
          </Space>
        ) : null}
      </Card>
    </div>
  );
}
