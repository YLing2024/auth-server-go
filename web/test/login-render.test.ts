// 登录页「先画 loading 再算指纹」的单测。
// App.tsx 是 TSX，node --test 不能直接载入，这里借项目已有的 vite 做一次 SSR 转换，
// 再对导出的 yieldToPaint 打桩 requestAnimationFrame，确认它确实按帧让出。
// 依赖：vite（web 的 devDependency）与最小浏览器桩；不渲染 React 组件。

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';

const WEB_ROOT = fileURLToPath(new URL('..', import.meta.url));

type GlobalBag = Record<string, unknown>;

/** 载入 App.tsx 顶层会解析回跳与主题，先补最小的 location/window/document 桩。 */
function installBrowserStubs(): () => void {
  const globals = globalThis as unknown as GlobalBag;
  const saved = new Map<string, PropertyDescriptor | undefined>();
  const define = (key: string, value: unknown): void => {
    saved.set(key, Object.getOwnPropertyDescriptor(globalThis, key));
    Object.defineProperty(globalThis, key, {
      configurable: true,
      writable: true,
      value,
    });
  };

  const location = {
    search: '',
    hash: '',
    href: 'http://localhost/',
    origin: 'http://localhost',
  };
  define('location', location);
  define('window', {
    location,
    addEventListener() {},
    removeEventListener() {},
    matchMedia: () => ({
      matches: false,
      addEventListener() {},
      removeEventListener() {},
    }),
  });
  define('document', {
    documentElement: { dataset: {} },
    querySelector: () => null,
    createElement: () => ({ style: {} }),
    addEventListener() {},
  });
  define('localStorage', {
    getItem: () => null,
    setItem() {},
    removeItem() {},
  });

  return () => {
    for (const [key, descriptor] of saved) {
      if (descriptor) Object.defineProperty(globalThis, key, descriptor);
      else delete globals[key];
    }
  };
}

test('yieldToPaint：通过 requestAnimationFrame 让出渲染后再继续', async () => {
  const restoreBrowser = installBrowserStubs();
  const { createServer } = await import('vite');
  const server = await createServer({
    root: WEB_ROOT,
    server: { middlewareMode: true, hmr: false },
    appType: 'custom',
    logLevel: 'silent',
  });
  const originalRaf = globalThis.requestAnimationFrame;
  try {
    const { yieldToPaint } = (await server.ssrLoadModule('/src/App.tsx')) as {
      yieldToPaint?: () => Promise<void>;
    };
    assert.equal(typeof yieldToPaint, 'function', 'App.tsx 必须导出 yieldToPaint');
    if (!yieldToPaint) throw new Error('missing yieldToPaint');

    let frames = 0;
    globalThis.requestAnimationFrame = (callback: FrameRequestCallback): number => {
      frames += 1;
      callback(0);
      return frames;
    };

    await yieldToPaint();
    // 换成同步继续（或 setTimeout）时 rAF 不会被调用，这条断言会红。
    assert.ok(frames >= 1, 'yieldToPaint 必须等 requestAnimationFrame，而不是立即继续');
  } finally {
    globalThis.requestAnimationFrame = originalRaf;
    await server.close();
    restoreBrowser();
  }
});
