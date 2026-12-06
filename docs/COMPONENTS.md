# 登录页组件登记

本文件登记 `web/src` 中可复用的页面组件。登录页与扫码组件分文件实现，不引入 Storybook；新增组件必须同笔登记。

| 组件 | 位置 | 用途 | 关键 props | 注意事项 |
|---|---|---|---|---|
| `AuthLanding` | `web/src/App.tsx` | 视图分流：`#qr=` → 扫码确认页；带 OIDC 参数 → 登录视图；否则按 `/api/me` 决定登录 / 已登录 / 探测中 | `mode` | 分流必须发生在任何会话请求之前；参数存在时不得短路现有跳转流程 |
| `LoginPage` | `web/src/App.tsx` | 登录页外壳：「动态码」「扫码」两个 Tab，默认动态码 | `mode` | 扫码面板只在 Tab 激活时挂载，避免后台反复创建票据 |
| `TotpLoginForm` | `web/src/App.tsx` | 动态码表单与首次绑定引导，登录页与手机确认页共用 | `onSuccess` | 登录成功后只回调令牌，不自行跳转；不读取 Cookie、不展示会话信息 |
| `SignedInPage` | `web/src/App.tsx` | 已登录状态页：账号、登录时间、有效期、退出 | `mode`、`me`、`onLogout`、`onExpired` | 只展示 subject 与时间；短会话到点自动切回登录；记住我只显示天数；退出需二次确认 |
| `CheckingPage` | `web/src/App.tsx` | `/api/me` 返回前的占位 | `mode` | 仅用于裸访问，避免先闪登录表单 |
| `CardHeader` | `web/src/App.tsx` | 品牌与主题切换 | `mode` | 登录页与状态页共用，不承载会话信息 |
| `QrLoginPanel` | `web/src/qr-login.tsx` | 桌面扫码面板：创建票据、渲染二维码、订阅 SSE、一次性领取令牌 | `onToken` | SSE 只收状态字符串；过期最多自动重建 3 次；卸载/关闭页面用 `sendBeacon` 注销 |
| `QrConfirmPage` | `web/src/qr-login.tsx` | 手机确认页：检查会话、内联动态码登录、展示桌面画像、延迟 2 秒确认 | `ticket`、`renderLogin` | 登录成功后留在本页；确认按钮延迟 2 秒可点；不调用 `redirectWithToken` |
| `QrCode` | `web/src/qr-login.tsx` | 浏览器本地生成并渲染二维码（SVG） | `value`、`size` | 黑白是扫码功能要求，不走主题色；内容超出编码容量时返回 `null`，由父组件降级展示链接 |

## 最小示例

```tsx
<ConfigProvider locale={zhCN} theme={themeConfig}>
  <AntApp>
    <AuthLanding mode={mode} />
  </AntApp>
</ConfigProvider>
```

扫码确认页由 `AuthLanding` 在 URL 带 `#qr=<ticket>` 时渲染，登录表单以渲染函数注入：

```tsx
<QrConfirmPage
  ticket={qrTicket}
  renderLogin={(onSignedIn) => <TotpLoginForm onSuccess={onSignedIn} />}
/>
```

## 可访问性

- 状态页的成功图标为装饰性元素，外层容器带 `aria-hidden="true"`；「已登录」标题承担语义。
- 退出按钮使用 Ant Design `Popconfirm`，键盘可聚焦；确认按钮保持危险色与明确文案。
- 账号名与时间允许任意换行，390px 下无横向溢出。
- 二维码带 `role="img"` 与中文 `aria-label`；风险提示与状态文案均为纯文本，读屏可直接朗读。
- 确认按钮在 2 秒倒计时内为 `disabled`，文案说明原因，避免误触与连点。

## 文案约定

- 不显示 token、sessionId、Cookie 值；有效期只显示时间与剩余分钟/天数。
- 中文文案克制，不使用 emoji。
