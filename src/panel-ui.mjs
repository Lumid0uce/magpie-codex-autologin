export function renderPanelHtml(panelToken, port) {
  const safeToken = JSON.stringify(panelToken)
  const safeBase = JSON.stringify(`http://127.0.0.1:${port}`)

  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ChatGPT 2FA 自动登录</title>
<style>
  :root {
    --bg: #141417;
    --card: #1b1b20;
    --pane: #1b1b20;
    --fg: #ececef;
    --fg-2: #c4c4cc;
    --muted: #8b8b96;
    --faint: #5e5e68;
    --line: rgba(255, 255, 255, 0.09);
    --accent: #90a4ff;
    --accent-soft: rgba(144, 164, 255, 0.14);
    --accent-fg: #12131a;
    --green: #34d399;
    --red: #f87171;
    --amber: #fbbf24;
    --font: system-ui, -apple-system, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
    --code: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    --surface: color-mix(in srgb, var(--fg) 4%, transparent);
    --surface-hover: color-mix(in srgb, var(--fg) 7.5%, transparent);
    --field-bg: color-mix(in srgb, var(--fg) 3%, transparent);
  }
  * { box-sizing: border-box; }
  html, body {
    margin: 0;
    padding: 0;
    background: transparent;
    overflow: hidden;
    -webkit-font-smoothing: antialiased;
  }
  body {
    font: 12.5px/1.5 var(--font);
    color: var(--fg);
    padding: 12px 14px 10px;
  }
  .stack { display: flex; flex-direction: column; gap: 10px; }
  .hint { color: var(--muted); font-size: 11.5px; margin: 0; }

  /* Magpie-style inset field */
  textarea {
    width: 100%;
    min-height: 82px;
    resize: vertical;
    padding: 8px 10px;
    border-radius: 7px;
    border: 1px solid var(--line);
    background: var(--field-bg);
    color: var(--fg);
    font: 12px/1.5 var(--code);
    outline: none;
    transition: border-color 0.14s ease, background 0.14s ease;
  }
  textarea:hover { border-color: color-mix(in srgb, var(--fg) 18%, transparent); }
  textarea:focus {
    border-color: var(--accent);
    background: color-mix(in srgb, var(--fg) 4.5%, transparent);
  }
  textarea.dragover {
    border-color: var(--accent);
    border-style: dashed;
    background: var(--accent-soft);
  }
  textarea::placeholder { color: var(--faint); }

  /* Action toolbar */
  .toolbar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px;
  }
  .grow { flex: 1; min-width: 8px; }

  /* Magpie-style segmented pill control (replaces ugly native <select>) */
  .seg {
    display: inline-flex;
    align-items: center;
    padding: 2px;
    border-radius: 7px;
    background: var(--surface);
    border: 1px solid var(--line);
    gap: 2px;
  }
  .seg button {
    height: 23px;
    padding: 0 9px;
    border: 0;
    border-radius: 5px;
    background: transparent;
    color: var(--muted);
    font: 11.5px/1 var(--font);
    cursor: pointer;
    transition: background 0.12s ease, color 0.12s ease;
  }
  .seg button:hover:not(.on) { color: var(--fg); }
  .seg button.on {
    background: color-mix(in srgb, var(--fg) 12%, transparent);
    color: var(--fg);
    font-weight: 500;
  }
  .seg.mini button {
    height: 21px;
    padding: 0 8px;
    font-size: 11px;
  }

  /* Magpie-style flat buttons */
  .btn {
    height: 27px;
    padding: 0 11px;
    border-radius: 7px;
    border: 1px solid var(--line);
    background: var(--surface);
    color: var(--fg-2);
    font: 12px/1 var(--font);
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 5px;
    white-space: nowrap;
    transition: background 0.12s ease, border-color 0.12s ease, color 0.12s ease, opacity 0.12s ease;
  }
  .btn:hover:not(:disabled) {
    background: var(--surface-hover);
    border-color: color-mix(in srgb, var(--fg) 20%, transparent);
    color: var(--fg);
  }
  .btn:disabled { opacity: 0.4; cursor: not-allowed; }
  .btn.primary {
    background: var(--accent);
    border-color: transparent;
    color: var(--accent-fg);
    font-weight: 500;
  }
  .btn.primary:hover:not(:disabled) {
    background: color-mix(in srgb, var(--accent) 90%, white 10%);
    border-color: transparent;
    color: var(--accent-fg);
  }
  .btn.accent-soft {
    background: var(--accent-soft);
    border-color: color-mix(in srgb, var(--accent) 32%, transparent);
    color: var(--accent);
  }
  .btn.accent-soft:hover:not(:disabled) {
    background: color-mix(in srgb, var(--accent) 22%, transparent);
    color: var(--accent);
  }

  /* Magpie-style bare text action links */
  .link {
    height: auto;
    padding: 2px 5px;
    border: 0;
    border-radius: 4px;
    background: transparent;
    color: var(--fg-2);
    font: 11.5px/1.2 var(--font);
    cursor: pointer;
    transition: color 0.12s ease, background 0.12s ease;
  }
  .link:hover:not(:disabled) {
    color: var(--fg);
    background: var(--surface);
  }
  .link:disabled { opacity: 0.4; cursor: not-allowed; }
  .link.accent { color: var(--accent); }
  .link.accent:hover:not(:disabled) { background: var(--accent-soft); color: var(--accent); }
  .link.danger { color: var(--muted); }
  .link.danger:hover:not(:disabled) { color: var(--red); background: color-mix(in srgb, var(--red) 10%, transparent); }
  .link.muted { color: var(--muted); }
  .link.on { color: var(--accent); background: var(--accent-soft); }

  /* Magpie-style custom checkboxes */
  .checks {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 14px;
  }
  label.chk {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    cursor: pointer;
    color: var(--fg-2);
    font-size: 12px;
    user-select: none;
  }
  label.chk:hover { color: var(--fg); }
  label.chk input[type="checkbox"] {
    appearance: none;
    -webkit-appearance: none;
    width: 14px;
    height: 14px;
    margin: 0;
    border-radius: 3.5px;
    border: 1px solid color-mix(in srgb, var(--fg) 26%, transparent);
    background: var(--field-bg);
    display: grid;
    place-items: center;
    cursor: pointer;
    transition: background 0.12s ease, border-color 0.12s ease;
  }
  label.chk input[type="checkbox"]:hover {
    border-color: color-mix(in srgb, var(--fg) 42%, transparent);
  }
  label.chk input[type="checkbox"]:checked {
    background: var(--accent);
    border-color: var(--accent);
  }
  label.chk input[type="checkbox"]:checked::after {
    content: "";
    width: 8px;
    height: 5px;
    border-left: 1.7px solid var(--accent-fg);
    border-bottom: 1.7px solid var(--accent-fg);
    transform: rotate(-45deg) translate(0.5px, -0.5px);
  }

  /* Banners */
  .banner {
    padding: 7px 10px;
    border-radius: 7px;
    font-size: 11.5px;
    line-height: 1.45;
    border: 1px solid var(--line);
    background: var(--surface);
    color: var(--fg-2);
  }
  .banner.ok {
    background: color-mix(in srgb, var(--green) 10%, transparent);
    border-color: color-mix(in srgb, var(--green) 28%, transparent);
    color: var(--green);
  }
  .banner.err {
    background: color-mix(in srgb, var(--red) 10%, transparent);
    border-color: color-mix(in srgb, var(--red) 28%, transparent);
    color: var(--red);
  }
  .banner.busy {
    background: color-mix(in srgb, var(--amber) 10%, transparent);
    border-color: color-mix(in srgb, var(--amber) 28%, transparent);
    color: var(--amber);
  }

  /* Magpie-style hairline account list */
  .list-wrap {
    border-top: 1px solid var(--line);
    padding-top: 9px;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .list-head {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px;
  }
  .list-meta {
    font-size: 11px;
    color: var(--muted);
  }
  .rows {
    display: flex;
    flex-direction: column;
  }
  .acct {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 6px 6px;
    border-top: 1px solid color-mix(in srgb, var(--line) 75%, transparent);
    border-radius: 0;
    min-width: 0;
    transition: background 0.1s ease;
  }
  .acct:first-child { border-top: 0; }
  .acct:hover {
    background: var(--surface);
    border-radius: 6px;
  }
  .dot {
    width: 6.5px;
    height: 6.5px;
    border-radius: 50%;
    flex: none;
    background: var(--faint);
  }
  .dot.ok { background: var(--green); }
  .dot.lapsed { background: var(--red); }
  .dot.busy, .dot.warn { background: var(--amber); }

  .acct-main { flex: 1; min-width: 0; }
  .acct-top {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }
  .email {
    font-size: 12px;
    font-weight: 500;
    color: var(--fg);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .plan {
    font-size: 11px;
    color: var(--muted);
  }
  .pill {
    font-size: 10.5px;
    line-height: 1.25;
    padding: 1px 6px;
    border-radius: 99px;
    border: 1px solid var(--line);
    color: var(--muted);
    background: var(--surface);
  }
  .pill.vault {
    color: var(--green);
    background: color-mix(in srgb, var(--green) 11%, transparent);
    border-color: color-mix(in srgb, var(--green) 26%, transparent);
  }
  .pill.mail {
    color: var(--accent);
    background: var(--accent-soft);
    border-color: color-mix(in srgb, var(--accent) 28%, transparent);
  }
  .pill.lapsed {
    color: var(--red);
    background: color-mix(in srgb, var(--red) 11%, transparent);
    border-color: color-mix(in srgb, var(--red) 28%, transparent);
  }
  .pill.warn {
    color: var(--amber);
    background: color-mix(in srgb, var(--amber) 11%, transparent);
    border-color: color-mix(in srgb, var(--amber) 28%, transparent);
  }
  .acct-sub {
    font-size: 11px;
    color: var(--muted);
    margin-top: 1px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .acct-actions {
    display: flex;
    align-items: center;
    gap: 2px;
    flex: none;
  }
  .tag-none {
    font-size: 11px;
    color: var(--faint);
    padding-right: 4px;
  }
</style>
</head>
<body>
<div class="stack" id="root">
  <textarea id="triplets" placeholder="每行一个：邮箱 + 密码 + 2FA + 邮箱验证地址（第4列可选，触发邮箱验证码时才请求；分隔符自动识别：———— / ---- / —— / -- / 空格 / Tab / 逗号 / 分号 / 竖线）&#10;例如：abc789@test.com----密码----2fa&#10;或：abc789@test.com----密码----2fa----邮箱验证地址&#10;或：abc789@test.com----密码----clientId----refreshToken" spellcheck="false"></textarea>
  <div id="detectHint" class="hint" hidden></div>
  <input type="file" id="fileImport" accept=".txt,.csv,.json,text/plain" hidden>

  <div class="toolbar">
    <div class="seg" role="radiogroup" aria-label="无痕登录模式">
      <button type="button" id="modeAutofill" class="on" title="独立无痕窗口自动填邮箱、密码和实时 6 位 2FA，仅在遇到人机验证或邮箱码时停下来等你点过">自动填表无痕</button>
      <button type="button" id="modeManual" title="纯手动无痕窗口（不自动填表、无调试端口，最低风控），仅提供剪贴板辅助按钮">纯手动无痕</button>
    </div>
    <button type="button" class="btn primary" id="btnLogin">无痕登录并导入</button>
    <button type="button" class="btn" id="btnSave">仅保存凭据</button>
    <button type="button" class="btn" id="btnFixAll">一键补登掉线号</button>
  </div>

  <div class="checks">
    <label class="chk">
      <input type="checkbox" id="chkAutoRelogin" checked>
      <span>掉登录态自动无痕重登</span>
    </label>
    <label class="chk">
      <input type="checkbox" id="chkEnding">
      <span>即将到期提前重登</span>
    </label>
    <span class="grow"></span>
    <span class="list-meta">DPAPI 加密 · 独立无痕</span>
  </div>

  <div id="busyBanner" class="banner busy" hidden>
    <div id="busyText"></div>
    <div class="toolbar" style="margin-top:6px">
      <button type="button" class="btn" id="btnCopyEmail">复制邮箱</button>
      <button type="button" class="btn" id="btnCopyPass">复制密码</button>
      <button type="button" class="btn accent-soft" id="btnCopyTotp">复制 6 位 2FA</button>
      <button type="button" class="btn accent-soft" id="btnCopyEmailCode" hidden>获取并复制邮箱码</button>
    </div>
  </div>
  <div id="exportBanner" class="banner" hidden>
    <div id="exportText"></div>
    <div class="toolbar" style="margin-top:6px">
      <button type="button" class="btn primary" id="btnExportFile">导出为 .txt 文件</button>
      <button type="button" class="btn" id="btnExportCopy">复制全部三元组</button>
      <button type="button" class="link muted" id="btnExportCancel">取消</button>
    </div>
  </div>
  <div id="msgBanner" class="banner" hidden></div>

  <div class="list-wrap">
    <div class="list-head">
      <div class="seg mini" id="filterSeg">
        <button type="button" data-filter="all" class="on">全部</button>
        <button type="button" data-filter="lapsed">已掉线</button>
        <button type="button" data-filter="vault">已托管</button>
      </div>
      <span class="grow"></span>
      <button type="button" class="link muted" id="btnImportFile" title="从 .txt / .json 文件载入 账号----密码----2FA">导入文件</button>
      <button type="button" class="link muted" id="btnExport" title="导出已托管的 账号----密码----2FA（用于备份或发给朋友独立登录，互不顶号）">导出</button>
      <button type="button" class="link muted" id="btnMask" title="隐藏邮箱前缀，方便截图或录屏">打码</button>
      <button type="button" class="link muted" id="btnRefresh">刷新</button>
    </div>
    <div id="accounts" class="rows"></div>
  </div>
</div>

<script>
(() => {
  const TOKEN = ${safeToken};
  const BASE = ${safeBase};

  function applyTheme(th) {
    if (!th || typeof th !== "object") return;
    document.documentElement.dataset.theme = th.dark ? "dark" : "light";
    document.documentElement.style.colorScheme = th.dark ? "dark" : "light only";
    const tokens = th.tokens || {};
    for (const [k, v] of Object.entries(tokens)) {
      if (v) document.documentElement.style.setProperty("--" + k, v);
    }
  }

  // Initial theme from Magpie bridge via URL hash
  try {
    if (location.hash.length > 1) {
      applyTheme(JSON.parse(decodeURIComponent(location.hash.slice(1))));
    }
  } catch {}

  // Live theme sync whenever user switches dark/light mode or accent color in Magpie
  window.addEventListener("message", (ev) => {
    const m = ev.data;
    if (m && m.magpie === 1 && m.event === "theme" && m.data) {
      applyTheme(m.data);
    }
  });

  // Keep Magpie parent iframe height synced cleanly
  let lastH = -1;
  function sendHeight() {
    const h = Math.ceil(document.documentElement.scrollHeight || document.body.scrollHeight || 0);
    if (h > 0 && h !== lastH) {
      lastH = h;
      parent.postMessage({ magpie: 1, method: "size", params: { height: h } }, "*");
    }
  }
  if (typeof ResizeObserver !== "undefined") {
    new ResizeObserver(sendHeight).observe(document.body);
  }
  window.addEventListener("load", sendHeight);
  setTimeout(sendHeight, 50);

  const $ = (id) => document.getElementById(id);
  const tripletsEl = $("triplets");
  const detectHint = $("detectHint");
  const modeAutofillBtn = $("modeAutofill");
  const modeManualBtn = $("modeManual");
  const btnLogin = $("btnLogin");
  const btnSave = $("btnSave");
  const btnFixAll = $("btnFixAll");
  const btnRefresh = $("btnRefresh");
  const btnMask = $("btnMask");
  const btnImportFile = $("btnImportFile");
  const fileImport = $("fileImport");
  const btnExport = $("btnExport");
  const exportBanner = $("exportBanner");
  const exportText = $("exportText");
  const btnExportFile = $("btnExportFile");
  const btnExportCopy = $("btnExportCopy");
  const btnExportCancel = $("btnExportCancel");
  const chkAutoRelogin = $("chkAutoRelogin");
  const chkEnding = $("chkEnding");
  const busyBanner = $("busyBanner");
  const busyText = $("busyText");
  const btnCopyEmail = $("btnCopyEmail");
  const btnCopyPass = $("btnCopyPass");
  const btnCopyTotp = $("btnCopyTotp");
  const btnCopyEmailCode = $("btnCopyEmailCode");
  const msgBanner = $("msgBanner");
  const accountsEl = $("accounts");
  const filterBtns = Array.from(document.querySelectorAll("#filterSeg button"));

  let currentMode = "autofill";
  let currentFilter = "all";
  let maskEmails = false;
  let showExportBar = false;
  let lastData = null;
  let pollTimer = null;
  let confirmDeleteEmail = "";
  let wasBusy = false;
  let postBusyRefreshed = false;

  function setModeUI(mode) {
    currentMode = mode === "manual" ? "manual" : "autofill";
    modeAutofillBtn.classList.toggle("on", currentMode === "autofill");
    modeManualBtn.classList.toggle("on", currentMode === "manual");
  }

  function formatEmail(raw) {
    const s = String(raw || "");
    if (!maskEmails) return s;
    const parts = s.split(" · ");
    const addr = parts[0];
    const at = addr.indexOf("@");
    const masked = at > 2 ? addr.slice(0, 2) + "***" + addr.slice(at) : "***" + (at >= 0 ? addr.slice(at) : "");
    return parts.length > 1 ? masked + " · " + parts.slice(1).join(" · ") : masked;
  }

  function showMsg(text, kind, action) {
    if (!text) {
      msgBanner.hidden = true;
      msgBanner.replaceChildren();
      sendHeight();
      return;
    }
    msgBanner.className = "banner" + (kind ? " " + kind : "");
    msgBanner.replaceChildren();
    const span = document.createElement("span");
    span.textContent = text;
    msgBanner.append(span);
    if (action && action.label && typeof action.onClick === "function") {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "link accent";
      btn.style.marginLeft = "6px";
      btn.textContent = action.label;
      btn.onclick = action.onClick;
      msgBanner.append(btn);
    }
    msgBanner.hidden = false;
    sendHeight();
  }

  function updateExportBar() {
    const rows = Array.isArray(lastData?.accounts) ? lastData.accounts : [];
    const vaultCount = rows.filter((r) => r.hasVault).length;
    btnExport.disabled = vaultCount === 0;
    btnExport.classList.toggle("on", showExportBar && vaultCount > 0);
    if (!showExportBar || vaultCount === 0) {
      showExportBar = false;
      exportBanner.hidden = true;
      sendHeight();
      return;
    }
    exportText.textContent =
      "将从本机 DPAPI 解密并导出全部 " + vaultCount + " 个已托管账号（保留原始 2FA / 邮箱取码链接 / Outlook OAuth 字段）。" +
      "发给朋友或迁移电脑时，请对方导入后各自无痕登录，拿独立登录态就不会互相顶号。";
    exportBanner.hidden = false;
    sendHeight();
  }

  async function apiGet(path) {
    const res = await fetch(BASE + path, { method: "GET" });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
    return data;
  }

  async function apiPost(path, body) {
    const res = await fetch(BASE + path, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Panel-Token": TOKEN,
      },
      body: JSON.stringify(body || {}),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
    return data;
  }

  function renderStatus(data) {
    lastData = data;
    const cfg = data.config || {};
    chkAutoRelogin.checked = cfg.autoRelogin !== false;
    chkEnding.checked = Boolean(cfg.reloginOnEnding);
    if (!tripletsEl.value) {
      setModeUI(cfg.autoFill === false ? "manual" : "autofill");
    }

    const rows = Array.isArray(data.accounts) ? data.accounts : [];
    const active = data.activeLock;
    const queueCount = Number(data.queueCount || 0);
    if (active && active.email) {
      wasBusy = true;
      postBusyRefreshed = false;
      const activeRow = rows.find((r) => r.email === active.email);
      const hasMailApi = Boolean(activeRow && (activeRow.hasEmailCodeUrl || activeRow.hasMsOauth));
      const modeTag = cfg.autoFill === false
        ? "【纯手动模式：不会自动填表，如需自动填请点上方「自动填表无痕」】"
        : (hasMailApi
            ? "【自动填表模式：自动填邮箱 / 密码 / 2FA；如最后触发邮箱验证才按需拉取邮箱码】"
            : "【自动填表模式：正在自动填邮箱 / 密码 / 6位 2FA】");
      busyText.textContent =
        "正在为 " + formatEmail(active.email) + " 拉起无痕窗口登录… " + modeTag +
        (queueCount > 0 ? "（队列还有 " + queueCount + " 个等待）" : "") +
        " 如出现人机验证、未配置接码的邮箱验证或工作空间选择，请在无痕窗口中手动完成。";
      btnCopyTotp.hidden = Boolean(activeRow && activeRow.hasVault && activeRow.hasTotp === false);
      btnCopyEmailCode.hidden = !hasMailApi;
      busyBanner.hidden = false;
      startPolling();
    } else {
      busyBanner.hidden = true;
      btnCopyEmailCode.hidden = true;
      if (wasBusy && !postBusyRefreshed) {
        wasBusy = false;
        postBusyRefreshed = true;
        showMsg("无痕登录队列已完成；若上方 Magpie 原生 ChatGPT 账号列表未自动刷新，请点右上角 ↻ 或关闭重开弹窗。", "ok");
        startPolling();
        setTimeout(() => refresh(true), 250);
      } else if (!data.refreshing) {
        stopPolling();
      } else {
        startPolling();
      }
    }

    const vaultCount = rows.filter((r) => r.hasVault).length;
    const lapsedCount = rows.filter((r) => r.isLapsed).length;
    const lapsedVaultCount = rows.filter((r) => r.isLapsed && r.hasVault).length;

    for (const b of filterBtns) {
      const f = b.dataset.filter;
      b.classList.toggle("on", f === currentFilter);
      if (f === "all") b.textContent = "全部 " + rows.length;
      else if (f === "lapsed") b.textContent = "已掉线 " + lapsedCount;
      else if (f === "vault") b.textContent = "已托管 " + vaultCount;
    }

    btnFixAll.textContent = lapsedVaultCount > 0 ? ("一键补登掉线号 (" + lapsedVaultCount + ")") : "一键补登掉线号";
    btnFixAll.disabled = lapsedVaultCount === 0;
    btnFixAll.className = lapsedVaultCount > 0 ? "btn accent-soft" : "btn";
    updateExportBar();

    const visible = rows.filter((r) => {
      if (currentFilter === "lapsed") return r.isLapsed;
      if (currentFilter === "vault") return r.hasVault;
      return true;
    });

    accountsEl.replaceChildren();
    if (visible.length === 0) {
      const empty = document.createElement("div");
      empty.className = "hint";
      empty.style.padding = "6px 2px";
      empty.textContent =
        currentFilter === "vault"
          ? "还没有保存 2FA 凭据的账号，在上方粘贴 账号----密码----2FA 即可托管。"
          : currentFilter === "lapsed"
            ? "当前没有掉线的 ChatGPT 账号。"
            : "暂无账号，在上方粘贴 账号----密码----2FA 即可开始。";
      accountsEl.append(empty);
      sendHeight();
      return;
    }

    for (const r of visible) {
      const row = document.createElement("div");
      row.className = "acct";

      const isBusy = Boolean(active && active.email === r.email);
      const dot = document.createElement("span");
      dot.className = "dot " + (isBusy ? "busy" : r.isLapsed ? "lapsed" : r.inCodex ? "ok" : "warn");
      row.append(dot);

      const main = document.createElement("div");
      main.className = "acct-main";

      const top = document.createElement("div");
      top.className = "acct-top";

      const em = document.createElement("span");
      em.className = "email";
      em.textContent = formatEmail(r.displayUser || r.email);
      top.append(em);

      if (r.plan) {
        const pc = document.createElement("span");
        pc.className = "plan";
        pc.textContent = r.plan === "team" ? "ChatGPT Team" : r.plan === "plus" ? "ChatGPT Plus" : r.plan;
        top.append(pc);
      }
      if (r.hasVault && r.hasTotp !== false) {
        const vc = document.createElement("span");
        vc.className = "pill vault";
        vc.textContent = "已存 2FA";
        top.append(vc);
      }
      if (r.hasVault && r.hasEmailCodeUrl) {
        const mc = document.createElement("span");
        mc.className = "pill mail";
        mc.textContent = "邮箱接码";
        top.append(mc);
      }
      if (r.hasVault && r.hasMsOauth) {
        const oc = document.createElement("span");
        oc.className = "pill mail";
        oc.textContent = "Outlook接码";
        top.append(oc);
      }
      if (r.isLapsed) {
        const lc = document.createElement("span");
        lc.className = "pill lapsed";
        lc.textContent = "已掉线";
        top.append(lc);
      } else if (!r.inCodex) {
        const nc = document.createElement("span");
        if (!data.hasCodexSnapshot && data.refreshing) {
          nc.className = "pill";
          nc.textContent = "同步中…";
        } else {
          nc.className = "pill warn";
          nc.textContent = "未入池";
        }
        top.append(nc);
      }
      if (r.paused) {
        const sc = document.createElement("span");
        sc.className = "pill warn";
        sc.textContent = "重试已暂停";
        top.append(sc);
      } else if (r.cooldownLeftMin > 0) {
        const cc = document.createElement("span");
        cc.className = "pill warn";
        cc.textContent = "冷却 " + r.cooldownLeftMin + "m";
        top.append(cc);
      }
      main.append(top);

      if (r.lastError) {
        const sub = document.createElement("div");
        sub.className = "acct-sub";
        sub.textContent = "上次失败：" + r.lastError;
        sub.title = r.lastError;
        main.append(sub);
      }
      row.append(main);

      const acts = document.createElement("div");
      acts.className = "acct-actions";
      if (r.hasVault) {
        const reloginBtn = document.createElement("button");
        reloginBtn.type = "button";
        reloginBtn.className = "link accent";
        reloginBtn.textContent = r.inCodex ? "无痕重登" : "无痕登录";
        reloginBtn.disabled = isBusy;
        reloginBtn.onclick = async () => {
          try {
            showMsg("已触发 " + formatEmail(r.email) + " 的独立无痕窗口登录…", "busy");
            await apiPost("/api/relogin", { email: r.email });
            startPolling();
            await refresh();
          } catch (e) {
            showMsg(e.message || String(e), "err");
          }
        };
        acts.append(reloginBtn);

        if (r.paused || r.cooldownLeftMin > 0) {
          const resetBtn = document.createElement("button");
          resetBtn.type = "button";
          resetBtn.className = "link muted";
          resetBtn.textContent = "解除冷却";
          resetBtn.onclick = async () => {
            try {
              await apiPost("/api/clear-cooldown", { email: r.email });
              showMsg("已解除 " + formatEmail(r.email) + " 的冷却/暂停状态", "ok");
              await refresh();
            } catch (e) {
              showMsg(e.message || String(e), "err");
            }
          };
          acts.append(resetBtn);
        }

        const delBtn = document.createElement("button");
        delBtn.type = "button";
        delBtn.className = "link danger";
        delBtn.textContent = confirmDeleteEmail === r.email ? "确认删除?" : "删凭据";
        delBtn.onclick = async () => {
          if (confirmDeleteEmail !== r.email) {
            confirmDeleteEmail = r.email;
            renderStatus(data);
            return;
          }
          confirmDeleteEmail = "";
          try {
            await apiPost("/api/delete-vault", { email: r.email });
            showMsg("已从本地 DPAPI 加密库删除 " + formatEmail(r.email) + " 的密码与 2FA", "ok");
            await refresh();
          } catch (e) {
            showMsg(e.message || String(e), "err");
          }
        };
        acts.append(delBtn);
      } else {
        const tip = document.createElement("span");
        tip.className = "tag-none";
        tip.textContent = "未托管";
        acts.append(tip);
      }
      row.append(acts);
      accountsEl.append(row);
    }

    sendHeight();
  }

  async function refresh(force = false) {
    try {
      const data = await apiGet(force ? "/api/status?refresh=1" : "/api/status");
      renderStatus(data);
    } catch (e) {
      accountsEl.replaceChildren();
      const errEl = document.createElement("div");
      errEl.className = "hint";
      errEl.textContent = "无法连接本地插件服务：" + (e.message || e);
      accountsEl.append(errEl);
      sendHeight();
    }
  }

  function startPolling() {
    if (pollTimer) return;
    pollTimer = setInterval(refresh, 2500);
  }
  function stopPolling() {
    if (!pollTimer) return;
    clearInterval(pollTimer);
    pollTimer = null;
  }

  function updateDetectPreview() {
    const raw = tripletsEl.value.replace(/^\\uFEFF/, "").trim();
    if (!raw) {
      detectHint.hidden = true;
      detectHint.textContent = "";
      sendHeight();
      return;
    }
    if (raw.startsWith("{") || raw.startsWith("[")) {
      try {
        const parsed = JSON.parse(raw);
        const list = Array.isArray(parsed) ? parsed : (parsed?.accounts || parsed?.entries || []);
        if (Array.isArray(list)) {
          detectHint.textContent = "已识别 JSON 导入格式：" + list.length + " 条记录";
          detectHint.hidden = false;
          sendHeight();
          return;
        }
      } catch {}
    }
    const emailRe = /^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/;
    const uuidRe = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
    const urlRe = /^https?:\\/\\//i;
    const seps = [
      ["----", (s) => s.split("----")],
      ["————", (s) => s.split(/—{4,}/)],
      ["——", (s) => s.split(/—{2,}/)],
      ["Tab", (s) => s.split(/\\t+/)],
      ["|", (s) => s.split(/[|｜]+/)],
      [";", (s) => s.split(/[;；]+/)],
      [",", (s) => s.split(/[,，]+/)],
      ["--", (s) => s.split(/--/)],
      ["空格", (s) => s.split(/[ \\u3000]+/)],
    ];
    let ok = 0, bad = 0, nUrl = 0, nMs = 0, nTotp = 0;
    const usedSeps = new Set();
    for (const ln of raw.split(/\\r?\\n/)) {
      const t = ln.trim();
      if (!t || t.startsWith("#") || t.startsWith("//")) continue;
      let hit = null;
      for (const [name, fn] of seps) {
        const ps = fn(t);
        if (ps.length >= 3 && emailRe.test(ps[0].trim())) { hit = [name, ps]; break; }
      }
      if (!hit) { bad++; continue; }
      const [name, ps] = hit;
      while (ps.length > 3 && !ps[ps.length - 1].trim()) ps.pop();
      if (ps.length < 3) { bad++; continue; }
      usedSeps.add(name);
      ok++;
      const last = ps[ps.length - 1].trim();
      const prev = ps.length >= 2 ? ps[ps.length - 2].trim() : "";
      if (ps.length >= 4 && uuidRe.test(prev) && last.length >= 40 && !urlRe.test(last)) {
        nMs++;
        if (ps.length >= 5 && ps[ps.length - 3].trim() && !/^(-|none|null|无)$/i.test(ps[ps.length - 3].trim())) nTotp++;
      } else if (urlRe.test(last)) {
        nUrl++;
        if (ps.length >= 4 && prev && !/^(-|none|null|无)$/i.test(prev)) nTotp++;
      } else if (ps.length >= 4 && urlRe.test(prev)) {
        nUrl++;
        nTotp++;
      } else {
        nTotp++;
      }
    }
    const parts = [];
    if (ok > 0) {
      const tags = [];
      if (nTotp > 0) tags.push("2FA ×" + nTotp);
      if (nUrl > 0) tags.push("邮箱接码 ×" + nUrl);
      if (nMs > 0) tags.push("Outlook OAuth ×" + nMs);
      parts.push("已自动识别 " + ok + " 行（分隔符：" + [...usedSeps].join(" / ") + (tags.length ? "；" + tags.join("、") : "") + "）");
    }
    if (bad > 0) parts.push(bad + " 行待检查");
    detectHint.textContent = parts.join(" · ");
    detectHint.hidden = parts.length === 0;
    sendHeight();
  }
  tripletsEl.addEventListener("input", updateDetectPreview);

  async function submitEnroll(loginNow) {
    const raw = tripletsEl.value.trim();
    if (!raw) {
      showMsg("请先在上方粘贴至少一行账号凭据（邮箱 + 密码 + 2FA / 邮箱接码）", "err");
      tripletsEl.focus();
      return;
    }
    btnLogin.disabled = true;
    btnSave.disabled = true;
    try {
      const res = await apiPost("/api/enroll", {
        text: raw,
        mode: currentMode,
        loginNow,
      });
      if (res.saved?.length) {
        tripletsEl.value = "";
        updateDetectPreview();
      }
      const parts = [];
      if (res.saved?.length) {
        parts.push(
          loginNow
            ? ("已加密保存 " + res.saved.length + " 个账号，正在队列中拉起独立无痕窗口登录并导入 ChatGPT 池。")
            : ("已加密保存 " + res.saved.length + " 个账号到本地 Windows DPAPI 凭据库，掉登录态时将自动拉起无痕重登。")
        );
      }
      if (res.errors?.length) {
        parts.push("跳过 " + res.errors.length + " 行错误：" + res.errors.map((e) => "第" + e.line + "行(" + e.error + ")").join("；"));
      }
      showMsg(parts.join(" "), res.errors?.length && !res.saved?.length ? "err" : (loginNow ? "busy" : "ok"));
      if (loginNow && res.saved?.length) startPolling();
      await refresh();
    } catch (e) {
      showMsg(e.message || String(e), "err");
    } finally {
      btnLogin.disabled = false;
      btnSave.disabled = false;
    }
  }

  async function syncConfig() {
    try {
      await apiPost("/api/config", {
        autoRelogin: chkAutoRelogin.checked,
        autoFill: currentMode !== "manual",
        reloginOnEnding: chkEnding.checked,
      });
      showMsg("设置已保存", "ok");
    } catch (e) {
      showMsg(e.message || String(e), "err");
    }
  }

  modeAutofillBtn.onclick = () => { setModeUI("autofill"); syncConfig(); };
  modeManualBtn.onclick = () => { setModeUI("manual"); syncConfig(); };
  btnLogin.onclick = () => submitEnroll(true);
  btnSave.onclick = () => submitEnroll(false);
  btnFixAll.onclick = async () => {
    try {
      const res = await apiPost("/api/scan-lapsed", {});
      showMsg(res.message || "已启动补登队列", res.count > 0 ? "busy" : "ok");
      if (res.count > 0) startPolling();
      await refresh();
    } catch (e) {
      showMsg(e.message || String(e), "err");
    }
  };
  btnRefresh.onclick = () => { confirmDeleteEmail = ""; refresh(true); };
  btnMask.onclick = () => {
    maskEmails = !maskEmails;
    btnMask.classList.toggle("on", maskEmails);
    if (lastData) renderStatus(lastData);
  };

  async function loadImportedFile(file) {
    if (!file) return;
    try {
      const raw = (await file.text()).replace(/^\\uFEFF/, "").trim();
      if (!raw) {
        showMsg("文件内容为空：" + file.name, "err");
        return;
      }
      tripletsEl.value = raw;
      updateDetectPreview();
      tripletsEl.focus();
      let approx = 0;
      if (raw.startsWith("{") || raw.startsWith("[")) {
        try {
          const parsed = JSON.parse(raw);
          const list = Array.isArray(parsed) ? parsed : (parsed?.accounts || parsed?.entries || []);
          approx = Array.isArray(list) ? list.length : 0;
        } catch {}
      }
      if (!approx) {
        approx = raw.split(/\\r?\\n/).filter((l) => {
          const t = l.trim();
          return t && !t.startsWith("#") && !t.startsWith("//");
        }).length;
      }
      showMsg(
        "已从 " + file.name + " 载入" + (approx > 0 ? ("约 " + approx + " 条记录") : "文本") +
          "，点击「无痕登录并导入」即可依次独立登录，或点「仅保存凭据」。",
        "ok",
      );
    } catch (e) {
      showMsg("读取文件失败：" + (e.message || e), "err");
    }
  }

  btnImportFile.onclick = () => {
    fileImport.value = "";
    fileImport.click();
  };
  fileImport.onchange = () => {
    const file = fileImport.files && fileImport.files[0];
    if (file) loadImportedFile(file);
    fileImport.value = "";
  };
  tripletsEl.addEventListener("dragover", (ev) => {
    ev.preventDefault();
    tripletsEl.classList.add("dragover");
  });
  tripletsEl.addEventListener("dragleave", () => {
    tripletsEl.classList.remove("dragover");
  });
  tripletsEl.addEventListener("drop", (ev) => {
    ev.preventDefault();
    tripletsEl.classList.remove("dragover");
    const file = ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files[0];
    if (file) loadImportedFile(file);
  });

  btnExport.onclick = () => {
    showExportBar = !showExportBar;
    updateExportBar();
  };
  btnExportCancel.onclick = () => {
    showExportBar = false;
    updateExportBar();
  };
  async function runExport(action) {
    btnExportFile.disabled = true;
    btnExportCopy.disabled = true;
    try {
      const res = await apiPost("/api/export", { action });
      showExportBar = false;
      updateExportBar();
      if (action === "file") {
        showMsg(res.message || "导出成功", "ok", {
          label: "打开所在文件夹",
          onClick: async () => {
            try {
              await apiPost("/api/reveal-file", {});
            } catch (e) {
              showMsg("打开文件夹失败：" + (e.message || e), "err");
            }
          },
        });
      } else {
        showMsg(res.message || "已复制到剪贴板", "ok");
      }
    } catch (e) {
      showMsg(e.message || String(e), "err");
    } finally {
      btnExportFile.disabled = false;
      btnExportCopy.disabled = false;
    }
  }
  btnExportFile.onclick = () => runExport("file");
  btnExportCopy.onclick = () => runExport("clipboard");
  for (const b of filterBtns) {
    b.onclick = () => {
      currentFilter = b.dataset.filter;
      if (lastData) renderStatus(lastData);
    };
  }
  async function copyActiveStep(step) {
    const email = lastData?.activeLock?.email || "";
    if (!email) return;
    try {
      const res = await apiPost("/api/copy-step", { email, step });
      showMsg(res.message || "已复制到剪贴板", "ok");
    } catch (e) {
      showMsg(e.message || String(e), "err");
    }
  }
  btnCopyEmail.onclick = () => copyActiveStep("email");
  btnCopyPass.onclick = () => copyActiveStep("password");
  btnCopyTotp.onclick = () => copyActiveStep("totp");
  btnCopyEmailCode.onclick = () => copyActiveStep("email-code");

  chkAutoRelogin.onchange = syncConfig;
  chkEnding.onchange = syncConfig;

  refresh();
})();
</script>
</body>
</html>`
}
