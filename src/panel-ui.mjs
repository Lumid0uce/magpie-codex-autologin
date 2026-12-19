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
    --bg: #18181b;
    --card: #1f1f23;
    --fg: #f4f4f5;
    --fg-2: #d4d4d8;
    --muted: #a1a1aa;
    --line: rgba(255,255,255,0.12);
    --accent: #3b82f6;
    --accent-fg: #ffffff;
    --green: #22c55e;
    --red: #ef4444;
    --amber: #f59e0b;
    --font: system-ui, -apple-system, "Segoe UI", sans-serif;
    --code: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }
  * { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; background: transparent; overflow: hidden; }
  body {
    font: 12.5px/1.5 var(--font);
    color: var(--fg);
    padding: 12px 14px;
  }
  .stack { display: flex; flex-direction: column; gap: 10px; }
  .hint { color: var(--muted); font-size: 11.5px; margin: 0; }
  textarea {
    width: 100%;
    min-height: 68px;
    resize: vertical;
    padding: 8px 10px;
    border-radius: 7px;
    border: 1px solid var(--line);
    background: var(--bg);
    color: var(--fg);
    font: 12px/1.45 var(--code);
    outline: none;
  }
  textarea:focus { border-color: var(--accent); }
  textarea::placeholder { color: var(--muted); opacity: 0.78; }
  .row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
  }
  select {
    height: 28px;
    padding: 0 8px;
    border-radius: 6px;
    border: 1px solid var(--line);
    background: var(--bg);
    color: var(--fg);
    font: 12px var(--font);
    outline: none;
  }
  button {
    height: 28px;
    padding: 0 11px;
    border-radius: 6px;
    border: 1px solid var(--line);
    background: transparent;
    color: var(--fg);
    font: 12px/1 var(--font);
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 5px;
    white-space: nowrap;
  }
  button:hover:not(:disabled) { border-color: var(--accent); color: var(--fg); }
  button:disabled { opacity: 0.45; cursor: not-allowed; }
  button.primary {
    background: var(--accent);
    border-color: var(--accent);
    color: var(--accent-fg);
    font-weight: 500;
  }
  button.primary:hover:not(:disabled) { filter: brightness(1.08); }
  button.link {
    height: auto;
    padding: 2px 6px;
    border: 0;
    color: var(--accent);
    font-size: 11.5px;
  }
  button.link:hover:not(:disabled) { text-decoration: underline; }
  button.link.danger { color: var(--red); }
  button.link.muted { color: var(--muted); }
  .checks {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 14px;
    padding-top: 2px;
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
  label.chk input { accent-color: var(--accent); margin: 0; }
  .grow { flex: 1; }
  .banner {
    padding: 7px 10px;
    border-radius: 7px;
    font-size: 12px;
    border: 1px solid var(--line);
    background: var(--bg);
  }
  .banner.ok { border-color: color-mix(in srgb, var(--green) 45%, transparent); color: var(--green); }
  .banner.err { border-color: color-mix(in srgb, var(--red) 45%, transparent); color: var(--red); }
  .banner.busy { border-color: color-mix(in srgb, var(--amber) 45%, transparent); color: var(--amber); }
  .list {
    border-top: 1px solid var(--line);
    padding-top: 8px;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .list-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-size: 11.5px;
    color: var(--muted);
  }
  .acct {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 5px 8px;
    border-radius: 7px;
    background: color-mix(in srgb, var(--bg) 72%, transparent);
    border: 1px solid var(--line);
    min-width: 0;
  }
  .dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    flex: none;
    background: var(--muted);
  }
  .dot.ok { background: var(--green); }
  .dot.lapsed { background: var(--red); }
  .dot.busy, .dot.warn { background: var(--amber); }
  .acct-main { flex: 1; min-width: 0; }
  .acct-top { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
  .email {
    font-weight: 500;
    color: var(--fg);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .chip {
    font-size: 10.5px;
    padding: 1px 6px;
    border-radius: 99px;
    border: 1px solid var(--line);
    color: var(--muted);
  }
  .chip.vault {
    color: var(--green);
    border-color: color-mix(in srgb, var(--green) 40%, transparent);
  }
  .chip.lapsed {
    color: var(--red);
    border-color: color-mix(in srgb, var(--red) 40%, transparent);
  }
  .chip.warn {
    color: var(--amber);
    border-color: color-mix(in srgb, var(--amber) 40%, transparent);
  }
  .acct-sub {
    font-size: 11px;
    color: var(--muted);
    margin-top: 1px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .acct-actions { display: flex; align-items: center; gap: 2px; flex: none; }
</style>
</head>
<body>
<div class="stack" id="root">
  <textarea id="triplets" placeholder="粘贴 账号----密码----2FA 密钥（支持多行，每行一个）&#10;格式示例：user@icloud.com----Password123----BASE32TOTPSECRET" spellcheck="false"></textarea>

  <div class="row">
    <select id="mode" title="无痕浏览器登录方式">
      <option value="autofill">无痕自动填表（推荐）</option>
      <option value="manual">纯原生无痕 + 剪贴板</option>
    </select>
    <button type="button" class="primary" id="btnLogin">无痕登录并导入</button>
    <button type="button" id="btnSave">仅保存凭据</button>
    <button type="button" id="btnFixAll">一键补登掉线号</button>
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
    <button type="button" class="link muted" id="btnRefresh">刷新</button>
  </div>

  <div id="busyBanner" class="banner busy" hidden></div>
  <div id="msgBanner" class="banner" hidden></div>

  <div class="list">
    <div class="list-head">
      <span id="summary">正在读取 ChatGPT 账号与 DPAPI 凭据库…</span>
      <span>DPAPI 加密 · 独立无痕窗口</span>
    </div>
    <div id="accounts" class="stack" style="gap:5px"></div>
  </div>
</div>

<script>
(() => {
  const TOKEN = ${safeToken};
  const BASE = ${safeBase};

  // Apply Magpie theme tokens passed via URL hash
  try {
    if (location.hash.length > 1) {
      const th = JSON.parse(decodeURIComponent(location.hash.slice(1)));
      if (th && typeof th === "object") {
        document.documentElement.dataset.theme = th.dark ? "dark" : "light";
        document.documentElement.style.colorScheme = th.dark ? "dark" : "light only";
        const tokens = th.tokens || {};
        for (const [k, v] of Object.entries(tokens)) {
          if (v) document.documentElement.style.setProperty("--" + k, v);
        }
      }
    }
  } catch {}

  // Keep Magpie parent iframe height synced seamlessly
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
  setTimeout(sendHeight, 60);

  const $ = (id) => document.getElementById(id);
  const tripletsEl = $("triplets");
  const modeEl = $("mode");
  const btnLogin = $("btnLogin");
  const btnSave = $("btnSave");
  const btnFixAll = $("btnFixAll");
  const btnRefresh = $("btnRefresh");
  const chkAutoRelogin = $("chkAutoRelogin");
  const chkEnding = $("chkEnding");
  const busyBanner = $("busyBanner");
  const msgBanner = $("msgBanner");
  const summaryEl = $("summary");
  const accountsEl = $("accounts");

  let pollTimer = null;
  let confirmDeleteEmail = "";

  function showMsg(text, kind) {
    if (!text) {
      msgBanner.hidden = true;
      sendHeight();
      return;
    }
    msgBanner.className = "banner" + (kind ? " " + kind : "");
    msgBanner.textContent = text;
    msgBanner.hidden = false;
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
    const cfg = data.config || {};
    chkAutoRelogin.checked = cfg.autoRelogin !== false;
    chkEnding.checked = Boolean(cfg.reloginOnEnding);
    if (cfg.autoFill === false && !tripletsEl.value) {
      modeEl.value = "manual";
    }

    const active = data.activeLock;
    const queueCount = Number(data.queueCount || 0);
    if (active && active.email) {
      busyBanner.textContent =
        "正在为 " + active.email + " 拉起无痕窗口登录…" +
        (queueCount > 0 ? "（队列还有 " + queueCount + " 个等待）" : "") +
        " 如出现人机验证、邮箱验证码或工作空间选择，请在无痕窗口中手动完成。";
      busyBanner.hidden = false;
      startPolling();
    } else {
      busyBanner.hidden = true;
      stopPolling();
    }

    const rows = Array.isArray(data.accounts) ? data.accounts : [];
    const vaultCount = rows.filter((r) => r.hasVault).length;
    const lapsedVaultCount = rows.filter((r) => r.isLapsed && r.hasVault).length;
    const lapsedTotal = rows.filter((r) => r.isLapsed).length;

    summaryEl.textContent =
      "共 " + rows.length + " 个账号 · 已加密托管 " + vaultCount + " 个" +
      (lapsedTotal > 0 ? " · 掉线 " + lapsedTotal + " 个" : "");
    btnFixAll.textContent = lapsedVaultCount > 0 ? ("一键补登掉线号 (" + lapsedVaultCount + ")") : "一键补登掉线号";
    btnFixAll.disabled = lapsedVaultCount === 0;

    accountsEl.replaceChildren();
    if (rows.length === 0) {
      const empty = document.createElement("div");
      empty.className = "hint";
      empty.textContent = "暂无已托管或 Codex 账号，可在上方粘贴 账号----密码----2FA 开始。";
      accountsEl.append(empty);
      sendHeight();
      return;
    }

    for (const r of rows) {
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
      em.textContent = r.displayUser || r.email;
      top.append(em);

      if (r.plan) {
        const pc = document.createElement("span");
        pc.className = "chip";
        pc.textContent = r.plan;
        top.append(pc);
      }
      if (r.hasVault) {
        const vc = document.createElement("span");
        vc.className = "chip vault";
        vc.textContent = "已存 2FA";
        top.append(vc);
      }
      if (r.isLapsed) {
        const lc = document.createElement("span");
        lc.className = "chip lapsed";
        lc.textContent = "已掉线";
        top.append(lc);
      } else if (!r.inCodex) {
        const nc = document.createElement("span");
        nc.className = "chip warn";
        nc.textContent = "未入池";
        top.append(nc);
      }
      if (r.paused) {
        const sc = document.createElement("span");
        sc.className = "chip warn";
        sc.textContent = "自动重试已暂停";
        top.append(sc);
      } else if (r.cooldownLeftMin > 0) {
        const cc = document.createElement("span");
        cc.className = "chip warn";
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
        reloginBtn.className = "link";
        reloginBtn.textContent = r.inCodex ? "无痕重登" : "无痕登录";
        reloginBtn.disabled = isBusy;
        reloginBtn.onclick = async () => {
          try {
            showMsg("已触发 " + r.email + " 的独立无痕窗口登录…", "busy");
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
              showMsg("已解除 " + r.email + " 的冷却/暂停状态", "ok");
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
            showMsg("已从本地 DPAPI 加密库删除 " + r.email + " 的密码与 2FA", "ok");
            await refresh();
          } catch (e) {
            showMsg(e.message || String(e), "err");
          }
        };
        acts.append(delBtn);
      } else {
        const tip = document.createElement("span");
        tip.className = "hint";
        tip.textContent = "未托管";
        acts.append(tip);
      }
      row.append(acts);
      accountsEl.append(row);
    }

    sendHeight();
  }

  async function refresh() {
    try {
      const data = await apiGet("/api/status");
      renderStatus(data);
    } catch (e) {
      summaryEl.textContent = "无法连接本地插件服务：" + (e.message || e);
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

  async function submitEnroll(loginNow) {
    const raw = tripletsEl.value.trim();
    if (!raw) {
      showMsg("请先在上方粘贴至少一行 账号----密码----2FA", "err");
      tripletsEl.focus();
      return;
    }
    btnLogin.disabled = true;
    btnSave.disabled = true;
    try {
      const res = await apiPost("/api/enroll", {
        text: raw,
        mode: modeEl.value,
        loginNow,
      });
      if (res.saved?.length) tripletsEl.value = "";
      const parts = [];
      if (res.saved?.length) {
        parts.push(
          loginNow
            ? ("已加密保存 " + res.saved.length + " 个账号，正在队列中拉起独立无痕窗口登录并导入 ChatGPT 池（完成后上方列表会自动或刷新后更新）。")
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
  btnRefresh.onclick = () => { confirmDeleteEmail = ""; refresh(); };

  async function syncConfig() {
    try {
      await apiPost("/api/config", {
        autoRelogin: chkAutoRelogin.checked,
        autoFill: modeEl.value !== "manual",
        reloginOnEnding: chkEnding.checked,
      });
      showMsg("设置已保存", "ok");
    } catch (e) {
      showMsg(e.message || String(e), "err");
    }
  }
  chkAutoRelogin.onchange = syncConfig;
  chkEnding.onchange = syncConfig;
  modeEl.onchange = syncConfig;

  refresh();
})();
</script>
</body>
</html>`
}
