import { spawn, spawnSync } from "node:child_process"
import crypto from "node:crypto"
import fs from "node:fs"
import http from "node:http"
import os from "node:os"
import path from "node:path"
import { appendLog, resolveMagpieBin } from "./paths.mjs"
import { normalizeEmail } from "./triplet.mjs"

export const OPENAI_CLIENT_ID = "app_EMoamEEZ73f0CkXaXp7hrann"
export const OPENAI_AUTHORIZE_URL = "https://auth.openai.com/oauth/authorize"
export const OPENAI_TOKEN_URL = "https://auth.openai.com/oauth/token"
export const OAUTH_CALLBACK_PORT = 1455
export const OAUTH_REDIRECT_URI = `http://localhost:${OAUTH_CALLBACK_PORT}/auth/callback`
export const OAUTH_SCOPE = "openid profile email offline_access"

function base64Url(buf) {
  return Buffer.from(buf).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
}

export function createPkceState() {
  const verifier = base64Url(crypto.randomBytes(48))
  const challenge = base64Url(crypto.createHash("sha256").update(verifier).digest())
  const state = crypto.randomBytes(24).toString("hex")
  const params = new URLSearchParams({
    response_type: "code",
    client_id: OPENAI_CLIENT_ID,
    redirect_uri: OAUTH_REDIRECT_URI,
    scope: OAUTH_SCOPE,
    code_challenge: challenge,
    code_challenge_method: "S256",
    id_token_add_organizations: "true",
    codex_cli_simplified_flow: "true",
    originator: "codex_cli_rs",
    state,
  })
  return {
    verifier,
    challenge,
    state,
    authUrl: `${OPENAI_AUTHORIZE_URL}?${params.toString()}`,
  }
}

export function decodeJwtPayload(jwt) {
  try {
    const parts = String(jwt || "").split(".")
    if (parts.length < 2) return null
    const b64 = parts[1].replace(/-/g, "+").replace(/_/g, "/")
    const pad = b64.length % 4 === 0 ? "" : "=".repeat(4 - (b64.length % 4))
    return JSON.parse(Buffer.from(b64 + pad, "base64").toString("utf8"))
  } catch {
    return null
  }
}

export function extractAuthIdentity(tokens) {
  const idPayload = decodeJwtPayload(tokens?.id_token) || {}
  const accessPayload = decodeJwtPayload(tokens?.access_token) || {}
  const authClaim =
    idPayload["https://api.openai.com/auth"] ||
    accessPayload["https://api.openai.com/auth"] ||
    {}
  const profileClaim = accessPayload["https://api.openai.com/profile"] || {}

  const email = normalizeEmail(idPayload.email || profileClaim.email || "")
  const accountId = String(authClaim.chatgpt_account_id || "")
  const plan = String(authClaim.chatgpt_plan_type || "")
  const userId = String(authClaim.chatgpt_user_id || idPayload.sub || "")
  const expSec = Number(accessPayload.exp || idPayload.exp || 0)
  return {
    email,
    accountId,
    plan,
    userId,
    expiresAtMs: expSec > 0 ? expSec * 1000 : Date.now() + 8 * 86400 * 1000,
  }
}

function escapeHtml(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]))
}

const SUCCESS_HTML = `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><title>登录成功</title>
<style>body{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}
.card{background:#1e293b;border:1px solid #334155;border-radius:14px;padding:28px 34px;max-width:440px;text-align:center;box-shadow:0 16px 40px rgba(0,0,0,.35)}
h1{font-size:20px;margin:0 0 10px;color:#34d399}p{font-size:14px;color:#cbd5e1;line-height:1.6;margin:0}</style></head>
<body><div class="card"><h1>授权成功</h1><p>已收到 OpenAI 登录回调，正在导入 Magpie 内置 Codex 账号池，此无痕窗口即将自动关闭。</p></div></body></html>`

export async function startOAuthCallbackServer(expectedState, { timeoutMs = 180_000, signal, port = OAUTH_CALLBACK_PORT } = {}) {
  let resolveCode
  let rejectCode
  let settled = false
  const servers = []

  const codePromise = new Promise((resolve, reject) => {
    resolveCode = (val) => {
      if (settled) return
      settled = true
      cleanup()
      resolve(val)
    }
    rejectCode = (err) => {
      if (settled) return
      settled = true
      cleanup()
      reject(err)
    }
  })

  const timer = setTimeout(() => {
    rejectCode(new Error(`等待 OAuth 回调超时（${Math.round(timeoutMs / 1000)} 秒）`))
  }, timeoutMs)

  const onAbort = () => {
    rejectCode(new DOMException("登录已取消", "AbortError"))
  }
  if (signal?.aborted) {
    clearTimeout(timer)
    throw new DOMException("登录已取消", "AbortError")
  }
  signal?.addEventListener("abort", onAbort, { once: true })

  function cleanup() {
    clearTimeout(timer)
    signal?.removeEventListener("abort", onAbort)
    for (const srv of servers) {
      try { srv.close() } catch {}
    }
  }

  const handler = (req, res) => {
    try {
      const url = new URL(req.url || "/", `http://localhost:${port}`)
      if (url.pathname !== "/auth/callback") {
        res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" })
        res.end("Not found")
        return
      }
      const errParam = url.searchParams.get("error")
      const errDesc = url.searchParams.get("error_description")
      if (errParam) {
        res.writeHead(400, { "Content-Type": "text/html; charset=utf-8" })
        res.end(`<html><body><h2>授权失败</h2><p>${escapeHtml(errDesc || errParam)}</p></body></html>`)
        rejectCode(new Error(`OpenAI OAuth 拒绝授权: ${errDesc || errParam}`))
        return
      }
      const code = url.searchParams.get("code")
      const state = url.searchParams.get("state")
      if (!code) {
        res.writeHead(400, { "Content-Type": "text/plain; charset=utf-8" })
        res.end("Missing code")
        return
      }
      if (expectedState && state !== expectedState) {
        res.writeHead(400, { "Content-Type": "text/plain; charset=utf-8" })
        res.end("Invalid state")
        rejectCode(new Error("OAuth state 校验失败"))
        return
      }
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" })
      res.end(SUCCESS_HTML)
      resolveCode(code)
    } catch (e) {
      res.writeHead(500, { "Content-Type": "text/plain; charset=utf-8" })
      res.end("Internal error")
      rejectCode(e)
    }
  }

  const listenOn = (host) =>
    new Promise((resolve, reject) => {
      const srv = http.createServer(handler)
      srv.once("error", reject)
      srv.listen(port, host, () => {
        srv.removeListener("error", reject)
        servers.push(srv)
        resolve(srv)
      })
    })

  try {
    await listenOn("127.0.0.1")
  } catch (e) {
    cleanup()
    if (e?.code === "EADDRINUSE") {
      throw new Error(`本地回调端口 ${port} 已被占用（Magpie 上方可能有一个未取消的「添加/重新登录 ChatGPT 账号」会话，请先取消后再试）`)
    }
    throw new Error(`启动 OAuth 回调服务失败: ${e?.message || e}`)
  }

  // Opportunistically also bind IPv6 loopback so Windows localhost resolves instantly on ::1 too.
  try {
    await listenOn("::1")
  } catch {}

  return {
    waitForCode: () => codePromise,
    close: cleanup,
  }
}

function activeProxyUrl() {
  return (
    process.env.HTTPS_PROXY ||
    process.env.https_proxy ||
    process.env.MAGPIE_HTTPS_PROXY ||
    process.env.ALL_PROXY ||
    process.env.all_proxy ||
    process.env.MAGPIE_ALL_PROXY ||
    ""
  ).trim()
}

function isTransientNetworkError(err) {
  const s = `${err?.code || ""} ${err?.message || err || ""}`
  return /ECONNRESET|ConnectionClosed|ETIMEDOUT|ECONNREFUSED|EPIPE|EAI_AGAIN|socket|TLS|EOF|fetch failed|proxyconnect|timeout|timed out/i.test(s)
}

export async function exchangeCodeForTokens(code, verifier, signal) {
  const body = new URLSearchParams({
    grant_type: "authorization_code",
    code,
    redirect_uri: OAUTH_REDIRECT_URI,
    client_id: OPENAI_CLIENT_ID,
    code_verifier: verifier,
  })

  const opts = {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: body.toString(),
    signal,
  }
  const proxy = activeProxyUrl()
  if (proxy) opts.proxy = proxy

  let res
  let text = ""
  const maxAttempts = 3
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      res = await fetch(OPENAI_TOKEN_URL, opts)
      text = await res.text()
      break
    } catch (e) {
      if (signal?.aborted || e?.name === "AbortError" || !isTransientNetworkError(e) || attempt === maxAttempts) {
        throw new Error(`换取 OpenAI Token 时网络中断（代理连接不稳定）: ${e?.message || e}`)
      }
      appendLog("oauth", `token exchange transient error (attempt ${attempt}/${maxAttempts}): ${e?.message || e}; retrying…`)
      await new Promise((r) => setTimeout(r, attempt * 900))
    }
  }
  if (!res.ok) {
    throw new Error(`换取 OpenAI Token 失败 (HTTP ${res.status}): ${text.slice(0, 240)}`)
  }
  let data
  try {
    data = JSON.parse(text)
  } catch {
    throw new Error("OpenAI Token 接口返回了非 JSON 内容")
  }
  if (!data?.access_token || !data?.refresh_token) {
    throw new Error("OpenAI Token 响应缺少 access_token 或 refresh_token")
  }
  const identity = extractAuthIdentity(data)
  return {
    id_token: data.id_token || "",
    access_token: data.access_token,
    refresh_token: data.refresh_token,
    account_id: identity.accountId,
    identity,
  }
}

function summarizeImportError(rawOutput) {
  const lines = String(rawOutput || "")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean)
    .filter((l) => !/^!\s*(Each account's sign-in is refreshed|That spends the file's sign-in)/i.test(l))
  const joined = lines.join(" | ") || String(rawOutput || "").trim()
  return joined.length > 320 ? joined.slice(-320) : joined
}

export function importTokensToMagpieCodex(tokenResult) {
  const tmpFile = path.join(os.tmpdir(), `magpie-codex-import-${process.pid}-${crypto.randomBytes(6).toString("hex")}.json`)
  const authDoc = {
    OPENAI_API_KEY: null,
    auth_mode: "chatgpt",
    last_refresh: new Date().toISOString(),
    tokens: {
      id_token: tokenResult.id_token || "",
      access_token: tokenResult.access_token,
      refresh_token: tokenResult.refresh_token,
      account_id: tokenResult.account_id || "",
    },
  }
  fs.writeFileSync(tmpFile, JSON.stringify(authDoc, null, 2) + "\n", { encoding: "utf8", mode: 0o600 })
  try {
    const bin = resolveMagpieBin()
    for (let attempt = 1; attempt <= 2; attempt++) {
      const res = spawnSync(bin, ["accounts", "import", "codex", tmpFile, "--yes"], {
        encoding: "utf8",
        windowsHide: true,
        timeout: 45_000,
        env: process.env,
      })
      if (res.error) throw res.error
      const out = `${res.stdout || ""}\n${res.stderr || ""}`.trim()
      if (res.status === 0) {
        appendLog("oauth", `imported codex account ${tokenResult.identity?.email || "(unknown)"} -> ${summarizeImportError(out).slice(0, 180)}`)
        return out
      }
      const detail = summarizeImportError(out)
      appendLog("oauth", `import failed (attempt ${attempt}/2) for ${tokenResult.identity?.email || "(unknown)"}: ${detail}`)
      if (attempt === 1 && isTransientNetworkError(detail) && !/invalid_grant|token_revoked|reused/i.test(detail)) {
        // Brief pause before retrying a transient network reset during Magpie's import refresh
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1200)
        continue
      }
      throw new Error(`导入 Magpie Codex 账号池失败 (exit ${res.status}): ${detail}`)
    }
  } finally {
    try { fs.rmSync(tmpFile, { force: true }) } catch {}
  }
}

function parseCodexAccountsJson(stdout) {
  try {
    const arr = JSON.parse(stdout || "[]")
    if (!Array.isArray(arr)) return []
    return arr.map((a) => ({
      ...a,
      email: normalizeEmail(a?.user || ""),
      isLapsed: Boolean(a?.lapsed) || /sign-in has expired|expired|signed out|re-?auth/i.test(String(a?.error || "")),
    }))
  } catch {
    return []
  }
}

export function queryMagpieCodexAccounts() {
  const bin = resolveMagpieBin()
  const res = spawnSync(bin, ["accounts", "codex", "--json"], {
    encoding: "utf8",
    windowsHide: true,
    timeout: 45_000,
  })
  if (res.error || res.status !== 0) {
    return []
  }
  return parseCodexAccountsJson(res.stdout)
}

export function queryMagpieCodexAccountsAsync(timeoutMs = 45_000) {
  return new Promise((resolve) => {
    const bin = resolveMagpieBin()
    let settled = false
    const finish = (val) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolve(val)
    }
    let child
    try {
      child = spawn(bin, ["accounts", "codex", "--json"], {
        stdio: ["ignore", "pipe", "ignore"],
        windowsHide: true,
      })
    } catch {
      finish(null)
      return
    }
    const chunks = []
    child.stdout?.on("data", (d) => chunks.push(d))
    child.once("error", () => finish(null))
    child.once("close", (code) => {
      if (code !== 0) {
        finish(null)
        return
      }
      finish(parseCodexAccountsJson(Buffer.concat(chunks).toString("utf8")))
    })
    const timer = setTimeout(() => {
      try { child.kill() } catch {}
      finish(null)
    }, timeoutMs)
  })
}
