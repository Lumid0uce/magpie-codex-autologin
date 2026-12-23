import { spawn } from "node:child_process"
import crypto from "node:crypto"
import fs from "node:fs"
import http from "node:http"
import os from "node:os"
import path from "node:path"
import { fetchAnyEmailCodeOnce, hasMailCodeSource } from "./email-code.mjs"
import { copyToClipboard } from "./notify.mjs"
import { queryMagpieCodexAccountsAsync } from "./oauth.mjs"
import { renderPanelHtml } from "./panel-ui.mjs"
import { appendLog, DEFAULT_PANEL_PORT } from "./paths.mjs"
import { spawnReloginWorker } from "./spawn-worker.mjs"
import {
  clearAccountCooldown,
  enqueueRelogin,
  getAccountState,
  readActiveLock,
  readPluginOptions,
  readState,
  saveConfig,
} from "./state.mjs"
import { formatTripletLine, generateTotp, normalizeEmail, parseImportText } from "./triplet.mjs"
import {
  exportAllCredentials,
  getCredential,
  hasCredential,
  listVaultEntries,
  removeCredential,
  updateCredentialMsRefreshToken,
  upsertCredential,
} from "./vault.mjs"

let runningServer = null
let lastExportedFilePath = ""
const panelToken = crypto.randomBytes(24).toString("hex")

function resolveExportDir() {
  if (process.env.MAGPIE_CODEX_EXPORT_DIR) {
    fs.mkdirSync(process.env.MAGPIE_CODEX_EXPORT_DIR, { recursive: true })
    return process.env.MAGPIE_CODEX_EXPORT_DIR
  }
  const downloads = path.join(os.homedir(), "Downloads")
  if (fs.existsSync(downloads)) return downloads
  return os.homedir()
}

function formatExportStamp(d = new Date()) {
  const pad = (n) => String(n).padStart(2, "0")
  return `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`
}

// Non-blocking single-flight cache for `magpie accounts codex --json` so the shared
// Bun plugin host event loop is NEVER blocked by slow upstream quota probes.
const CODEX_CACHE_TTL_MS = 15_000
let codexCache = { accounts: null, at: 0 }
let codexInflight = null

function triggerCodexRefresh() {
  if (codexInflight) return codexInflight
  codexInflight = queryMagpieCodexAccountsAsync(45_000)
    .then((arr) => {
      if (Array.isArray(arr)) {
        codexCache = { accounts: arr, at: Date.now() }
      }
      return codexCache.accounts || []
    })
    .finally(() => {
      codexInflight = null
    })
  return codexInflight
}

function latestStateSuccessMs(state) {
  let latest = 0
  for (const rec of Object.values(state?.accounts || {})) {
    if (!rec?.lastSuccessAt) continue
    const ms = Date.parse(rec.lastSuccessAt)
    if (Number.isFinite(ms) && ms > latest) latest = ms
  }
  return latest
}

async function getCodexAccountsFast({ forceRefresh = false, maxWaitMs = 2500, minFreshAt = 0 } = {}) {
  const fresh =
    codexCache.accounts !== null &&
    Date.now() - codexCache.at < CODEX_CACHE_TTL_MS &&
    (minFreshAt <= 0 || codexCache.at >= minFreshAt)
  if (!forceRefresh && fresh) {
    return { accounts: codexCache.accounts, refreshing: false, hasSnapshot: true }
  }
  const p = triggerCodexRefresh()
  if (codexCache.accounts !== null && !forceRefresh) {
    // Stale-while-revalidate: answer immediately with cached accounts while refreshing asynchronously
    return { accounts: codexCache.accounts, refreshing: true, hasSnapshot: true }
  }
  // Cold start or explicit refresh: wait briefly (non-blocking) without ever hanging the UI
  const raced = await Promise.race([
    p.then((accounts) => ({ accounts, refreshing: false, hasSnapshot: codexCache.accounts !== null })),
    new Promise((r) =>
      setTimeout(() => r({ accounts: codexCache.accounts || [], refreshing: true, hasSnapshot: codexCache.accounts !== null }), maxWaitMs),
    ),
  ])
  return raced
}

function resolvePort(options) {
  const optPort = Number(options?.port || process.env.MAGPIE_CODEX_PANEL_PORT || DEFAULT_PANEL_PORT)
  if (Number.isInteger(optPort) && optPort >= 1024 && optPort <= 65535) return optPort
  return DEFAULT_PANEL_PORT
}

function isAllowedOrigin(req) {
  const origin = req.headers.origin
  if (!origin) return true
  return origin === "null" || /^https?:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/i.test(origin)
}

function isAllowedHost(req, port) {
  const host = String(req.headers.host || "").toLowerCase()
  return host === `127.0.0.1:${port}` || host === `localhost:${port}`
}

function setSecurityHeaders(req, res, port) {
  const origin = req.headers.origin
  if (origin === "null" || (origin && /^https?:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/i.test(origin))) {
    res.setHeader("Access-Control-Allow-Origin", origin)
    res.setHeader("Vary", "Origin")
  }
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, X-Panel-Token")
  res.setHeader("X-Content-Type-Options", "nosniff")
  res.setHeader("Referrer-Policy", "no-referrer")
  res.setHeader("Cache-Control", "no-store")
  res.setHeader(
    "Content-Security-Policy",
    `default-src 'self' 'unsafe-inline' http://127.0.0.1:${port}; connect-src 'self' http://127.0.0.1:${port}; frame-ancestors 'self' http://wails.localhost https://wails.localhost wails: http://127.0.0.1:* http://localhost:*`,
  )
}

function readJsonBody(req, maxBytes = 256 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = []
    let size = 0
    req.on("data", (chunk) => {
      size += chunk.length
      if (size > maxBytes) {
        reject(new Error("请求体过大"))
        req.destroy()
        return
      }
      chunks.push(chunk)
    })
    req.on("end", () => {
      try {
        const raw = Buffer.concat(chunks).toString("utf8").trim()
        resolve(raw ? JSON.parse(raw) : {})
      } catch {
        reject(new Error("无效的 JSON 请求体"))
      }
    })
    req.on("error", reject)
  })
}

function sendJson(res, status, obj) {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" })
  res.end(JSON.stringify(obj))
}

async function buildStatusPayload({ forceRefresh = false } = {}) {
  const state = readState()
  const minFreshAt = latestStateSuccessMs(state)
  const { accounts: codexAccounts, refreshing, hasSnapshot } = await getCodexAccountsFast({ forceRefresh, minFreshAt })
  const vaultEntries = listVaultEntries()
  const activeLock = readActiveLock()
  const config = readPluginOptions()
  const now = Date.now()

  const byEmail = new Map()
  for (const a of codexAccounts) {
    if (!a.email) continue
    byEmail.set(a.email, {
      email: a.email,
      displayUser: a.user || a.email,
      plan: a.plan || "",
      inCodex: true,
      active: Boolean(a.active),
      isLapsed: Boolean(a.isLapsed),
      hasVault: false,
      hasTotp: false,
      hasEmailCodeUrl: false,
      hasMsOauth: false,
      mode: "autofill",
    })
  }

  for (const v of vaultEntries) {
    const existing = byEmail.get(v.email)
    if (existing) {
      existing.hasVault = true
      existing.hasTotp = Boolean(v.hasTotp)
      existing.hasEmailCodeUrl = Boolean(v.hasEmailCodeUrl)
      existing.hasMsOauth = Boolean(v.hasMsOauth)
      existing.mode = v.mode || "autofill"
    } else {
      byEmail.set(v.email, {
        email: v.email,
        displayUser: v.email,
        plan: v.expectedPlan || "",
        inCodex: false,
        active: false,
        isLapsed: false,
        hasVault: true,
        hasTotp: Boolean(v.hasTotp),
        hasEmailCodeUrl: Boolean(v.hasEmailCodeUrl),
        hasMsOauth: Boolean(v.hasMsOauth),
        mode: v.mode || "autofill",
      })
    }
  }

  const accounts = [...byEmail.values()].map((item) => {
    const rec = getAccountState(item.email)
    const cooldownLeftMin =
      rec.cooldownUntil && rec.cooldownUntil > now
        ? Math.max(1, Math.ceil((rec.cooldownUntil - now) / 60_000))
        : 0
    return {
      ...item,
      paused: Boolean(rec.paused),
      cooldownLeftMin,
      lastError: rec.lastError || "",
      lastSuccessAt: rec.lastSuccessAt || "",
    }
  })

  // Sort: lapsed first, then active, then vault-managed, then alphabetical
  accounts.sort((a, b) => {
    if (a.isLapsed !== b.isLapsed) return a.isLapsed ? -1 : 1
    if (a.active !== b.active) return a.active ? -1 : 1
    if (a.hasVault !== b.hasVault) return a.hasVault ? -1 : 1
    return a.email.localeCompare(b.email)
  })

  return {
    config,
    activeLock,
    queueCount: state.queue.length,
    refreshing,
    hasCodexSnapshot: Boolean(hasSnapshot),
    accounts,
  }
}

export async function startPanelServer(options = {}) {
  if (runningServer) return runningServer
  const port = resolvePort(options)

  const server = http.createServer(async (req, res) => {
    try {
      if (!isAllowedHost(req, port) || !isAllowedOrigin(req)) {
        res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" })
        res.end("Forbidden")
        return
      }
      setSecurityHeaders(req, res, port)
      if (req.method === "OPTIONS") {
        res.writeHead(204)
        res.end()
        return
      }

      const url = new URL(req.url || "/", `http://127.0.0.1:${port}`)

      if (req.method === "GET" && (url.pathname === "/panel" || url.pathname === "/")) {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" })
        res.end(renderPanelHtml(panelToken, port))
        return
      }

      if (req.method === "GET" && url.pathname === "/api/status") {
        const forceRefresh = url.searchParams.get("refresh") === "1"
        sendJson(res, 200, await buildStatusPayload({ forceRefresh }))
        return
      }

      // All mutating POST endpoints require the panel's per-run token
      if (req.method === "POST") {
        const sentToken = String(req.headers["x-panel-token"] || "")
        if (sentToken !== panelToken) {
          sendJson(res, 403, { error: "无效的面板令牌，请刷新面板后重试" })
          return
        }
        const body = await readJsonBody(req)

        if (url.pathname === "/api/enroll") {
          const { results, errors } = parseImportText(body.text || "")
          const mode = body.mode === "manual" ? "manual" : "autofill"
          const loginNow = Boolean(body.loginNow)
          const { accounts: codexAccounts } = await getCodexAccountsFast({ maxWaitMs: 1200 })
          const saved = []
          const stats = { totp: 0, emailCodeUrl: 0, msOauth: 0 }

          for (const item of results) {
            const matched = codexAccounts.find((a) => a.email === item.email)
            upsertCredential({
              email: item.email,
              password: item.password,
              totpSecret: item.totpSecret,
              emailCodeUrl: item.emailCodeUrl || "",
              msClientId: item.msClientId || "",
              msRefreshToken: item.msRefreshToken || "",
              mode,
              expectedPlan: matched?.plan || "",
            })
            if (item.totpSecret) stats.totp++
            if (item.emailCodeUrl) stats.emailCodeUrl++
            if (item.msClientId && item.msRefreshToken) stats.msOauth++
            clearAccountCooldown(item.email)
            saved.push(item.email)
            if (loginNow) enqueueRelogin(item.email, true)
          }

          if (loginNow && saved.length > 0) {
            // Drain the queued accounts serially in background worker
            spawnReloginWorker([])
          }

          sendJson(res, 200, { ok: true, saved, errors, stats })
          return
        }

        if (url.pathname === "/api/relogin") {
          const email = normalizeEmail(body.email || "")
          if (!email || !hasCredential(email)) {
            sendJson(res, 400, { error: "本地加密库中未找到该账号的密码与 2FA" })
            return
          }
          clearAccountCooldown(email)
          spawnReloginWorker(["--email", email, "--force"])
          sendJson(res, 200, { ok: true, email })
          return
        }

        if (url.pathname === "/api/scan-lapsed") {
          const { accounts: codexAccounts } = await getCodexAccountsFast({ forceRefresh: true, maxWaitMs: 4000 })
          const targets = codexAccounts.filter((a) => a.isLapsed && hasCredential(a.email))
          if (targets.length === 0) {
            sendJson(res, 200, {
              ok: true,
              count: 0,
              message: "当前没有已保存 2FA 的掉线 Codex 账号",
            })
            return
          }
          spawnReloginWorker(["--scan-lapsed", "--force"])
          sendJson(res, 200, {
            ok: true,
            count: targets.length,
            message: `已启动 ${targets.length} 个掉线账号的无痕补登队列：${targets.map((t) => t.email).join(", ")}`,
          })
          return
        }

        if (url.pathname === "/api/clear-cooldown") {
          const email = normalizeEmail(body.email || "")
          if (email) clearAccountCooldown(email)
          sendJson(res, 200, { ok: true })
          return
        }

        if (url.pathname === "/api/delete-vault") {
          const email = normalizeEmail(body.email || "")
          if (email) {
            removeCredential(email)
            clearAccountCooldown(email)
          }
          sendJson(res, 200, { ok: true })
          return
        }

        if (url.pathname === "/api/config") {
          const next = saveConfig(body)
          sendJson(res, 200, { ok: true, config: next })
          return
        }

        if (url.pathname === "/api/copy-step") {
          const email = normalizeEmail(body.email || readActiveLock()?.email || "")
          const step = String(body.step || "")
          if (!email) {
            sendJson(res, 400, { error: "未指定账号" })
            return
          }
          const cred = getCredential(email)
          if (!cred) {
            sendJson(res, 404, { error: "本地 DPAPI 凭据库中未找到该账号" })
            return
          }
          if (step === "email") {
            copyToClipboard(cred.email)
            sendJson(res, 200, { ok: true, message: `已复制邮箱到剪贴板` })
            return
          }
          if (step === "password") {
            copyToClipboard(cred.password)
            sendJson(res, 200, { ok: true, message: `已安全复制密码到剪贴板（未回传至前端页面）` })
            return
          }
          if (step === "totp") {
            if (!cred.totpSecret) {
              sendJson(res, 400, { error: "该账号未保存 2FA 密钥" })
              return
            }
            const totp = generateTotp(cred.totpSecret)
            copyToClipboard(totp.code)
            sendJson(res, 200, { ok: true, message: `已复制 6 位 2FA 码：${totp.code}（剩余 ${totp.remainingSec}s）` })
            return
          }
          if (step === "email-code") {
            if (!hasMailCodeSource(cred)) {
              sendJson(res, 400, { error: "该账号未保存邮箱取码链接或 Microsoft OAuth 凭据" })
              return
            }
            const mailRes = await fetchAnyEmailCodeOnce({
              email: cred.email,
              emailCodeUrl: cred.emailCodeUrl,
              msClientId: cred.msClientId,
              msRefreshToken: cred.msRefreshToken,
              onTokenRotated: (nextTok) => {
                try {
                  updateCredentialMsRefreshToken(cred.email, nextTok)
                } catch {}
              },
            })
            if (!mailRes.code) {
              sendJson(res, 404, { error: "邮箱中暂未收到 6 位验证码，请稍后再试" })
              return
            }
            copyToClipboard(mailRes.code)
            sendJson(res, 200, { ok: true, message: `已获取并复制 6 位邮箱验证码：${mailRes.code}` })
            return
          }
          sendJson(res, 400, { error: "未知的复制步骤" })
          return
        }

        if (url.pathname === "/api/export") {
          const action = body.action === "file" ? "file" : "clipboard"
          const filterEmails = Array.isArray(body.emails) && body.emails.length > 0 ? body.emails : null
          const creds = exportAllCredentials(filterEmails)
          if (creds.length === 0) {
            sendJson(res, 400, { error: "本地加密库中暂无可导出的账号凭据" })
            return
          }
          const lines = creds.map((c) => formatTripletLine(c))
          if (action === "clipboard") {
            copyToClipboard(lines.join("\n"))
            appendLog("vault", `exported ${creds.length} account(s) to clipboard`)
            sendJson(res, 200, {
              ok: true,
              action: "clipboard",
              count: creds.length,
              message: `已复制 ${creds.length} 个账号凭据到剪贴板（发给朋友或粘到另一台电脑导入后各自独立登录，互不顶号）。`,
            })
            return
          }

          const dir = resolveExportDir()
          const fileName = `magpie-codex-2fa-${formatExportStamp()}.txt`
          const filePath = path.join(dir, fileName)
          const header = [
            `# Magpie ChatGPT 2FA Auto-Login Export (${new Date().toISOString()})`,
            "# Formats: email----password----2fa | email----password----2fa----email_code_url | email----password----clientId----refreshToken",
            "# Tip: Import on each computer and sign in independently so OpenAI refresh tokens never conflict.",
            "",
          ].join("\r\n")
          fs.writeFileSync(filePath, header + lines.join("\r\n") + "\r\n", { encoding: "utf8", mode: 0o600 })
          lastExportedFilePath = filePath
          appendLog("vault", `exported ${creds.length} account(s) to ${filePath}`)
          sendJson(res, 200, {
            ok: true,
            action: "file",
            count: creds.length,
            fileName,
            filePath,
            message: `已导出 ${creds.length} 个账号到：${filePath}（明文文件请注意保管，发给朋友导入后各自独立登录互不顶号）。`,
          })
          return
        }

        if (url.pathname === "/api/reveal-file") {
          if (!lastExportedFilePath || !fs.existsSync(lastExportedFilePath)) {
            sendJson(res, 404, { error: "未找到最近导出的文件" })
            return
          }
          if (process.platform === "win32") {
            const child = spawn("explorer.exe", ["/select,", lastExportedFilePath], {
              detached: true,
              stdio: "ignore",
              windowsHide: false,
            })
            child.unref()
          }
          sendJson(res, 200, { ok: true, filePath: lastExportedFilePath })
          return
        }
      }

      sendJson(res, 404, { error: "Not found" })
    } catch (e) {
      appendLog("panel-server", `request error: ${e?.message || e}`)
      sendJson(res, 500, { error: e?.message || String(e) })
    }
  })

  await new Promise((resolve) => {
    server.once("error", (err) => {
      if (err?.code === "EADDRINUSE") {
        // Another long-lived Magpie plugin host already owns the panel port.
        appendLog("panel-server", `port ${port} already held by active host; reusing`)
      } else {
        appendLog("panel-server", `failed to listen on 127.0.0.1:${port}: ${err?.message || err}`)
      }
      resolve()
    })
    server.listen(port, "127.0.0.1", () => {
      server.unref()
      runningServer = server
      appendLog("panel-server", `listening on http://127.0.0.1:${port}`)
      // Warm Codex account cache asynchronously right after startup
      triggerCodexRefresh().catch(() => {})
      resolve()
    })
  })

  return runningServer
}
