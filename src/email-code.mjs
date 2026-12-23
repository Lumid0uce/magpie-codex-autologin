import net from "node:net"
import tls from "node:tls"
import { appendLog } from "./paths.mjs"

const MS_TOKEN_URL = "https://login.microsoftonline.com/common/oauth2/v2.0/token"
const MS_GRAPH_BASE = "https://graph.microsoft.com/v1.0"
const MS_IMAP_HOST = "outlook.office365.com"
const MS_IMAP_PORT = 993
const MS_IMAP_SCOPE = "https://outlook.office.com/IMAP.AccessAsUser.All offline_access"

function activeProxyUrl() {
  return (
    process.env.MAGPIE_CODEX_BROWSER_PROXY ||
    process.env.HTTPS_PROXY ||
    process.env.https_proxy ||
    process.env.MAGPIE_HTTPS_PROXY ||
    process.env.HTTP_PROXY ||
    process.env.http_proxy ||
    process.env.MAGPIE_HTTP_PROXY ||
    process.env.ALL_PROXY ||
    process.env.all_proxy ||
    ""
  ).trim()
}

function makeTimedSignal(timeoutMs, outerSignal) {
  const timeoutSignal = AbortSignal.timeout(timeoutMs)
  if (outerSignal && typeof AbortSignal.any === "function") {
    return AbortSignal.any([outerSignal, timeoutSignal])
  }
  return timeoutSignal
}

function sleep(ms, signal) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort)
      resolve()
    }, ms)
    const onAbort = () => {
      clearTimeout(timer)
      reject(new DOMException("Aborted", "AbortError"))
    }
    if (signal?.aborted) onAbort()
    else signal?.addEventListener("abort", onAbort, { once: true })
  })
}

export function validateEmailCodeUrl(raw) {
  const s = String(raw ?? "").trim()
  if (!s) return ""
  let parsed
  try {
    parsed = new URL(s)
  } catch {
    throw new Error("邮箱验证码链接格式不正确，必须是有效的 http(s) URL")
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("邮箱验证码链接仅支持 http:// 或 https:// 协议")
  }
  return parsed.toString()
}

function parseTimestampSec(val) {
  if (val == null || val === "") return 0
  if (typeof val === "number" && Number.isFinite(val)) {
    if (val > 1e12) return Math.floor(val / 1000)
    if (val > 1e9) return Math.floor(val)
    return 0
  }
  const s = String(val).trim()
  if (!s) return 0
  if (/^\d{10,13}$/.test(s)) {
    const n = Number(s)
    return n > 1e12 ? Math.floor(n / 1000) : Math.floor(n)
  }
  // Parse "YYYY-MM-DD HH:mm:ss" (local time) or ISO-8601 strings
  const normalized = /^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}$/.test(s) ? s.replace(/\s+/, "T") : s
  const ms = Date.parse(normalized)
  return Number.isFinite(ms) ? Math.floor(ms / 1000) : 0
}

function cleanCodeCandidate(val) {
  if (val == null) return ""
  const s = String(val).trim()
  if (/^\d{6}$/.test(s)) return s
  const m = s.match(/(?:^|\D)(\d{6})(?:\D|$)/)
  return m ? m[1] : ""
}

function extractFromObject(obj) {
  if (!obj || typeof obj !== "object") return null

  if (Array.isArray(obj)) {
    const parsed = obj.map((item) => extractFromObject(item)).filter((x) => x && x.code)
    if (parsed.length === 0) return null
    parsed.sort((a, b) => (b.receivedAtSec || 0) - (a.receivedAtSec || 0))
    return parsed[0]
  }

  // Unwrap common container keys (data / result / mail / message / items / messages)
  for (const nestedKey of ["data", "result", "mail", "message", "messages", "items"]) {
    if (obj[nestedKey] && typeof obj[nestedKey] === "object") {
      const inner = extractFromObject(obj[nestedKey])
      if (inner && inner.code) {
        if (!inner.receivedAtSec) {
          inner.receivedAtSec =
            parseTimestampSec(obj.received_at) ||
            parseTimestampSec(obj.receivedAt) ||
            parseTimestampSec(obj.timestamp) ||
            parseTimestampSec(obj.mail_time) ||
            parseTimestampSec(obj.created_at)
        }
        return inner
      }
    }
  }

  const status = String(obj.status || "").toLowerCase()
  const okFlag = obj.ok
  const receivedAtSec =
    parseTimestampSec(obj.received_at) ||
    parseTimestampSec(obj.receivedAt) ||
    parseTimestampSec(obj.timestamp) ||
    parseTimestampSec(obj.mail_time) ||
    parseTimestampSec(obj.mailTime) ||
    parseTimestampSec(obj.created_at) ||
    parseTimestampSec(obj.createdAt) ||
    parseTimestampSec(obj.date)

  const subject = String(obj.subject || "")
  const directCode =
    cleanCodeCandidate(obj.code) ||
    cleanCodeCandidate(obj.verification_code) ||
    cleanCodeCandidate(obj.verificationCode) ||
    cleanCodeCandidate(obj.otp) ||
    cleanCodeCandidate(obj.captcha)

  if (directCode) {
    return { code: directCode, receivedAtSec, status, subject, pending: false }
  }

  // Try extracting 6-digit code from subject/text/body/html fields
  const textBlob = [obj.subject, obj.text, obj.body, obj.content, obj.html]
    .filter((v) => typeof v === "string" && v.trim())
    .join("\n")
  if (textBlob) {
    const code = extractCodeFromText(textBlob)
    if (code) {
      return { code, receivedAtSec, status, subject, pending: false }
    }
  }

  const pending =
    okFlag === false ||
    /wait|pending|empty|no_mail|not_found|none/.test(status)
  return { code: "", receivedAtSec, status, subject, pending }
}

export function extractCodeFromText(rawText) {
  const text = String(rawText ?? "")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/gi, " ")

  // Prefer digits right next to code/verification keywords
  const contextual = text.match(/(?:code|otp|verification|验证码|校验码)[^\d]{0,24}(\d{6})\b/i)
  if (contextual) return contextual[1]

  const standalone = text.match(/(?:^|[^\d#])(\d{6})(?!\d)/)
  return standalone ? standalone[1] : ""
}

export function extractEmailCodeFromPayload(rawText) {
  const trimmed = String(rawText ?? "").trim()
  if (!trimmed) return { code: "", receivedAtSec: 0, pending: true }

  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      const parsed = JSON.parse(trimmed)
      const extracted = extractFromObject(parsed)
      if (extracted) return extracted
    } catch {
      // Fall through to plain text extraction
    }
  }

  const code = extractCodeFromText(trimmed)
  return { code, receivedAtSec: 0, pending: !code }
}

export async function fetchEmailCodeOnce(emailCodeUrl, signal) {
  const validUrl = validateEmailCodeUrl(emailCodeUrl)
  const fetchOpts = {
    method: "GET",
    headers: {
      Accept: "application/json, text/plain, */*",
      "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    },
    signal: makeTimedSignal(12_000, signal),
  }
  const proxy = activeProxyUrl()
  if (proxy) fetchOpts.proxy = proxy

  const res = await fetch(validUrl, fetchOpts)
  const text = await res.text()
  if (!res.ok) {
    throw new Error(`取码接口返回 HTTP ${res.status}`)
  }
  return extractEmailCodeFromPayload(text)
}

function decodeQuotedPrintable(input) {
  return String(input ?? "")
    .replace(/=\r?\n/g, "")
    .replace(/=([0-9A-Fa-f]{2})/g, (_m, hex) => {
      try {
        return String.fromCharCode(parseInt(hex, 16))
      } catch {
        return _m
      }
    })
}

function isOpenAiMail({ from = "", subject = "", body = "" }) {
  return /openai|chatgpt|temporary.*login code|verification code|登录验证码|一次性验证码/i.test(
    `${from}\n${subject}\n${String(body).slice(0, 600)}`,
  )
}

function pickBestMailCode(messages, { minReceivedAtSec = 0, ignoreCodes = new Set() } = {}) {
  const sorted = messages
    .slice()
    .sort((a, b) => (b.receivedAtSec || 0) - (a.receivedAtSec || 0))

  let staleCandidate = null
  for (const m of sorted) {
    const combined = `${m.subject || ""}\n${m.body || ""}`
    const code = extractCodeFromText(combined)
    if (!code || ignoreCodes.has(code)) continue
    const preferred = isOpenAiMail(m)
    const candidate = {
      code,
      receivedAtSec: m.receivedAtSec || 0,
      subject: m.subject || "",
      pending: false,
      preferred,
    }
    const isStale =
      minReceivedAtSec > 0 &&
      candidate.receivedAtSec > 0 &&
      candidate.receivedAtSec < minReceivedAtSec

    if (!isStale && preferred) return candidate
    if (!isStale && !staleCandidate) staleCandidate = candidate
    if (isStale && preferred && !staleCandidate) staleCandidate = candidate
  }
  return staleCandidate || { code: "", receivedAtSec: 0, pending: true }
}

async function exchangeMsRefreshToken({ clientId, refreshToken, scope = "", tokenUrl = MS_TOKEN_URL, signal, onTokenRotated }) {
  const body = new URLSearchParams({
    client_id: clientId,
    grant_type: "refresh_token",
    refresh_token: refreshToken,
  })
  if (scope) body.set("scope", scope)

  const fetchOpts = {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: body.toString(),
    signal: makeTimedSignal(15_000, signal),
  }
  const proxy = activeProxyUrl()
  if (proxy) fetchOpts.proxy = proxy

  const res = await fetch(tokenUrl, fetchOpts)
  const text = await res.text()
  if (!res.ok) {
    let detail = `HTTP ${res.status}`
    try {
      const errJson = JSON.parse(text)
      if (errJson.error) detail = `${errJson.error}${errJson.error_description ? `: ${String(errJson.error_description).slice(0, 120)}` : ""}`
    } catch {}
    throw new Error(`Microsoft OAuth 刷新失败 (${detail})`)
  }
  const data = JSON.parse(text)
  if (!data?.access_token) {
    throw new Error("Microsoft OAuth 响应缺少 access_token")
  }
  if (data.refresh_token && data.refresh_token !== refreshToken && typeof onTokenRotated === "function") {
    try {
      onTokenRotated(data.refresh_token)
    } catch {}
  }
  return {
    accessToken: data.access_token,
    refreshToken: data.refresh_token || refreshToken,
    scope: String(data.scope || ""),
  }
}

async function fetchMsGraphMessages(accessToken, { graphBase = MS_GRAPH_BASE, signal } = {}) {
  const folders = ["me/messages", "me/mailFolders/junkemail/messages"]
  const collected = []
  const proxy = activeProxyUrl()
  for (const folder of folders) {
    const url = `${graphBase.replace(/\/+$/, "")}/${folder}?$top=10&$orderby=receivedDateTime%20desc&$select=subject,bodyPreview,body,receivedDateTime,from`
    const fetchOpts = {
      method: "GET",
      headers: {
        Authorization: `Bearer ${accessToken}`,
        Accept: "application/json",
      },
      signal: makeTimedSignal(12_000, signal),
    }
    if (proxy) fetchOpts.proxy = proxy
    const res = await fetch(url, fetchOpts)
    if (!res.ok) {
      if (folder === "me/messages") {
        const err = new Error(`Microsoft Graph API 返回 HTTP ${res.status}`)
        err.status = res.status
        throw err
      }
      continue
    }
    const data = await res.json()
    const items = Array.isArray(data?.value) ? data.value : []
    for (const item of items) {
      const fromAddr = item?.from?.emailAddress?.address || ""
      const fromName = item?.from?.emailAddress?.name || ""
      collected.push({
        from: `${fromName} <${fromAddr}>`,
        subject: String(item?.subject || ""),
        body: `${item?.bodyPreview || ""}\n${item?.body?.content || ""}`,
        receivedAtSec: parseTimestampSec(item?.receivedDateTime),
      })
    }
  }
  return collected
}

function openTlsSocket(host, port, timeoutMs = 12_000) {
  const proxy = activeProxyUrl()
  let proxyUrl = null
  if (proxy && /^http:\/\//i.test(proxy)) {
    try {
      proxyUrl = new URL(proxy)
    } catch {}
  }

  return new Promise((resolve, reject) => {
    let settled = false
    const done = (err, sock) => {
      if (settled) return
      settled = true
      if (err) reject(err)
      else resolve(sock)
    }

    if (!proxyUrl) {
      const sock = tls.connect({ host, port, servername: host }, () => done(null, sock))
      sock.setTimeout(timeoutMs, () => {
        sock.destroy()
        done(new Error("IMAP TLS 连接超时"))
      })
      sock.once("error", (e) => done(e))
      return
    }

    const pPort = Number(proxyUrl.port) || 80
    const raw = net.connect(pPort, proxyUrl.hostname)
    raw.setTimeout(timeoutMs, () => {
      raw.destroy()
      done(new Error("IMAP 代理连接超时"))
    })
    raw.once("error", (e) => done(e))
    raw.once("connect", () => {
      const authHeader =
        proxyUrl.username || proxyUrl.password
          ? `Proxy-Authorization: Basic ${Buffer.from(`${decodeURIComponent(proxyUrl.username)}:${decodeURIComponent(proxyUrl.password)}`).toString("base64")}\r\n`
          : ""
      raw.write(`CONNECT ${host}:${port} HTTP/1.1\r\nHost: ${host}:${port}\r\n${authHeader}\r\n`)
      let buf = ""
      const onData = (chunk) => {
        buf += chunk.toString("latin1")
        const idx = buf.indexOf("\r\n\r\n")
        if (idx === -1) return
        raw.removeListener("data", onData)
        const statusLine = buf.slice(0, idx).split("\r\n")[0] || ""
        if (!/HTTP\/1\.[01]\s+200\b/.test(statusLine)) {
          raw.destroy()
          done(new Error(`IMAP 代理 CONNECT 失败: ${statusLine}`))
          return
        }
        const tlsSock = tls.connect({ socket: raw, servername: host }, () => done(null, tlsSock))
        tlsSock.setTimeout(timeoutMs, () => {
          tlsSock.destroy()
          done(new Error("IMAP TLS 握手超时"))
        })
        tlsSock.once("error", (e) => done(e))
      }
      raw.on("data", onData)
    })
  })
}

async function fetchMsImapMessages({ email, accessToken, imapHost = MS_IMAP_HOST, imapPort = MS_IMAP_PORT, timeoutMs = 12_000 }) {
  const sock = await openTlsSocket(imapHost, imapPort, timeoutMs)
  let buf = ""
  const waiters = []

  const flush = () => {
    for (let i = waiters.length - 1; i >= 0; i--) {
      const w = waiters[i]
      const m = buf.match(w.re)
      if (m) {
        waiters.splice(i, 1)
        const out = buf.slice(0, m.index + m[0].length)
        buf = buf.slice(m.index + m[0].length)
        clearTimeout(w.timer)
        w.resolve({ raw: out, match: m })
      }
    }
  }

  sock.on("data", (chunk) => {
    buf += chunk.toString("utf8")
    flush()
  })
  const failAll = (err) => {
    while (waiters.length) {
      const w = waiters.pop()
      clearTimeout(w.timer)
      w.reject(err)
    }
  }
  sock.on("error", failAll)
  sock.on("close", () => failAll(new Error("IMAP 连接已关闭")))

  const waitMatch = (re) =>
    new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const idx = waiters.findIndex((x) => x.timer === timer)
        if (idx >= 0) waiters.splice(idx, 1)
        reject(new Error("IMAP 响应超时"))
      }, timeoutMs)
      waiters.push({ re, timer, resolve, reject })
      flush()
    })

  let tagSeq = 1
  const sendCmd = async (cmd) => {
    const tag = `A${tagSeq++}`
    sock.write(`${tag} ${cmd}\r\n`)
    const { raw, match } = await waitMatch(new RegExp(`(?:^|\\r?\\n)${tag} (OK|NO|BAD)[^\\r\\n]*\\r?\\n`))
    if (match[1] !== "OK") {
      throw new Error(`IMAP 命令被拒绝: ${cmd.split(" ")[0]} (${match[1]})`)
    }
    return raw
  }

  try {
    await waitMatch(/^\* (?:OK|PREAUTH)[^\r\n]*\r?\n/)
    const xoauth = Buffer.from(`user=${email}\x01auth=Bearer ${accessToken}\x01\x01`, "utf8").toString("base64")
    await sendCmd(`AUTHENTICATE XOAUTH2 ${xoauth}`)

    const messages = []
    for (const folder of ["INBOX", "Junk"]) {
      try {
        await sendCmd(`SELECT "${folder}"`)
      } catch {
        continue
      }
      const searchRaw = await sendCmd("SEARCH ALL")
      const searchLine = searchRaw.match(/\* SEARCH([^\r\n]*)/)
      const seqs = searchLine
        ? searchLine[1].trim().split(/\s+/).filter((x) => /^\d+$/.test(x))
        : []
      if (seqs.length === 0) continue
      const recent = seqs.slice(-10)
      const fetchRaw = await sendCmd(
        `FETCH ${recent.join(",")} (INTERNALDATE BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)] BODY.PEEK[TEXT])`,
      )
      const blocks = fetchRaw.split(/(?=\* \d+ FETCH )/g).filter((b) => b.startsWith("* "))
      for (const blk of blocks) {
        const dtMatch = blk.match(/INTERNALDATE "([^"]+)"/i)
        const subjMatch = blk.match(/^Subject:\s*(.+)$/im)
        const fromMatch = blk.match(/^From:\s*(.+)$/im)
        const dateMatch = blk.match(/^Date:\s*(.+)$/im)
        messages.push({
          from: fromMatch ? fromMatch[1].trim() : "",
          subject: subjMatch ? subjMatch[1].trim() : "",
          body: decodeQuotedPrintable(blk),
          receivedAtSec: parseTimestampSec(dtMatch?.[1] || dateMatch?.[1] || ""),
        })
      }
    }
    await sendCmd("LOGOUT").catch(() => {})
    return messages
  } finally {
    try {
      sock.destroy()
    } catch {}
  }
}

export async function fetchMsOAuthEmailCodeOnce({
  email,
  clientId,
  refreshToken,
  minReceivedAtSec = 0,
  ignoreCodes = new Set(),
  tokenUrl = MS_TOKEN_URL,
  graphBase = MS_GRAPH_BASE,
  imapHost = MS_IMAP_HOST,
  imapPort = MS_IMAP_PORT,
  signal,
  onTokenRotated,
}) {
  if (!clientId || !refreshToken) {
    throw new Error("缺少 Microsoft OAuth clientId 或 refreshToken")
  }
  const token = await exchangeMsRefreshToken({
    clientId,
    refreshToken,
    tokenUrl,
    signal,
    onTokenRotated,
  })
  const hasGraphScope = /mail\.read|graph\.microsoft\.com/i.test(token.scope)
  const hasImapScope = /imap\.accessasuser\.all/i.test(token.scope)

  // Try Microsoft Graph first when scope includes Mail.Read (or scope string omitted)
  if (hasGraphScope || !hasImapScope) {
    try {
      const msgs = await fetchMsGraphMessages(token.accessToken, { graphBase, signal })
      return {
        ...pickBestMailCode(msgs, { minReceivedAtSec, ignoreCodes }),
        refreshToken: token.refreshToken,
      }
    } catch (e) {
      if (e?.name === "AbortError" || signal?.aborted) throw e
      if (e?.status !== 401 && e?.status !== 403) throw e
      // Fall through to IMAP XOAUTH2 (common for Thunderbird clientId tokens)
    }
  }

  let imapAccessToken = token.accessToken
  if (!hasImapScope) {
    const imapTok = await exchangeMsRefreshToken({
      clientId,
      refreshToken: token.refreshToken,
      scope: MS_IMAP_SCOPE,
      tokenUrl,
      signal,
      onTokenRotated,
    })
    imapAccessToken = imapTok.accessToken
  }
  const msgs = await fetchMsImapMessages({
    email,
    accessToken: imapAccessToken,
    imapHost,
    imapPort,
  })
  return {
    ...pickBestMailCode(msgs, { minReceivedAtSec, ignoreCodes }),
    refreshToken: token.refreshToken,
  }
}

export function hasMailCodeSource({ emailCodeUrl = "", msClientId = "", msRefreshToken = "" } = {}) {
  return Boolean(String(emailCodeUrl || "").trim() || (String(msClientId || "").trim() && String(msRefreshToken || "").trim()))
}

export async function fetchAnyEmailCodeOnce({
  email = "",
  emailCodeUrl = "",
  msClientId = "",
  msRefreshToken = "",
  minReceivedAtSec = 0,
  ignoreCodes = new Set(),
  signal,
  onTokenRotated,
  ...overrides
}) {
  if (String(emailCodeUrl || "").trim()) {
    return fetchEmailCodeOnce(emailCodeUrl, signal)
  }
  if (String(msClientId || "").trim() && String(msRefreshToken || "").trim()) {
    return fetchMsOAuthEmailCodeOnce({
      email,
      clientId: msClientId,
      refreshToken: msRefreshToken,
      minReceivedAtSec,
      ignoreCodes,
      signal,
      onTokenRotated,
      ...overrides,
    })
  }
  throw new Error("未配置邮箱取码地址或 Microsoft OAuth 凭据")
}

export async function pollAnyEmailVerificationCode({
  email = "",
  emailCodeUrl = "",
  msClientId = "",
  msRefreshToken = "",
  minReceivedAtSec = 0,
  ignoreCodes = new Set(),
  timeoutMs = 60_000,
  pollIntervalMs = 3_000,
  staleGraceMs = 24_000,
  signal,
  onTokenRotated,
  ...overrides
}) {
  if (String(emailCodeUrl || "").trim()) {
    return pollEmailVerificationCode(emailCodeUrl, {
      email,
      minReceivedAtSec,
      ignoreCodes,
      timeoutMs,
      pollIntervalMs,
      staleGraceMs,
      signal,
    })
  }
  if (!String(msClientId || "").trim() || !String(msRefreshToken || "").trim()) {
    throw new Error("未配置邮箱取码地址或 Microsoft OAuth 凭据")
  }

  let currentRefreshToken = msRefreshToken
  const startedAt = Date.now()
  const deadline = startedAt + timeoutMs
  let lastStaleCandidate = null
  let loggedStale = false

  while (Date.now() < deadline) {
    if (signal?.aborted) throw new DOMException("Aborted", "AbortError")
    try {
      const res = await fetchMsOAuthEmailCodeOnce({
        email,
        clientId: msClientId,
        refreshToken: currentRefreshToken,
        minReceivedAtSec,
        ignoreCodes,
        signal,
        onTokenRotated: (nextTok) => {
          currentRefreshToken = nextTok
          if (typeof onTokenRotated === "function") onTokenRotated(nextTok)
        },
        ...overrides,
      })
      if (res.refreshToken) currentRefreshToken = res.refreshToken
      if (res.code && !ignoreCodes.has(res.code)) {
        const isStale =
          minReceivedAtSec > 0 &&
          res.receivedAtSec > 0 &&
          res.receivedAtSec < minReceivedAtSec
        if (!isStale) {
          appendLog(
            "browser",
            `${email || "account"}: received fresh ${res.code.length}-digit email code via Microsoft OAuth`,
          )
          return res
        }
        lastStaleCandidate = res
        if (!loggedStale) {
          loggedStale = true
          appendLog(
            "browser",
            `${email || "account"}: Microsoft mailbox returned older code (ts=${res.receivedAtSec} < ${minReceivedAtSec}), waiting for newer email`,
          )
        }
        if (Date.now() - startedAt >= staleGraceMs && res.receivedAtSec >= minReceivedAtSec - 300) {
          return lastStaleCandidate
        }
      }
    } catch (e) {
      if (e?.name === "AbortError" || signal?.aborted) throw e
      appendLog("browser", `${email || "account"}: Microsoft OAuth mail poll error: ${e?.message || e}`)
    }
    await sleep(pollIntervalMs, signal)
  }

  throw new Error(`等待 Outlook 邮箱验证码超时（${Math.round(timeoutMs / 1000)} 秒）`)
}

export async function pollEmailVerificationCode(
  emailCodeUrl,
  {
    email = "",
    minReceivedAtSec = 0,
    ignoreCodes = new Set(),
    timeoutMs = 60_000,
    pollIntervalMs = 3_000,
    staleGraceMs = 24_000,
    signal,
  } = {},
) {
  const validUrl = validateEmailCodeUrl(emailCodeUrl)
  const host = (() => {
    try {
      return new URL(validUrl).host
    } catch {
      return "mail-api"
    }
  })()

  const startedAt = Date.now()
  const deadline = startedAt + timeoutMs
  let lastStaleCandidate = null
  let loggedStale = false

  while (Date.now() < deadline) {
    if (signal?.aborted) throw new DOMException("Aborted", "AbortError")
    try {
      const res = await fetchEmailCodeOnce(validUrl, signal)
      if (res.code && !ignoreCodes.has(res.code)) {
        const isStale =
          minReceivedAtSec > 0 &&
          res.receivedAtSec > 0 &&
          res.receivedAtSec < minReceivedAtSec

        if (!isStale) {
          appendLog(
            "browser",
            `${email || "account"}: received fresh ${res.code.length}-digit email code from ${host}`,
          )
          return res
        }

        lastStaleCandidate = res
        if (!loggedStale) {
          loggedStale = true
          appendLog(
            "browser",
            `${email || "account"}: mail API (${host}) returned older code (ts=${res.receivedAtSec} < ${minReceivedAtSec}), waiting for newer email`,
          )
        }
        // If we waited long enough for a new email and nothing newer arrived, avoid throwing away a usable code
        // if OpenAI had sent it slightly before our clock / login start.
        if (Date.now() - startedAt >= staleGraceMs && res.receivedAtSec >= minReceivedAtSec - 300) {
          appendLog(
            "browser",
            `${email || "account"}: using recent code from ${host} after waiting ${Math.round((Date.now() - startedAt) / 1000)}s`,
          )
          return lastStaleCandidate
        }
      }
    } catch (e) {
      if (e?.name === "AbortError" || signal?.aborted) throw e
      appendLog("browser", `${email || "account"}: email code poll error (${host}): ${e?.message || e}`)
    }
    await sleep(pollIntervalMs, signal)
  }

  throw new Error(`等待邮箱验证码超时（${Math.round(timeoutMs / 1000)} 秒）`)
}
