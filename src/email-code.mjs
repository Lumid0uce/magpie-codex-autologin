import { appendLog } from "./paths.mjs"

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
  const timeoutSignal = AbortSignal.timeout(12_000)
  const combined =
    signal && typeof AbortSignal.any === "function"
      ? AbortSignal.any([signal, timeoutSignal])
      : timeoutSignal

  const res = await fetch(validUrl, {
    method: "GET",
    headers: {
      Accept: "application/json, text/plain, */*",
      "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    },
    signal: combined,
  })
  const text = await res.text()
  if (!res.ok) {
    throw new Error(`取码接口返回 HTTP ${res.status}`)
  }
  return extractEmailCodeFromPayload(text)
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
