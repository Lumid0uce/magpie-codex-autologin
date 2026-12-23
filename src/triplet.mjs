import crypto from "node:crypto"

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

export function normalizeEmail(raw) {
  let s = String(raw ?? "").trim()
  // Strip Magpie display suffixes such as " · Team", " · Plus", " · Pro", " (alias)"
  s = s.replace(/\s*[·•]\s*.*$/, "").replace(/\s*\([^)]*\)\s*$/, "").trim()
  return s.toLowerCase()
}

export function cleanTotpSecret(raw) {
  let s = String(raw ?? "").trim()
  if (/^otpauth:\/\//i.test(s)) {
    try {
      const u = new URL(s)
      const sec = u.searchParams.get("secret")
      if (sec) s = sec
    } catch {}
  }
  return s.replace(/[\s-]+/g, "").toUpperCase()
}

export function decodeBase32(secret) {
  const cleaned = cleanTotpSecret(secret).replace(/=+$/, "")
  if (!cleaned) throw new Error("2FA 密钥为空")
  let bits = 0
  let value = 0
  const bytes = []
  for (let i = 0; i < cleaned.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(cleaned[i])
    if (idx === -1) {
      throw new Error(`2FA 密钥包含非法 Base32 字符: '${cleaned[i]}'`)
    }
    value = (value << 5) | idx
    bits += 5
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff)
      bits -= 8
    }
  }
  if (bytes.length < 8) {
    throw new Error("2FA 密钥长度过短，请确认是有效的 Base32 TOTP 密钥")
  }
  return Buffer.from(bytes)
}

export function generateTotp(secret, nowMs = Date.now(), period = 30, digits = 6) {
  const key = decodeBase32(secret)
  const epochSec = Math.floor(nowMs / 1000)
  const counter = Math.floor(epochSec / period)
  const remainingSec = period - (epochSec % period)

  const msg = Buffer.alloc(8)
  msg.writeUInt32BE(Math.floor(counter / 0x100000000), 0)
  msg.writeUInt32BE(counter >>> 0, 4)

  const hmac = crypto.createHmac("sha1", key).update(msg).digest()
  const offset = hmac[hmac.length - 1] & 0x0f
  const binCode =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff)

  const mod = 10 ** digits
  const code = String(binCode % mod).padStart(digits, "0")
  return { code, remainingSec, period, counter }
}

export async function waitFreshTotp(secret, minRemainingSec = 5, signal) {
  const first = generateTotp(secret)
  if (first.remainingSec >= minRemainingSec) return first
  const waitMs = (first.remainingSec + 1) * 1000
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort)
      resolve()
    }, waitMs)
    const onAbort = () => {
      clearTimeout(timer)
      reject(new DOMException("Aborted", "AbortError"))
    }
    if (signal?.aborted) onAbort()
    else signal?.addEventListener("abort", onAbort, { once: true })
  })
  return generateTotp(secret)
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

export function isUuid(raw) {
  return UUID_RE.test(String(raw ?? "").trim())
}

export function isLikelyRefreshToken(raw) {
  const s = String(raw ?? "").trim()
  if (s.length < 40 || isHttpUrl(s) || /\s/.test(s)) return false
  // Microsoft OAuth refresh tokens typically start with M.C / 0.A / 1.A or contain non-Base32 characters
  if (/^(M\.[A-Z0-9]|0\.A|1\.A)/i.test(s)) return true
  if (s.length >= 60 && !/^[A-Z2-7=-]+$/i.test(s)) return true
  return false
}

export function isLikelyTotpSecret(raw) {
  const s = String(raw ?? "").trim()
  if (!s || isHttpUrl(s) || isUuid(s) || isLikelyRefreshToken(s)) return false
  try {
    decodeBase32(s)
    return true
  } catch {
    return false
  }
}

export function isHttpUrl(raw) {
  const s = String(raw ?? "").trim()
  if (!/^https?:\/\//i.test(s)) return false
  try {
    const u = new URL(s)
    return u.protocol === "http:" || u.protocol === "https:"
  } catch {
    return false
  }
}

const DELIMITER_SPECS = [
  { name: "----", split: (s) => s.split("----"), join: "----" },
  { name: "————", split: (s) => s.split(/—{4,}/), join: "————" },
  { name: "——", split: (s) => s.split(/—{2,}/), join: "——" },
  { name: "Tab", split: (s) => s.split(/\t+/), join: "\t" },
  { name: "|", split: (s) => s.split(/[|｜]+/), join: "|" },
  { name: ";", split: (s) => s.split(/[;；]+/), join: ";" },
  { name: ",", split: (s) => s.split(/[,，]+/), join: "," },
  { name: "--", split: (s) => s.split(/--/), join: "--" },
  { name: "空格", split: (s) => s.split(/[ \u3000]+/), join: " " },
]

export function splitCredentialLine(rawLine) {
  const line = String(rawLine ?? "").replace(/^\uFEFF/, "").trim()
  if (!line) return { delimiter: "", join: "----", parts: [] }
  let fallback = null
  for (const spec of DELIMITER_SPECS) {
    const parts = spec.split(line)
    if (parts.length < 3) continue
    const first = parts[0].trim()
    if (EMAIL_RE.test(first)) {
      return { delimiter: spec.name, join: spec.join, parts }
    }
    if (!fallback) fallback = { delimiter: spec.name, join: spec.join, parts }
  }
  if (fallback) return fallback
  return { delimiter: "", join: "----", parts: [line] }
}

export function parseTripletLine(rawLine) {
  const line = String(rawLine ?? "").replace(/^\uFEFF/, "").trim()
  if (!line) {
    throw new Error("请输入 邮箱 + 密码 + 2FA（可选第4列邮箱验证地址，或 clientId + refreshToken）")
  }
  const { delimiter, join, parts: rawParts } = splitCredentialLine(line)
  const parts = rawParts.slice()
  while (parts.length > 3 && !parts[parts.length - 1].trim()) parts.pop()
  if (parts.length < 3) {
    throw new Error(
      "格式不正确，请使用：邮箱 + 密码 + 2FA（可选第4列邮箱验证地址，或 clientId + refreshToken；自动识别 ---- / ———— / —— / -- / Tab / 竖线 / 分号 / 逗号 / 空格）",
    )
  }

  const email = parts[0].trim()
  const n = parts.length
  const last = parts[n - 1].trim()
  const prev = n >= 2 ? parts[n - 2].trim() : ""

  let password = ""
  let totpRaw = ""
  let emailCodeUrl = ""
  let msClientId = ""
  let msRefreshToken = ""

  if (n >= 5 && isUuid(prev) && isLikelyRefreshToken(last)) {
    // 5+ columns: email + password + 2fa + clientId + refreshToken
    msClientId = prev
    msRefreshToken = last
    totpRaw = parts[n - 3].trim()
    password = parts.slice(1, n - 3).join(join)
  } else if (n >= 4 && isUuid(prev) && isLikelyRefreshToken(last)) {
    // 4 columns: email + password + clientId + refreshToken
    msClientId = prev
    msRefreshToken = last
    totpRaw = ""
    password = parts.slice(1, n - 2).join(join)
  } else if (isHttpUrl(last)) {
    emailCodeUrl = last
    if (n >= 4) {
      totpRaw = prev
      password = parts.slice(1, n - 2).join(join)
    } else {
      // 3 columns: email + password + emailCodeUrl
      totpRaw = ""
      password = parts[1]
    }
  } else if (n >= 4 && isHttpUrl(prev) && isLikelyTotpSecret(last)) {
    // Tolerate reversed tail order: email + password + emailCodeUrl + 2fa
    emailCodeUrl = prev
    totpRaw = last
    password = parts.slice(1, n - 2).join(join)
  } else {
    totpRaw = last
    password = parts.slice(1, n - 1).join(join)
  }

  // Trim boundary whitespace for space/tab-like text imports while keeping exact password otherwise
  if (delimiter === "Tab" || delimiter === "空格") {
    password = password.trim()
  }

  if (!email || !EMAIL_RE.test(email)) {
    throw new Error(`邮箱格式不正确: ${email || "(空)"}`)
  }
  if (!password) {
    throw new Error("密码不能为空")
  }

  let totpSecret = ""
  if (totpRaw && !/^(-|none|null|无)$/i.test(totpRaw)) {
    totpSecret = cleanTotpSecret(totpRaw)
    // Validate Base32 decoding & TOTP generation upfront
    decodeBase32(totpSecret)
  } else if (!emailCodeUrl && !(msClientId && msRefreshToken)) {
    throw new Error("2FA 密钥为空")
  }

  return {
    email: email.toLowerCase(),
    displayEmail: email,
    password,
    totpSecret,
    emailCodeUrl,
    msClientId,
    msRefreshToken,
    delimiter,
  }
}

export function parseTripletBatch(text) {
  const results = []
  const errors = []
  const lines = String(text ?? "").replace(/^\uFEFF/, "").split(/\r?\n/)
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim()
    if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("//")) continue
    try {
      results.push(parseTripletLine(trimmed))
    } catch (e) {
      errors.push({ line: i + 1, error: e?.message || String(e) })
    }
  }
  return { results, errors }
}

export function formatTripletLine({
  email,
  password,
  totpSecret = "",
  emailCodeUrl = "",
  msClientId = "",
  msRefreshToken = "",
}) {
  const e = String(email || "").trim()
  const p = String(password || "")
  const t = totpSecret ? cleanTotpSecret(totpSecret) : ""
  const u = String(emailCodeUrl || "").trim()
  const cid = String(msClientId || "").trim()
  const rtok = String(msRefreshToken || "").trim()

  if (cid && rtok) {
    return t ? `${e}----${p}----${t}----${cid}----${rtok}` : `${e}----${p}----${cid}----${rtok}`
  }
  if (u) {
    return t ? `${e}----${p}----${t}----${u}` : `${e}----${p}----${u}`
  }
  return `${e}----${p}----${t}`
}

export function parseImportText(rawText) {
  const cleaned = String(rawText ?? "").replace(/^\uFEFF/, "").trim()
  if (!cleaned) return { results: [], errors: [] }

  // Also accept JSON exports: [{ email, password, totpSecret, ... }] or { accounts: [...] } or ["a----b----c"]
  if (cleaned.startsWith("{") || cleaned.startsWith("[")) {
    try {
      const parsed = JSON.parse(cleaned)
      const list = Array.isArray(parsed)
        ? parsed
        : Array.isArray(parsed?.accounts)
          ? parsed.accounts
          : Array.isArray(parsed?.entries)
            ? parsed.entries
            : null
      if (list) {
        const results = []
        const errors = []
        for (let i = 0; i < list.length; i++) {
          const item = list[i]
          try {
            if (typeof item === "string") {
              results.push(parseTripletLine(item))
            } else if (item && typeof item === "object") {
              const email = item.email ?? item.account ?? item.username ?? ""
              const password = item.password ?? item.pass ?? ""
              const totp = item.totpSecret ?? item.totp ?? item.secret ?? item["2fa"] ?? ""
              const mailUrl = item.emailCodeUrl ?? item.codeUrl ?? item.mailUrl ?? item.getcode ?? ""
              const msClientId = item.msClientId ?? item.clientId ?? item.client_id ?? ""
              const msRefreshToken = item.msRefreshToken ?? item.refreshToken ?? item.refresh_token ?? ""
              const line = formatTripletLine({
                email,
                password,
                totpSecret: totp,
                emailCodeUrl: mailUrl,
                msClientId,
                msRefreshToken,
              })
              results.push(parseTripletLine(line))
            } else {
              throw new Error("无效的 JSON 条目")
            }
          } catch (e) {
            errors.push({ line: i + 1, error: e?.message || String(e) })
          }
        }
        return { results, errors }
      }
    } catch {
      // Fall through to line-by-line parser
    }
  }

  return parseTripletBatch(cleaned)
}

export function validateTripletInput(value) {
  try {
    parseTripletLine(value)
    return undefined
  } catch (e) {
    return e?.message || "格式不正确，请使用：账号----密码----2FA"
  }
}
