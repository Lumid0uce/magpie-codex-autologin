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

export function parseTripletLine(rawLine) {
  const line = String(rawLine ?? "").trim()
  if (!line) throw new Error("请输入 账号----密码----2FA（可选第4段 ----邮箱取码URL）")
  const parts = line.split("----")
  if (parts.length < 3) {
    throw new Error("格式不正确，请使用：账号----密码----2FA密钥（或 账号----密码----2FA密钥----邮箱取码URL）")
  }

  const email = parts[0].trim()
  let password = ""
  let totpRaw = ""
  let emailCodeUrl = ""

  const lastPart = parts[parts.length - 1].trim()
  if (isHttpUrl(lastPart)) {
    emailCodeUrl = lastPart
    if (parts.length >= 4) {
      totpRaw = parts[parts.length - 2].trim()
      password = parts.slice(1, -2).join("----")
    } else {
      // 3-part format without 2FA: email----password----emailCodeUrl
      totpRaw = ""
      password = parts[1]
    }
  } else {
    totpRaw = lastPart
    password = parts.slice(1, -1).join("----")
  }

  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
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
  } else if (!emailCodeUrl) {
    throw new Error("2FA 密钥为空")
  }

  return {
    email: email.toLowerCase(),
    displayEmail: email,
    password,
    totpSecret,
    emailCodeUrl,
  }
}

export function parseTripletBatch(text) {
  const results = []
  const errors = []
  const lines = String(text ?? "").split(/\r?\n/)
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

export function formatTripletLine({ email, password, totpSecret, emailCodeUrl = "" }) {
  const base = `${String(email || "").trim()}----${String(password || "")}----${totpSecret ? cleanTotpSecret(totpSecret) : ""}`
  const url = String(emailCodeUrl || "").trim()
  return url ? `${base}----${url}` : base
}

export function parseImportText(rawText) {
  const cleaned = String(rawText ?? "").replace(/^\uFEFF/, "").trim()
  if (!cleaned) return { results: [], errors: [] }

  // Also accept JSON exports: [{ email, password, totpSecret }] or { accounts: [...] } or ["a----b----c"]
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
              const line = mailUrl ? `${email}----${password}----${totp}----${mailUrl}` : `${email}----${password}----${totp}`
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
