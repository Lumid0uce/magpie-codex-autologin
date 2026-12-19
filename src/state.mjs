import crypto from "node:crypto"
import fs from "node:fs"
import path from "node:path"
import { appendLog, configPath, lockPath, magpieConfigDir, PROVIDER_ID, statePath } from "./paths.mjs"
import { normalizeEmail } from "./triplet.mjs"

export const DEFAULT_OPTIONS = {
  autoRelogin: true,
  autoFill: true,
  reloginOnEnding: false,
}

const COOLDOWN_MS = 30 * 60 * 1000 // 30 minutes after first failure
const MAX_CONSECUTIVE_FAILURES = 2 // pause auto-relogin after 2 consecutive failures
const LOCK_STALE_MS = 10 * 60 * 1000 // 10 minutes

export function readConfig() {
  try {
    const file = configPath()
    if (fs.existsSync(file)) {
      const cfg = JSON.parse(fs.readFileSync(file, "utf8"))
      if (cfg && typeof cfg === "object") {
        return {
          autoRelogin: typeof cfg.autoRelogin === "boolean" ? cfg.autoRelogin : DEFAULT_OPTIONS.autoRelogin,
          autoFill: typeof cfg.autoFill === "boolean" ? cfg.autoFill : DEFAULT_OPTIONS.autoFill,
          reloginOnEnding: typeof cfg.reloginOnEnding === "boolean" ? cfg.reloginOnEnding : DEFAULT_OPTIONS.reloginOnEnding,
        }
      }
    }
  } catch {}
  return null
}

export function saveConfig(patch) {
  const cur = readConfig() || { ...DEFAULT_OPTIONS }
  const next = {
    autoRelogin: typeof patch?.autoRelogin === "boolean" ? patch.autoRelogin : cur.autoRelogin,
    autoFill: typeof patch?.autoFill === "boolean" ? patch.autoFill : cur.autoFill,
    reloginOnEnding: typeof patch?.reloginOnEnding === "boolean" ? patch.reloginOnEnding : cur.reloginOnEnding,
  }
  const file = configPath()
  const tmp = `${file}.tmp.${process.pid}.${crypto.randomBytes(4).toString("hex")}`
  fs.writeFileSync(tmp, JSON.stringify(next, null, 2) + "\n", "utf8")
  fs.renameSync(tmp, file)
  return next
}

export function readPluginOptions(liveOptionFn) {
  const saved = readConfig()
  if (saved) return saved
  if (typeof liveOptionFn === "function") {
    try {
      const live = liveOptionFn(PROVIDER_ID)
      if (live && typeof live === "object") {
        return {
          autoRelogin: typeof live.autoRelogin === "boolean" ? live.autoRelogin : DEFAULT_OPTIONS.autoRelogin,
          autoFill: typeof live.autoFill === "boolean" ? live.autoFill : DEFAULT_OPTIONS.autoFill,
          reloginOnEnding: typeof live.reloginOnEnding === "boolean" ? live.reloginOnEnding : DEFAULT_OPTIONS.reloginOnEnding,
        }
      }
    } catch {}
  }
  try {
    const file = path.join(magpieConfigDir(), "settings.json")
    if (fs.existsSync(file)) {
      const settings = JSON.parse(fs.readFileSync(file, "utf8"))
      const own = settings?.pluginOptions?.[PROVIDER_ID]
      if (own && typeof own === "object") {
        return {
          autoRelogin: typeof own.autoRelogin === "boolean" ? own.autoRelogin : DEFAULT_OPTIONS.autoRelogin,
          autoFill: typeof own.autoFill === "boolean" ? own.autoFill : DEFAULT_OPTIONS.autoFill,
          reloginOnEnding: typeof own.reloginOnEnding === "boolean" ? own.reloginOnEnding : DEFAULT_OPTIONS.reloginOnEnding,
        }
      }
    }
  } catch {}
  return { ...DEFAULT_OPTIONS }
}

export function readState() {
  const file = statePath()
  if (!fs.existsSync(file)) return { version: 1, accounts: {}, queue: [] }
  try {
    const parsed = JSON.parse(fs.readFileSync(file, "utf8"))
    if (parsed && typeof parsed === "object") {
      return {
        version: 1,
        accounts: parsed.accounts && typeof parsed.accounts === "object" ? parsed.accounts : {},
        queue: Array.isArray(parsed.queue) ? parsed.queue : [],
      }
    }
  } catch (e) {
    appendLog("state", `failed reading state: ${e?.message || e}`)
  }
  return { version: 1, accounts: {}, queue: [] }
}

function writeState(state) {
  const file = statePath()
  const tmp = `${file}.tmp.${process.pid}.${crypto.randomBytes(4).toString("hex")}`
  fs.writeFileSync(tmp, JSON.stringify(state, null, 2) + "\n", "utf8")
  fs.renameSync(tmp, file)
}

export function getAccountState(email) {
  const key = normalizeEmail(email)
  const st = readState()
  return st.accounts[key] || {
    attempts: 0,
    consecutiveFailures: 0,
    lastAttemptAt: "",
    lastSuccessAt: "",
    lastError: "",
    cooldownUntil: 0,
    paused: false,
  }
}

export function canAutoRelogin(email, nowMs = Date.now()) {
  const rec = getAccountState(email)
  if (rec.paused) {
    return { allowed: false, reason: "连续重登失败已暂停自动重试（可在卡片点「解除冷却」或手动重登）" }
  }
  if (rec.cooldownUntil && nowMs < rec.cooldownUntil) {
    const mins = Math.max(1, Math.ceil((rec.cooldownUntil - nowMs) / 60_000))
    return { allowed: false, reason: `冷却中（约 ${mins} 分钟后可再次自动尝试）` }
  }
  return { allowed: true, reason: "" }
}

export function recordReloginStart(email) {
  const key = normalizeEmail(email)
  const st = readState()
  const prev = st.accounts[key] || {}
  st.accounts[key] = {
    attempts: (prev.attempts || 0) + 1,
    consecutiveFailures: prev.consecutiveFailures || 0,
    lastAttemptAt: new Date().toISOString(),
    lastSuccessAt: prev.lastSuccessAt || "",
    lastError: prev.lastError || "",
    cooldownUntil: prev.cooldownUntil || 0,
    paused: Boolean(prev.paused),
  }
  writeState(st)
}

export function recordReloginSuccess(email) {
  const key = normalizeEmail(email)
  const st = readState()
  const prev = st.accounts[key] || {}
  const now = new Date().toISOString()
  st.accounts[key] = {
    attempts: prev.attempts || 1,
    consecutiveFailures: 0,
    lastAttemptAt: prev.lastAttemptAt || now,
    lastSuccessAt: now,
    lastError: "",
    cooldownUntil: 0,
    paused: false,
  }
  writeState(st)
}

export function recordReloginFailure(email, errorMessage) {
  const key = normalizeEmail(email)
  const st = readState()
  const prev = st.accounts[key] || {}
  const failures = (prev.consecutiveFailures || 0) + 1
  const paused = failures >= MAX_CONSECUTIVE_FAILURES
  st.accounts[key] = {
    attempts: prev.attempts || 1,
    consecutiveFailures: failures,
    lastAttemptAt: prev.lastAttemptAt || new Date().toISOString(),
    lastSuccessAt: prev.lastSuccessAt || "",
    lastError: String(errorMessage || "登录失败").slice(0, 400),
    cooldownUntil: paused ? 0 : Date.now() + COOLDOWN_MS,
    paused,
  }
  writeState(st)
  return st.accounts[key]
}

export function clearAccountCooldown(email) {
  const key = normalizeEmail(email)
  const st = readState()
  if (st.accounts[key]) {
    st.accounts[key].consecutiveFailures = 0
    st.accounts[key].cooldownUntil = 0
    st.accounts[key].paused = false
    st.accounts[key].lastError = ""
    writeState(st)
  }
}

export function enqueueRelogin(email, force = false) {
  const key = normalizeEmail(email)
  if (!key) return
  const st = readState()
  const existing = st.queue.find((item) => item.email === key)
  if (existing) {
    if (force) existing.force = true
  } else {
    st.queue.push({ email: key, force: Boolean(force), queuedAt: Date.now() })
  }
  writeState(st)
}

export function dequeueRelogin() {
  const st = readState()
  if (!st.queue.length) return null
  const next = st.queue.shift()
  writeState(st)
  return next
}

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false
  try {
    process.kill(pid, 0)
    return true
  } catch (e) {
    return e?.code === "EPERM"
  }
}

export function readActiveLock() {
  const file = lockPath()
  if (!fs.existsSync(file)) return null
  try {
    const info = JSON.parse(fs.readFileSync(file, "utf8"))
    const age = Date.now() - Number(info.startedAt || 0)
    if (age > LOCK_STALE_MS || !isPidAlive(Number(info.pid))) {
      return null
    }
    return info
  } catch {
    return null
  }
}

export function acquireReloginLock(email) {
  const file = lockPath()
  const payload = JSON.stringify({ pid: process.pid, email: normalizeEmail(email), startedAt: Date.now() })
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const fd = fs.openSync(file, "wx")
      try {
        fs.writeFileSync(fd, payload, "utf8")
      } finally {
        fs.closeSync(fd)
      }
      return {
        setEmail(nextEmail) {
          try {
            const p = JSON.stringify({ pid: process.pid, email: normalizeEmail(nextEmail), startedAt: Date.now() })
            fs.writeFileSync(file, p, "utf8")
          } catch {}
        },
        release() {
          try {
            const cur = JSON.parse(fs.readFileSync(file, "utf8"))
            if (cur?.pid === process.pid) fs.rmSync(file, { force: true })
          } catch {
            try { fs.rmSync(file, { force: true }) } catch {}
          }
        },
      }
    } catch (e) {
      if (e?.code !== "EEXIST") throw e
      // Check if existing lock is stale
      let stale = false
      try {
        const cur = JSON.parse(fs.readFileSync(file, "utf8"))
        const age = Date.now() - Number(cur?.startedAt || 0)
        if (age > LOCK_STALE_MS || !isPidAlive(Number(cur?.pid))) stale = true
      } catch {
        stale = true
      }
      if (stale) {
        try { fs.rmSync(file, { force: true }) } catch {}
        continue
      }
      return null
    }
  }
  return null
}
