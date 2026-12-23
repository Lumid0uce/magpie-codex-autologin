import { spawnSync } from "node:child_process"
import crypto from "node:crypto"
import fs from "node:fs"
import { appendLog, vaultPath } from "./paths.mjs"
import { normalizeEmail } from "./triplet.mjs"

function runPowershellWithStdin(script, stdinText) {
  const res = spawnSync(
    "powershell.exe",
    ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
    {
      input: stdinText,
      encoding: "utf8",
      windowsHide: true,
      timeout: 15_000,
    },
  )
  if (res.error) throw res.error
  if (res.status !== 0) {
    const err = (res.stderr || res.stdout || "").trim()
    throw new Error(`Windows DPAPI 调用失败 (exit ${res.status}): ${err}`)
  }
  return (res.stdout || "").trim()
}

export function dpapiEncryptText(plainText) {
  if (process.platform !== "win32") {
    throw new Error("当前加密存储依赖 Windows DPAPI，仅支持 Windows 平台")
  }
  const ps = [
    "$ErrorActionPreference = 'Stop'",
    "Add-Type -AssemblyName System.Security",
    "$raw = [Console]::In.ReadToEnd()",
    "$bytes = [System.Text.Encoding]::UTF8.GetBytes($raw)",
    "$enc = [System.Security.Cryptography.ProtectedData]::Protect($bytes, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)",
    "[Console]::Out.Write([Convert]::ToBase64String($enc))",
  ].join("; ")
  return runPowershellWithStdin(ps, plainText)
}

export function dpapiDecryptText(base64Cipher) {
  if (process.platform !== "win32") {
    throw new Error("当前加密存储依赖 Windows DPAPI，仅支持 Windows 平台")
  }
  const ps = [
    "$ErrorActionPreference = 'Stop'",
    "Add-Type -AssemblyName System.Security",
    "$b64 = ([Console]::In.ReadToEnd()).Trim()",
    "$enc = [Convert]::FromBase64String($b64)",
    "$dec = [System.Security.Cryptography.ProtectedData]::Unprotect($enc, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)",
    "[Console]::Out.Write([System.Text.Encoding]::UTF8.GetString($dec))",
  ].join("; ")
  return runPowershellWithStdin(ps, base64Cipher)
}

function readVaultFile() {
  const file = vaultPath()
  if (!fs.existsSync(file)) return { version: 1, entries: {} }
  try {
    const parsed = JSON.parse(fs.readFileSync(file, "utf8"))
    if (parsed && typeof parsed === "object" && parsed.entries && typeof parsed.entries === "object") {
      return parsed
    }
  } catch (e) {
    appendLog("vault", `failed reading vault file: ${e?.message || e}`)
  }
  return { version: 1, entries: {} }
}

function writeVaultFile(data) {
  const file = vaultPath()
  const tmp = `${file}.tmp.${process.pid}.${crypto.randomBytes(4).toString("hex")}`
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2) + "\n", { encoding: "utf8", mode: 0o600 })
  fs.renameSync(tmp, file)
}

export function upsertCredential({
  email,
  password,
  totpSecret = "",
  emailCodeUrl = "",
  msClientId = "",
  msRefreshToken = "",
  mode = "autofill",
  expectedPlan = "",
}) {
  const key = normalizeEmail(email)
  if (!key) throw new Error("邮箱不能为空")
  const vault = readVaultFile()
  const prev = vault.entries[key]
  const cleanUrl = String(emailCodeUrl || "").trim()
  const cleanCid = String(msClientId || "").trim()
  const cleanRtok = String(msRefreshToken || "").trim()
  const hasMsOauth = Boolean(cleanCid && cleanRtok)
  const payload = JSON.stringify({
    email: key,
    password,
    totpSecret: String(totpSecret || ""),
    emailCodeUrl: cleanUrl,
    msClientId: hasMsOauth ? cleanCid : "",
    msRefreshToken: hasMsOauth ? cleanRtok : "",
  })
  const blob = dpapiEncryptText(payload)
  const now = new Date().toISOString()
  vault.entries[key] = {
    email: key,
    mode: mode === "manual" ? "manual" : "autofill",
    expectedPlan: expectedPlan || prev?.expectedPlan || "",
    hasTotp: Boolean(totpSecret),
    hasEmailCodeUrl: Boolean(cleanUrl),
    hasMsOauth,
    blob,
    addedAt: prev?.addedAt || now,
    updatedAt: now,
  }
  writeVaultFile(vault)
  appendLog(
    "vault",
    `saved encrypted credentials for ${key} (mode=${vault.entries[key].mode}, totp=${Boolean(totpSecret)}, emailCodeUrl=${Boolean(cleanUrl)}, msOauth=${hasMsOauth})`,
  )
  return { email: key, mode: vault.entries[key].mode }
}

export function updateCredentialMsRefreshToken(email, nextRefreshToken) {
  const clean = String(nextRefreshToken || "").trim()
  if (!clean) return false
  const key = normalizeEmail(email)
  const vault = readVaultFile()
  const entry = vault.entries[key]
  if (!entry || !entry.blob) return false
  const secret = JSON.parse(dpapiDecryptText(entry.blob))
  if (!secret.msClientId) return false
  secret.msRefreshToken = clean
  entry.blob = dpapiEncryptText(JSON.stringify(secret))
  entry.hasMsOauth = true
  entry.updatedAt = new Date().toISOString()
  writeVaultFile(vault)
  appendLog("vault", `rotated encrypted Microsoft OAuth refresh token for ${key}`)
  return true
}

export function updateVaultMeta(email, patch) {
  const key = normalizeEmail(email)
  const vault = readVaultFile()
  const entry = vault.entries[key]
  if (!entry) return false
  if (patch.mode === "autofill" || patch.mode === "manual") entry.mode = patch.mode
  if (typeof patch.expectedPlan === "string") entry.expectedPlan = patch.expectedPlan
  entry.updatedAt = new Date().toISOString()
  writeVaultFile(vault)
  return true
}

export function getCredential(email) {
  const key = normalizeEmail(email)
  const vault = readVaultFile()
  const entry = vault.entries[key]
  if (!entry || !entry.blob) return null
  const json = dpapiDecryptText(entry.blob)
  const secret = JSON.parse(json)
  return {
    email: key,
    password: secret.password,
    totpSecret: secret.totpSecret || "",
    emailCodeUrl: secret.emailCodeUrl || "",
    msClientId: secret.msClientId || "",
    msRefreshToken: secret.msRefreshToken || "",
    mode: entry.mode || "autofill",
    expectedPlan: entry.expectedPlan || "",
    addedAt: entry.addedAt,
    updatedAt: entry.updatedAt,
  }
}

export function hasCredential(email) {
  const key = normalizeEmail(email)
  const vault = readVaultFile()
  return Boolean(vault.entries[key]?.blob)
}

export function listVaultEntries() {
  const vault = readVaultFile()
  return Object.values(vault.entries).map((e) => ({
    email: e.email,
    mode: e.mode || "autofill",
    expectedPlan: e.expectedPlan || "",
    hasTotp: e.hasTotp !== undefined ? Boolean(e.hasTotp) : true,
    hasEmailCodeUrl: Boolean(e.hasEmailCodeUrl),
    hasMsOauth: Boolean(e.hasMsOauth),
    addedAt: e.addedAt || "",
    updatedAt: e.updatedAt || "",
  }))
}

export function exportAllCredentials(filterEmails = null) {
  const vault = readVaultFile()
  const allowSet =
    Array.isArray(filterEmails) && filterEmails.length > 0
      ? new Set(filterEmails.map((e) => normalizeEmail(e)).filter(Boolean))
      : null
  const entries = Object.values(vault.entries)
    .filter((e) => e?.blob && (!allowSet || allowSet.has(normalizeEmail(e.email))))
    .sort((a, b) => String(a.email || "").localeCompare(String(b.email || "")))

  const out = []
  for (const entry of entries) {
    const json = dpapiDecryptText(entry.blob)
    const secret = JSON.parse(json)
    out.push({
      email: normalizeEmail(entry.email),
      password: secret.password,
      totpSecret: secret.totpSecret || "",
      emailCodeUrl: secret.emailCodeUrl || "",
      msClientId: secret.msClientId || "",
      msRefreshToken: secret.msRefreshToken || "",
      mode: entry.mode || "autofill",
      expectedPlan: entry.expectedPlan || "",
    })
  }
  return out
}

export function removeCredential(email) {
  const key = normalizeEmail(email)
  const vault = readVaultFile()
  if (!(key in vault.entries)) return false
  delete vault.entries[key]
  writeVaultFile(vault)
  appendLog("vault", `removed credentials for ${key}`)
  return true
}
