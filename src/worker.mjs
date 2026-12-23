import { performCodexIncognitoLogin } from "./browser-login.mjs"
import { showWindowsNotice } from "./notify.mjs"
import { queryMagpieCodexAccounts } from "./oauth.mjs"
import { appendLog } from "./paths.mjs"
import {
  acquireReloginLock,
  canAutoRelogin,
  dequeueRelogin,
  enqueueRelogin,
  readPluginOptions,
  recordReloginFailure,
  recordReloginStart,
  recordReloginSuccess,
} from "./state.mjs"
import { normalizeEmail } from "./triplet.mjs"
import { getCredential, hasCredential, updateCredentialMsRefreshToken, updateVaultMeta } from "./vault.mjs"

function parseArgs(argv) {
  let email = ""
  let scanLapsed = false
  let force = false
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === "--email" && argv[i + 1]) email = normalizeEmail(argv[++i])
    else if (a === "--scan-lapsed") scanLapsed = true
    else if (a === "--force") force = true
  }
  return { email, scanLapsed, force }
}

async function processOne(email, force) {
  const key = normalizeEmail(email)
  if (!key) return
  if (!hasCredential(key)) {
    appendLog("worker", `skip ${key}: not found in encrypted vault`)
    return
  }

  const opts = readPluginOptions()
  if (!force && !opts.autoRelogin) {
    appendLog("worker", `skip ${key}: autoRelogin option is disabled`)
    return
  }

  if (!force) {
    const gate = canAutoRelogin(key)
    if (!gate.allowed) {
      appendLog("worker", `skip ${key}: ${gate.reason}`)
      return
    }
  }

  // Re-check live Magpie Codex account list so we don't relogin an already-recovered account
  const codexAccounts = queryMagpieCodexAccounts()
  const matched = codexAccounts.find((a) => a.email === key)
  if (!force && matched && !matched.isLapsed) {
    appendLog("worker", `skip ${key}: already healthy in Magpie Codex pool`)
    return
  }

  const cred = getCredential(key)
  if (!cred) return

  const effectiveMode = opts.autoFill === false ? "manual" : "autofill"
  const expectedPlan = matched?.plan || cred.expectedPlan || ""

  recordReloginStart(key)
  appendLog("worker", `starting incognito relogin for ${key} (mode=${effectiveMode}, force=${force})`)
  showWindowsNotice("Codex 登录态自动补登", `检测到 ${key} 登录态失效，正在拉起独立无痕窗口重登…`)

  try {
    const res = await performCodexIncognitoLogin({
      email: cred.email,
      password: cred.password,
      totpSecret: cred.totpSecret,
      emailCodeUrl: cred.emailCodeUrl || "",
      msClientId: cred.msClientId || "",
      msRefreshToken: cred.msRefreshToken || "",
      onMsTokenRotated: (nextTok) => {
        try {
          updateCredentialMsRefreshToken(key, nextTok)
        } catch (err) {
          appendLog("vault", `failed persisting rotated token for ${key}: ${err?.message || err}`)
        }
      },
      mode: effectiveMode,
      expectedPlan,
      timeoutMs: 180_000,
    })
    recordReloginSuccess(key)
    if (res.identity?.plan) updateVaultMeta(key, { expectedPlan: res.identity.plan })
    appendLog("worker", `relogin succeeded for ${key} (plan=${res.identity?.plan || "unknown"})`)
    showWindowsNotice("Codex 自动重登成功", `${key} 已重新拉起登录态并导回 Magpie 内置 Codex 账号池。`)
  } catch (e) {
    const msg = e?.message || String(e)
    const rec = recordReloginFailure(key, msg)
    appendLog("worker", `relogin failed for ${key}: ${msg}`)
    showWindowsNotice(
      rec.paused ? "Codex 自动重登已暂停" : "Codex 自动重登失败",
      rec.paused
        ? `${key} 连续失败 ${rec.consecutiveFailures} 次已暂停自动重试：${msg}`
        : `${key} 重登失败（30 分钟后可再试）：${msg}`,
    )
  }
}

async function main() {
  const { email, scanLapsed, force } = parseArgs(process.argv.slice(2))

  if (scanLapsed) {
    const accounts = queryMagpieCodexAccounts()
    const lapsed = accounts.filter((a) => a.isLapsed && hasCredential(a.email))
    appendLog("worker", `scan-lapsed found ${lapsed.length} lapsed vault account(s)`)
    for (const acc of lapsed) enqueueRelogin(acc.email, force)
  } else if (email) {
    enqueueRelogin(email, force)
  }

  const lock = acquireReloginLock(email || "scan-lapsed")
  if (!lock) {
    appendLog("worker", `another relogin worker is active; enqueued (${email || "scan-lapsed"}) and exiting`)
    return
  }

  try {
    while (true) {
      const next = dequeueRelogin()
      if (!next) break
      lock.setEmail(next.email)
      await processOne(next.email, Boolean(next.force))
    }
  } finally {
    lock.release()
  }
}

main().catch((e) => {
  appendLog("worker", `fatal worker error: ${e?.stack || e?.message || e}`)
  process.exitCode = 1
})
