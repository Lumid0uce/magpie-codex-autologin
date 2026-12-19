import { appendLog } from "./src/paths.mjs"
import { spawnReloginWorker } from "./src/spawn-worker.mjs"
import { canAutoRelogin, readPluginOptions } from "./src/state.mjs"
import { normalizeEmail } from "./src/triplet.mjs"
import { hasCredential } from "./src/vault.mjs"

function isCodexSignInEvent(event) {
  const provider = String(event?.provider || "").toLowerCase()
  const name = String(event?.providerName || "").toLowerCase()
  return (
    provider === "codex" ||
    provider === "openai" ||
    provider === "chatgpt" ||
    /codex|chatgpt/i.test(name)
  )
}

// Magpie gateway hook: triggered automatically when any subscription account's
// sign-in becomes signed-out (expired) or ending soon.
export async function onSignIn(event) {
  try {
    if (!event || typeof event !== "object") return
    const state = String(event.state || "").toLowerCase()
    appendLog("hook", `onSignIn provider=${event.provider} name=${event.providerName || ""} account=${event.account || ""} state=${state}`)

    if (!isCodexSignInEvent(event)) return

    const opts = readPluginOptions()
    if (!opts.autoRelogin) {
      appendLog("hook", "autoRelogin option is off; ignoring onSignIn")
      return
    }

    const shouldTrigger =
      state === "signed-out" ||
      state === "expired" ||
      (opts.reloginOnEnding && state === "ending")
    if (!shouldTrigger) return

    const email = normalizeEmail(event.account || "")
    if (!email || !hasCredential(email)) {
      appendLog("hook", `account ${email || "(empty)"} not in encrypted vault; skipping`)
      return
    }

    const gate = canAutoRelogin(email)
    if (!gate.allowed) {
      appendLog("hook", `account ${email} skipped by cooldown/circuit-breaker: ${gate.reason}`)
      return
    }

    appendLog("hook", `spawning background incognito relogin worker for ${email}`)
    spawnReloginWorker(["--email", email])
  } catch (e) {
    appendLog("hook", `onSignIn error: ${e?.message || e}`)
  }
}
