import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { fileURLToPath } from "node:url"

export const PLUGIN_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")
export const PROVIDER_ID = "codex-autologin"
export const DEFAULT_PANEL_PORT = 39155

export function magpieConfigDir() {
  if (process.env.MAGPIE_CONFIG_DIR) return process.env.MAGPIE_CONFIG_DIR
  return path.join(os.homedir(), ".config", "magpie")
}

export function dataDir() {
  const dir = path.join(magpieConfigDir(), "codex-autologin")
  fs.mkdirSync(dir, { recursive: true })
  return dir
}

export function configPath() {
  return path.join(dataDir(), "config.json")
}

export function vaultPath() {
  return path.join(dataDir(), "vault.json")
}

export function statePath() {
  return path.join(dataDir(), "state.json")
}

export function lockPath() {
  return path.join(dataDir(), "relogin.lock")
}

export function logPath() {
  return path.join(dataDir(), "worker.log")
}

export function workerScriptPath() {
  return path.join(PLUGIN_ROOT, "src", "worker.mjs")
}

export function resolveMagpieBin() {
  const candidates = [
    process.env.MAGPIE_BIN,
    path.join(process.env.LOCALAPPDATA || path.join(os.homedir(), "AppData", "Local"), "Programs", "magpie", "magpie.com"),
    path.join(process.env.LOCALAPPDATA || path.join(os.homedir(), "AppData", "Local"), "Programs", "magpie", "magpie.exe"),
  ].filter(Boolean)
  for (const c of candidates) {
    if (fs.existsSync(c)) return c
  }
  return "magpie"
}

export function resolveBunBin() {
  if (process.execPath && /bun/i.test(path.basename(process.execPath)) && fs.existsSync(process.execPath)) {
    return process.execPath
  }
  const bunRoot = path.join(os.homedir(), ".cache", "magpie", "bun")
  if (fs.existsSync(bunRoot)) {
    try {
      const dirs = fs.readdirSync(bunRoot, { withFileTypes: true })
        .filter((d) => d.isDirectory())
        .map((d) => d.name)
        .sort()
        .reverse()
      for (const d of dirs) {
        const exe = path.join(bunRoot, d, process.platform === "win32" ? "magpie-bun.exe" : "magpie-bun")
        if (fs.existsSync(exe)) return exe
      }
    } catch {}
  }
  return process.execPath || "bun"
}

export function resolveBrowser() {
  const envBin = process.env.MAGPIE_CODEX_BROWSER?.trim()
  if (envBin && fs.existsSync(envBin)) {
    const isEdge = /msedge/i.test(path.basename(envBin))
    return { path: envBin, kind: isEdge ? "edge" : "chrome", incognitoFlag: isEdge ? "--inprivate" : "--incognito" }
  }

  const pf = process.env.ProgramFiles || "C:\\Program Files"
  const pf86 = process.env["ProgramFiles(x86)"] || "C:\\Program Files (x86)"
  const localApp = process.env.LOCALAPPDATA || path.join(os.homedir(), "AppData", "Local")

  const chromeCandidates = [
    path.join(pf, "Google", "Chrome", "Application", "chrome.exe"),
    path.join(pf86, "Google", "Chrome", "Application", "chrome.exe"),
    path.join(localApp, "Google", "Chrome", "Application", "chrome.exe"),
  ]
  for (const c of chromeCandidates) {
    if (fs.existsSync(c)) return { path: c, kind: "chrome", incognitoFlag: "--incognito" }
  }

  const edgeCandidates = [
    path.join(pf86, "Microsoft", "Edge", "Application", "msedge.exe"),
    path.join(pf, "Microsoft", "Edge", "Application", "msedge.exe"),
    path.join(localApp, "Microsoft", "Edge", "Application", "msedge.exe"),
  ]
  for (const c of edgeCandidates) {
    if (fs.existsSync(c)) return { path: c, kind: "edge", incognitoFlag: "--inprivate" }
  }

  // Fallback: Playwright installed Chromium
  const pwRoot = path.join(localApp, "ms-playwright")
  if (fs.existsSync(pwRoot)) {
    try {
      const dirs = fs.readdirSync(pwRoot, { withFileTypes: true })
        .filter((d) => d.isDirectory() && /^chromium-\d+$/i.test(d.name))
        .map((d) => d.name)
        .sort()
        .reverse()
      for (const d of dirs) {
        for (const sub of ["chrome-win64", "chrome-win"]) {
          const exe = path.join(pwRoot, d, sub, "chrome.exe")
          if (fs.existsSync(exe)) return { path: exe, kind: "chromium", incognitoFlag: "--incognito" }
        }
      }
    } catch {}
  }

  return null
}

const LOG_MAX_BYTES = 512 * 1024

export function appendLog(scope, message) {
  try {
    const file = logPath()
    const st = fs.statSync(file, { throwIfNoEntry: false })
    if (st && st.size > LOG_MAX_BYTES) {
      const bak = file + ".old"
      try { fs.rmSync(bak, { force: true }) } catch {}
      try { fs.renameSync(file, bak) } catch {}
    }
    const line = `[${new Date().toISOString()}] [${scope}] ${String(message).replace(/\r?\n/g, " ")}\n`
    fs.appendFileSync(file, line, "utf8")
  } catch {}
}
