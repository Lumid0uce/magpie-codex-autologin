import { spawn } from "node:child_process"
import { resolveBunBin, workerScriptPath } from "./paths.mjs"

export function spawnReloginWorker(args) {
  const bun = resolveBunBin()
  const script = workerScriptPath()
  const child = spawn(bun, ["run", script, ...args], {
    detached: true,
    stdio: "ignore",
    windowsHide: true,
    env: process.env,
  })
  child.unref()
}
