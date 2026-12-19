import { spawn, spawnSync } from "node:child_process"

export function copyToClipboard(text) {
  if (process.platform !== "win32") return false
  try {
    const res = spawnSync(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", "$raw = [Console]::In.ReadToEnd(); Set-Clipboard -Value $raw"],
      { input: String(text ?? ""), encoding: "utf8", windowsHide: true, timeout: 5000 },
    )
    return res.status === 0
  } catch {
    return false
  }
}

export function showWindowsNotice(title, body) {
  if (process.platform !== "win32") return
  const safeTitle = String(title || "Magpie Codex 自动登录").replace(/['"`$\r\n]/g, " ").slice(0, 80)
  const safeBody = String(body || "").replace(/['"`$\r\n]/g, " ").slice(0, 220)
  const ps = [
    "Add-Type -AssemblyName System.Windows.Forms",
    "Add-Type -AssemblyName System.Drawing",
    "$n = New-Object System.Windows.Forms.NotifyIcon",
    "$n.Icon = [System.Drawing.SystemIcons]::Information",
    "$n.BalloonTipIcon = 'Info'",
    `$n.BalloonTipTitle = '${safeTitle}'`,
    `$n.BalloonTipText = '${safeBody}'`,
    "$n.Visible = $true",
    "$n.ShowBalloonTip(7000)",
    "Start-Sleep -Milliseconds 7500",
    "$n.Dispose()",
  ].join("; ")
  try {
    const child = spawn(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps],
      { detached: true, stdio: "ignore", windowsHide: true },
    )
    child.unref()
  } catch {}
}
