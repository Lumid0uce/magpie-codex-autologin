import { startPanelServer } from "./src/panel-server.mjs"

// Magpie loads this OpenCode plugin entry in the Bun plugin host.
// Returning {} registers zero extra providers while keeping our local panel
// service alive inside Magpie's managed host process.
export async function CodexAutoLoginService(_input, options) {
  await startPanelServer(options)
  return {}
}
