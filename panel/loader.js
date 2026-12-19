(async () => {
  const msg = document.getElementById("msg");
  await magpie.ready;
  const providerId = String(magpie.context?.provider?.id || "").toLowerCase();
  if (providerId !== "codex") {
    msg.textContent = "此面板仅用于 ChatGPT (Codex) 供应商。";
    return;
  }
  let port = 39155;
  try {
    const opts = await magpie.options.get();
    const p = Number(opts?.port);
    if (Number.isInteger(p) && p >= 1024 && p <= 65535) port = p;
  } catch {}

  const payload = {
    dark: Boolean(magpie.theme?.dark),
    lang: magpie.theme?.lang || "zh",
    tokens: magpie.theme?.tokens || {},
  };
  const hash = encodeURIComponent(JSON.stringify(payload));
  location.replace(`http://127.0.0.1:${port}/panel#${hash}`);
})();
