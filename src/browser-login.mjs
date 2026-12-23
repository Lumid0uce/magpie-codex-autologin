import { spawn, spawnSync } from "node:child_process"
import crypto from "node:crypto"
import fs from "node:fs"
import net from "node:net"
import os from "node:os"
import path from "node:path"
import { hasMailCodeSource, pollAnyEmailVerificationCode } from "./email-code.mjs"
import { copyToClipboard, showWindowsNotice } from "./notify.mjs"
import {
  createPkceState,
  exchangeCodeForTokens,
  importTokensToMagpieCodex,
  startOAuthCallbackServer,
} from "./oauth.mjs"
import { appendLog, resolveBrowser } from "./paths.mjs"
import { generateTotp, waitFreshTotp } from "./triplet.mjs"

function sleep(ms, signal) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort)
      resolve()
    }, ms)
    const onAbort = () => {
      clearTimeout(timer)
      reject(new DOMException("Aborted", "AbortError"))
    }
    if (signal?.aborted) onAbort()
    else signal?.addEventListener("abort", onAbort, { once: true })
  })
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer()
    srv.unref()
    srv.on("error", reject)
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address()
      const port = typeof addr === "object" && addr ? addr.port : 0
      srv.close((err) => (err ? reject(err) : resolve(port)))
    })
  })
}

class CdpClient {
  constructor(wsUrl) {
    this.wsUrl = wsUrl
    this.ws = null
    this.nextId = 1
    this.pending = new Map()
    this.closed = false
  }

  async connect(timeoutMs = 10_000) {
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(this.wsUrl)
      this.ws = ws
      const timer = setTimeout(() => {
        try { ws.close() } catch {}
        reject(new Error("CDP WebSocket 连接超时"))
      }, timeoutMs)

      ws.addEventListener("open", () => {
        clearTimeout(timer)
        resolve()
      })
      ws.addEventListener("error", () => {
        clearTimeout(timer)
        reject(new Error("CDP WebSocket 连接失败"))
      })
      ws.addEventListener("close", () => {
        this.closed = true
        for (const [, p] of this.pending) p.reject(new Error("CDP 连接已关闭"))
        this.pending.clear()
      })
      ws.addEventListener("message", (ev) => {
        try {
          const msg = JSON.parse(String(ev.data))
          if (msg.id && this.pending.has(msg.id)) {
            const p = this.pending.get(msg.id)
            this.pending.delete(msg.id)
            if (msg.error) p.reject(new Error(msg.error.message || "CDP 错误"))
            else p.resolve(msg.result)
          }
        } catch {}
      })
    })
  }

  send(method, params = {}, timeoutMs = 10_000) {
    if (this.closed || !this.ws || this.ws.readyState !== WebSocket.OPEN) {
      return Promise.reject(new Error("CDP 未连接"))
    }
    const id = this.nextId++
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id)
        reject(new Error(`CDP ${method} 超时`))
      }, timeoutMs)
      this.pending.set(id, {
        resolve: (val) => { clearTimeout(timer); resolve(val) },
        reject: (err) => { clearTimeout(timer); reject(err) },
      })
      this.ws.send(JSON.stringify({ id, method, params }))
    })
  }

  async evalJson(expression) {
    const res = await this.send("Runtime.evaluate", {
      expression,
      returnByValue: true,
      awaitPromise: false,
    })
    if (res?.exceptionDetails) {
      throw new Error(res.exceptionDetails.text || "页面脚本执行异常")
    }
    return res?.result?.value
  }

  close() {
    this.closed = true
    try { this.ws?.close() } catch {}
  }
}

async function discoverPageTarget(debugPort, signal) {
  const deadline = Date.now() + 20_000
  while (Date.now() < deadline) {
    if (signal?.aborted) throw new DOMException("Aborted", "AbortError")
    try {
      const res = await fetch(`http://127.0.0.1:${debugPort}/json/list`, {
        signal: AbortSignal.timeout(2000),
      })
      if (res.ok) {
        const targets = await res.json()
        const page = targets.find(
          (t) =>
            t.type === "page" &&
            t.webSocketDebuggerUrl &&
            /openai\.com|chatgpt\.com|localhost:1455/i.test(String(t.url || "")),
        ) || targets.find(
          (t) =>
            t.type === "page" &&
            t.webSocketDebuggerUrl &&
            !/^(devtools|chrome-extension|edge):/i.test(String(t.url || "")),
        )
        if (page) return page
      }
    } catch {}
    await sleep(300, signal)
  }
  throw new Error("未能连接到无痕浏览器调试端口")
}

// Read-only DOM inspection script: classifies current login page state without touching any CAPTCHA.
export const INSPECT_PAGE_EXPR = `(() => {
  const url = location.href || "";
  const title = document.title || "";
  const bodyText = (document.body && document.body.innerText ? document.body.innerText : "").slice(0, 6000);
  const lowText = (title + "\\n" + bodyText).toLowerCase();

  // 0) Detect Chromium / Edge transient network error pages (e.g. ERR_CONNECTION_CLOSED over proxy)
  const netErrMatch = bodyText.match(
    /\\b(ERR_(?:CONNECTION_CLOSED|CONNECTION_RESET|CONNECTION_ABORTED|CONNECTION_REFUSED|CONNECTION_TIMED_OUT|TIMED_OUT|NETWORK_CHANGED|PROXY_CONNECTION_FAILED|EMPTY_RESPONSE|HTTP2_PROTOCOL_ERROR|SSL_PROTOCOL_ERROR|SOCKET_NOT_CONNECTED|ADDRESS_UNREACHABLE|NAME_NOT_RESOLVED|TUNNEL_CONNECTION_FAILED))\\b/i
  );
  const isChromeErrorPage = /^chrome-error:\\/\\//i.test(url) || Boolean(document.querySelector("#main-frame-error, .neterror"));
  const networkErrorCode = netErrMatch ? netErrMatch[1].toUpperCase() : (isChromeErrorPage ? "CHROME_NETWORK_ERROR" : "");

  const isVisible = (el) => {
    if (!el || el.disabled) return false;
    const style = getComputedStyle(el);
    if (style.display === "none" || style.visibility === "hidden" || Number(style.opacity) === 0) return false;
    const r = el.getBoundingClientRect();
    return r.width > 4 && r.height > 4;
  };

  // 1) Strictly detect human verification / anti-bot challenges (NEVER interact with these!)
  const challengeIframe = Array.from(document.querySelectorAll("iframe")).some((f) => {
    const src = (f.src || "").toLowerCase();
    const t = (f.title || "").toLowerCase();
    return isVisible(f) && /turnstile|cloudflare|arkose|funcaptcha|recaptcha|hcaptcha|captcha|challenge/.test(src + " " + t);
  });
  const challengeDom = Boolean(
    document.querySelector("#challenge-form, #cf-turnstile, .cf-turnstile, [data-sitekey], [id*='turnstile'], [class*='turnstile']")
  );
  const challengeText = /just a moment|verify you are human|checking your browser|please verify you are a human|security check|human verification|请验证您是真人|正在验证您是否是真人/.test(lowText);
  const humanChallenge = challengeIframe || challengeDom || challengeText;

  // 2) Detect email OTP screen (distinct from authenticator app TOTP)
  const isEmailVerifyUrl = /\\/email-verification\\b|\\/verify-email\\b|\\/email-otp\\b/i.test(url);
  const visibleInputs = Array.from(document.querySelectorAll("input")).filter(isVisible);
  const emailInputs = isEmailVerifyUrl ? [] : visibleInputs.filter((i) => {
    const t = (i.type || "").toLowerCase();
    const name = ((i.name || "") + " " + (i.id || "") + " " + (i.autocomplete || "") + " " + (i.placeholder || "")).toLowerCase();
    if (/otp|totp|code|token|passcode|verification|验证码/.test(name)) return false;
    return t === "email" || ((t === "text" || t === "") && /email|username|邮箱|电子邮件/.test(name));
  });
  const passwordInputs = visibleInputs.filter((i) => (i.type || "").toLowerCase() === "password");
  let otpInputs = visibleInputs.filter((i) => {
    const t = (i.type || "").toLowerCase();
    if (t === "password" || t === "email" || t === "checkbox" || t === "radio" || t === "hidden" || t === "submit") return false;
    const labelText = i.labels ? Array.from(i.labels).map((l) => l.innerText || "").join(" ") : "";
    const meta = ((i.name || "") + " " + (i.id || "") + " " + (i.autocomplete || "") + " " + (i.placeholder || "") + " " + (i.inputMode || "") + " " + (i.getAttribute("aria-label") || "") + " " + labelText).toLowerCase();
    if (i.autocomplete === "one-time-code" || /otp|totp|code|token|passcode|verification|验证码|一次性代码/.test(meta)) return true;
    if ((i.maxLength === 1 || i.maxLength === 6) && (t === "tel" || t === "number" || t === "text" || i.inputMode === "numeric")) return true;
    return false;
  });
  if (otpInputs.length === 0 && isEmailVerifyUrl) {
    otpInputs = visibleInputs.filter((i) => {
      const t = (i.type || "").toLowerCase();
      return t !== "password" && t !== "email" && t !== "checkbox" && t !== "radio" && t !== "hidden" && t !== "submit";
    });
  }

  const mentionsEmailCode = /check your inbox|check your email|resend email|we just sent|we sent a (code|verification)|emailed you|sent to your email|email code|enter the code we sent to|检查你的收件箱|检查您的收件箱|查收你的收件箱|查收邮箱|重新发送电子邮件|重新发送邮件|发送的验证码|已向您的邮箱发送|已向你的邮箱发送|邮箱验证码/.test(lowText);
  const mentionsAuthenticator = /authenticator|2-step|two-factor|one-time code|totp|身份验证器|验证器应用|两步验证/.test(lowText);
  const emailOtpRequired = otpInputs.length > 0 && (isEmailVerifyUrl || (mentionsEmailCode && !mentionsAuthenticator));

  // 3) Detect fatal credential error messages
  const errorEl = Array.from(document.querySelectorAll("[role='alert'], .error, [class*='error'], [data-error]"))
    .filter(isVisible)
    .map((el) => (el.innerText || "").trim())
    .filter(Boolean)
    .join(" | ");
  const lowErr = errorEl.toLowerCase();
  const credentialError = /wrong email or password|incorrect password|invalid credentials|account has been deactivated|account was deleted|invalid email|密码错误|账号或密码错误|验证码错误|invalid code|incorrect code/.test(lowErr)
    ? errorEl.slice(0, 200)
    : "";

  // 4) Detect visible buttons
  const buttons = Array.from(document.querySelectorAll("button, input[type='submit'], a[role='button']"))
    .filter(isVisible)
    .map((b) => ({
      text: (b.innerText || b.value || b.getAttribute("aria-label") || "").trim().slice(0, 80),
      type: (b.type || "").toLowerCase(),
    }));

  // 5) Detect workspace selection / OAuth consent
  const isOAuthConsent = /codex|authorize|sign in to codex|continue to codex|grant access|choose a workspace|select a workspace|选择工作空间|工作区/.test(lowText) &&
    emailInputs.length === 0 && passwordInputs.length === 0 && otpInputs.length === 0;
  const hasWorkspaceChoice = /choose a workspace|select a workspace|personal account|选择工作空间|个人账号/.test(lowText) &&
    emailInputs.length === 0 && passwordInputs.length === 0 && otpInputs.length === 0;

  // 6) Detect MFA chooser asking to switch to authenticator app
  const hasAuthenticatorChoice = /authenticator app|use authenticator|身份验证器/.test(lowText) &&
    emailInputs.length === 0 && passwordInputs.length === 0 && otpInputs.length === 0;

  // Check if page stylesheets loaded (broken CDN/proxy load shows bare unstyled HTML where React never hydrates)
  let stylesheetCount = 0;
  try {
    for (const s of Array.from(document.styleSheets || [])) {
      if (s.href || (s.cssRules && s.cssRules.length > 0)) stylesheetCount++;
    }
  } catch {
    stylesheetCount = (document.styleSheets || []).length;
  }

  return {
    url,
    title,
    readyState: document.readyState,
    stylesheetCount,
    networkErrorCode,
    humanChallenge,
    emailOtpRequired,
    credentialError,
    emailCount: emailInputs.length,
    passwordCount: passwordInputs.length,
    otpCount: otpInputs.length,
    mentionsAuthenticator,
    hasAuthenticatorChoice,
    isOAuthConsent,
    hasWorkspaceChoice,
    buttons: buttons.slice(0, 12),
  };
})()`

async function focusAndInsertText(cdp, selectorExpr, text) {
  const focused = await cdp.evalJson(`(() => {
    const isVisible = (el) => {
      if (!el || el.disabled) return false;
      const s = getComputedStyle(el);
      if (s.display === "none" || s.visibility === "hidden" || Number(s.opacity) === 0) return false;
      const r = el.getBoundingClientRect();
      return r.width > 4 && r.height > 4;
    };
    const el = (${selectorExpr})(isVisible);
    if (!el) return false;
    el.scrollIntoView({ block: "center" });
    el.focus();
    if (typeof el.select === "function") el.select();
    return true;
  })()`)
  if (!focused) return false

  // Clear any pre-filled content safely
  await cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "a", code: "KeyA", modifiers: 2 })
  await cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "a", code: "KeyA", modifiers: 2 })
  await cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Backspace", code: "Backspace" })
  await cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Backspace", code: "Backspace" })
  await cdp.send("Input.insertText", { text: String(text) })
  return true
}

async function clickPrimarySubmit(cdp) {
  return cdp.evalJson(`(() => {
    const isVisible = (el) => {
      if (!el || el.disabled) return false;
      const s = getComputedStyle(el);
      if (s.display === "none" || s.visibility === "hidden" || Number(s.opacity) === 0) return false;
      const r = el.getBoundingClientRect();
      return r.width > 4 && r.height > 4;
    };
    const all = Array.from(document.querySelectorAll("button, input[type='submit']")).filter(isVisible);
    const label = (b) => (b.innerText || b.value || b.getAttribute("aria-label") || "").trim().toLowerCase();
    // Avoid clicking social login / back / cancel / resend buttons
    const avoid = /google|apple|microsoft|phone|passkey|forgot|resend|back|cancel|返回|取消|忘记|重新发送|google|apple/;
    const prefer = /^(continue|next|log in|sign in|verify|submit|allow|authorize|继续|下一步|登录|验证|确认|授权)$/;
    let btn = all.find((b) => prefer.test(label(b)) && !avoid.test(label(b)));
    if (!btn) btn = all.find((b) => b.type === "submit" && !avoid.test(label(b)));
    if (!btn) btn = all.find((b) => /continue|verify|log in|sign in|allow|继续|登录|验证/.test(label(b)) && !avoid.test(label(b)));
    if (!btn) return "";
    btn.click();
    return label(btn);
  })()`)
}

async function clickButtonMatching(cdp, regexSource) {
  return cdp.evalJson(`(() => {
    const re = new RegExp(${JSON.stringify(regexSource)}, "i");
    const isVisible = (el) => {
      if (!el || el.disabled) return false;
      const s = getComputedStyle(el);
      if (s.display === "none" || s.visibility === "hidden" || Number(s.opacity) === 0) return false;
      const r = el.getBoundingClientRect();
      return r.width > 4 && r.height > 4;
    };
    const all = Array.from(document.querySelectorAll("button, [role='button'], [role='radio'], label, a")).filter(isVisible);
    const btn = all.find((b) => re.test((b.innerText || b.getAttribute("aria-label") || "").trim()));
    if (!btn) return "";
    btn.click();
    return (btn.innerText || "").trim().slice(0, 60);
  })()`)
}

async function fillOtpCode(client, otpCount, code, signal) {
  let ok = false
  if (otpCount >= 6) {
    const focusedFirst = await client.evalJson(`(() => {
      const isVisible = (el) => {
        if (!el || el.disabled) return false;
        const s = getComputedStyle(el);
        if (s.display === "none" || s.visibility === "hidden" || Number(s.opacity) === 0) return false;
        const r = el.getBoundingClientRect();
        return r.width > 4 && r.height > 4;
      };
      const boxes = Array.from(document.querySelectorAll("input")).filter(isVisible).filter((i) => {
        const t = (i.type || "").toLowerCase();
        if (t === "password" || t === "email" || t === "checkbox" || t === "radio" || t === "hidden" || t === "submit") return false;
        return i.maxLength === 1 || i.autocomplete === "one-time-code" || i.inputMode === "numeric";
      });
      if (!boxes[0]) return false;
      boxes[0].focus();
      return true;
    })()`)
    if (focusedFirst) {
      for (let idx = 0; idx < code.length; idx++) {
        await client.send("Input.insertText", { text: code[idx] })
        await sleep(70, signal)
      }
      ok = true
    }
  } else {
    ok = await focusAndInsertText(
      client,
      `(isVisible) => {
        const candidates = Array.from(document.querySelectorAll("input")).filter(isVisible).filter((i) => {
          const t = (i.type || "").toLowerCase();
          return t !== "password" && t !== "email" && t !== "checkbox" && t !== "radio" && t !== "hidden" && t !== "submit";
        });
        const matched = candidates.find((i) => {
          const labelText = i.labels ? Array.from(i.labels).map((l) => l.innerText || "").join(" ") : "";
          const m = ((i.name || "") + " " + (i.id || "") + " " + (i.autocomplete || "") + " " + (i.placeholder || "") + " " + (i.inputMode || "") + " " + (i.getAttribute("aria-label") || "") + " " + labelText).toLowerCase();
          return i.autocomplete === "one-time-code" || /otp|totp|code|token|passcode|verification|验证码|一次性代码/.test(m) || i.maxLength === 1 || i.maxLength === 6;
        });
        return matched || candidates[0] || null;
      }`,
      code,
    )
  }
  if (ok) {
    await sleep(450, signal)
    await clickPrimarySubmit(client)
  }
  return ok
}

async function runAutofillLoop({
  debugPort,
  authUrl,
  email,
  password,
  totpSecret,
  emailCodeUrl = "",
  msClientId = "",
  msRefreshToken = "",
  onMsTokenRotated,
  loginStartedAtSec = 0,
  expectedPlan,
  signal,
  stopRef,
  cdpConnectedRef,
}) {
  let cdp = null
  let emailFilled = false
  let emailFilledAt = 0
  let emailResubmitted = false
  let passwordFilled = false
  let lastTotpCounter = -1
  let consentClicked = false
  let reloadCount = 0
  let networkReloadCount = 0
  let notifiedNetworkError = false
  let notifiedChallenge = false
  let notifiedEmailOtp = false
  let notifiedMissingTotp = false
  let notifiedWorkspace = false
  let lastErrorAt = 0
  const triedEmailCodes = new Set()
  let emailOtpAttempts = 0
  let emailOtpAutoFailed = false
  const canAutoFetchEmailOtp = hasMailCodeSource({ emailCodeUrl, msClientId, msRefreshToken })
  let currentMsRefreshToken = msRefreshToken

  const ensureConnected = async () => {
    if (cdp && !cdp.closed) return cdp
    const target = await discoverPageTarget(debugPort, signal)
    const client = new CdpClient(target.webSocketDebuggerUrl)
    await client.connect()
    cdp = client
    if (cdpConnectedRef) cdpConnectedRef.value = true
    return cdp
  }

  try {
    while (!stopRef.done && !signal?.aborted) {
      try {
        const client = await ensureConnected()
        const state = await client.evalJson(INSPECT_PAGE_EXPR)
        if (!state || typeof state !== "object") {
          await sleep(600, signal)
          continue
        }

        if (/localhost:1455\/auth\/callback/i.test(state.url)) {
          return
        }

        // STRICT: Never interact with CAPTCHA / Turnstile / anti-bot challenges!
        if (state.humanChallenge) {
          if (!notifiedChallenge) {
            notifiedChallenge = true
            appendLog("browser", `${email}: human verification detected, pausing automation for user`)
            showWindowsNotice("需要人工完成验证", `账号 ${email} 遇到人机验证，请在已打开的无痕窗口中手动完成，完成后会自动继续。`)
          }
          await sleep(1000, signal)
          continue
        }

        // Auto-reload transient Chromium/Edge network error pages (e.g. ERR_CONNECTION_CLOSED over proxy)
        // Checked BEFORE origin guard because Chromium renders network error pages under chrome-error://chromewebdata/
        if (state.networkErrorCode) {
          if (networkReloadCount < 3) {
            networkReloadCount++
            const waitMs = 2000 + (networkReloadCount - 1) * 1000
            appendLog(
              "browser",
              `${email}: network error page detected (${state.networkErrorCode}), waiting ${waitMs}ms and reloading (${networkReloadCount}/3)`,
            )
            const hadStartedAuth = emailFilled || passwordFilled || lastTotpCounter >= 0
            emailFilled = false
            emailFilledAt = 0
            emailResubmitted = false
            passwordFilled = false
            consentClicked = false
            await sleep(waitMs, signal)
            let reloaded = await client.send("Page.reload", { ignoreCache: true }).then(() => true).catch(() => false)
            if (!reloaded) {
              reloaded = await client
                .evalJson(`(() => { const b = document.querySelector("#reload-button"); if (b) { b.click(); return true; } return false; })()`)
                .catch(() => false)
            }
            if (!reloaded && !hadStartedAuth && authUrl) {
              await client.send("Page.navigate", { url: authUrl }).catch(() => {})
            }
            await sleep(2200, signal)
            continue
          }
          if (!notifiedNetworkError) {
            notifiedNetworkError = true
            appendLog("browser", `${email}: network error persisted after 3 reloads (${state.networkErrorCode}), waiting for user`)
            showWindowsNotice(
              "代理连接异常",
              `账号 ${email} 访问 OpenAI 登录页失败（${state.networkErrorCode}），已自动重试 3 次，请检查代理节点或在无痕窗口中点击刷新。`,
            )
          }
          await sleep(1200, signal)
          continue
        }

        // Only act on OpenAI / Auth0 / ChatGPT auth origins
        if (!/https:\/\/([^/]*\.)?(openai\.com|chatgpt\.com)\//i.test(state.url)) {
          await sleep(700, signal)
          continue
        }

        // Wait until document finishes loading so React JS bundles hydrate before clicking
        if (state.readyState !== "complete") {
          await sleep(600, signal)
          continue
        }

        // Reset network retry budget once an OpenAI page loads normally
        networkReloadCount = 0
        notifiedNetworkError = false

        // On-demand email verification handling: ONLY query mail URL / Outlook OAuth if OpenAI actually lands on email OTP!
        if (state.emailOtpRequired) {
          if (canAutoFetchEmailOtp && !emailOtpAutoFailed && emailOtpAttempts < 3) {
            emailOtpAttempts++
            appendLog(
              "browser",
              `${email}: email verification screen detected, fetching code on demand (${emailOtpAttempts}/3)`,
            )
            try {
              const mailRes = await pollAnyEmailVerificationCode({
                email,
                emailCodeUrl,
                msClientId,
                msRefreshToken: currentMsRefreshToken,
                minReceivedAtSec: loginStartedAtSec > 0 ? loginStartedAtSec - 20 : 0,
                ignoreCodes: triedEmailCodes,
                timeoutMs: 60_000,
                pollIntervalMs: 3_000,
                signal,
                onTokenRotated: (nextTok) => {
                  currentMsRefreshToken = nextTok
                  if (typeof onMsTokenRotated === "function") onMsTokenRotated(nextTok)
                },
              })
              if (mailRes.refreshToken) currentMsRefreshToken = mailRes.refreshToken
              triedEmailCodes.add(mailRes.code)
              const latest = await client.evalJson(INSPECT_PAGE_EXPR).catch(() => null)
              if (latest && latest.emailOtpRequired) {
                appendLog("browser", `${email}: filling email verification code (boxes=${latest.otpCount})`)
                await fillOtpCode(client, latest.otpCount, mailRes.code, signal)
                await sleep(2500, signal)
              }
              continue
            } catch (err) {
              if (err?.name === "AbortError" || signal?.aborted || stopRef.done) return
              emailOtpAutoFailed = true
              appendLog("browser", `${email}: on-demand email code fetch failed: ${err?.message || err}`)
              if (!notifiedEmailOtp) {
                notifiedEmailOtp = true
                showWindowsNotice(
                  "自动获取邮箱验证码失败",
                  `账号 ${email} 自动拉取邮箱验证码失败（${err?.message || err}），请在无痕窗口中手动输入验证码。`,
                )
              }
              await sleep(1000, signal)
              continue
            }
          }
          if (!notifiedEmailOtp) {
            notifiedEmailOtp = true
            appendLog("browser", `${email}: email OTP verification required, waiting for user`)
            showWindowsNotice("需要邮箱验证码", `账号 ${email} 触发了邮箱一次性验证码，请在无痕窗口中输入邮箱收到的验证码。`)
          }
          await sleep(1000, signal)
          continue
        }

        // Fatal credential error check (excluding email OTP screen where user/retry can re-enter code)
        if (state.credentialError && (emailFilled || passwordFilled || lastTotpCounter >= 0)) {
          if (!lastErrorAt) lastErrorAt = Date.now()
          if (Date.now() - lastErrorAt > 1500) {
            throw new Error(`OpenAI 页面提示登录失败: ${state.credentialError}`)
          }
          await sleep(600, signal)
          continue
        }
        lastErrorAt = 0

        // Detect broken CDN load (bare unstyled HTML where CSS/JS from cdn.oaistatic.com dropped over proxy)
        if (state.stylesheetCount === 0 && (state.emailCount > 0 || state.passwordCount > 0) && reloadCount < 2) {
          reloadCount++
          emailFilled = false
          emailFilledAt = 0
          emailResubmitted = false
          passwordFilled = false
          appendLog("browser", `${email}: detected unstyled/broken CDN load (stylesheets=0), reloading page (${reloadCount}/2)`)
          await client.send("Page.reload", { ignoreCache: true }).catch(() => {})
          await sleep(2200, signal)
          continue
        }

        // Step 1: Email input
        if (state.emailCount > 0 && !emailFilled) {
          await sleep(350, signal) // small hydration margin after readyState=complete
          appendLog("browser", `${email}: filling email step`)
          const ok = await focusAndInsertText(
            client,
            `(isVisible) => Array.from(document.querySelectorAll("input")).filter(isVisible).find((i) => {
              const t = (i.type || "").toLowerCase();
              const m = ((i.name || "") + " " + (i.id || "") + " " + (i.autocomplete || "") + " " + (i.placeholder || "")).toLowerCase();
              if (/otp|totp|code|token|passcode|verification|验证码/.test(m)) return false;
              return t === "email" || ((t === "text" || t === "") && /email|username|邮箱|电子邮件/.test(m));
            })`,
            email,
          )
          if (ok) {
            emailFilled = true
            emailFilledAt = Date.now()
            await sleep(300, signal)
            if (state.passwordCount === 0) {
              await clickPrimarySubmit(client)
            }
          }
          await sleep(900, signal)
          continue
        }

        // If still stuck on the email page 5s after filling (e.g. button clicked before React hydrated), click submit once more
        if (state.emailCount > 0 && state.passwordCount === 0 && emailFilled && !emailResubmitted && Date.now() - emailFilledAt > 5000) {
          emailResubmitted = true
          appendLog("browser", `${email}: email step still visible after 5s, re-clicking continue`)
          await clickPrimarySubmit(client)
          await sleep(900, signal)
          continue
        }

        // Step 2: Password input
        if (state.passwordCount > 0 && !passwordFilled) {
          appendLog("browser", `${email}: filling password step`)
          const ok = await focusAndInsertText(
            client,
            `(isVisible) => Array.from(document.querySelectorAll("input[type='password']")).filter(isVisible)[0]`,
            password,
          )
          if (ok) {
            passwordFilled = true
            await sleep(250, signal)
            await clickPrimarySubmit(client)
          }
          await sleep(900, signal)
          continue
        }

        // Step 3a: MFA method chooser (if OpenAI asks to pick Authenticator app)
        if (state.hasAuthenticatorChoice) {
          const clicked = await clickButtonMatching(client, "authenticator|身份验证器")
          if (clicked) {
            appendLog("browser", `${email}: selected authenticator MFA option`)
            await sleep(900, signal)
            continue
          }
        }

        // Step 3b: Authenticator TOTP 6-digit input (supports both single input and 6-box split inputs)
        if (state.otpCount > 0) {
          if (!totpSecret) {
            if (!notifiedMissingTotp) {
              notifiedMissingTotp = true
              appendLog("browser", `${email}: OTP input detected without stored TOTP secret, waiting for user`)
              showWindowsNotice("需要手动输入验证码", `账号 ${email} 未保存 2FA 密钥，请在无痕窗口中手动输入验证码。`)
            }
            await sleep(1000, signal)
            continue
          }
          const fresh = await waitFreshTotp(totpSecret, 5, signal)
          if (fresh.counter !== lastTotpCounter) {
            appendLog("browser", `${email}: filling TOTP code (boxes=${state.otpCount}, remaining=${fresh.remainingSec}s)`)
            const ok = await fillOtpCode(client, state.otpCount, fresh.code, signal)
            if (ok) {
              lastTotpCounter = fresh.counter
            }
          }
          await sleep(1000, signal)
          continue
        }

        // Step 4: Workspace choice or OAuth consent
        if (state.hasWorkspaceChoice) {
          if (expectedPlan === "plus" || expectedPlan === "free" || expectedPlan === "pro") {
            const picked = await clickButtonMatching(client, "^personal(\\s+account)?$|个人账号")
            if (picked) {
              await sleep(400, signal)
              await clickPrimarySubmit(client)
              await sleep(900, signal)
              continue
            }
          }
          if (!notifiedWorkspace) {
            notifiedWorkspace = true
            appendLog("browser", `${email}: workspace picker detected, waiting for user choice`)
            showWindowsNotice("请选择工作空间", `账号 ${email} 有多个工作空间（如 Personal / Team），请在无痕窗口中点击你要导入的工作空间。`)
          }
          await sleep(900, signal)
          continue
        }

        if (state.isOAuthConsent && !consentClicked) {
          const clicked = await clickPrimarySubmit(client)
          if (clicked) {
            consentClicked = true
            appendLog("browser", `${email}: clicked OAuth consent (${clicked})`)
          }
        }
      } catch (e) {
        if (e?.name === "AbortError" || signal?.aborted || stopRef.done) return
        if (String(e?.message || "").startsWith("OpenAI 页面提示登录失败")) throw e
        // Navigation may momentarily drop CDP target; reconnect on next tick
        cdp?.close()
        cdp = null
      }
      await sleep(700, signal)
    }
  } finally {
    cdp?.close()
  }
}

export function countBrowserProcessesByTag(profileTag) {
  if (process.platform !== "win32" || !profileTag) return -1
  const safe = String(profileTag).replace(/[^a-zA-Z0-9_-]/g, "")
  if (!safe) return -1
  try {
    const res = spawnSync(
      "powershell.exe",
      [
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        `$p = @(Get-CimInstance Win32_Process | Where-Object { ($_.Name -eq 'msedge.exe' -or $_.Name -eq 'chrome.exe') -and $_.CommandLine -like '*${safe}*' }); [Console]::Out.Write($p.Count)`,
      ],
      { encoding: "utf8", windowsHide: true, timeout: 6000 },
    )
    if (res.status !== 0) return -1
    const n = Number((res.stdout || "").trim())
    return Number.isFinite(n) ? n : -1
  } catch {
    return -1
  }
}

export function killBrowserProcessesByTag(profileTag) {
  if (process.platform !== "win32" || !profileTag) return
  const safe = String(profileTag).replace(/[^a-zA-Z0-9_-]/g, "")
  if (!safe) return
  try {
    spawnSync(
      "powershell.exe",
      [
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        `Get-CimInstance Win32_Process | Where-Object { ($_.Name -eq 'msedge.exe' -or $_.Name -eq 'chrome.exe') -and $_.CommandLine -like '*${safe}*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }`,
      ],
      { encoding: "utf8", windowsHide: true, timeout: 8000 },
    )
  } catch {}
}

// On Windows, msedge.exe delegates to a new browser process and exits the initial
// launcher stub in ~60ms with exit code 0. Never rely on child.once("exit") alone;
// instead watch CDP targets (autofill) or real browser processes holding profileTag (manual).
async function watchBrowserClosed({ profileTag, debugPort, mode, stopRef, signal, cdpConnectedRef }) {
  if (mode === "autofill" && debugPort) {
    let misses = 0
    while (!stopRef.done && !signal?.aborted) {
      await sleep(1200, signal)
      if (stopRef.done) return
      if (!cdpConnectedRef.value) continue
      let alive = false
      try {
        const res = await fetch(`http://127.0.0.1:${debugPort}/json/list`, { signal: AbortSignal.timeout(1500) })
        if (res.ok) {
          const list = await res.json()
          alive = Array.isArray(list) && list.some(
            (t) => t.type === "page" && !/^(devtools|chrome-extension|edge):/i.test(String(t.url || "")),
          )
        }
      } catch {
        alive = false
      }
      if (alive) {
        misses = 0
      } else {
        misses++
        if (misses >= 3 && !stopRef.done) {
          throw new Error("无痕浏览器窗口已关闭，登录已中止")
        }
      }
    }
    return
  }

  // Manual mode: wait for real browser process holding profileTag, then watch for close.
  let everSeen = false
  let zeroCount = 0
  await sleep(2500, signal)
  while (!stopRef.done && !signal?.aborted) {
    const cnt = countBrowserProcessesByTag(profileTag)
    if (cnt > 0) {
      everSeen = true
      zeroCount = 0
    } else if (cnt === 0 && everSeen) {
      zeroCount++
      if (zeroCount >= 2 && !stopRef.done) {
        throw new Error("无痕浏览器窗口已关闭，登录已中止")
      }
    }
    await sleep(2500, signal)
  }
}

export async function performCodexIncognitoLogin({
  email,
  password,
  totpSecret = "",
  emailCodeUrl = "",
  msClientId = "",
  msRefreshToken = "",
  onMsTokenRotated,
  mode = "autofill",
  expectedPlan = "",
  timeoutMs = 180_000,
  signal,
  onStarted,
}) {
  const browser = resolveBrowser()
  if (!browser) {
    throw new Error("未检测到 Edge / Chrome / Chromium 浏览器，可通过环境变量 MAGPIE_CODEX_BROWSER 指定路径")
  }

  const loginStartedAtSec = Math.floor(Date.now() / 1000)
  const pkce = createPkceState()
  const callbackServer = await startOAuthCallbackServer(pkce.state, { timeoutMs, signal })
  const profileTag = `magpie-codex-incognito-${crypto.randomBytes(6).toString("hex")}`
  const tempProfileDir = path.join(os.tmpdir(), profileTag)
  fs.mkdirSync(tempProfileDir, { recursive: true })

  let debugPort = 0
  const args = [
    browser.incognitoFlag,
    `--user-data-dir=${tempProfileDir}`,
    "--no-first-run",
    "--no-default-browser-check",
    "--new-window",
  ]
  if (mode === "autofill") {
    debugPort = await getFreePort()
    args.push(`--remote-debugging-port=${debugPort}`)
  }
  const browserProxy = (
    process.env.MAGPIE_CODEX_BROWSER_PROXY ||
    process.env.HTTPS_PROXY ||
    process.env.MAGPIE_HTTPS_PROXY ||
    process.env.HTTP_PROXY ||
    process.env.MAGPIE_HTTP_PROXY ||
    ""
  ).trim()
  if (browserProxy) {
    args.push(`--proxy-server=${browserProxy}`)
    args.push("--proxy-bypass-list=localhost;127.0.0.1;[::1]")
  }
  args.push(pkce.authUrl)

  appendLog(
    "browser",
    `launching ${browser.kind} (${browser.incognitoFlag}, mode=${mode}, hasEmailCodeUrl=${Boolean(emailCodeUrl)}, hasMsOauth=${Boolean(msClientId && msRefreshToken)}) for ${email}`,
  )
  const child = spawn(browser.path, args, {
    stdio: "ignore",
    windowsHide: false,
  })

  if (mode === "manual") {
    copyToClipboard(email)
    if (totpSecret) {
      const totp = generateTotp(totpSecret)
      showWindowsNotice(
        "已打开无痕登录窗口（手动辅助）",
        `邮箱已复制到剪贴板；当前 6 位 2FA 码：${totp.code}（剩余 ${totp.remainingSec}s）`,
      )
    } else {
      showWindowsNotice(
        "已打开无痕登录窗口（手动辅助）",
        `邮箱已复制到剪贴板；如需邮箱验证码，可在面板点「获取并复制邮箱码」。`,
      )
    }
  }

  const stopRef = { done: false }
  const cdpConnectedRef = { value: false }
  const loopAbort = new AbortController()
  const onOuterAbort = () => loopAbort.abort()
  if (signal?.aborted) loopAbort.abort()
  else signal?.addEventListener("abort", onOuterAbort, { once: true })

  if (typeof onStarted === "function") {
    try {
      onStarted({ authUrl: pkce.authUrl, browserKind: browser.kind, mode })
    } catch {}
  }

  const autofillPromise =
    mode === "autofill"
      ? runAutofillLoop({
          debugPort,
          authUrl: pkce.authUrl,
          email,
          password,
          totpSecret,
          emailCodeUrl,
          msClientId,
          msRefreshToken,
          onMsTokenRotated,
          loginStartedAtSec,
          expectedPlan,
          signal: loopAbort.signal,
          stopRef,
          cdpConnectedRef,
        })
      : Promise.resolve()

  const closedWatchPromise = watchBrowserClosed({
    profileTag,
    debugPort,
    mode,
    stopRef,
    signal: loopAbort.signal,
    cdpConnectedRef,
  })

  try {
    const code = await Promise.race([
      callbackServer.waitForCode(),
      closedWatchPromise.then(() => new Promise(() => {})),
      autofillPromise.then(() => new Promise(() => {})), // only reject early on fatal credential error
    ])
    stopRef.done = true
    loopAbort.abort()

    const tokens = await exchangeCodeForTokens(code, pkce.verifier, signal)
    const importOutput = importTokensToMagpieCodex(tokens)
    return {
      tokens,
      identity: tokens.identity,
      importOutput,
    }
  } finally {
    stopRef.done = true
    loopAbort.abort()
    signal?.removeEventListener("abort", onOuterAbort)
    callbackServer.close()
    if (debugPort) {
      try {
        const res = await fetch(`http://127.0.0.1:${debugPort}/json/version`, { signal: AbortSignal.timeout(800) })
        if (res.ok) {
          const info = await res.json()
          if (info?.webSocketDebuggerUrl) {
            const closer = new CdpClient(info.webSocketDebuggerUrl)
            await closer.connect(1000)
            await closer.send("Browser.close", {}, 1000).catch(() => {})
            closer.close()
          }
        }
      } catch {}
    }
    try { child.kill() } catch {}
    await new Promise((r) => setTimeout(r, 400))
    killBrowserProcessesByTag(profileTag)
    // Wait briefly so Windows releases handles inside tempProfileDir before deleting
    await new Promise((r) => setTimeout(r, 600))
    try {
      fs.rmSync(tempProfileDir, { recursive: true, force: true })
    } catch {}
  }
}
