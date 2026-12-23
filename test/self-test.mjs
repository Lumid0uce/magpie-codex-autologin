import assert from "node:assert/strict"
import { spawn } from "node:child_process"
import crypto from "node:crypto"
import fs from "node:fs"
import http from "node:http"
import net from "node:net"
import os from "node:os"
import path from "node:path"

// Isolate test data directory & test panel port so user's real state is never touched.
const testCfgDir = path.join(os.tmpdir(), `magpie-codex-test-${crypto.randomBytes(6).toString("hex")}`)
fs.mkdirSync(testCfgDir, { recursive: true })
process.env.MAGPIE_CONFIG_DIR = testCfgDir

const getFreePort = () =>
  new Promise((resolve, reject) => {
    const s = net.createServer()
    s.listen(0, "127.0.0.1", () => {
      const p = s.address().port
      s.close((e) => (e ? reject(e) : resolve(p)))
    })
  })

const testPanelPort = await getFreePort()
process.env.MAGPIE_CODEX_PANEL_PORT = String(testPanelPort)

const testExportDir = path.join(testCfgDir, "exports")
process.env.MAGPIE_CODEX_EXPORT_DIR = testExportDir

const { parseTripletLine, parseTripletBatch, parseImportText, formatTripletLine, generateTotp, normalizeEmail } = await import("../src/triplet.mjs")
const { extractEmailCodeFromPayload, pollEmailVerificationCode, fetchMsOAuthEmailCodeOnce } = await import("../src/email-code.mjs")
const { upsertCredential, getCredential, listVaultEntries, exportAllCredentials, removeCredential, updateCredentialMsRefreshToken } = await import("../src/vault.mjs")
const {
  acquireReloginLock,
  canAutoRelogin,
  clearAccountCooldown,
  dequeueRelogin,
  enqueueRelogin,
  recordReloginFailure,
  recordReloginSuccess,
} = await import("../src/state.mjs")
const { createPkceState, startOAuthCallbackServer } = await import("../src/oauth.mjs")
const { resolveBrowser } = await import("../src/paths.mjs")
const { INSPECT_PAGE_EXPR, countBrowserProcessesByTag, killBrowserProcessesByTag } = await import("../src/browser-login.mjs")
const { CodexAutoLoginService } = await import("../server.mjs")
const hooksMod = await import("../hooks.mjs")

try {
  // 1. RFC 6238 official SHA-1 test vector
  const rfcSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
  assert.equal(generateTotp(rfcSecret, 59 * 1000, 30, 6).code, "287082")
  assert.equal(generateTotp(rfcSecret, 1111111109 * 1000, 30, 6).code, "081804")
  console.log("[PASS] RFC 6238 TOTP generator verified")

  // 2. Triplet & 4-part parsing, formatting & email normalization
  const p1 = parseTripletLine("Test.User@iCloud.com----Pass----With----Dashes----JBSWY3DPEHPK3PXP")
  assert.equal(p1.email, "test.user@icloud.com")
  assert.equal(p1.password, "Pass----With----Dashes")
  assert.equal(p1.totpSecret, "JBSWY3DPEHPK3PXP")
  assert.equal(p1.emailCodeUrl, "")

  const p4 = parseTripletLine(
    "User.Name+tag123@iCloud.com----Pass----With----Dashes----JBSWY3DPEHPK3PXP----https://mail-api.example.test/v4/getcode?id=user.name@icloud.com",
  )
  assert.equal(p4.email, "user.name+tag123@icloud.com")
  assert.equal(p4.password, "Pass----With----Dashes")
  assert.equal(p4.totpSecret, "JBSWY3DPEHPK3PXP")
  assert.equal(p4.emailCodeUrl, "https://mail-api.example.test/v4/getcode?id=user.name@icloud.com")
  assert.equal(
    formatTripletLine(p4),
    "user.name+tag123@icloud.com----Pass----With----Dashes----JBSWY3DPEHPK3PXP----https://mail-api.example.test/v4/getcode?id=user.name@icloud.com",
  )

  const pMailOnly = parseTripletLine("mailonly@example.com----OnlyMailPass----https://mail-api.example.test/code")
  assert.equal(pMailOnly.totpSecret, "")
  assert.equal(pMailOnly.emailCodeUrl, "https://mail-api.example.test/code")
  assert.equal(formatTripletLine(pMailOnly), "mailonly@example.com----OnlyMailPass----https://mail-api.example.test/code")

  // Auto-detected delimiters: ———— / —— / -- / Tab / | / ; / , / spaces + reversed URL/2FA + trailing empty sep
  const fakeCid = "9e5f94bc-e8a4-4e73-b8be-63364c29d753"
  const fakeRtok = "M.C501_BAY.0.U.-FakeRefreshTokenPayloadForUnitTestOnly1234567890"
  const delimCases = [
    ["em4", `a@test.com————pw1————JBSWY3DPEHPK3PXP`, "————", "pw1", "JBSWY3DPEHPK3PXP", "", ""],
    ["em2", `a@test.com——pw2——JBSWY3DPEHPK3PXP——https://mail-api.example.test/c`, "——", "pw2", "JBSWY3DPEHPK3PXP", "https://mail-api.example.test/c", ""],
    ["dash2", `a@test.com--pw3--JBSWY3DPEHPK3PXP`, "--", "pw3", "JBSWY3DPEHPK3PXP", "", ""],
    ["tab", `a@test.com\tpw4\tJBSWY3DPEHPK3PXP\thttps://mail-api.example.test/t`, "Tab", "pw4", "JBSWY3DPEHPK3PXP", "https://mail-api.example.test/t", ""],
    ["pipe", `a@test.com｜pw5｜${fakeCid}｜${fakeRtok}`, "|", "pw5", "", "", fakeCid],
    ["semi", `a@test.com；pw6；JBSWY3DPEHPK3PXP`, ";", "pw6", "JBSWY3DPEHPK3PXP", "", ""],
    ["comma", `a@test.com，pw7，JBSWY3DPEHPK3PXP`, ",", "pw7", "JBSWY3DPEHPK3PXP", "", ""],
    ["space", `a--b@test.com   pw8   JBSWY3DPEHPK3PXP`, "空格", "pw8", "JBSWY3DPEHPK3PXP", "", ""],
    ["ms5", `a@test.com----pw9----JBSWY3DPEHPK3PXP----${fakeCid}----${fakeRtok}`, "----", "pw9", "JBSWY3DPEHPK3PXP", "", fakeCid],
    ["rev", `a@test.com----pw10----https://mail-api.example.test/r----JBSWY3DPEHPK3PXP`, "----", "pw10", "JBSWY3DPEHPK3PXP", "https://mail-api.example.test/r", ""],
    ["trail", `a@test.com----pw11----JBSWY3DPEHPK3PXP----`, "----", "pw11", "JBSWY3DPEHPK3PXP", "", ""],
  ]
  for (const [label, line, expDelim, expPw, expTotp, expUrl, expCid] of delimCases) {
    const parsed = parseTripletLine(line)
    assert.equal(parsed.delimiter, expDelim, `${label} delimiter mismatch`)
    assert.equal(parsed.password, expPw, `${label} password mismatch`)
    assert.equal(parsed.totpSecret, expTotp, `${label} totp mismatch`)
    assert.equal(parsed.emailCodeUrl, expUrl, `${label} url mismatch`)
    assert.equal(parsed.msClientId, expCid, `${label} clientId mismatch`)
    if (expCid) {
      assert.equal(parsed.msRefreshToken, fakeRtok, `${label} refreshToken mismatch`)
      const rt = parseTripletLine(formatTripletLine(parsed))
      assert.equal(rt.msClientId, fakeCid, `${label} roundtrip clientId`)
      assert.equal(rt.msRefreshToken, fakeRtok, `${label} roundtrip refreshToken`)
      assert.equal(rt.totpSecret, expTotp, `${label} roundtrip totp`)
    }
  }
  const mixedBatch = parseTripletBatch(`
    # comment
    a@example.com----pw1----JBSWY3DPEHPK3PXP
    badline
    b@example.com\tpw2\totpauth://totp/OpenAI:b?secret=JBSWY3DPEHPK3PXP\thttps://mail-api.example.test/b
    c@outlook.com----pw3----${fakeCid}----${fakeRtok}
  `)
  assert.equal(mixedBatch.results.length, 3)
  assert.equal(mixedBatch.results[1].emailCodeUrl, "https://mail-api.example.test/b")
  assert.equal(mixedBatch.results[2].msClientId, fakeCid)
  assert.equal(mixedBatch.errors.length, 1)

  assert.equal(normalizeEmail("Alice@Example.com · Team"), "alice@example.com")
  console.log("[PASS] Auto-delimiter & multi-format parser / formatter verified")

  // 2b. On-demand email verification code parser & poller (icmail-shaped JSON + freshness + ignoreCodes)
  const plainMail = extractEmailCodeFromPayload("Your temporary ChatGPT login code is 778899. Do not share.")
  assert.equal(plainMail.code, "778899")

  let pollHits = 0
  const nowSec = Math.floor(Date.now() / 1000)
  const mailApiPort = await getFreePort()
  const mailApiServer = http.createServer((_req, res) => {
    pollHits++
    res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" })
    if (pollHits === 1) {
      // Stale previous email code (older than login start) -> must be skipped
      res.end(JSON.stringify({ ok: true, status: "received", kind: "code", code: "111111", received_at: nowSec - 600 }))
    } else if (pollHits === 2) {
      // Fresh code already tried -> must be skipped via ignoreCodes
      res.end(JSON.stringify({ ok: true, status: "received", kind: "code", code: "222222", received_at: nowSec + 1 }))
    } else {
      // Fresh new code -> must be accepted
      res.end(
        JSON.stringify({
          ok: true,
          status: "received",
          kind: "code",
          code: "654321",
          received_at: nowSec + 2,
          subject: "Your temporary ChatGPT login code",
        }),
      )
    }
  })
  await new Promise((r) => mailApiServer.listen(mailApiPort, "127.0.0.1", r))
  try {
    const polled = await pollEmailVerificationCode(`http://127.0.0.1:${mailApiPort}/api/free/v4/getcode?id=test@example.com`, {
      email: "test@example.com",
      minReceivedAtSec: nowSec - 20,
      ignoreCodes: new Set(["222222"]),
      timeoutMs: 5000,
      pollIntervalMs: 80,
      staleGraceMs: 4000,
    })
    assert.equal(polled.code, "654321")
    assert.equal(pollHits, 3)
  } finally {
    mailApiServer.close()
  }
  console.log("[PASS] On-demand email code extraction & freshness polling verified")

  // 2c. Microsoft OAuth2 (clientId + refreshToken) Graph API email code reader & token rotation
  const msPort = await getFreePort()
  const msServer = http.createServer((req, res) => {
    if (req.url === "/token" && req.method === "POST") {
      res.writeHead(200, { "Content-Type": "application/json" })
      res.end(
        JSON.stringify({
          access_token: "fake-graph-access",
          refresh_token: "M.C501_BAY.0.U.-RotatedFakeRefreshToken12345678901234567890",
          scope: "https://graph.microsoft.com/Mail.Read offline_access",
        }),
      )
      return
    }
    if (String(req.url || "").startsWith("/me/messages")) {
      res.writeHead(200, { "Content-Type": "application/json" })
      res.end(
        JSON.stringify({
          value: [
            // Newer unrelated message should lose to OpenAI verification mail
            {
              from: { emailAddress: { address: "promo@shop.example", name: "Shop" } },
              subject: "Order 999888 shipped",
              bodyPreview: "Your order 999888 is on the way",
              body: { content: "999888" },
              receivedDateTime: new Date((nowSec + 10) * 1000).toISOString(),
            },
            {
              from: { emailAddress: { address: "noreply@tm.openai.com", name: "ChatGPT" } },
              subject: "Your temporary ChatGPT login code",
              bodyPreview: "Your verification code is 482910",
              body: { content: "<p>Enter code <b>482910</b></p>" },
              receivedDateTime: new Date((nowSec + 2) * 1000).toISOString(),
            },
          ],
        }),
      )
      return
    }
    res.writeHead(200, { "Content-Type": "application/json" })
    res.end(JSON.stringify({ value: [] }))
  })
  await new Promise((r) => msServer.listen(msPort, "127.0.0.1", r))
  try {
    let rotated = ""
    const msRes = await fetchMsOAuthEmailCodeOnce({
      email: "c@outlook.com",
      clientId: fakeCid,
      refreshToken: fakeRtok,
      minReceivedAtSec: nowSec - 20,
      tokenUrl: `http://127.0.0.1:${msPort}/token`,
      graphBase: `http://127.0.0.1:${msPort}`,
      onTokenRotated: (t) => { rotated = t },
    })
    assert.equal(msRes.code, "482910")
    assert.equal(rotated, "M.C501_BAY.0.U.-RotatedFakeRefreshToken12345678901234567890")
  } finally {
    msServer.close()
  }
  console.log("[PASS] Microsoft OAuth2 Graph API email code reader & token rotation verified")

  // 3. Windows DPAPI encrypted vault roundtrip (including optional emailCodeUrl & Microsoft OAuth)
  const fakeMailUrl = "https://mail-api.example.test/api/free/v4/getcode?id=dpapi-test@example.com"
  upsertCredential({
    email: "dpapi-test@example.com",
    password: "S3cret!@#Password",
    totpSecret: "JBSWY3DPEHPK3PXP",
    emailCodeUrl: fakeMailUrl,
    msClientId: fakeCid,
    msRefreshToken: fakeRtok,
    mode: "autofill",
  })
  const rawVault = fs.readFileSync(path.join(testCfgDir, "codex-autologin", "vault.json"), "utf8")
  assert.ok(!rawVault.includes("S3cret!@#Password"), "password must never appear in plaintext on disk")
  assert.ok(!rawVault.includes("JBSWY3DPEHPK3PXP"), "totpSecret must never appear in plaintext on disk")
  assert.ok(!rawVault.includes(fakeMailUrl), "emailCodeUrl must never appear in plaintext on disk")
  assert.ok(!rawVault.includes(fakeCid), "msClientId must never appear in plaintext on disk")
  assert.ok(!rawVault.includes(fakeRtok), "msRefreshToken must never appear in plaintext on disk")
  const loaded = getCredential("dpapi-test@example.com")
  assert.equal(loaded.password, "S3cret!@#Password")
  assert.equal(loaded.totpSecret, "JBSWY3DPEHPK3PXP")
  assert.equal(loaded.emailCodeUrl, fakeMailUrl)
  assert.equal(loaded.msClientId, fakeCid)
  assert.equal(loaded.msRefreshToken, fakeRtok)
  assert.equal(updateCredentialMsRefreshToken("dpapi-test@example.com", fakeRtok + "_v2"), true)
  assert.equal(getCredential("dpapi-test@example.com").msRefreshToken, fakeRtok + "_v2")
  const vaultList = listVaultEntries()
  assert.equal(vaultList.length, 1)
  assert.equal(vaultList[0].hasTotp, true)
  assert.equal(vaultList[0].hasEmailCodeUrl, true)
  assert.equal(vaultList[0].hasMsOauth, true)
  assert.equal(removeCredential("dpapi-test@example.com"), true)
  console.log("[PASS] Windows DPAPI encrypted vault verified (zero plaintext on disk)")

  // 4. Circuit breaker, cooldown, queue, atomic lock
  assert.equal(canAutoRelogin("a@example.com").allowed, true)
  assert.equal(recordReloginFailure("a@example.com", "err1").paused, false)
  assert.equal(canAutoRelogin("a@example.com").allowed, false)
  assert.equal(recordReloginFailure("a@example.com", "err2").paused, true)
  clearAccountCooldown("a@example.com")
  assert.equal(canAutoRelogin("a@example.com").allowed, true)
  recordReloginSuccess("a@example.com")

  enqueueRelogin("q1@example.com", false)
  enqueueRelogin("q2@example.com", true)
  assert.equal(dequeueRelogin().email, "q1@example.com")
  assert.equal(dequeueRelogin().force, true)
  assert.equal(dequeueRelogin(), null)

  const lock1 = acquireReloginLock("a@example.com")
  assert.ok(lock1)
  lock1.setEmail("updated@example.com")
  assert.equal(acquireReloginLock("b@example.com"), null)
  lock1.release()
  console.log("[PASS] State circuit-breaker, queue & atomic lock verified")

  // 5. OAuth PKCE & callback server (ephemeral port in test so live port 1455 isn't disturbed)
  const pkce = createPkceState()
  const cbPort = await getFreePort()
  const srv = await startOAuthCallbackServer(pkce.state, { timeoutMs: 5000, port: cbPort })
  const waitP = srv.waitForCode()
  const cbRes = await fetch(`http://localhost:${cbPort}/auth/callback?code=test_code_123&state=${encodeURIComponent(pkce.state)}`)
  assert.equal(cbRes.status, 200)
  assert.equal(await waitP, "test_code_123")
  console.log("[PASS] OAuth PKCE & callback server verified")

  // 6. Local panel service (HTML, CORS Origin:null, CSRF token guard, /api/enroll save-only, /api/config)
  const svcRet = await CodexAutoLoginService({}, { port: testPanelPort })
  assert.deepEqual(svcRet, {}, "service entry should register zero fake providers")
  assert.equal(typeof hooksMod.onSignIn, "function")

  const htmlRes = await fetch(`http://127.0.0.1:${testPanelPort}/panel`)
  assert.equal(htmlRes.status, 200)
  const html = await htmlRes.text()
  const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/)
  assert.ok(scriptMatch?.[1], "panel HTML must contain inline script")
  // Compile inline panel JS to catch template-literal escaping or syntax errors immediately
  new Function(scriptMatch[1])
  const tokenMatch = html.match(/const TOKEN = "([0-9a-f]+)"/)
  assert.ok(tokenMatch?.[1], "panel HTML must contain per-run token")
  const token = tokenMatch[1]

  // Foreign origin must be rejected with 403
  const evilRes = await fetch(`http://127.0.0.1:${testPanelPort}/api/status`, {
    headers: { Origin: "https://evil.example.com" },
  })
  assert.equal(evilRes.status, 403)

  // Missing token on POST must be rejected with 403
  const noTokRes = await fetch(`http://127.0.0.1:${testPanelPort}/api/config`, {
    method: "POST",
    headers: { Origin: "null", "Content-Type": "application/json" },
    body: JSON.stringify({ autoRelogin: false }),
  })
  assert.equal(noTokRes.status, 403)

  // Valid Origin:null + X-Panel-Token POST works (including 4-part URL & Outlook OAuth with auto-detected delimiter)
  const panelMailUrl = "https://mail-api.example.test/api/free/v4/getcode?id=panel-user@example.com"
  const enrollRes = await fetch(`http://127.0.0.1:${testPanelPort}/api/enroll`, {
    method: "POST",
    headers: { Origin: "null", "Content-Type": "application/json", "X-Panel-Token": token },
    body: JSON.stringify({
      text: [
        `panel-user@example.com----MyPass123----JBSWY3DPEHPK3PXP----${panelMailUrl}`,
        `outlook-user@outlook.com————OutPass456————${fakeCid}————${fakeRtok}`,
      ].join("\n"),
      mode: "autofill",
      loginNow: false,
    }),
  })
  assert.equal(enrollRes.status, 200)
  const enrollData = await enrollRes.json()
  assert.deepEqual(enrollData.saved, ["panel-user@example.com", "outlook-user@outlook.com"])
  assert.deepEqual(enrollData.stats, { totp: 1, emailCodeUrl: 1, msOauth: 1 })

  const stRes = await fetch(`http://127.0.0.1:${testPanelPort}/api/status`, { headers: { Origin: "null" } })
  assert.equal(stRes.status, 200)
  const stRaw = await stRes.text()
  assert.ok(!stRaw.includes("MyPass123"), "/api/status must never leak password")
  assert.ok(!stRaw.includes(panelMailUrl), "/api/status must never leak emailCodeUrl")
  assert.ok(!stRaw.includes(fakeCid), "/api/status must never leak msClientId")
  assert.ok(!stRaw.includes(fakeRtok), "/api/status must never leak msRefreshToken")
  const stData = JSON.parse(stRaw)
  assert.equal(typeof stData.hasCodexSnapshot, "boolean")
  assert.ok(
    stData.accounts.some(
      (a) => a.email === "panel-user@example.com" && a.hasVault === true && a.hasTotp === true && a.hasEmailCodeUrl === true,
    ),
  )
  assert.ok(
    stData.accounts.some(
      (a) => a.email === "outlook-user@outlook.com" && a.hasVault === true && a.hasTotp === false && a.hasMsOauth === true,
    ),
  )

  // 6b. Export & Import roundtrip (file export + CSRF guard + no plaintext leak in HTTP JSON + JSON/TXT import)
  const noTokExport = await fetch(`http://127.0.0.1:${testPanelPort}/api/export`, {
    method: "POST",
    headers: { Origin: "null", "Content-Type": "application/json" },
    body: JSON.stringify({ action: "file" }),
  })
  assert.equal(noTokExport.status, 403)

  const expRes = await fetch(`http://127.0.0.1:${testPanelPort}/api/export`, {
    method: "POST",
    headers: { Origin: "null", "Content-Type": "application/json", "X-Panel-Token": token },
    body: JSON.stringify({ action: "file" }),
  })
  assert.equal(expRes.status, 200)
  const expTextRaw = await expRes.text()
  assert.ok(!expTextRaw.includes("MyPass123"), "HTTP export response must not leak plaintext password")
  assert.ok(!expTextRaw.includes("JBSWY3DPEHPK3PXP"), "HTTP export response must not leak plaintext 2FA secret")
  assert.ok(!expTextRaw.includes(panelMailUrl), "HTTP export response must not leak plaintext emailCodeUrl")
  assert.ok(!expTextRaw.includes(fakeRtok), "HTTP export response must not leak plaintext msRefreshToken")
  const expData = JSON.parse(expTextRaw)
  assert.equal(expData.count, 2)
  assert.ok(expData.filePath && fs.existsSync(expData.filePath))
  const exportedFileBody = fs.readFileSync(expData.filePath, "utf8")
  const reParsedTxt = parseImportText("\uFEFF" + exportedFileBody)
  assert.equal(reParsedTxt.errors.length, 0)
  assert.equal(reParsedTxt.results.length, 2)
  const pOut = reParsedTxt.results.find((r) => r.email === "outlook-user@outlook.com")
  const pUrl = reParsedTxt.results.find((r) => r.email === "panel-user@example.com")
  assert.equal(pUrl.password, "MyPass123")
  assert.equal(pUrl.totpSecret, "JBSWY3DPEHPK3PXP")
  assert.equal(pUrl.emailCodeUrl, panelMailUrl)
  assert.equal(pOut.password, "OutPass456")
  assert.equal(pOut.msClientId, fakeCid)
  assert.equal(pOut.msRefreshToken, fakeRtok)

  const reParsedJson = parseImportText(JSON.stringify({ accounts: exportAllCredentials() }))
  assert.equal(reParsedJson.errors.length, 0)
  assert.equal(reParsedJson.results.length, 2)
  assert.equal(reParsedJson.results.find((r) => r.email === "panel-user@example.com").emailCodeUrl, panelMailUrl)
  assert.equal(reParsedJson.results.find((r) => r.email === "outlook-user@outlook.com").msRefreshToken, fakeRtok)

  console.log("[PASS] Embedded provider panel service (CORS, CSRF token, /api/enroll, /api/status, /api/export & import roundtrip) verified")

  // 7. Isolated Incognito Edge/Chrome + Direct CDP smoke test
  const browser = resolveBrowser()
  assert.ok(browser)
  const pagePort = await getFreePort()
  const cdpPort = await getFreePort()
  const pageServer = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" })
    if (req.url === "/email-verification") {
      res.end(`<!doctype html><html lang="zh-CN"><head><title>检查你的收件箱 - OpenAI</title></head><body>
        <h1>检查你的收件箱</h1>
        <p>输入我们刚刚向 test+tag@example.com 发送的验证码</p>
        <label for="r1">验证码</label>
        <input id="r1" type="text" />
        <button type="submit">继续</button>
        <button type="button">重新发送电子邮件</button>
      </body></html>`)
      return
    }
    if (req.url === "/mfa") {
      res.end(`<!doctype html><html lang="zh-CN"><head><title>两步验证 - OpenAI</title></head><body>
        <h1>输入身份验证器应用中的一次性代码</h1>
        <input id="totp" type="text" autocomplete="one-time-code" />
        <button type="submit">继续</button>
      </body></html>`)
      return
    }
    res.end(`<!doctype html><html><body><input type="email" id="e" /><button type="submit">Continue</button></body></html>`)
  })
  await new Promise((r) => pageServer.listen(pagePort, "127.0.0.1", r))

  const tempProf = path.join(os.tmpdir(), `magpie-cdp-smoke-${crypto.randomBytes(4).toString("hex")}`)
  fs.mkdirSync(tempProf, { recursive: true })
  const child = spawn(
    browser.path,
    [
      browser.incognitoFlag,
      `--user-data-dir=${tempProf}`,
      `--remote-debugging-port=${cdpPort}`,
      "--no-first-run",
      "--no-default-browser-check",
      "--window-position=-32000,-32000",
      "--window-size=400,300",
      `http://127.0.0.1:${pagePort}/`,
    ],
    { stdio: "ignore" },
  )
  try {
    let target = null
    const deadline = Date.now() + 15_000
    while (Date.now() < deadline && !target) {
      try {
        const r = await fetch(`http://127.0.0.1:${cdpPort}/json/list`, { signal: AbortSignal.timeout(1500) })
        if (r.ok) {
          const list = await r.json()
          target = list.find((t) => t.type === "page" && String(t.url || "").includes(`127.0.0.1:${pagePort}`))
        }
      } catch {}
      if (!target) await new Promise((r) => setTimeout(r, 250))
    }
    assert.ok(target?.webSocketDebuggerUrl)
    const ws = new WebSocket(target.webSocketDebuggerUrl)
    await new Promise((resolve, reject) => {
      ws.addEventListener("open", resolve, { once: true })
      ws.addEventListener("error", reject, { once: true })
    })
    let msgId = 1
    const cdpCall = (method, params = {}) =>
      new Promise((resolve, reject) => {
        const id = msgId++
        const onMsg = (ev) => {
          const m = JSON.parse(String(ev.data))
          if (m.id === id) {
            ws.removeEventListener("message", onMsg)
            if (m.error) reject(new Error(m.error.message))
            else resolve(m.result)
          }
        }
        ws.addEventListener("message", onMsg)
        ws.send(JSON.stringify({ id, method, params }))
      })

    const wd = await cdpCall("Runtime.evaluate", { expression: "navigator.webdriver", returnByValue: true })
    assert.equal(wd?.result?.value, false)
    await cdpCall("Runtime.evaluate", { expression: "document.getElementById('e').focus()", returnByValue: true })
    await cdpCall("Input.insertText", { text: "cdp-ok@example.com" })
    const val = await cdpCall("Runtime.evaluate", { expression: "document.getElementById('e').value", returnByValue: true })
    assert.equal(val?.result?.value, "cdp-ok@example.com")

    // 7a. Verify OpenAI Chinese /email-verification vs Authenticator TOTP page classification
    await cdpCall("Page.navigate", { url: `http://127.0.0.1:${pagePort}/email-verification` })
    let emailOtpState = null
    for (let i = 0; i < 15; i++) {
      await new Promise((r) => setTimeout(r, 250))
      const evalRes = await cdpCall("Runtime.evaluate", { expression: INSPECT_PAGE_EXPR, returnByValue: true }).catch(() => null)
      const st = evalRes?.result?.value
      if (st?.url?.includes("/email-verification") && st?.readyState === "complete") {
        emailOtpState = st
        break
      }
    }
    assert.equal(emailOtpState?.emailOtpRequired, true, "INSPECT_PAGE_EXPR must classify /email-verification as emailOtpRequired")
    assert.equal(emailOtpState?.otpCount, 1, "INSPECT_PAGE_EXPR must locate the floating-label 验证码 input")
    assert.equal(emailOtpState?.emailCount, 0, "email verification box must not be mistaken for email address input")
    assert.equal(emailOtpState?.humanChallenge, false)

    await cdpCall("Page.navigate", { url: `http://127.0.0.1:${pagePort}/mfa` })
    let mfaState = null
    for (let i = 0; i < 15; i++) {
      await new Promise((r) => setTimeout(r, 250))
      const evalRes = await cdpCall("Runtime.evaluate", { expression: INSPECT_PAGE_EXPR, returnByValue: true }).catch(() => null)
      const st = evalRes?.result?.value
      if (st?.url?.includes("/mfa") && st?.readyState === "complete") {
        mfaState = st
        break
      }
    }
    assert.equal(mfaState?.emailOtpRequired, false, "Authenticator TOTP page must not be classified as emailOtpRequired")
    assert.equal(mfaState?.otpCount, 1)
    assert.equal(mfaState?.mentionsAuthenticator, true)
    console.log("[PASS] Email verification (/email-verification) vs Authenticator TOTP classification verified")

    // 7b. Verify Chromium/Edge network error page detection (e.g. ERR_CONNECTION_CLOSED / REFUSED)
    const closedPort = await getFreePort()
    await cdpCall("Page.navigate", { url: `http://127.0.0.1:${closedPort}/` })
    let errState = null
    for (let i = 0; i < 15; i++) {
      await new Promise((r) => setTimeout(r, 300))
      const evalRes = await cdpCall("Runtime.evaluate", { expression: INSPECT_PAGE_EXPR, returnByValue: true }).catch(() => null)
      const st = evalRes?.result?.value
      if (st?.networkErrorCode) {
        errState = st
        break
      }
    }
    assert.ok(errState?.networkErrorCode, "INSPECT_PAGE_EXPR must detect Chromium/Edge network error page")
    console.log(`[PASS] Network error page detection verified (${errState.networkErrorCode})`)

    await cdpCall("Browser.close").catch(() => {})
    ws.close()
    console.log(`[PASS] Isolated ${browser.kind} (${browser.incognitoFlag}) + CDP smoke test verified (webdriver=false)`)
  } finally {
    try { child.kill() } catch {}
    pageServer.close()
    await new Promise((r) => setTimeout(r, 700))
    try { fs.rmSync(tempProf, { recursive: true, force: true }) } catch {}
  }

  // 8. Regression test: Windows Edge stub exits in ~65ms while real isolated browser stays alive
  const manualTag = `magpie-manual-probe-${crypto.randomBytes(4).toString("hex")}`
  const manualProf = path.join(os.tmpdir(), manualTag)
  fs.mkdirSync(manualProf, { recursive: true })
  const mChild = spawn(
    browser.path,
    [
      browser.incognitoFlag,
      `--user-data-dir=${manualProf}`,
      "--no-first-run",
      "--no-default-browser-check",
      "--window-position=-32000,-32000",
      "--window-size=400,300",
      "about:blank",
    ],
    { stdio: "ignore" },
  )
  try {
    await new Promise((r) => setTimeout(r, 1500))
    const aliveCnt = countBrowserProcessesByTag(manualTag)
    assert.ok(aliveCnt > 0, `real browser processes for ${manualTag} must stay alive even if stub exited`)
    killBrowserProcessesByTag(manualTag)
    await new Promise((r) => setTimeout(r, 800))
    const afterCnt = countBrowserProcessesByTag(manualTag)
    assert.equal(afterCnt, 0, "killBrowserProcessesByTag must cleanly close isolated browser tree")
    console.log(`[PASS] Edge/Chrome stub-delegation tracking & surgical cleanup verified (alive=${aliveCnt} -> after=${afterCnt})`)
  } finally {
    try { mChild.kill() } catch {}
    killBrowserProcessesByTag(manualTag)
    await new Promise((r) => setTimeout(r, 500))
    try { fs.rmSync(manualProf, { recursive: true, force: true }) } catch {}
  }

  console.log("ALL SELF-TESTS PASSED")
} finally {
  fs.rmSync(testCfgDir, { recursive: true, force: true })
}
