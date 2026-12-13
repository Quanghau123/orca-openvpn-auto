import { chromium } from 'playwright'
import { createServer } from 'node:http'
import { readFileSync, existsSync, mkdirSync, writeFileSync } from 'node:fs'
import assert from 'node:assert/strict'
import { resolve, extname } from 'node:path'

// Isolated stand-in bridge: never contacts Orca, a VPN process, keyring or owner profiles.
let profiles = [], savedInput, testedTotpInput, calls = [], pendingPicker, pickerMode = 'selected', testTotpMode = 'ok', aborted = 0
let emit
const base = {state:'disconnected',activeProfileId:null,activeProfileName:null,vpnIp:null,connectedAt:null,lastReconnectAt:null,retryCount:0,retryCycle:0,cooldownUntil:null,lastError:null,binaryPath:null,binaryKind:'missing',installHints:{primary:{os:'Windows',command:'winget install OpenVPNTechnologies.OpenVPN'},others:[{os:'Linux',command:'sudo apt install openvpn'}]},logs:[]}
const snap = () => ({...base, profiles})
const server = createServer((req,res) => {
  const name = new URL(req.url, 'http://localhost').pathname
  if (name === '/favicon.ico') {res.writeHead(204);res.end();return}
  const file = resolve('panel', name === '/' ? 'index.html' : name.slice(1))
  if (!file.startsWith(resolve('panel') + '/') && !file.startsWith(resolve('panel') + '\\')) { res.writeHead(403);res.end();return }
  try { res.setHeader('Content-Type', ({'.html':'text/html','.js':'text/javascript','.css':'text/css'})[extname(file)] ?? 'text/plain'); res.end(readFileSync(file)) } catch {res.writeHead(404);res.end()}
})
await new Promise(resolve => server.listen(0,'127.0.0.1',resolve))
const executablePath = process.env.ORCA_TEST_BROWSER ?? ['C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe','C:/Program Files/Google/Chrome/Application/chrome.exe'].find(existsSync)
const browser = await chromium.launch({headless:true,...(executablePath ? {executablePath} : {})})
const page = await browser.newPage({viewport:{width:420,height:1100}})
const errors = []
page.on('pageerror', error => errors.push(error.message))
page.on('console', message => { if (message.type() === 'error') errors.push(message.text()) })
await page.exposeFunction('__mockRequest', async (name,payload) => {
  calls.push(name)
  if (name === 'vpn.getSnapshot') return snap()
  if (name === 'vpn.saveProfile') {
    savedInput = structuredClone(payload)
    const id = payload.id ?? `dummy-${profiles.length}`
    const p = {...payload,id,usePassword:payload.authOrder.includes('password'),useOtp:payload.authOrder.includes('otp'),otpFirst:payload.authOrder[0]==='otp',hasPassword:!!payload.password || !!profiles.find(p=>p.id===id)?.hasPassword,hasTotpSecret:!!payload.totpSecret || !!profiles.find(p=>p.id===id)?.hasTotpSecret}
    delete p.password; delete p.totpSecret
    profiles = [...profiles.filter(p=>p.id!==id),p]
    return snap()
  }
  if (name === 'vpn.deleteProfile') {profiles = profiles.filter(p=>p.id!==payload.id);return snap()}
  if (name === 'vpn.pickFile') {
    if (pickerMode === 'pending') return new Promise(resolve => {pendingPicker = resolve})
    if (pickerMode === 'error') return {version:1,status:'error',path:null,code:'picker_init_failed'}
    if (pickerMode === 'throw') throw new Error('PRIVATE_SYNTHETIC_COMMAND')
    if (pickerMode === 'cancel') return {version:1,status:'cancelled',path:null}
    return {version:1,status:'selected',path:'C:\\dummy\\Cấu hình thử.ovpn'}
  }
  if (name === 'vpn.decodeQr') return {totpSecret:'SYNTHETIC_DRAFT',algorithm:'sha256',digits:8,period:60,suggestedUsername:'qr-user',issuer:'QR Dummy',previewCode:'12345678',remainingSec:30}
  if (name === 'vpn.testTotp') {
    testedTotpInput = structuredClone(payload)
    if (testTotpMode === 'invalid') {
      const err = new Error('Khóa TOTP không hợp lệ (cần chuỗi Base32 hợp lệ hoặc mã QR TOTP).')
      err.code = 'invalid_params'
      throw err
    }
    if (testTotpMode === 'secret_crash') throw new Error('Crash with password=LEAK_ME_NOT')
    return {code:'123456',remainingSec:10}
  }
  if (name === 'vpn.previewOtp') return {code:'123456',remainingSec:10}
  if (name === 'vpn.redetectBinary') {base.binaryKind='openvpn-community';base.binaryPath='synthetic';return snap()}
  if (name === 'vpn.connect') {base.state='connected';base.activeProfileId=payload.id;return snap()}
  if (name === 'vpn.disconnect') {base.state='disconnected';return snap()}
  throw new Error('unknown method')
})
await page.exposeFunction('__aborted', () => {aborted++})
await page.addInitScript(() => {
  window.__dragProof=[]
  for (const event of ['dragstart','drop']) document.addEventListener(event,e=>{
    const token=e.target.closest?.('[data-token]')?.dataset.token
    if (token==='password' || token==='otp') window.__dragProof.push({event,token})
  })
  let listener
  window.orca = {plugin:{
    request:(name,payload,options={}) => new Promise((resolve,reject) => {
      const abort=()=>{void window.__aborted();reject(Object.assign(new Error('aborted'),{code:'aborted'}))}
      if (options.signal?.aborted) {abort();return}
      options.signal?.addEventListener('abort',abort,{once:true})
      window.__mockRequest(name,payload).then(resolve,reject).finally(()=>options.signal?.removeEventListener('abort',abort))
    }),
    on:(_event,handler)=>{listener=handler;return {dispose:()=>{listener=undefined}}}
  }}
  window.__emitSnapshot=next=>listener?.(next)
  window.confirm=()=>true
})
const result = []
const check = async (name,run) => {await run();result.push(name)}
const sequence = () => page.locator('#auth-order li').evaluateAll(items=>items.map(item=>item.dataset.token))
const ready = async () => {await page.locator('#new-profile:enabled').waitFor()}
try {
  await page.goto(`http://127.0.0.1:${server.address().port}`); await ready()
  await check('status/install hints + new OFF + removed advanced TOTP & Logs UI', async()=>{
    assert.equal(await page.locator('#status').textContent(),'Đã ngắt')
    assert.equal(await page.locator('#binary').isVisible(),true)
    assert.equal(await page.locator('#logs').count(),0)
    assert.equal(await page.locator('#log-count').count(),0)
    assert.equal((await page.locator('body').textContent()).includes('Nhật ký'),false)
    assert.equal(await page.locator('#last-error').isVisible(),false)
    assert.equal(await page.locator('#error').isVisible(),false)
    await page.locator('#new-profile').click()
    assert.equal(await page.locator('#algorithm').count(),0)
    assert.equal(await page.locator('#digits').count(),0)
    assert.equal(await page.locator('#period').count(),0)
    assert.equal((await page.locator('body').textContent()).includes('Cấu hình TOTP nâng cao'),false)
    assert.equal(await page.getByLabel('Đường dẫn file .ovpn (v3)').getAttribute('id'),'ovpn-path')
    assert.match(await page.locator('#ovpn-hint').textContent(),/OpenVPN v3 \(\.ovpn\).*vpnportal/)
    assert.equal(await page.locator('#auto-reconnect').isChecked(),false)
    assert.deepEqual(await sequence(),['password','otp'])
  })
  await check('real pointer HTML5 drag both directions and keyboard fallback', async()=>{
    await page.locator('[data-token=otp]').dragTo(page.locator('[data-token=password]'))
    assert.deepEqual(await sequence(),['otp','password'])
    mkdirSync('.orca/shots',{recursive:true});await page.screenshot({path:'.orca/shots/auth-drag-reverse.png',fullPage:true})
    await page.locator('[data-token=password]').dragTo(page.locator('[data-token=otp]'))
    assert.deepEqual(await sequence(),['password','otp'])
    await page.screenshot({path:'.orca/shots/auth-drag-forward.png',fullPage:true})
    await page.getByRole('button',{name:'TOTP lên',exact:true}).focus(); await page.keyboard.press('Enter')
    assert.deepEqual(await sequence(),['otp','password'])
    await page.getByRole('button',{name:'TOTP xuống',exact:true}).focus(); await page.keyboard.press('Space')
    assert.deepEqual(await sequence(),['password','otp'])
    await page.locator('[data-token=otp]').dragTo(page.locator('[data-token=password]'))
  })
  await check('picker Unicode/cancel/error/abort late response + no raw errors', async()=>{
    await page.locator('#pick-ovpn').click(); await ready()
    assert.equal(await page.locator('#ovpn-path').inputValue(),'C:\\dummy\\Cấu hình thử.ovpn')
    pickerMode='cancel'; await page.locator('#pick-ovpn').click(); await ready()
    assert.equal(await page.locator('#picker-error').textContent(),'')
    pickerMode='error'; await page.locator('#pick-ovpn').click(); await ready()
    assert.match(await page.locator('#picker-error').textContent(),/Không khởi tạo/)
    pickerMode='throw'; await page.locator('#pick-ovpn').click(); await ready()
    assert.equal((await page.locator('body').textContent()).includes('PRIVATE_SYNTHETIC_COMMAND'),false)
    pickerMode='pending'; await page.locator('#pick-ovpn').click(); await page.locator('#picker-pending').waitFor()
    await page.locator('#cancel-picker').click(); await ready(); assert.equal(aborted,1)
    pendingPicker({version:1,status:'selected',path:'C:\\late.ovpn'}); await page.waitForTimeout(20)
    assert.equal(await page.locator('#ovpn-path').inputValue(),'C:\\dummy\\Cấu hình thử.ovpn')
  })
  await check('save reverse, reopen, masked drafts, preserve retry', async()=>{
    await page.locator('#name').fill('Dummy <img src=x onerror=alert(1)>');await page.locator('#username').fill('demo');await page.locator('#password').fill('SYNTHETIC_PASSWORD');await page.locator('#auto-totp').uncheck()
    assert.equal((await page.locator('#order-preview').textContent()).includes('SYNTHETIC'),false)
    await page.locator('#save-profile').click();await ready()
    assert.deepEqual(savedInput.authOrder,['otp','password']);assert.equal(savedInput.autoReconnect,false)
    assert.equal(await page.locator('#profiles img').count(),0)
    await page.getByRole('button',{name:'Sửa Dummy',exact:false}).click()
    assert.deepEqual(await sequence(),['otp','password']);assert.equal(await page.locator('#password').inputValue(),'');assert.equal(await page.locator('#password').getAttribute('type'),'password')
    await page.locator('#auto-reconnect').check();await page.locator('#retries').fill('7');await page.locator('#retry-delay').fill('21');await page.locator('#cooldown').fill('199')
    await page.locator('#save-profile').click();await ready();await page.getByRole('button',{name:'Sửa Dummy',exact:false}).click()
    assert.equal(await page.locator('#retries').inputValue(),'7');assert.equal(await page.locator('#retry-delay').inputValue(),'21');assert.equal(await page.locator('#cooldown').inputValue(),'199')
    await page.locator('#cancel-form').click()
  })
  await check('manual OTP not lost on log snapshot, connect and disconnect isolated',async()=>{
    await page.getByRole('button',{name:'Kiểm tra lại',exact:true}).click();await ready()
    const manual = page.getByRole('textbox',{name:'OTP hiện tại',exact:false})
    await manual.fill('123456')
    await page.evaluate(next=>window.__emitSnapshot(next),{...snap(),logs:[{at:1,level:'info',message:'Synthetic status'}]})
    assert.equal(await manual.inputValue(),'123456')
    await page.getByRole('button',{name:'Kết nối',exact:true}).click();await ready();assert.equal(await page.locator('#status').textContent(),'Đã kết nối')
    await page.locator('#disconnect').click();await ready();assert.equal(await page.locator('#status').textContent(),'Đã ngắt')
  })
  await check('QR clipboard/file preserves internal TOTP params without advanced UI, explicit OTP preview',async()=>{
    await page.locator('#new-profile').click();await page.locator('#qr-clipboard').click();await ready()
    assert.equal(await page.locator('#totp-secret').getAttribute('type'),'password');assert.equal((await page.locator('body').textContent()).includes('SYNTHETIC_DRAFT'),false)
    await page.locator('#qr-path').fill('dummy.png');await page.locator('#qr-import').click();await ready()
    await page.locator('#test-totp').click();await ready();assert.match(await page.locator('#otp-preview').textContent(),/123456/)
    assert.equal(testedTotpInput.algorithm,'sha256');assert.equal(testedTotpInput.digits,8);assert.equal(testedTotpInput.period,60)
    await page.locator('#hide-otp').click();assert.equal(await page.locator('#otp-preview').textContent(),'')
    testTotpMode='invalid'; await page.locator('#test-totp').click(); await ready()
    assert.equal(await page.locator('header #error').isVisible(),true)
    assert.match(await page.locator('header #error').textContent(),/\[400 · Lỗi phía Client\].*TOTP/)
    testTotpMode='secret_crash'; await page.locator('#test-totp').click(); await ready()
    assert.match(await page.locator('header #error').textContent(),/\[500 · Lỗi phía Server\]/)
    assert.equal((await page.locator('body').textContent()).includes('LEAK_ME_NOT'),false)
    testTotpMode='ok'
    await page.locator('#cancel-form').click();assert.equal(await page.locator('#totp-secret').inputValue(),'')
    assert.equal(await page.locator('header #error').isVisible(),false)
  })
  await check('status header displays 400 and 500 classified errors cleanly without overflow',async()=>{
    await page.evaluate(next=>window.__emitSnapshot(next),{...snap(),state:'error',lastError:'[400 · Lỗi phía Client] Xác thực thất bại (AUTH_FAILED): sai tên đăng nhập, mật khẩu hoặc mã OTP/TOTP.'})
    assert.equal(await page.locator('#status').getAttribute('data-state'),'error')
    assert.equal(await page.locator('header #last-error').isVisible(),true)
    assert.match(await page.locator('header #last-error').textContent(),/\[400 · Lỗi phía Client\].*AUTH_FAILED/)
    await page.evaluate(next=>window.__emitSnapshot(next),{...snap(),state:'error',lastError:'[500 · Lỗi phía Server] Không phân giải được tên miền máy chủ VPN (lỗi DNS).'})
    assert.match(await page.locator('header #last-error').textContent(),/\[500 · Lỗi phía Server\].*DNS/)
  })
  await check('token remove/add, responsive themes rendered with error header, no overflow',async()=>{
    await page.locator('#new-profile').click();await page.getByRole('button',{name:'Bỏ TOTP',exact:true}).click();assert.deepEqual(await sequence(),['password'])
    await page.locator('#add-otp').click();assert.deepEqual(await sequence(),['password','otp'])
    mkdirSync('.orca/shots',{recursive:true})
    for (const [theme,width] of [['dark',420],['light',320]]) {
      await page.emulateMedia({colorScheme:theme}); await page.setViewportSize({width,height:1100})
      await page.evaluate(theme=>{
        document.documentElement.style.setProperty('--orca-background',theme==='dark'?'#181a20':'#fafafa')
        document.documentElement.style.setProperty('--orca-foreground',theme==='dark'?'#e9e9ef':'#202128')
        document.documentElement.style.setProperty('--orca-border',theme==='dark'?'#4a4c55':'#bbb')
      },theme)
      assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true)
      await page.screenshot({path:`.orca/shots/auth-order-${theme}.png`,fullPage:true})
    }
    await page.evaluate(next=>window.__emitSnapshot(next),{...snap(),state:'disconnected',lastError:null})
    assert.equal(await page.locator('header #last-error').isVisible(),false)
  })
  await check('delete profile and unload cancels pending picker',async()=>{
    await page.locator('#cancel-form').click();await page.getByRole('button',{name:'Xóa Dummy',exact:false}).click();await ready();assert.equal(profiles.length,0)
    await page.locator('#new-profile').click();pickerMode='pending';await page.locator('#pick-ovpn').click();await page.locator('#picker-pending').waitFor()
    await page.evaluate(()=>dispatchEvent(new PageTransitionEvent('pagehide')));assert.equal(aborted,2)
    pendingPicker({version:1,status:'cancelled',path:null})
  })
  assert.deepEqual(errors,[])
  const dragEvents = await page.evaluate(()=>window.__dragProof)
  assert.equal(dragEvents.filter(e=>e.event==='drop').length>=3,true)
  const report = {passed:result.length,cases:result,dragEvents,pageErrors:errors,bridge:'isolated mock only',browser:'installed Windows Chromium',vpnConnections:0,ownerProfileWrites:0}
  writeFileSync('.orca/shots/auth-order-ui-evidence.json',JSON.stringify(report,null,2))
  console.log(JSON.stringify(report,null,2))
} finally { await browser.close(); await new Promise(resolve=>server.close(resolve)) }
