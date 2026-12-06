import { assert, test } from 'orca/testing'
import { authOrderFromFlags, flagsFromAuthOrder, validateAuthOrder } from './protocol'
import { mockHost, mountWorker } from 'orca/testing'
import { createWorker } from './worker'
import { isSupportedAuthPrompt, sanitizeOpenVpnLog, type OpenVpnSessionCallbacks } from './openvpn'

test('canonical order validates duplicates and roundtrips reverse manual OTP', () => {
  assert.deepEqual(authOrderFromFlags({usePassword:true,useOtp:true,autoTotp:false,otpFirst:true}), ['otp','password'])
  assert.deepEqual(flagsFromAuthOrder(['otp','password'], false), {usePassword:true,useOtp:true,autoTotp:false,otpFirst:true})
  let rejected = false
  try { validateAuthOrder(['otp','otp']) } catch { rejected = true }
  assert.equal(rejected, true)
})

test('API new OFF, reverse manual credential, edit preserves order secrets retry, no reauth or hidden retry OFF', async () => {
  const callbacks: OpenVpnSessionCallbacks[] = []
  let disconnected = 0
  const main = createWorker({detectBinary:()=>({path:'synthetic',kind:'openvpn-community'}), startSession:async (_b,_p,cb)=>{callbacks.push(cb);return {disconnect:()=>{disconnected++}}}})
  const worker = await mountWorker({default:main,deactivate:main.cleanup}, {host:mockHost()})
  try {
    const saved = await worker.request('vpn.saveProfile', {name:'Dummy',ovpnPath:'dummy.ovpn',username:'demo',password:'SYNTHETIC',authOrder:['otp','password'],autoTotp:false,maxRetries:7,retryDelaySec:21,cooldownDelaySec:199})
    const p = saved.profiles[0]
    assert.equal(p.autoReconnect,false)
    assert.deepEqual(p.authOrder,['otp','password'])
    const edited = await worker.request('vpn.saveProfile', {id:p.id,name:'Edited',ovpnPath:'dummy.ovpn',username:'demo',authOrder:p.authOrder,autoTotp:false})
    assert.deepEqual(edited.profiles[0].authOrder,['otp','password'])
    assert.equal(edited.profiles[0].maxRetries,7)
    assert.equal(edited.profiles[0].retryDelaySec,21)
    assert.equal(edited.profiles[0].cooldownDelaySec,199)
    assert.equal(edited.profiles[0].hasPassword,true)
    const partial = await worker.request('vpn.saveProfile',{id:p.id,name:'Partial edit',ovpnPath:'dummy.ovpn',username:'demo'})
    assert.deepEqual(partial.profiles[0].authOrder,['otp','password'])
    assert.equal(partial.profiles[0].autoTotp,false)
    assert.equal(partial.profiles[0].maxRetries,7)
    await worker.request('vpn.connect',{id:p.id,oneTimeOtp:'123456'})
    assert.equal((await callbacks[0].getCredentials()).passwordWithOtp,'123456SYNTHETIC')
    callbacks[0].onConnected(null)
    let rejected = false
    try { await callbacks[0].getCredentials() } catch { rejected = true }
    assert.equal(rejected,true); assert.equal(disconnected,1)
    callbacks[0].onClosed('expired',false)
    await new Promise(resolve=>setTimeout(resolve,30))
    assert.equal(callbacks.length,1)
    const snap = await worker.request('vpn.getSnapshot')
    assert.equal(snap.retryCount,0); assert.equal(snap.state,'disconnected')
    assert.equal(JSON.stringify(snap).includes('SYNTHETIC'),false)
    let invalid = false
    try { await worker.request('vpn.saveProfile',{name:'bad',ovpnPath:'dummy',username:'x',authOrder:['otp','otp']}) } catch { invalid = true }
    assert.equal(invalid,true)
  } finally { await worker.deactivate() }
})

test('legacy missing reconnect stays true; explicit values and migration are idempotent without storage writes', async () => {
  const profiles: import('orca').JsonValue[] = [
    {id:'legacy',name:'Legacy',ovpnPath:'dummy',username:'demo',authMode:'otp_then_pass'},
    {id:'flags',name:'Flags',ovpnPath:'dummy',username:'demo',usePassword:true,useOtp:true,autoTotp:false,otpFirst:true,autoReconnect:false},
    {id:'yes',name:'Yes',ovpnPath:'dummy',username:'demo',authMode:'password_only',autoReconnect:true}
  ]
  const host = mockHost({storage:{'vpn.profiles.v1':profiles}})
  const worker = await mountWorker({default:createWorker({detectBinary:()=>({path:null,kind:'missing'})})},{host})
  try {
    const first = await worker.request('vpn.getSnapshot'); const second = await worker.request('vpn.getSnapshot')
    assert.deepEqual(first.profiles,second.profiles)
    assert.deepEqual(first.profiles.map(p=>p.autoReconnect),[true,false,true])
    assert.deepEqual(first.profiles[0].authOrder,['otp','password'])
    assert.deepEqual(first.profiles[1].authOrder,['otp','password'])
    assert.deepEqual(host.data().storage['vpn.profiles.v1'],profiles)
  } finally { await worker.deactivate() }
})

test('both canonical orders create actual combined TOTP and preserve reverse on edit', async () => {
  const callbacks: OpenVpnSessionCallbacks[] = []
  const main = createWorker({now:()=>59_000,detectBinary:()=>({path:'synthetic',kind:'openvpn-community'}),startSession:async(_b,_p,cb)=>{callbacks.push(cb);return {disconnect:()=>undefined}}})
  const worker = await mountWorker({default:main,deactivate:main.cleanup},{host:mockHost()})
  try {
    for (const authOrder of [['password','otp'],['otp','password']] as const) {
      const saved = await worker.request('vpn.saveProfile',{name:'Dummy',ovpnPath:'dummy',username:'demo',password:'PASS',totpSecret:'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',authOrder:[...authOrder]})
      const p = saved.profiles.at(-1)!
      await worker.request('vpn.connect',{id:p.id})
      assert.equal((await callbacks.at(-1)!.getCredentials()).passwordWithOtp,authOrder[0]==='password'?'PASS287082':'287082PASS')
      callbacks.at(-1)!.onConnected(null)
      callbacks.at(-1)!.onReconnecting?.()
      const snap = await worker.request('vpn.getSnapshot')
      assert.equal(snap.state,'disconnected'); assert.equal(snap.retryCount,0)
    }
  } finally { await worker.deactivate() }
})

test('only ordinary Auth prompt supported; token and challenge logs redacted', () => {
  assert.equal(isSupportedAuthPrompt(">PASSWORD:Need 'Auth' username/password"),true)
  for (const line of [">PASSWORD:Need 'Private Key' password", ">PASSWORD:Need 'Auth' username/password SC:1,OTP", ">PASSWORD:Need 'HTTP Proxy' username/password"]) assert.equal(isSupportedAuthPrompt(line),false)
  for (const message of ['>PASSWORD:Auth-Token:SYNTHETIC','PUSH_REPLY,auth-token SYNTHETIC','password SYNTHETIC','>CHALLENGE:SYNTHETIC']) assert.equal(sanitizeOpenVpnLog(message).includes('SYNTHETIC'),false)
})

test('manual OTP ON still requires fresh manual login after connected; OFF never schedules restart after close', async () => {
  const callbacks: OpenVpnSessionCallbacks[] = []
  const main = createWorker({detectBinary:()=>({path:'synthetic',kind:'openvpn-community'}),startSession:async(_b,_p,cb)=>{callbacks.push(cb);return {disconnect:()=>undefined}}})
  const worker = await mountWorker({default:main,deactivate:main.cleanup},{host:mockHost()})
  try {
    const saved = await worker.request('vpn.saveProfile',{name:'Dummy',ovpnPath:'dummy',username:'demo',authOrder:['otp'],autoTotp:false,autoReconnect:true,retryDelaySec:2})
    const id = saved.profiles[0].id
    await worker.request('vpn.connect',{id,oneTimeOtp:'654321'})
    assert.equal((await callbacks[0].getCredentials()).passwordWithOtp,'654321')
    callbacks[0].onConnected(null);callbacks[0].onReconnecting?.()
    assert.equal((await worker.request('vpn.getSnapshot')).state,'disconnected')
    await worker.request('vpn.saveProfile',{id,name:'Dummy',ovpnPath:'dummy',username:'demo',autoReconnect:false})
    await worker.request('vpn.connect',{id,oneTimeOtp:'123456'})
    callbacks[1].onConnected(null);callbacks[1].onClosed('expired',false)
    await new Promise(resolve=>setTimeout(resolve,2100))
    assert.equal(callbacks.length,2)
    const snap = await worker.request('vpn.getSnapshot')
    assert.equal(snap.retryCount,0);assert.equal(snap.cooldownUntil,null)
  } finally { await worker.deactivate() }
})
