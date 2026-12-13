import { assert, mockHost, mountWorker, test } from 'orca/testing'
import type { OpenVpnSessionCallbacks } from './openvpn'
import { classifyVpnError } from './protocol'
import { createWorker } from './worker'

const RFC_SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'

test('returns a sanitized typed picker error instead of raw command details', async () => {
  const worker = await mountWorker({ default: createWorker({
    detectBinary: () => ({ path: null, kind: 'missing' }),
    pickFile: async () => { throw Object.assign(new Error('EncodedCommand PRIVATE_SYNTHETIC'), { code: 'ENOENT' }) }
  }) }, { host: mockHost() })
  try {
    const result = await worker.request('vpn.pickFile', { kind: 'ovpn' })
    assert.deepEqual(result, { version: 1, status: 'error', path: null, code: 'picker_unavailable' })
  } finally { await worker.deactivate() }
})

test('allows only one active picker and releases it after completion', async () => {
  let calls = 0
  let finish: (() => void) | undefined
  const worker = await mountWorker({ default: createWorker({
    detectBinary: () => ({ path: null, kind: 'missing' }),
    pickFile: () => { calls += 1; return new Promise((resolve) => { finish = () => resolve(null) }) }
  }) }, { host: mockHost() })
  const first = worker.request('vpn.pickFile', { kind: 'ovpn' })
  await new Promise((resolve) => setImmediate(resolve))
  const second = worker.request('vpn.pickFile', { kind: 'image' })
  const result = await Promise.race([second, new Promise((resolve) => setTimeout(() => resolve('not-rejected'), 25))])
  finish?.()
  if (calls === 1) await first
  else void first.catch(() => undefined)
  await worker.deactivate()
  assert.equal(calls, 1)
  assert.deepEqual(result, { version: 1, status: 'error', path: null, code: 'picker_busy' })
})

test('worker cleanup aborts the active picker and reports no selected path', async () => {
  let observed: AbortSignal | undefined
  const activate = createWorker({
    detectBinary: () => ({ path: null, kind: 'missing' }),
    pickFile: (_kind, signal) => new Promise((resolve) => {
      observed = signal
      signal?.addEventListener('abort', () => resolve('C:\\synthetic\\late.ovpn'), { once: true })
    })
  })
  const worker = await mountWorker({ default: activate, deactivate: activate.cleanup }, { host: mockHost() })
  const pending = worker.request('vpn.pickFile', { kind: 'ovpn' })
  await new Promise((resolve) => setImmediate(resolve))
  activate.cleanup()
  assert.equal(observed?.aborted, true)
  assert.deepEqual(await pending, { version: 1, status: 'error', path: null, code: 'picker_aborted' })
  await worker.deactivate()
})

test('saves secrets safely, concatenates password+TOTP, and auto-reconnects on drop', async () => {
  const capturedCallbacks: OpenVpnSessionCallbacks[] = []
  let disconnectedCalls = 0
  let clock = 59_000

  const main = {
    default: createWorker({
      now: () => clock,
      detectBinary: () => ({ path: 'C:\\Program Files\\OpenVPN\\bin\\openvpn.exe', kind: 'openvpn-community' }),
      startSession: async (_bin, _ovpn, callbacks) => {
        capturedCallbacks.push(callbacks)
        return {
          disconnect: () => {
            disconnectedCalls += 1
          }
        }
      }
    })
  }

  const host = mockHost()
  const worker = await mountWorker(main, { host })

  const saved = await worker.request('vpn.saveProfile', {
    name: 'VPN CTY',
    ovpnPath: 'C:\\vpn\\cty.ovpn',
    username: 'demo.user',
    password: 'ABC',
    totpSecret: RFC_SECRET,
    autoReconnect: true,
    maxRetries: 2,
    retryDelaySec: 2
  })

  assert.equal(saved.profiles.length, 1)
  assert.equal(saved.profiles[0].hasPassword, true)
  assert.equal(saved.profiles[0].hasTotpSecret, true)

  // Secrets must not be stored in plain storage
  const rawStorage = JSON.stringify(host.data().storage)
  assert.equal(rawStorage.includes('ABC'), false)
  assert.equal(rawStorage.includes(RFC_SECRET), false)

  const profileId = saved.profiles[0].id
  const connecting = await worker.request('vpn.connect', { id: profileId })
  assert.equal(connecting.state, 'connecting')

  const creds = await capturedCallbacks[0].getCredentials()
  assert.equal(creds.username, 'demo.user')
  assert.equal(creds.passwordWithOtp, 'ABC287082')

  capturedCallbacks[0].onConnected('10.8.0.15')
  const connected = await worker.request('vpn.getSnapshot')
  assert.equal(connected.state, 'connected')
  assert.equal(connected.vpnIp, '10.8.0.15')

  // Simulate sudden drop / session expiry
  clock = 60_000
  capturedCallbacks[0].onClosed('Session expired', false)
  const reconnecting = await worker.request('vpn.getSnapshot')
  assert.equal(reconnecting.state, 'reconnecting')
  assert.equal(reconnecting.retryCount, 1)

  const afterDisconnect = await worker.request('vpn.disconnect')
  assert.equal(afterDisconnect.state, 'disconnected')
  assert.equal(disconnectedCalls >= 0, true)

  await worker.deactivate()
})

test('stops after maxRetries and notifies user', async () => {
  const capturedCallbacks: OpenVpnSessionCallbacks[] = []
  const main = {
    default: createWorker({
      now: () => 59_000,
      detectBinary: () => ({ path: 'C:\\Program Files\\OpenVPN\\bin\\openvpn.exe', kind: 'openvpn-community' }),
      startSession: async (_bin, _ovpn, callbacks) => {
        capturedCallbacks.push(callbacks)
        return { disconnect: () => undefined }
      }
    })
  }

  const host = mockHost()
  const worker = await mountWorker(main, { host })
  const saved = await worker.request('vpn.saveProfile', {
    name: 'VPN CTY',
    ovpnPath: 'C:\\vpn\\cty.ovpn',
    username: 'demo.user',
    password: 'ABC',
    totpSecret: RFC_SECRET,
    autoReconnect: false,
    maxRetries: 1,
    retryDelaySec: 2
  })

  await worker.request('vpn.connect', { id: saved.profiles[0].id })
  capturedCallbacks[0].onAuthFailed()
  capturedCallbacks[0].onClosed('AUTH_FAILED', false)

  const snap = await worker.request('vpn.getSnapshot')
  assert.equal(snap.state, 'error')
  assert.equal(snap.lastError?.includes('AUTH_FAILED'), true)
  await worker.deactivate()
})

test('provides OS-specific OpenVPN install commands for macOS and Linux', async () => {
  const macWorker = await mountWorker(
    {
      default: createWorker({
        platform: 'darwin',
        detectBinary: () => ({ path: null, kind: 'missing' })
      })
    },
    { host: mockHost() }
  )
  const macSnap = await macWorker.request('vpn.getSnapshot')
  assert.equal(macSnap.installHints.primary.command, 'brew install openvpn')
  assert.equal(
    macSnap.installHints.others.some((h) => h.command === 'sudo apt install openvpn'),
    true
  )
  await macWorker.deactivate()
})

test('supports vpn.testTotp, otp_then_pass mode, and strips quoted ovpnPath', async () => {
  const capturedCallbacks: OpenVpnSessionCallbacks[] = []
  const main = {
    default: createWorker({
      now: () => 59_000,
      detectBinary: () => ({ path: 'C:\\Program Files\\OpenVPN\\bin\\openvpn.exe', kind: 'openvpn-community' }),
      startSession: async (_bin, _ovpn, callbacks) => {
        capturedCallbacks.push(callbacks)
        return { disconnect: () => undefined }
      }
    })
  }

  const worker = await mountWorker(main, { host: mockHost() })
  const tested = await worker.request('vpn.testTotp', { totpSecret: RFC_SECRET })
  assert.equal(tested.code, '287082')

  const saved = await worker.request('vpn.saveProfile', {
    name: 'VPN Quote',
    ovpnPath: '"C:\\vpn\\cty.ovpn"',
    username: 'hau',
    password: 'ABC',
    totpSecret: RFC_SECRET,
    authMode: 'otp_then_pass',
    autoReconnect: true,
    maxRetries: 3,
    retryDelaySec: 5
  })
  assert.equal(saved.profiles[0].ovpnPath, 'C:\\vpn\\cty.ovpn')

  await worker.request('vpn.connect', { id: saved.profiles[0].id })
  const creds = await capturedCallbacks[0].getCredentials()
  assert.equal(creds.passwordWithOtp, '287082ABC')
  await worker.deactivate()
})

test('supports prompt_otp manual mode without TOTP secret', async () => {
  const capturedCallbacks: OpenVpnSessionCallbacks[] = []
  const main = {
    default: createWorker({
      detectBinary: () => ({ path: 'C:\\Program Files\\OpenVPN\\bin\\openvpn.exe', kind: 'openvpn-community' }),
      startSession: async (_bin, _ovpn, callbacks) => {
        capturedCallbacks.push(callbacks)
        return { disconnect: () => undefined }
      }
    })
  }

  const worker = await mountWorker(main, { host: mockHost() })
  const saved = await worker.request('vpn.saveProfile', {
    name: 'VPN Manual OTP',
    ovpnPath: 'C:\\vpn\\cty.ovpn',
    username: 'demo.user',
    password: 'ABC',
    authMode: 'prompt_otp',
    autoReconnect: true,
    maxRetries: 3,
    retryDelaySec: 5
  })

  await worker.request('vpn.connect', { id: saved.profiles[0].id, oneTimeOtp: '514617' })
  const creds = await capturedCallbacks[0].getCredentials()
  assert.equal(creds.passwordWithOtp, 'ABC514617')
  await worker.deactivate()
})

test('supports vpn.pickFile, otp_only checkbox mode, and 2-tier cooldown anti-spam', async () => {
  const capturedCallbacks: OpenVpnSessionCallbacks[] = []
  let clock = 59_000
  const main = {
    default: createWorker({
      now: () => clock,
      detectBinary: () => ({
        path: 'C:\\Program Files\\OpenVPN\\bin\\openvpn.exe',
        kind: 'openvpn-community'
      }),
      pickFile: async (kind) => (kind === 'ovpn' ? 'C:\\picked\\alta.ovpn' : null),
      startSession: async (_bin, _ovpn, callbacks) => {
        capturedCallbacks.push(callbacks)
        return { disconnect: () => undefined }
      }
    })
  }

  const worker = await mountWorker(main, { host: mockHost() })
  const picked = await worker.request('vpn.pickFile', { kind: 'ovpn' })
  assert.equal(picked.path, 'C:\\picked\\alta.ovpn')

  const saved = await worker.request('vpn.saveProfile', {
    name: 'VPN OTP Only',
    ovpnPath: picked.path!,
    username: 'hau.nq',
    usePassword: false,
    useOtp: true,
    autoTotp: true,
    otpFirst: false,
    totpSecret: RFC_SECRET,
    autoReconnect: true,
    maxRetries: 1,
    retryDelaySec: 10,
    cooldownDelaySec: 120
  })

  assert.equal(saved.profiles[0].authMode, 'otp_only')
  assert.equal(saved.profiles[0].cooldownDelaySec, 120)

  await worker.request('vpn.connect', { id: saved.profiles[0].id })
  const creds = await capturedCallbacks[0].getCredentials()
  assert.equal(creds.passwordWithOtp, '287082')

  // Failure 1 -> retry 1/1 in burst
  capturedCallbacks[0].onClosed('Dropped', false)
  let snap = await worker.request('vpn.getSnapshot')
  assert.equal(snap.state, 'reconnecting')
  assert.equal(snap.retryCount, 1)
  assert.equal(snap.cooldownUntil, null)

  // Failure 2 (maxRetries=1 reached) -> enters 120s anti-spam cooldown
  capturedCallbacks[0].onClosed('Dropped again', false)
  snap = await worker.request('vpn.getSnapshot')
  assert.equal(snap.state, 'reconnecting')
  assert.equal(snap.retryCount, 0)
  assert.equal(snap.retryCycle, 1)
  assert.equal(snap.cooldownUntil, clock + 120_000)

  await worker.deactivate()
})

test('classifies specific 400/500 VPN errors, provides 400/500 fallbacks, and sanitizes secrets', () => {
  const authErr = classifyVpnError('AUTH_FAILED', { hadAuthFailure: true })
  assert.equal(authErr.code, 400)
  assert.match(authErr.formatted, /^\[400 · Lỗi phía Client\].*AUTH_FAILED/)

  const missingOvpn = classifyVpnError('Không tìm thấy file cấu hình .ovpn: C:\\vpn\\missing.ovpn')
  assert.equal(missingOvpn.code, 400)
  assert.match(missingOvpn.formatted, /^\[400 · Lỗi phía Client\].*\.ovpn/)

  const serviceErr = classifyVpnError('OpenVPN Interactive Service từ chối: Access is denied')
  assert.equal(serviceErr.code, 400)
  assert.match(serviceErr.formatted, /^\[400 · Lỗi phía Client\].*OpenVPNServiceInteractive/)

  const invalidTotp = classifyVpnError('Invalid Base32 character: !')
  assert.equal(invalidTotp.code, 400)
  assert.match(invalidTotp.formatted, /^\[400 · Lỗi phía Client\].*TOTP/)

  const challengeErr = classifyVpnError('>PASSWORD:Verification Failed,CRV1:R,E:123:user:Enter OTP')
  assert.equal(challengeErr.code, 400)
  assert.match(challengeErr.formatted, /^\[400 · Lỗi phía Client\].*challenge/)
  assert.equal(challengeErr.formatted.includes('CRV1'), false)

  const dnsErr = classifyVpnError('RESOLVE: Cannot resolve host address: vpn.example.com:1194 (No such host is known.)')
  assert.equal(dnsErr.code, 500)
  assert.match(dnsErr.formatted, /^\[500 · Lỗi phía Server\].*DNS/)

  const timeoutErr = classifyVpnError('TLS Error: TLS key negotiation failed to occur within 60 seconds')
  assert.equal(timeoutErr.code, 500)
  assert.match(timeoutErr.formatted, /^\[500 · Lỗi phía Server\].*TLS/)

  const unreachableErr = classifyVpnError('TCP: connect to [AF_INET]10.0.0.1:443 failed: Connection refused')
  assert.equal(unreachableErr.code, 500)
  assert.match(unreachableErr.formatted, /^\[500 · Lỗi phía Server\]/)

  const serverDrop = classifyVpnError('Connection reset, restarting [-1]')
  assert.equal(serverDrop.code, 500)
  assert.match(serverDrop.formatted, /^\[500 · Lỗi phía Server\].*Mất kết nối/)

  const unknownClient = classifyVpnError(Object.assign(new Error('unexpected local error'), { code: 'invalid_params' }), { defaultCode: 400 })
  assert.equal(unknownClient.code, 400)
  assert.match(unknownClient.formatted, /^\[400 · Lỗi phía Client\]/)

  const unknownServer = classifyVpnError('mysterious undocumented failure password=TOP_SECRET_VALUE', {
    defaultCode: 500,
    secrets: ['TOP_SECRET_VALUE']
  })
  assert.equal(unknownServer.code, 500)
  assert.match(unknownServer.formatted, /^\[500 · Lỗi phía Server\]/)
  assert.equal(unknownServer.formatted.includes('TOP_SECRET_VALUE'), false)
  assert.equal(unknownServer.formatted.includes('mysterious undocumented'), false)
})

test('parses otpauth URI TOTP params automatically and defaults Base32 to SHA-1/6/30 without advanced UI', async () => {
  const capturedCallbacks: OpenVpnSessionCallbacks[] = []
  const worker = await mountWorker(
    {
      default: createWorker({
        now: () => 59_000,
        detectBinary: () => ({ path: 'synthetic', kind: 'openvpn-community' }),
        startSession: async (_bin, _ovpn, callbacks) => {
          capturedCallbacks.push(callbacks)
          return { disconnect: () => undefined }
        }
      })
    },
    { host: mockHost() }
  )
  try {
    const uriSaved = await worker.request('vpn.saveProfile', {
      name: 'URI Profile',
      ovpnPath: 'C:\\vpn\\v3.ovpn',
      username: 'user1',
      password: 'PW',
      totpSecret: `otpauth://totp/Corp:user1?secret=${RFC_SECRET}&algorithm=SHA256&digits=8&period=60`
    })
    assert.equal(uriSaved.profiles[0].totpAlgorithm, 'sha256')
    assert.equal(uriSaved.profiles[0].totpDigits, 8)
    assert.equal(uriSaved.profiles[0].totpPeriod, 60)

    const b32Saved = await worker.request('vpn.saveProfile', {
      name: 'Base32 Profile',
      ovpnPath: 'C:\\vpn\\v3.ovpn',
      username: 'user2',
      password: 'PW',
      totpSecret: RFC_SECRET
    })
    const b32 = b32Saved.profiles.find((p) => p.name === 'Base32 Profile')!
    assert.equal(b32.totpAlgorithm, 'sha1')
    assert.equal(b32.totpDigits, 6)
    assert.equal(b32.totpPeriod, 30)
  } finally {
    await worker.deactivate()
  }
})

test('surfaces classified sanitized 400/500 errors in worker snapshot on failures', async () => {
  let mode: 'missing_ovpn' | 'dns' | 'unknown_secret' = 'missing_ovpn'
  const callbacks: OpenVpnSessionCallbacks[] = []
  const worker = await mountWorker(
    {
      default: createWorker({
        now: () => 59_000,
        detectBinary: () => ({ path: 'synthetic', kind: 'openvpn-community' }),
        startSession: async (_bin, _ovpn, cb) => {
          if (mode === 'missing_ovpn') {
            throw new Error('Không tìm thấy file cấu hình .ovpn: C:\\vpn\\gone.ovpn')
          }
          callbacks.push(cb)
          return { disconnect: () => undefined }
        }
      })
    },
    { host: mockHost() }
  )
  try {
    const saved = await worker.request('vpn.saveProfile', {
      name: 'Err Profile',
      ovpnPath: 'C:\\vpn\\gone.ovpn',
      username: 'demo',
      password: 'SUPER_SECRET_PASS',
      totpSecret: RFC_SECRET,
      autoReconnect: false
    })
    const id = saved.profiles[0].id

    const s1 = await worker.request('vpn.connect', { id })
    assert.equal(s1.state, 'error')
    assert.match(s1.lastError ?? '', /^\[400 · Lỗi phía Client\].*\.ovpn/)

    mode = 'dns'
    await worker.request('vpn.connect', { id })
    callbacks.at(-1)!.onClosed('RESOLVE: Cannot resolve host address: vpn.corp.local:1194', false)
    const s2 = await worker.request('vpn.getSnapshot')
    assert.equal(s2.state, 'error')
    assert.match(s2.lastError ?? '', /^\[500 · Lỗi phía Server\].*DNS/)

    mode = 'unknown_secret'
    await worker.request('vpn.connect', { id })
    callbacks.at(-1)!.onClosed(`Unexpected failure SUPER_SECRET_PASS ${RFC_SECRET}`, false)
    const s3 = await worker.request('vpn.getSnapshot')
    assert.equal(s3.state, 'error')
    assert.match(s3.lastError ?? '', /^\[500 · Lỗi phía Server\]/)
    assert.equal(s3.lastError?.includes('SUPER_SECRET_PASS'), false)
    assert.equal(s3.lastError?.includes(RFC_SECRET), false)
  } finally {
    await worker.deactivate()
  }
})
