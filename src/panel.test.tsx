import { assert, mockHost, mount, test } from 'orca/testing'
import * as panel from './panel'
import type { VpnSnapshot } from './protocol'

function baseSnapshot(overrides: Partial<VpnSnapshot> = {}): VpnSnapshot {
  return {
    state: 'disconnected',
    activeProfileId: null,
    activeProfileName: null,
    vpnIp: null,
    connectedAt: null,
    lastReconnectAt: null,
    retryCount: 0,
    retryCycle: 0,
    cooldownUntil: null,
    lastError: null,
    binaryPath: 'C:\\Program Files\\OpenVPN\\bin\\openvpn.exe',
    binaryKind: 'openvpn-community',
    installHints: {
      primary: { os: 'Windows (winget)', command: 'winget install OpenVPNTechnologies.OpenVPN' },
      others: [
        { os: 'macOS (Homebrew)', command: 'brew install openvpn' },
        { os: 'Linux (Ubuntu/Debian)', command: 'sudo apt install openvpn' }
      ]
    },
    profiles: [],
    logs: [],
    ...overrides
  }
}

test('shows missing binary warning and creates a new VPN profile via file picker and checkboxes', async () => {
  let state = baseSnapshot({ binaryPath: null, binaryKind: 'missing' })
  let savedPayload: Record<string, unknown> | null = null

  const host = mockHost({
    requests: {
      'vpn.getSnapshot': () => state,
      'vpn.pickFile': ({ kind }) => ({
        version: 1,
        status: 'selected',
        path: kind === 'ovpn' ? 'C:\\picked\\cty.ovpn' : 'C:\\picked\\qr.png'
      }),
      'vpn.saveProfile': (input) => {
        savedPayload = input as unknown as Record<string, unknown>
        state = baseSnapshot({
          binaryPath: 'C:\\Program Files\\OpenVPN\\bin\\openvpn.exe',
          binaryKind: 'openvpn-community',
          activeProfileId: 'vpn_1',
          activeProfileName: input.name,
          profiles: [
            {
              id: 'vpn_1',
              name: input.name,
              ovpnPath: input.ovpnPath,
              username: input.username,
              authMode: input.authMode ?? 'pass_then_otp',
              usePassword: input.usePassword ?? true,
              useOtp: input.useOtp ?? true,
              autoTotp: input.autoTotp ?? true,
              otpFirst: input.otpFirst ?? false,
              totpAlgorithm: input.totpAlgorithm ?? 'sha1',
              totpDigits: input.totpDigits ?? 6,
              totpPeriod: input.totpPeriod ?? 30,
              autoReconnect: input.autoReconnect ?? false,
              maxRetries: input.maxRetries ?? 3,
              retryDelaySec: input.retryDelaySec ?? 10,
              cooldownDelaySec: input.cooldownDelaySec ?? 120,
              hasPassword: Boolean(input.password),
              hasTotpSecret: Boolean(input.totpSecret)
            }
          ]
        })
        return state
      }
    }
  })

  const view = await mount(panel, { host })
  assert.notEqual(view.find({ text: /Chưa thấy OpenVPN CLI/ }), null)

  await view.press({ text: 'Thêm profile' })
  assert.notEqual(view.find({ label: 'Đường dẫn file .ovpn (v3)' }), null)
  assert.notEqual(view.find({ text: /OpenVPN v3 \(\.ovpn\) từ vpnportal/ }), null)
  await view.type({ label: 'Tên hiển thị' }, 'VPN CTY')
  await view.press({ text: 'Chọn file...' })
  await view.type({ label: 'Username' }, 'demo.user')
  await view.type({ label: 'Password tĩnh' }, 'ABC')
  await view.type({ label: 'TOTP Secret' }, 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ')
  assert.equal(view.find({ label: 'Đặt mã OTP trước Password' }), null)
  assert.equal(view.find({ label: 'Thử lại tối đa' })?.disabled, true)
  assert.equal(view.find({ label: 'Chờ mỗi lần' })?.disabled, true)
  await view.type({ label: 'Nghỉ giữa các đợt' }, '180', { replace: true })
  await view.press({ text: 'Lưu profile' })
  await view.settled()

  assert.equal((savedPayload as { ovpnPath?: string } | null)?.ovpnPath, 'C:\\picked\\cty.ovpn')
  assert.equal((savedPayload as { authMode?: string } | null)?.authMode, 'pass_then_otp')
  assert.equal((savedPayload as { maxRetries?: number } | null)?.maxRetries, 3)
  assert.equal((savedPayload as { retryDelaySec?: number } | null)?.retryDelaySec, 10)
  assert.equal((savedPayload as { cooldownDelaySec?: number } | null)?.cooldownDelaySec, 180)
  assert.notEqual(view.find({ label: 'VPN CTY' }), null, JSON.stringify(view.tree()))
  assert.notEqual(view.find({ text: 'Có TOTP' }), null, JSON.stringify(view.tree()))
  assert.deepEqual(view.errors, [])
  assert.deepEqual(view.refusals, [])
  await view.unmount()
})

test('shows a sanitized picker failure next to the file button and resets busy', async () => {
  const host = mockHost({ requests: {
    'vpn.getSnapshot': () => baseSnapshot(),
    'vpn.pickFile': () => ({ version: 1, status: 'error', path: null, code: 'picker_unavailable' })
  } })
  const view = await mount(panel, { host })
  await view.press({ text: 'Thêm profile' })
  await view.press({ text: 'Chọn file...' })
  assert.equal(view.findAll({ text: /Không tìm thấy Windows PowerShell/ }).length, 2)
  assert.equal(view.find({ text: 'Chọn file...' })?.disabled, false)
  await view.unmount()
})

test('requests the full picker deadline, supports cancel and ignores a late selected file', async () => {
  let finish: ((value: { version: 1; status: 'selected'; path: string }) => void) | undefined
  const host = mockHost({ requests: {
    'vpn.getSnapshot': () => baseSnapshot(),
    'vpn.pickFile': () => new Promise((resolve) => { finish = resolve })
  } })
  const view = await mount(panel, { host })
  await view.press({ text: 'Thêm profile' })
  const picking = view.press({ text: 'Chọn file...' })
  await new Promise((resolve) => setImmediate(resolve))
  assert.equal(view.find({ text: 'Chọn file...' })?.disabled, true)
  const request = host.callsOf('plugin.request').find((call) => (call as { name?: string }).name === 'vpn.pickFile') as { timeoutMs?: number } | undefined
  assert.equal(request?.timeoutMs, 120_000)
  const cancelling = view.press({ text: 'Hủy chọn file' })
  finish?.({ version: 1, status: 'selected', path: 'C:\\synthetic\\late.ovpn' })
  await Promise.all([picking, cancelling])
  assert.equal(view.valueOf({ label: 'Đường dẫn file .ovpn (v3)' }), '')
  assert.equal(view.find({ text: 'Chọn file...' })?.disabled, false)
  assert.deepEqual(view.errors, [])
  await view.unmount()
})

test('native cancel is quiet and an unexpected request error never exposes raw command text', async () => {
  let mode = 'cancel'
  const host = mockHost({ requests: {
    'vpn.getSnapshot': () => baseSnapshot(),
    'vpn.pickFile': () => {
      if (mode === 'cancel') return { version: 1, status: 'cancelled', path: null }
      throw Object.assign(new Error('EncodedCommand PRIVATE_SYNTHETIC'), { code: 'timeout' })
    }
  } })
  const view = await mount(panel, { host })
  await view.press({ text: 'Thêm profile' })
  await view.press({ text: 'Chọn file...' })
  assert.equal(view.find({ text: /Hộp chọn file trả kết quả/ }), null)
  mode = 'timeout'
  await view.press({ text: 'Chọn file...' })
  assert.equal(view.findAll({ text: /Đã hết thời gian chọn file/ }).length, 2)
  assert.equal(JSON.stringify(view.tree()).includes('PRIVATE_SYNTHETIC'), false)
  await view.unmount()
})

test('hides advanced TOTP and Logs UI and renders classified errors inside status header', async () => {
  const errMsg = '[400 · Lỗi phía Client] Xác thực thất bại (AUTH_FAILED): sai tên đăng nhập, mật khẩu hoặc mã OTP/TOTP.'
  const host = mockHost({
    requests: {
      'vpn.getSnapshot': () =>
        baseSnapshot({
          state: 'error',
          activeProfileName: 'VPN Alta',
          lastError: errMsg,
          logs: [{ at: 1, level: 'error', message: errMsg }]
        })
    }
  })
  const view = await mount(panel, { host })
  const treeText = JSON.stringify(view.tree())
  assert.equal(treeText.includes('Nhật ký'), false)
  assert.notEqual(view.find({ text: /\[400 · Lỗi phía Client\].*AUTH_FAILED/ }), null)
  await view.press({ text: 'Thêm profile' })
  assert.equal(JSON.stringify(view.tree()).includes('Cấu hình TOTP nâng cao'), false)
  assert.equal(view.find({ label: 'Thuật toán Hash' }), null)
  await view.unmount()
})
