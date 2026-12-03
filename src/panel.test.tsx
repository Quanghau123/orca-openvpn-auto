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
              autoReconnect: input.autoReconnect,
              maxRetries: input.maxRetries,
              retryDelaySec: input.retryDelaySec,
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
