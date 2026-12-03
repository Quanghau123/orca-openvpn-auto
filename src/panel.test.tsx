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

test('shows missing binary warning and creates a new VPN profile', async () => {
  let state = baseSnapshot({ binaryPath: null, binaryKind: 'missing' })

  const host = mockHost({
    requests: {
      'vpn.getSnapshot': () => state,
      'vpn.saveProfile': (input) => {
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
              totpAlgorithm: input.totpAlgorithm ?? 'sha1',
              totpDigits: input.totpDigits ?? 6,
              totpPeriod: input.totpPeriod ?? 30,
              autoReconnect: input.autoReconnect,
              maxRetries: input.maxRetries,
              retryDelaySec: input.retryDelaySec,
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
  await view.type({ label: 'Đường dẫn file .ovpn' }, 'C:\\vpn\\cty.ovpn')
  await view.type({ label: 'Username' }, 'demo.user')
  await view.type({ label: 'Password tĩnh' }, 'ABC')
  await view.type({ label: 'TOTP Secret' }, 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ')
  await view.press({ text: 'Lưu profile' })
  await view.settled()

  assert.notEqual(view.find({ label: 'VPN CTY' }), null, JSON.stringify(view.tree()))
  assert.notEqual(view.find({ text: 'Có TOTP' }), null, JSON.stringify(view.tree()))
  assert.deepEqual(view.errors, [])
  assert.deepEqual(view.refusals, [])
  await view.unmount()
})
