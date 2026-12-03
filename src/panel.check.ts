import { defineCheck } from 'orca/testing'

export default defineCheck({
  empty: {},
  configured: {
    storage: {
      'vpn.profiles.v1': [
        {
          id: 'vpn_cty',
          name: 'VPN Công ty',
          ovpnPath: 'C:\\vpn\\company.ovpn',
          username: 'demo.user',
          authMode: 'pass_then_otp',
          totpAlgorithm: 'sha1',
          totpDigits: 6,
          totpPeriod: 30,
          autoReconnect: true,
          maxRetries: 5,
          retryDelaySec: 5
        }
      ],
      'vpn.activeProfileId.v1': 'vpn_cty'
    }
  }
})
