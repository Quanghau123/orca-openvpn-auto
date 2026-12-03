export {}

export type VpnStatusState = 'disconnected' | 'connecting' | 'connected' | 'reconnecting' | 'error'
export type AuthCombineMode = 'pass_then_otp' | 'otp_then_pass' | 'prompt_otp' | 'password_only'
export type TotpAlgorithm = 'sha1' | 'sha256' | 'sha512'

export interface VpnProfileSummary {
  id: string
  name: string
  ovpnPath: string
  username: string
  authMode: AuthCombineMode
  totpAlgorithm: TotpAlgorithm
  totpDigits: number
  totpPeriod: number
  autoReconnect: boolean
  maxRetries: number
  retryDelaySec: number
  hasPassword: boolean
  hasTotpSecret: boolean
}

export interface SaveProfileInput {
  id?: string
  name: string
  ovpnPath: string
  username: string
  password?: string
  totpSecret?: string
  authMode?: AuthCombineMode
  totpAlgorithm?: TotpAlgorithm
  totpDigits?: number
  totpPeriod?: number
  autoReconnect: boolean
  maxRetries: number
  retryDelaySec: number
}

export interface VpnLogEntry {
  at: number
  level: 'info' | 'warn' | 'error'
  message: string
}

export interface InstallCommandHint {
  os: string
  command: string
}

export interface OpenVpnInstallHints {
  primary: InstallCommandHint
  others: InstallCommandHint[]
}

export interface VpnSnapshot {
  state: VpnStatusState
  activeProfileId: string | null
  activeProfileName: string | null
  vpnIp: string | null
  connectedAt: number | null
  lastReconnectAt: number | null
  retryCount: number
  lastError: string | null
  binaryPath: string | null
  binaryKind: 'openvpn-community' | 'missing'
  installHints: OpenVpnInstallHints
  profiles: VpnProfileSummary[]
  logs: VpnLogEntry[]
}

export interface OtpPreview {
  code: string
  remainingSec: number
}

export interface QrImportResult {
  totpSecret: string
  algorithm: TotpAlgorithm
  digits: number
  period: number
  previewCode: string
  remainingSec: number
  suggestedUsername?: string
  issuer?: string
}

declare module 'orca' {
  interface PluginRequests {
    'vpn.getSnapshot': { output: VpnSnapshot }
    'vpn.saveProfile': { input: SaveProfileInput; output: VpnSnapshot }
    'vpn.deleteProfile': { input: { id: string }; output: VpnSnapshot }
    'vpn.connect': { input: { id: string; oneTimeOtp?: string }; output: VpnSnapshot }
    'vpn.disconnect': { output: VpnSnapshot }
    'vpn.previewOtp': { input: { id: string }; output: OtpPreview | null }
    'vpn.testTotp': {
      input: {
        totpSecret: string
        algorithm?: TotpAlgorithm
        digits?: number
        period?: number
      }
      output: OtpPreview
    }
    'vpn.decodeQr': {
      input: { source: 'clipboard' } | { source: 'file'; path: string }
      output: QrImportResult
    }
    'vpn.redetectBinary': { output: VpnSnapshot }
  }
  interface PluginPanelEvents {
    'vpn.snapshot': VpnSnapshot
  }
}
