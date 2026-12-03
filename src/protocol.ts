export {}

export type VpnStatusState = 'disconnected' | 'connecting' | 'connected' | 'reconnecting' | 'error'
export type AuthCombineMode =
  | 'pass_then_otp'
  | 'otp_then_pass'
  | 'prompt_otp'
  | 'password_only'
  | 'otp_only'
  | 'prompt_otp_only'
  | 'none'
export type TotpAlgorithm = 'sha1' | 'sha256' | 'sha512'

export interface AuthFlags {
  usePassword: boolean
  useOtp: boolean
  autoTotp: boolean
  otpFirst: boolean
}

export function flagsToAuthMode(flags: AuthFlags): AuthCombineMode {
  if (!flags.usePassword && !flags.useOtp) return 'none'
  if (flags.usePassword && !flags.useOtp) return 'password_only'
  if (!flags.usePassword && flags.useOtp) {
    return flags.autoTotp ? 'otp_only' : 'prompt_otp_only'
  }
  if (!flags.autoTotp) return 'prompt_otp'
  return flags.otpFirst ? 'otp_then_pass' : 'pass_then_otp'
}

export function authModeToFlags(mode?: AuthCombineMode): AuthFlags {
  switch (mode) {
    case 'otp_then_pass':
      return { usePassword: true, useOtp: true, autoTotp: true, otpFirst: true }
    case 'prompt_otp':
      return { usePassword: true, useOtp: true, autoTotp: false, otpFirst: false }
    case 'password_only':
      return { usePassword: true, useOtp: false, autoTotp: true, otpFirst: false }
    case 'otp_only':
      return { usePassword: false, useOtp: true, autoTotp: true, otpFirst: false }
    case 'prompt_otp_only':
      return { usePassword: false, useOtp: true, autoTotp: false, otpFirst: false }
    case 'none':
      return { usePassword: false, useOtp: false, autoTotp: false, otpFirst: false }
    default:
      return { usePassword: true, useOtp: true, autoTotp: true, otpFirst: false }
  }
}

export function describeAuthFlags(flags: AuthFlags): string {
  if (!flags.usePassword && !flags.useOtp) return 'Chỉ chứng chỉ (.ovpn)'
  if (flags.usePassword && !flags.useOtp) return 'Chỉ Password tĩnh'
  const otpLabel = flags.autoTotp ? 'TOTP tự động' : 'OTP nhập tay'
  if (!flags.usePassword) return `Chỉ ${otpLabel}`
  return flags.otpFirst ? `${otpLabel} + Password tĩnh` : `Password tĩnh + ${otpLabel}`
}

export interface VpnProfileSummary {
  id: string
  name: string
  ovpnPath: string
  username: string
  authMode: AuthCombineMode
  usePassword: boolean
  useOtp: boolean
  autoTotp: boolean
  otpFirst: boolean
  totpAlgorithm: TotpAlgorithm
  totpDigits: number
  totpPeriod: number
  autoReconnect: boolean
  maxRetries: number
  retryDelaySec: number
  cooldownDelaySec: number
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
  usePassword?: boolean
  useOtp?: boolean
  autoTotp?: boolean
  otpFirst?: boolean
  totpAlgorithm?: TotpAlgorithm
  totpDigits?: number
  totpPeriod?: number
  autoReconnect: boolean
  maxRetries: number
  retryDelaySec: number
  cooldownDelaySec?: number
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
  retryCycle: number
  cooldownUntil: number | null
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
    'vpn.pickFile': {
      input: { kind: 'ovpn' | 'image' }
      output: { path: string | null }
    }
    'vpn.redetectBinary': { output: VpnSnapshot }
  }
  interface PluginPanelEvents {
    'vpn.snapshot': VpnSnapshot
  }
}
