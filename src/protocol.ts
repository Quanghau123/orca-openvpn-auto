export {}

export type FilePickerKind = 'ovpn' | 'image'
export type FilePickerErrorCode =
  | 'picker_unavailable' | 'picker_permission_denied' | 'picker_init_failed'
  | 'picker_process_failed' | 'picker_invalid_response' | 'picker_timeout'
  | 'picker_aborted' | 'picker_busy'

export type FilePickerResult =
  | { version: 1; status: 'selected'; path: string }
  | { version: 1; status: 'cancelled'; path: null }
  | { version: 1; status: 'error'; path: null; code: FilePickerErrorCode }

export const PICKER_REQUEST_TIMEOUT_MS = 120_000

export function describePickerError(code: FilePickerErrorCode): string {
  const messages: Record<FilePickerErrorCode, string> = {
    picker_unavailable: 'Không tìm thấy Windows PowerShell. Hãy kiểm tra thành phần Windows PowerShell hoặc dán đường dẫn file.',
    picker_permission_denied: 'Windows không cho phép mở hộp chọn file. Hãy kiểm tra quyền hoặc chính sách với quản trị viên.',
    picker_init_failed: 'Không khởi tạo được hộp chọn file Windows. Hãy kiểm tra Windows PowerShell và WinForms.',
    picker_process_failed: 'Hộp chọn file không chạy thành công. Bạn có thể thử lại hoặc dán đường dẫn file.',
    picker_invalid_response: 'Hộp chọn file trả kết quả không hợp lệ. Hãy thử lại hoặc dán đường dẫn file.',
    picker_timeout: 'Đã hết thời gian chọn file. Hộp thoại đã được đóng; hãy thử lại.',
    picker_aborted: 'Đã hủy chọn file.',
    picker_busy: 'Một hộp chọn file đang mở. Hãy hoàn tất hoặc hủy hộp thoại đó.'
  }
  return messages[code]
}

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
export type AuthToken = 'password' | 'otp'

export function validateAuthOrder(value: unknown): AuthToken[] {
  if (!Array.isArray(value) || value.length > 2 || value.some(v => v !== 'password' && v !== 'otp') || new Set(value).size !== value.length) {
    throw Object.assign(new Error('Chuỗi xác thực chỉ gồm PASSWORD và TOTP, mỗi token tối đa một lần.'), { code: 'invalid_params' })
  }
  return [...value] as AuthToken[]
}

export function authOrderFromFlags(flags: AuthFlags): AuthToken[] {
  const order: AuthToken[] = flags.otpFirst ? ['otp', 'password'] : ['password', 'otp']
  return order.filter(t => t === 'password' ? flags.usePassword : flags.useOtp)
}

export function flagsFromAuthOrder(order: AuthToken[], autoTotp: boolean): AuthFlags {
  validateAuthOrder(order)
  return { usePassword: order.includes('password'), useOtp: order.includes('otp'), autoTotp, otpFirst: order[0] === 'otp' }
}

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
  authOrder?: AuthToken[]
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
  authOrder?: AuthToken[]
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
  autoReconnect?: boolean
  maxRetries?: number
  retryDelaySec?: number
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
      output: FilePickerResult
    }
    'vpn.redetectBinary': { output: VpnSnapshot }
  }
  interface PluginPanelEvents {
    'vpn.snapshot': VpnSnapshot
  }
}
