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

export type VpnErrorCode = 400 | 500

export interface ClassifiedVpnError {
  code: VpnErrorCode
  message: string
  formatted: string
}

export interface VpnErrorClassifyContext {
  hadAuthFailure?: boolean
  defaultCode?: VpnErrorCode
  secrets?: Array<string | null | undefined>
}

const SENSITIVE_LEAK_PATTERN =
  /auth[-_ ]?token|password\s*[:=]|passwd\s*[:=]|secret\s*[:=]|>PASSWORD|>CHALLENGE|>NEED-OK|MANAGEMENT: CMD|PUSH_REPLY|CRV1:|otpauth:\/\/\S+|EncodedCommand/i

export function formatVpnError(code: VpnErrorCode, message: string): string {
  const prefix = code === 400 ? '[400 · Lỗi phía Client]' : '[500 · Lỗi phía Server]'
  const trimmed = message.trim()
  if (trimmed.startsWith('[400 ·') || trimmed.startsWith('[500 ·')) return trimmed
  return `${prefix} ${trimmed}`
}

function redactSecrets(text: string, secrets: Array<string | null | undefined> = []): string {
  let clean = text
  for (const secret of secrets) {
    if (secret && secret.length > 0) {
      clean = clean.split(secret).join('[ẩn]')
    }
  }
  return clean
}

function makeClassified(code: VpnErrorCode, message: string): ClassifiedVpnError {
  return { code, message, formatted: formatVpnError(code, message) }
}

const TRUSTED_CLIENT_MESSAGES: RegExp[] = [
  /^Chưa tìm thấy (?:openvpn CLI|OpenVPN CLI)/i,
  /^Không tìm thấy profile VPN/i,
  /^Profile ".+" chưa có/i,
  /^Profile ".+" đang dùng chế độ OTP thủ công/i,
  /^Profile ".+" đang bật tự sinh TOTP/i,
  /^Phiên VPN cần đăng nhập lại/i,
  /^Vui lòng nhập/i,
  /^Chuỗi xác thực chỉ gồm/i,
  /^Tùy chọn đăng nhập lại không hợp lệ/i,
  /^Clipboard hiện không có ảnh/i,
  /^Không tìm thấy file ảnh QR/i,
  /^Không tìm thấy mã QR trong ảnh/i,
  /^Mã QR này không phải mã xác thực TOTP/i,
  /^Mã QR rỗng/i,
  /^Không phải file PNG hợp lệ/i,
  /^PNG chưa hỗ trợ/i,
  /^File PNG thiếu thông tin/i,
  /^PNG thiếu bảng màu/i,
  /^Trên hệ điều hành này hiện hỗ trợ file \.png/i,
  /^Đọc ảnh QR từ Clipboard hiện hỗ trợ trên Windows/i
]

export function classifyVpnError(
  raw: unknown,
  context: VpnErrorClassifyContext = {}
): ClassifiedVpnError {
  const rawMessage =
    raw instanceof Error
      ? raw.message
      : typeof raw === 'string'
        ? raw
        : typeof raw === 'object' &&
            raw !== null &&
            typeof (raw as { message?: unknown }).message === 'string'
          ? (raw as { message: string }).message
          : ''
  const rawCode = typeof raw === 'object' && raw !== null ? (raw as { code?: unknown }).code : undefined
  const text = redactSecrets(rawMessage, context.secrets).trim()

  if (text.startsWith('[400 · Lỗi phía Client]') && !SENSITIVE_LEAK_PATTERN.test(text)) {
    const body = text.slice('[400 · Lỗi phía Client]'.length).trim()
    return { code: 400, message: body, formatted: text }
  }
  if (text.startsWith('[500 · Lỗi phía Server]') && !SENSITIVE_LEAK_PATTERN.test(text)) {
    const body = text.slice('[500 · Lỗi phía Server]'.length).trim()
    return { code: 500, message: body, formatted: text }
  }

  // Unsupported server challenge / non-standard interactive prompt
  if (/CRV1:|>CHALLENGE:|>NEED-OK:|\bSC:\d|kiểu xác thực.*chưa.*hỗ trợ|HTTP Proxy|dynamic challenge|static challenge/i.test(text)) {
    return makeClassified(
      400,
      'Máy chủ VPN yêu cầu kiểu xác thực / challenge chưa được hỗ trợ. Phiên đã dừng; cần cấu hình tương thích.'
    )
  }

  // Auth failure (wrong username, password, or OTP/TOTP)
  if (context.hadAuthFailure || /AUTH_FAILED|Verification Failed|auth-failure/i.test(text)) {
    return makeClassified(
      400,
      'Xác thực thất bại (AUTH_FAILED): sai tên đăng nhập, mật khẩu hoặc mã OTP/TOTP. Hãy kiểm tra lại thông tin đăng nhập, thứ tự xác thực và đồng hồ máy.'
    )
  }

  // Trusted specific Vietnamese validation messages (client-side, no raw command leakage)
  if (!SENSITIVE_LEAK_PATTERN.test(text) && TRUSTED_CLIENT_MESSAGES.some((pattern) => pattern.test(text))) {
    return makeClassified(400, text)
  }

  // Missing OpenVPN CLI binary
  if (/Chưa tìm thấy openvpn|openvpn\.exe|spawn.*openvpn.*ENOENT/i.test(text)) {
    return makeClassified(
      400,
      'Chưa tìm thấy OpenVPN CLI (openvpn.exe). Hãy cài OpenVPN Community rồi bấm Kiểm tra lại.'
    )
  }

  // OpenVPN Interactive Service / Administrator privileges / virtual adapter failure
  if (
    /Administrator privileges|Access is denied|Wintun.*failed|CreateIpForwardEntry|OpenVPNServiceInteractive|Interactive Service|TAP-Windows|TUN\/TAP|thiếu quyền tạo route|quyền Administrator/i.test(
      text
    )
  ) {
    return makeClassified(
      400,
      'OpenVPN thiếu quyền quản trị hoặc dịch vụ OpenVPNServiceInteractive chưa chạy / từ chối khởi chạy. Hãy kiểm tra dịch vụ OpenVPN Interactive Service hoặc chạy bằng quyền Administrator.'
    )
  }

  // Missing .ovpn configuration file
  if (/Không tìm thấy file cấu hình \.ovpn|Error opening configuration file|Cannot open .*\.ovpn|ENOENT.*\.ovpn/i.test(text)) {
    return makeClassified(
      400,
      'Không tìm thấy hoặc không mở được file cấu hình .ovpn. Hãy kiểm tra lại đường dẫn file .ovpn (v3).'
    )
  }

  // Invalid .ovpn configuration, missing certs/keys, or private key password prompt
  if (/Options error|Unrecognized option|Cannot load certificate|Cannot load private key|Need 'Private Key'|Cannot open/i.test(text)) {
    return makeClassified(
      400,
      'File cấu hình .ovpn không hợp lệ, thiếu chứng chỉ/khóa riêng hoặc có tùy chọn không tương thích với OpenVPN.'
    )
  }

  // Pasted 6-8 digit OTP instead of TOTP secret
  if (/mã OTP tức thời/i.test(text)) {
    return makeClassified(
      400,
      'Bạn đang nhập mã OTP 6–8 số tức thời thay vì khóa gốc TOTP (Base32 hoặc mã QR TOTP).'
    )
  }

  // Invalid TOTP secret / Base32 / otpauth URI
  if (/Khóa TOTP không hợp lệ|TOTP Secret không hợp lệ|TOTP secret|Invalid Base32|otpauth URI|Không sinh được OTP/i.test(text)) {
    return makeClassified(
      400,
      'Khóa TOTP không hợp lệ (cần chuỗi Base32 hợp lệ hoặc mã QR TOTP).'
    )
  }

  // Manual re-login / credentials unavailable
  if (/Cần đăng nhập lại thủ công|Không cấp thông tin xác thực/i.test(text)) {
    return makeClassified(
      400,
      'Phiên VPN cần đăng nhập lại thủ công. Hãy bấm Kết nối và nhập OTP mới nếu dùng OTP thủ công.'
    )
  }

  // Local OpenVPN process / management port failure
  if (
    /Không kết nối được OpenVPN management port|Lỗi management socket|Cannot allocate local management port|Không khởi chạy được OpenVPN/i.test(
      text
    )
  ) {
    return makeClassified(
      400,
      'Không thể khởi chạy hoặc kết nối tới tiến trình OpenVPN trên máy. Hãy kiểm tra cài đặt OpenVPN CLI và file .ovpn.'
    )
  }

  // DNS resolution failure
  if (/RESOLVE:\s*Cannot resolve|ENOTFOUND|EAI_AGAIN|EAI_NONAME|getaddrinfo|No such host|Host not found|\bDNS\b/i.test(text)) {
    return makeClassified(
      500,
      'Không phân giải được tên miền máy chủ VPN (lỗi DNS). Hãy kiểm tra kết nối mạng hoặc địa chỉ server trong file .ovpn.'
    )
  }

  // TLS handshake timeout
  if (/TLS key negotiation failed|TLS handshake failed/i.test(text)) {
    return makeClassified(
      500,
      'Hết thời gian bắt tay TLS với máy chủ VPN (TLS timeout). Máy chủ VPN không phản hồi hoặc cổng kết nối bị chặn.'
    )
  }

  // Connection timeout / server poll timeout / inactivity timeout
  if (
    rawCode === 'timeout' ||
    /Server poll timeout|Inactivity timeout|ping-restart|ETIMEDOUT|Connection timed out|\btimed out\b|\btimeout\b/i.test(
      text
    )
  ) {
    return makeClassified(
      500,
      'Kết nối tới máy chủ VPN bị hết thời gian chờ (timeout). Máy chủ VPN không phản hồi hoặc mạng không ổn định.'
    )
  }

  // Server unreachable / connection refused
  if (
    /ECONNREFUSED|EHOSTUNREACH|ENETUNREACH|Connection refused|Network is unreachable|No route to host|TCP: connect to .* failed|unreachable/i.test(
      text
    )
  ) {
    return makeClassified(
      500,
      'Không thể kết nối tới máy chủ VPN (server từ chối kết nối hoặc không thể truy cập).'
    )
  }

  // TLS/SSL certificate or cipher error
  if (/VERIFY ERROR|certificate verify failed|certificate has expired|TLS Error|data-ciphers|SSL_CTX|bad_record_mac/i.test(text)) {
    return makeClassified(
      500,
      'Lỗi xác thực chứng chỉ TLS/SSL hoặc cấu hình mã hóa với máy chủ VPN.'
    )
  }

  // Disconnected by server / session expired / connection reset
  if (
    /Connection reset|ECONNRESET|Session expired|SIGUSR1|soft reset|mất kết nối|Phiên OpenVPN đã đóng|OpenVPN đã dừng|\bDropped\b|\bexpired\b/i.test(
      text
    )
  ) {
    return makeClassified(
      500,
      'Mất kết nối từ máy chủ VPN hoặc phiên đã hết hạn.'
    )
  }

  // General fallback: classify at minimum into Client (400) vs Server/VPN (500)
  const isClientHint =
    rawCode === 'invalid_params' ||
    /\b(ENOENT|EACCES|EPERM|EISDIR|EINVAL|invalid_params)\b|\b(profile|config|local|client|permission|qr|png)\b/i.test(
      text
    )
  const isServerHint =
    /\b(EPIPE|ECONNABORTED|500|502|503|504)\b|\b(server|remote|peer|network|socket|tls|ssl|upstream|vpn)\b/i.test(
      text
    )

  const fallbackCode: VpnErrorCode = isClientHint
    ? 400
    : isServerHint
      ? 500
      : (context.defaultCode ?? 500)

  if (fallbackCode === 400) {
    return makeClassified(
      400,
      'Đã xảy ra lỗi không xác định phía thiết bị hoặc cấu hình cục bộ. Hãy kiểm tra lại profile, file .ovpn và cài đặt OpenVPN.'
    )
  }
  return makeClassified(
    500,
    'Đã xảy ra lỗi kết nối không xác định từ phía máy chủ VPN hoặc đường truyền mạng. Hãy thử kết nối lại sau.'
  )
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
