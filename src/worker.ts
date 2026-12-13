import { execFile } from 'node:child_process'
import { createWindowsFilePicker, pickerFailure, pickerProcessError } from './file-picker'
import type { OrcaWorkerApi } from 'orca/worker'
import {
  detectOpenVpnBinary,
  getOpenVpnInstallHints,
  startOpenVpnSession,
  sanitizeOpenVpnLog,
  type OpenVpnBinaryInfo,
  type OpenVpnSession,
  type OpenVpnStarter
} from './openvpn'
import {
  authModeToFlags,
  authOrderFromFlags,
  classifyVpnError,
  flagsFromAuthOrder,
  formatVpnError,
  validateAuthOrder,
  flagsToAuthMode,
  type FilePickerResult,
  type AuthCombineMode,
  type AuthFlags,
  type AuthToken,
  type OtpPreview,
  type QrImportResult,
  type SaveProfileInput,
  type TotpAlgorithm,
  type VpnLogEntry,
  type VpnProfileSummary,
  type VpnSnapshot,
  type VpnStatusState
} from './protocol'
import { readAndDecodeQr } from './qr'
import { generateTotp, parseTotpInput } from './totp'

const STORAGE_PROFILES_KEY = 'vpn.profiles.v1'
const STORAGE_ACTIVE_ID_KEY = 'vpn.activeProfileId.v1'
const MAX_LOGS = 40
const DEFAULT_MAX_RETRIES = 3
const DEFAULT_RETRY_DELAY_SEC = 10
const DEFAULT_COOLDOWN_DELAY_SEC = 120

type StoredProfile = {
  authOrder: AuthToken[]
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
}

export interface WorkerDeps {
  detectBinary?: () => OpenVpnBinaryInfo
  startSession?: OpenVpnStarter
  pickFile?: (kind: 'ovpn' | 'image', signal?: AbortSignal) => Promise<string | null>
  now?: () => number
  platform?: NodeJS.Platform
}

function resolveAuthFlags(raw: {
  authOrder?: AuthToken[]
  authMode?: AuthCombineMode
  usePassword?: boolean
  useOtp?: boolean
  autoTotp?: boolean
  otpFirst?: boolean
}): { authMode: AuthCombineMode; flags: AuthFlags } {
  if (raw.authOrder !== undefined) {
    const flags = flagsFromAuthOrder(validateAuthOrder(raw.authOrder), raw.autoTotp !== false)
    return { authMode: flagsToAuthMode(flags), flags }
  }
  const hasExplicitFlags =
    typeof raw.usePassword === 'boolean' ||
    typeof raw.useOtp === 'boolean' ||
    typeof raw.autoTotp === 'boolean' ||
    typeof raw.otpFirst === 'boolean'
  if (hasExplicitFlags) {
    const flags: AuthFlags = {
      usePassword: raw.usePassword !== false,
      useOtp: raw.useOtp !== false,
      autoTotp: raw.autoTotp !== false,
      otpFirst: Boolean(raw.otpFirst)
    }
    const canonical = flagsFromAuthOrder(authOrderFromFlags(flags), flags.autoTotp)
    return { authMode: flagsToAuthMode(canonical), flags: canonical }
  }
  const flags = authModeToFlags(raw.authMode)
  return { authMode: flagsToAuthMode(flags), flags }
}

function pickSystemFile(
  kind: 'ovpn' | 'image',
  platform: NodeJS.Platform = process.platform
): Promise<string | null> {
  if (platform === 'darwin') {
    const prompt = kind === 'ovpn' ? 'Chọn file cấu hình .ovpn (v3)' : 'Chọn ảnh chứa mã QR TOTP'
    const script = `POSIX path of (choose file with prompt "${prompt}")`
    return new Promise((resolve) => {
      execFile('osascript', ['-e', script], { timeout: 120_000, encoding: 'utf8' }, (err, stdout) => {
        if (err) {
          resolve(null)
          return
        }
        const picked = stdout.trim()
        resolve(picked.length > 0 ? picked : null)
      })
    })
  }

  const filterArg = kind === 'ovpn' ? '--file-filter=OpenVPN (*.ovpn) | *.ovpn' : '--file-filter=Images | *.png *.jpg *.jpeg *.webp *.bmp'
  return new Promise((resolve) => {
    execFile(
      'zenity',
      ['--file-selection', filterArg],
      { timeout: 120_000, encoding: 'utf8' },
      (err, stdout) => {
        if (err) {
          resolve(null)
          return
        }
        const picked = stdout.trim()
        resolve(picked.length > 0 ? picked : null)
      }
    )
  })
}

function secretKey(profileId: string, field: 'password' | 'totpSecret'): string {
  return `profile:${profileId}:${field}`
}

function createId(): string {
  return `vpn_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 7)}`
}

function clampInt(value: number, min: number, max: number, fallback: number): number {
  if (!Number.isFinite(value)) return fallback
  return Math.max(min, Math.min(max, Math.round(value)))
}

function normalizeProfile(raw: unknown): StoredProfile | null {
  if (typeof raw !== 'object' || raw === null) return null
  const r = raw as Partial<StoredProfile>
  if (typeof r.id !== 'string' || typeof r.name !== 'string' || typeof r.ovpnPath !== 'string') {
    return null
  }
  let authSource = r
  if (r.authOrder !== undefined) {
    try { validateAuthOrder(r.authOrder) }
    catch { authSource = { ...r }; delete authSource.authOrder }
  }
  const { authMode, flags } = resolveAuthFlags(authSource)
  const totpAlgorithm: TotpAlgorithm =
    r.totpAlgorithm === 'sha256' || r.totpAlgorithm === 'sha512' ? r.totpAlgorithm : 'sha1'
  return {
    id: r.id,
    authOrder: authOrderFromFlags(flags),
    name: r.name,
    ovpnPath: r.ovpnPath,
    username: typeof r.username === 'string' ? r.username : '',
    authMode,
    usePassword: flags.usePassword,
    useOtp: flags.useOtp,
    autoTotp: flags.autoTotp,
    otpFirst: flags.otpFirst,
    totpAlgorithm,
    totpDigits: clampInt(Number(r.totpDigits ?? 6), 6, 8, 6),
    totpPeriod: clampInt(Number(r.totpPeriod ?? 30), 10, 120, 30),
    autoReconnect: r.autoReconnect !== false,
    maxRetries: clampInt(Number(r.maxRetries ?? DEFAULT_MAX_RETRIES), 1, 20, DEFAULT_MAX_RETRIES),
    retryDelaySec: clampInt(
      Number(r.retryDelaySec ?? DEFAULT_RETRY_DELAY_SEC),
      2,
      300,
      DEFAULT_RETRY_DELAY_SEC
    ),
    cooldownDelaySec: clampInt(
      Number(r.cooldownDelaySec ?? DEFAULT_COOLDOWN_DELAY_SEC),
      0,
      3600,
      DEFAULT_COOLDOWN_DELAY_SEC
    )
  }
}

async function readStoredProfiles(orca: OrcaWorkerApi): Promise<StoredProfile[]> {
  const raw = await orca.storage.get(STORAGE_PROFILES_KEY)
  if (!Array.isArray(raw)) return []
  return raw.map(normalizeProfile).filter((p): p is StoredProfile => p !== null)
}

function combinePasswordAndOtp(staticPassword: string, otp: string, flags: AuthFlags): string {
  const passPart = flags.usePassword ? staticPassword : ''
  const otpPart = flags.useOtp ? otp : ''
  if (!passPart) return otpPart
  if (!otpPart) return passPart
  return flags.otpFirst ? `${otpPart}${passPart}` : `${passPart}${otpPart}`
}

async function readActiveId(orca: OrcaWorkerApi): Promise<string | null> {
  const raw = await orca.storage.get(STORAGE_ACTIVE_ID_KEY)
  return typeof raw === 'string' && raw.length > 0 ? raw : null
}

function statusBarProps(state: VpnStatusState, profileName: string | null) {
  const suffix = profileName ? ` (${profileName})` : ''
  switch (state) {
    case 'connected':
      return {
        text: `VPN: Đã kết nối${suffix}`,
        tone: 'success' as const,
        tooltip: `VPN Auto đang kết nối${suffix}. Bấm để ngắt kết nối.`
      }
    case 'connecting':
      return {
        text: `VPN: Đang kết nối${suffix}...`,
        tone: 'accent' as const,
        tooltip: 'VPN Auto đang xác thực và khởi tạo tunnel.'
      }
    case 'reconnecting':
      return {
        text: `VPN: Đang tự kết nối lại...`,
        tone: 'warning' as const,
        tooltip: 'VPN Auto đang tự tính TOTP và đăng nhập lại.'
      }
    case 'error':
      return {
        text: `VPN: Lỗi kết nối`,
        tone: 'danger' as const,
        tooltip: 'VPN Auto gặp lỗi. Mở panel VPN Auto để xem chi tiết.'
      }
    default:
      return {
        text: 'VPN: Chưa kết nối',
        tone: 'neutral' as const,
        tooltip: 'VPN Auto đang tắt. Bấm để kết nối profile mặc định.'
      }
  }
}

export function createWorker(deps: WorkerDeps = {}) {
  const detectBinary = deps.detectBinary ?? detectOpenVpnBinary
  const startSession = deps.startSession ?? startOpenVpnSession
  const windowsPicker = createWindowsFilePicker()
  const pickFile = async (kind: 'ovpn' | 'image', signal: AbortSignal): Promise<FilePickerResult> => {
    if (!deps.pickFile && (deps.platform ?? process.platform) === 'win32') return windowsPicker.pick(kind, signal)
    const picked = await (deps.pickFile ? deps.pickFile(kind, signal) : pickSystemFile(kind, deps.platform))
    if (signal.aborted) return pickerFailure('picker_aborted')
    return picked ? { version: 1, status: 'selected', path: picked } : { version: 1, status: 'cancelled', path: null }
  }
  let pickerController: AbortController | null = null
  const now = deps.now ?? (() => Date.now())
  const installHints = getOpenVpnInstallHints(deps.platform)

  let activeSession: OpenVpnSession | null = null
  let reconnectTimer: ReturnType<typeof setTimeout> | null = null

  const cleanup = () => {
    pickerController?.abort()
    windowsPicker.cancel()
    if (reconnectTimer !== null) {
      clearTimeout(reconnectTimer)
      reconnectTimer = null
    }
    if (activeSession) {
      activeSession.disconnect()
      activeSession = null
    }
  }

  return Object.assign(
    function activate(orca: OrcaWorkerApi): void {
    let state: VpnStatusState = 'disconnected'
    let activeProfileId: string | null = null
    let vpnIp: string | null = null
    let connectedAt: number | null = null
    let lastReconnectAt: number | null = null
    let retryCount = 0
    let retryCycle = 0
    let cooldownUntil: number | null = null
    let lastError: string | null = null
    let binaryInfo = detectBinary()
    let logs: VpnLogEntry[] = []
    let hadAuthFailure = false

    let activeSessionToken = 0

    const clearReconnectTimer = () => {
      if (reconnectTimer !== null) {
        clearTimeout(reconnectTimer)
        reconnectTimer = null
      }
    }

    const pushLog = (level: VpnLogEntry['level'], message: string) => {
      logs = [{ at: now(), level, message }, ...logs].slice(0, MAX_LOGS)
    }

    const buildSnapshot = async (): Promise<VpnSnapshot> => {
      const stored = await readStoredProfiles(orca)
      if (!activeProfileId) {
        activeProfileId = await readActiveId(orca)
      }
      const profiles: VpnProfileSummary[] = await Promise.all(
        stored.map(async (p) => {
          const [pw, totp] = await Promise.all([
            orca.secrets.get(secretKey(p.id, 'password')),
            orca.secrets.get(secretKey(p.id, 'totpSecret'))
          ])
          return {
            ...p,
            hasPassword: Boolean(pw),
            hasTotpSecret: Boolean(totp)
          }
        })
      )
      const activeProfile = profiles.find((p) => p.id === activeProfileId) ?? null
      return {
        state,
        activeProfileId,
        activeProfileName: activeProfile?.name ?? null,
        vpnIp,
        connectedAt,
        lastReconnectAt,
        retryCount,
        retryCycle,
        cooldownUntil,
        lastError,
        binaryPath: binaryInfo.path,
        binaryKind: binaryInfo.kind,
        installHints,
        profiles,
        logs
      }
    }

    const syncUi = async (): Promise<VpnSnapshot> => {
      const snapshot = await buildSnapshot()
      orca.panels.post('vpn.snapshot', snapshot)
      if (orca.host.has('statusBar.update')) {
        const bar = statusBarProps(snapshot.state, snapshot.activeProfileName)
        await orca.host
          .call('statusBar.update', { id: 'vpn-status', icon: 'globe', ...bar })
          .catch(() => undefined)
      }
      return snapshot
    }

    const notifyFailure = async (title: string, body: string) => {
      if (!orca.host.has('notifications.show')) return
      await orca.host.call('notifications.show', { title, body }).catch(() => undefined)
    }

    const connectProfile = async (
      profileId: string,
      isAutoRetry: boolean,
      oneTimeOtp?: string
    ): Promise<void> => {
      clearReconnectTimer()
      activeSessionToken += 1
      if (activeSession) {
        await activeSession.disconnect()
        activeSession = null
      }

      binaryInfo = detectBinary()
      if (!binaryInfo.path) {
        state = 'error'
        lastError = formatVpnError(
          400,
          `Chưa tìm thấy OpenVPN CLI (openvpn.exe). Cài bằng: ${installHints.primary.command} rồi bấm Kiểm tra lại.`
        )
        pushLog('error', lastError)
        await syncUi()
        return
      }

      const profiles = await readStoredProfiles(orca)
      const profile = profiles.find((p) => p.id === profileId)
      if (!profile) {
        state = 'error'
        lastError = formatVpnError(400, 'Không tìm thấy profile VPN đã chọn.')
        pushLog('error', lastError)
        await syncUi()
        return
      }

      const [staticPassword, totpSecret] = await Promise.all([
        orca.secrets.get(secretKey(profile.id, 'password')),
        orca.secrets.get(secretKey(profile.id, 'totpSecret'))
      ])

      if (!profile.username || (profile.usePassword && !staticPassword)) {
        state = 'error'
        lastError = formatVpnError(
          400,
          profile.usePassword
            ? `Profile "${profile.name}" chưa có đủ tên đăng nhập hoặc mật khẩu.`
            : `Profile "${profile.name}" chưa có tên đăng nhập.`
        )
        pushLog('error', lastError)
        await syncUi()
        return
      }

      const manualOtp = oneTimeOtp?.trim() ?? ''
      if (profile.useOtp && !profile.autoTotp && !manualOtp) {
        state = 'error'
        lastError = formatVpnError(
          400,
          `Profile "${profile.name}" đang dùng chế độ OTP thủ công. Vui lòng nhập mã OTP 6 số rồi bấm Kết nối.`
        )
        pushLog('error', lastError)
        await syncUi()
        return
      }

      if (profile.useOtp && profile.autoTotp && !totpSecret) {
        state = 'error'
        lastError = formatVpnError(
          400,
          `Profile "${profile.name}" đang bật tự sinh TOTP nhưng chưa lưu khóa TOTP.`
        )
        pushLog('error', lastError)
        await syncUi()
        return
      }

      activeProfileId = profile.id
      await orca.storage.set(STORAGE_ACTIVE_ID_KEY, profile.id)
      hadAuthFailure = false
      cooldownUntil = null
      vpnIp = null
      lastError = null
      state = isAutoRetry ? 'reconnecting' : 'connecting'
      const sessionToken = ++activeSessionToken
      let hasConnected = false
      let authRejected = false
      const issuedOtps: string[] = []
      const redactSessionText = (value: string): string => {
        for (const secret of [staticPassword, totpSecret, manualOtp, ...issuedOtps]) {
          if (secret) value = value.split(secret).join('[ẩn]')
        }
        return sanitizeOpenVpnLog(value)
      }
      const requiresManualLogin = () => !profile.autoReconnect || (profile.useOtp && !profile.autoTotp)
      const stopForManualLogin = () => {
        if (sessionToken !== activeSessionToken) return
        activeSessionToken += 1
        clearReconnectTimer()
        const session = activeSession
        activeSession = null
        state = 'disconnected'
        connectedAt = null
        vpnIp = null
        lastError = formatVpnError(
          400,
          'Phiên VPN cần đăng nhập lại thủ công. Hãy bấm Kết nối và nhập OTP mới nếu dùng OTP thủ công.'
        )
        pushLog('info', lastError)
        void session?.disconnect()
        void syncUi()
      }
      pushLog(
        'info',
        isAutoRetry
          ? `Đang tự đăng nhập lại "${profile.name}" (đợt #${retryCycle + 1}, lần ${retryCount}/${profile.maxRetries})...`
          : `Đang kết nối "${profile.name}"...`
      )
      await syncUi()

      try {
        const createdSession = await startSession(binaryInfo.path, profile.ovpnPath, {
          getCredentials: async () => {
            if (sessionToken !== activeSessionToken || (requiresManualLogin() && (hasConnected || authRejected))) {
              stopForManualLogin()
              throw new Error('Cần đăng nhập lại thủ công.')
            }
            let otp = ''
            if (profile.useOtp) {
              if (!profile.autoTotp) {
                otp = manualOtp
              } else if (totpSecret) {
                otp = generateTotp(totpSecret, now(), {
                  algorithm: profile.totpAlgorithm,
                  digits: profile.totpDigits,
                  period: profile.totpPeriod
                }).code
              }
            }
            if (otp) { issuedOtps.push(otp); if (issuedOtps.length > 10) issuedOtps.shift() }
            return {
              username: profile.username,
              passwordWithOtp: combinePasswordAndOtp(staticPassword ?? '', otp, profile)
            }
          },
          onConnected: (assignedIp) => {
            if (sessionToken !== activeSessionToken) return
            hasConnected = true
            const wasRetry = retryCount > 0 || retryCycle > 0 || state === 'reconnecting'
            state = 'connected'
            vpnIp = assignedIp
            connectedAt = now()
            if (wasRetry) {
              lastReconnectAt = connectedAt
            }
            retryCount = 0
            retryCycle = 0
            cooldownUntil = null
            hadAuthFailure = false
            lastError = null
            pushLog(
              'info',
              `Đã kết nối "${profile.name}"${assignedIp ? ` (IP: ${assignedIp})` : ''}.`
            )
            void syncUi()
          },
          onAuthFailed: () => {
            if (sessionToken !== activeSessionToken) return
            authRejected = true
            hadAuthFailure = true
            lastError = classifyVpnError('AUTH_FAILED', { hadAuthFailure: true }).formatted
            pushLog('warn', lastError)
            void syncUi()
          },
          onReconnecting: () => {
            if (hasConnected && requiresManualLogin()) stopForManualLogin()
          },
          onLog: (level, message) => {
            if (sessionToken !== activeSessionToken) return
            pushLog(level, redactSessionText(message))
            void syncUi()
          },
          onClosed: (reason, intentional) => {
            if (sessionToken !== activeSessionToken) return
            const terminalFailure =
              /Administrator privileges|Access is denied|Interactive Service|OpenVPNServiceInteractive|thiếu quyền quản trị|kiểu xác thực.*chưa.*hỗ trợ|Không cấp thông tin xác thực|Không tìm thấy.*file cấu hình \.ovpn|File cấu hình \.ovpn không hợp lệ|Khóa TOTP không hợp lệ/i.test(
                reason
              )
            const classifiedReason = intentional
              ? redactSessionText(reason)
              : classifyVpnError(reason, {
                  hadAuthFailure,
                  defaultCode: 500,
                  secrets: [staticPassword, totpSecret, manualOtp, ...issuedOtps]
                }).formatted
            activeSession = null
            connectedAt = null
            vpnIp = null

            if (intentional) {
              state = 'disconnected'
              retryCount = 0
              retryCycle = 0
              cooldownUntil = null
              pushLog('info', classifiedReason)
              void syncUi()
              return
            }

            const isManualOtp = profile.useOtp && !profile.autoTotp
            const canAutoReconnect =
              profile.autoReconnect &&
              !isManualOtp &&
              !terminalFailure

            if (canAutoReconnect && retryCount < profile.maxRetries) {
              retryCount += 1
              state = 'reconnecting'
              cooldownUntil = null
              lastError = classifiedReason
              const delayMs = profile.retryDelaySec * 1000
              pushLog(
                'warn',
                `${classifiedReason} Tự thử lại sau ${profile.retryDelaySec}s (${retryCount}/${profile.maxRetries}).`
              )
              void syncUi()
              reconnectTimer = setTimeout(() => {
                void connectProfile(profile.id, true)
              }, delayMs)
              return
            }

            if (canAutoReconnect && profile.cooldownDelaySec > 0) {
              retryCount = 0
              retryCycle += 1
              state = 'reconnecting'
              lastError = classifiedReason
              const delayMs = profile.cooldownDelaySec * 1000
              cooldownUntil = now() + delayMs
              pushLog(
                'warn',
                `Đã thử ${profile.maxRetries} lần không thành công. Nghỉ ${profile.cooldownDelaySec}s để tránh spam server rồi tự thử lại đợt #${retryCycle + 1}.`
              )
              void syncUi()
              reconnectTimer = setTimeout(() => {
                cooldownUntil = null
                retryCount = 1
                void connectProfile(profile.id, true)
              }, delayMs)
              return
            }

            state = 'error'
            cooldownUntil = null
            lastError = classifiedReason
            pushLog('error', lastError)
            void notifyFailure('VPN Auto mất kết nối', lastError)
            void syncUi()
          }
        })
        if (sessionToken !== activeSessionToken) {
          createdSession.disconnect()
          return
        }
        activeSession = createdSession
      } catch (err) {
        if (sessionToken !== activeSessionToken) return
        activeSession = null
        state = 'error'
        lastError = classifyVpnError(err, {
          defaultCode: 400,
          secrets: [staticPassword, totpSecret, manualOtp, ...issuedOtps]
        }).formatted
        pushLog('error', lastError)
        await syncUi()
      }
    }

    const disconnectActive = async (): Promise<VpnSnapshot> => {
      activeSessionToken += 1
      clearReconnectTimer()
      retryCount = 0
      retryCycle = 0
      cooldownUntil = null
      if (activeSession) {
        await activeSession.disconnect()
        activeSession = null
      }
      state = 'disconnected'
      vpnIp = null
      connectedAt = null
      lastError = null
      pushLog('info', 'Đã ngắt kết nối VPN.')
      return syncUi()
    }

    orca.panels.handle('vpn.getSnapshot', async () => syncUi())

    orca.panels.handle('vpn.redetectBinary', async () => {
      binaryInfo = detectBinary()
      if (binaryInfo.path) {
        pushLog('info', `Đã tìm thấy OpenVPN tại ${binaryInfo.path}`)
      } else {
        pushLog('warn', 'Vẫn chưa tìm thấy openvpn.exe trên máy.')
      }
      return syncUi()
    })

    orca.panels.handle('vpn.saveProfile', async (input: SaveProfileInput) => {
      const name = input.name.trim()
      const ovpnPath = input.ovpnPath.trim().replace(/^["']|["']$/g, '')
      const username = input.username.trim()
      if (!name || !ovpnPath || !username) {
        throw Object.assign(new Error('Vui lòng nhập đủ Tên profile, File .ovpn và Username.'), {
          code: 'invalid_params'
        })
      }

      const id = input.id?.trim() || createId()
      const stored = await readStoredProfiles(orca)
      const existingItem = stored.find((p) => p.id === id)
      const hasAuthInput = ['authOrder','authMode','usePassword','useOtp','autoTotp','otpFirst'].some(key => key in input)
      const authSource = input.authOrder !== undefined
        ? { ...input, autoTotp: input.autoTotp ?? existingItem?.autoTotp }
        : hasAuthInput ? input : existingItem ?? input
      const { authMode, flags } = resolveAuthFlags(authSource)
      if (input.autoReconnect !== undefined && typeof input.autoReconnect !== 'boolean') {
        throw Object.assign(new Error('Tùy chọn đăng nhập lại không hợp lệ.'), {code:'invalid_params'})
      }
      const existingPassword = existingItem ? await orca.secrets.get(secretKey(id, 'password')) : null

      if (flags.usePassword && !existingPassword && (!input.password || input.password.length === 0)) {
        throw Object.assign(new Error('Vui lòng nhập Password tĩnh cho profile mới.'), {
          code: 'invalid_params'
        })
      }

      const requestedAlgorithm = input.totpAlgorithm ?? existingItem?.totpAlgorithm
      const totpAlgorithm: TotpAlgorithm =
        requestedAlgorithm === 'sha256' || requestedAlgorithm === 'sha512'
          ? requestedAlgorithm
          : 'sha1'

      const nextItem: StoredProfile = {
        id,
        authOrder: authOrderFromFlags(flags),
        name,
        ovpnPath,
        username,
        authMode,
        usePassword: flags.usePassword,
        useOtp: flags.useOtp,
        autoTotp: flags.autoTotp,
        otpFirst: flags.otpFirst,
        totpAlgorithm,
        totpDigits: clampInt(input.totpDigits ?? existingItem?.totpDigits ?? 6, 6, 8, 6),
        totpPeriod: clampInt(input.totpPeriod ?? existingItem?.totpPeriod ?? 30, 10, 120, 30),
        autoReconnect: input.autoReconnect ?? existingItem?.autoReconnect ?? false,
        maxRetries: clampInt(input.maxRetries ?? existingItem?.maxRetries ?? DEFAULT_MAX_RETRIES, 1, 20, DEFAULT_MAX_RETRIES),
        retryDelaySec: clampInt(input.retryDelaySec ?? existingItem?.retryDelaySec ?? DEFAULT_RETRY_DELAY_SEC, 2, 300, DEFAULT_RETRY_DELAY_SEC),
        cooldownDelaySec: clampInt(
          input.cooldownDelaySec ?? existingItem?.cooldownDelaySec ?? DEFAULT_COOLDOWN_DELAY_SEC,
          0,
          3600,
          DEFAULT_COOLDOWN_DELAY_SEC
        )
      }

      if (
        flags.useOtp &&
        flags.autoTotp &&
        input.totpSecret &&
        input.totpSecret.trim().length > 0
      ) {
        try {
          const parsedTotp = parseTotpInput(input.totpSecret.trim(), {
            algorithm: nextItem.totpAlgorithm,
            digits: nextItem.totpDigits,
            period: nextItem.totpPeriod
          })
          generateTotp(input.totpSecret.trim(), now(), {
            algorithm: parsedTotp.algorithm,
            digits: parsedTotp.digits,
            period: parsedTotp.period
          })
          nextItem.totpAlgorithm = parsedTotp.algorithm
          nextItem.totpDigits = parsedTotp.digits
          nextItem.totpPeriod = parsedTotp.period
        } catch (err) {
          const msg =
            err instanceof Error && err.message.includes('Bạn đang nhập')
              ? err.message
              : 'Khóa TOTP không hợp lệ (cần chuỗi Base32 hợp lệ hoặc mã QR TOTP).'
          throw Object.assign(new Error(msg), { code: 'invalid_params' })
        }
      }

      const existingIdx = stored.findIndex((p) => p.id === id)
      const updated =
        existingIdx >= 0
          ? stored.map((p, idx) => (idx === existingIdx ? nextItem : p))
          : [...stored, nextItem]

      await orca.storage.set(STORAGE_PROFILES_KEY, updated)

      if (input.password && input.password.length > 0) {
        await orca.secrets.set(secretKey(id, 'password'), input.password)
      }
      if (input.totpSecret && input.totpSecret.trim().length > 0) {
        await orca.secrets.set(secretKey(id, 'totpSecret'), input.totpSecret.trim())
      }

      if (!activeProfileId) {
        activeProfileId = id
        await orca.storage.set(STORAGE_ACTIVE_ID_KEY, id)
      }

      pushLog('info', `Đã lưu profile "${name}".`)
      return syncUi()
    })

    orca.panels.handle('vpn.deleteProfile', async ({ id }) => {
      if (activeProfileId === id && (state === 'connected' || state === 'connecting' || state === 'reconnecting')) {
        await disconnectActive()
      }
      const stored = await readStoredProfiles(orca)
      const remaining = stored.filter((p) => p.id !== id)
      await orca.storage.set(STORAGE_PROFILES_KEY, remaining)
      await orca.secrets.delete(secretKey(id, 'password'))
      await orca.secrets.delete(secretKey(id, 'totpSecret'))

      if (activeProfileId === id) {
        activeProfileId = remaining[0]?.id ?? null
        if (activeProfileId) {
          await orca.storage.set(STORAGE_ACTIVE_ID_KEY, activeProfileId)
        } else {
          await orca.storage.delete(STORAGE_ACTIVE_ID_KEY)
        }
      }
      pushLog('info', 'Đã xóa profile VPN.')
      return syncUi()
    })

    orca.panels.handle('vpn.connect', async ({ id, oneTimeOtp }) => {
      retryCount = 0
      retryCycle = 0
      cooldownUntil = null
      await connectProfile(id, false, oneTimeOtp)
      return buildSnapshot()
    })

    orca.panels.handle('vpn.disconnect', async () => disconnectActive())

    orca.panels.handle('vpn.pickFile', async ({ kind }, context): Promise<FilePickerResult> => {
      if (pickerController) return pickerFailure('picker_busy')
      if (context.signal.aborted) return pickerFailure('picker_aborted')
      const controller = new AbortController()
      pickerController = controller
      const abort = () => controller.abort()
      context.signal.addEventListener('abort', abort, { once: true })
      try {
        return await pickFile(kind, controller.signal)
      } catch (err) {
        return controller.signal.aborted ? pickerFailure('picker_aborted') : pickerProcessError(err)
      } finally {
        context.signal.removeEventListener('abort', abort)
        pickerController = null
      }
    })

    orca.panels.handle('vpn.previewOtp', async ({ id }): Promise<OtpPreview | null> => {
      const profiles = await readStoredProfiles(orca)
      const profile = profiles.find((p) => p.id === id)
      const secret = await orca.secrets.get(secretKey(id, 'totpSecret'))
      if (!secret) return null
      return generateTotp(secret, now(), {
        algorithm: profile?.totpAlgorithm ?? 'sha1',
        digits: profile?.totpDigits ?? 6,
        period: profile?.totpPeriod ?? 30
      })
    })

    orca.panels.handle('vpn.testTotp', async (input): Promise<OtpPreview> => {
      try {
        return generateTotp(input.totpSecret, now(), {
          algorithm: input.algorithm ?? 'sha1',
          digits: input.digits ?? 6,
          period: input.period ?? 30
        })
      } catch (err) {
        const msg =
          err instanceof Error && err.message.includes('Bạn đang nhập')
            ? err.message
            : 'Không sinh được OTP: hãy kiểm tra lại Secret Base32 hoặc URI otpauth://...'
        throw Object.assign(new Error(msg), { code: 'invalid_params' })
      }
    })

    orca.panels.handle('vpn.decodeQr', async (input): Promise<QrImportResult> => {
      try {
        const res = readAndDecodeQr(input, now())
        pushLog('info', 'Đã giải mã thành công mã QR TOTP.')
        return res
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err)
        throw Object.assign(new Error(msg), { code: 'invalid_params' })
      }
    })

    orca.commands.register('toggle-active', async () => {
      if (state === 'connected' || state === 'connecting' || state === 'reconnecting') {
        await disconnectActive()
        return 'Đã ngắt kết nối VPN.'
      }
      const profiles = await readStoredProfiles(orca)
      const targetId = activeProfileId ?? profiles[0]?.id ?? null
      if (!targetId) {
        return 'Chưa có profile VPN nào. Hãy mở panel VPN Auto để thêm profile.'
      }
      retryCount = 0
      retryCycle = 0
      cooldownUntil = null
      await connectProfile(targetId, false)
      return `Đang kết nối VPN (${profiles.find((p) => p.id === targetId)?.name ?? targetId})...`
    })

    orca.commands.register('disconnect-all', async () => {
      await disconnectActive()
      return 'Đã ngắt kết nối VPN.'
    })

    void syncUi()
  },
    { cleanup }
  )
}

const defaultWorker = createWorker()
export default defaultWorker

export function deactivate(): void {
  defaultWorker.cleanup()
}
