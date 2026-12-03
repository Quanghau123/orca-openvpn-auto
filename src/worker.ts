import { execFile } from 'node:child_process'
import type { OrcaWorkerApi } from 'orca/worker'
import {
  detectOpenVpnBinary,
  getOpenVpnInstallHints,
  startOpenVpnSession,
  type OpenVpnBinaryInfo,
  type OpenVpnSession,
  type OpenVpnStarter
} from './openvpn'
import {
  authModeToFlags,
  flagsToAuthMode,
  type AuthCombineMode,
  type AuthFlags,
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
import { generateTotp } from './totp'

const STORAGE_PROFILES_KEY = 'vpn.profiles.v1'
const STORAGE_ACTIVE_ID_KEY = 'vpn.activeProfileId.v1'
const MAX_LOGS = 40
const DEFAULT_MAX_RETRIES = 3
const DEFAULT_RETRY_DELAY_SEC = 10
const DEFAULT_COOLDOWN_DELAY_SEC = 120

interface StoredProfile {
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
  pickFile?: (kind: 'ovpn' | 'image') => Promise<string | null>
  now?: () => number
  platform?: NodeJS.Platform
}

function resolveAuthFlags(raw: {
  authMode?: AuthCombineMode
  usePassword?: boolean
  useOtp?: boolean
  autoTotp?: boolean
  otpFirst?: boolean
}): { authMode: AuthCombineMode; flags: AuthFlags } {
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
    return { authMode: flagsToAuthMode(flags), flags }
  }
  const flags = authModeToFlags(raw.authMode)
  return { authMode: flagsToAuthMode(flags), flags }
}

function pickSystemFile(
  kind: 'ovpn' | 'image',
  platform: NodeJS.Platform = process.platform
): Promise<string | null> {
  if (platform === 'win32') {
    const title = kind === 'ovpn' ? 'Chọn file cấu hình OpenVPN (.ovpn)' : 'Chọn ảnh chứa mã QR TOTP'
    const filter =
      kind === 'ovpn'
        ? 'OpenVPN config (*.ovpn)|*.ovpn|All files (*.*)|*.*'
        : 'Image files (*.png;*.jpg;*.jpeg;*.webp;*.bmp)|*.png;*.jpg;*.jpeg;*.webp;*.bmp|All files (*.*)|*.*'
    const script = [
      '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
      'Add-Type -AssemblyName System.Windows.Forms',
      'Add-Type -AssemblyName System.Drawing',
      '$owner = New-Object System.Windows.Forms.Form',
      '$owner.TopMost = $true',
      '$owner.StartPosition = [System.Windows.Forms.FormStartPosition]::Manual',
      '$owner.Location = New-Object System.Drawing.Point(-32000, -32000)',
      '$owner.Size = New-Object System.Drawing.Size(1, 1)',
      '$owner.Show()',
      '$owner.Hide()',
      '$dlg = New-Object System.Windows.Forms.OpenFileDialog',
      `$dlg.Title = '${title}'`,
      `$dlg.Filter = '${filter}'`,
      'if ($dlg.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) { [Console]::Out.Write($dlg.FileName) }',
      '$dlg.Dispose()',
      '$owner.Dispose()'
    ].join('\n')
    const encoded = Buffer.from(script, 'utf16le').toString('base64')
    return new Promise((resolve, reject) => {
      execFile(
        'powershell.exe',
        ['-NoProfile', '-NonInteractive', '-STA', '-EncodedCommand', encoded],
        { timeout: 120_000, windowsHide: true, encoding: 'utf8' },
        (err, stdout) => {
          if (err) {
            reject(new Error(`Không mở được hộp thoại chọn file: ${err.message}`))
            return
          }
          const picked = stdout.trim()
          resolve(picked.length > 0 ? picked : null)
        }
      )
    })
  }

  if (platform === 'darwin') {
    const prompt = kind === 'ovpn' ? 'Chọn file cấu hình .ovpn' : 'Chọn ảnh chứa mã QR TOTP'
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
  const { authMode, flags } = resolveAuthFlags(r)
  const totpAlgorithm: TotpAlgorithm =
    r.totpAlgorithm === 'sha256' || r.totpAlgorithm === 'sha512' ? r.totpAlgorithm : 'sha1'
  return {
    id: r.id,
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
  const pickFile = deps.pickFile ?? ((kind: 'ovpn' | 'image') => pickSystemFile(kind, deps.platform))
  const now = deps.now ?? (() => Date.now())
  const installHints = getOpenVpnInstallHints(deps.platform)

  let activeSession: OpenVpnSession | null = null
  let reconnectTimer: ReturnType<typeof setTimeout> | null = null

  const cleanup = () => {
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
        lastError = `Chưa tìm thấy openvpn CLI. Cài bằng: ${installHints.primary.command} rồi bấm Kiểm tra lại.`
        pushLog('error', lastError)
        await syncUi()
        return
      }

      const profiles = await readStoredProfiles(orca)
      const profile = profiles.find((p) => p.id === profileId)
      if (!profile) {
        state = 'error'
        lastError = 'Không tìm thấy profile VPN đã chọn.'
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
        lastError = profile.usePassword
          ? `Profile "${profile.name}" chưa có đủ username hoặc password.`
          : `Profile "${profile.name}" chưa có username.`
        pushLog('error', lastError)
        await syncUi()
        return
      }

      const manualOtp = oneTimeOtp?.trim() ?? ''
      if (profile.useOtp && !profile.autoTotp && !manualOtp) {
        state = 'error'
        lastError = `Profile "${profile.name}" đang dùng chế độ OTP thủ công. Vui lòng nhập mã OTP 6 số rồi bấm Kết nối.`
        pushLog('error', lastError)
        await syncUi()
        return
      }

      if (profile.useOtp && profile.autoTotp && !totpSecret) {
        state = 'error'
        lastError = `Profile "${profile.name}" đang bật tự sinh TOTP nhưng chưa lưu khóa TOTP Secret.`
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
            return {
              username: profile.username,
              passwordWithOtp: combinePasswordAndOtp(staticPassword ?? '', otp, profile)
            }
          },
          onConnected: (assignedIp) => {
            if (sessionToken !== activeSessionToken) return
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
            hadAuthFailure = true
            pushLog('warn', 'Xác thực bị từ chối (AUTH_FAILED), chuẩn bị tính mã TOTP mới...')
            void syncUi()
          },
          onLog: (level, message) => {
            if (sessionToken !== activeSessionToken) return
            pushLog(level, message)
            void syncUi()
          },
          onClosed: (reason, intentional) => {
            if (sessionToken !== activeSessionToken) return
            activeSession = null
            connectedAt = null
            vpnIp = null

            if (intentional) {
              state = 'disconnected'
              retryCount = 0
              retryCycle = 0
              cooldownUntil = null
              pushLog('info', reason)
              void syncUi()
              return
            }

            const isManualOtp = profile.useOtp && !profile.autoTotp
            const canAutoReconnect =
              profile.autoReconnect &&
              !isManualOtp &&
              !/Administrator privileges|Access is denied|Interactive Service từ chối/i.test(reason)

            if (canAutoReconnect && retryCount < profile.maxRetries) {
              retryCount += 1
              state = 'reconnecting'
              cooldownUntil = null
              lastError = reason
              const delayMs = profile.retryDelaySec * 1000
              pushLog(
                'warn',
                `${reason} Tự thử lại sau ${profile.retryDelaySec}s (${retryCount}/${profile.maxRetries}).`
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
              lastError = reason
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
            lastError = hadAuthFailure
              ? `${reason} (Kiểm tra lại thông tin đăng nhập hoặc TOTP secret.)`
              : reason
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
        lastError = err instanceof Error ? err.message : String(err)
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

      const { authMode, flags } = resolveAuthFlags(input)
      const id = input.id?.trim() || createId()
      const stored = await readStoredProfiles(orca)
      const existingItem = stored.find((p) => p.id === id)
      const existingPassword = existingItem ? await orca.secrets.get(secretKey(id, 'password')) : null

      if (flags.usePassword && !existingPassword && (!input.password || input.password.length === 0)) {
        throw Object.assign(new Error('Vui lòng nhập Password tĩnh cho profile mới.'), {
          code: 'invalid_params'
        })
      }

      const totpAlgorithm: TotpAlgorithm =
        input.totpAlgorithm === 'sha256' || input.totpAlgorithm === 'sha512'
          ? input.totpAlgorithm
          : 'sha1'

      const nextItem: StoredProfile = {
        id,
        name,
        ovpnPath,
        username,
        authMode,
        usePassword: flags.usePassword,
        useOtp: flags.useOtp,
        autoTotp: flags.autoTotp,
        otpFirst: flags.otpFirst,
        totpAlgorithm,
        totpDigits: clampInt(input.totpDigits ?? 6, 6, 8, 6),
        totpPeriod: clampInt(input.totpPeriod ?? 30, 10, 120, 30),
        autoReconnect: Boolean(input.autoReconnect),
        maxRetries: clampInt(input.maxRetries, 1, 20, DEFAULT_MAX_RETRIES),
        retryDelaySec: clampInt(input.retryDelaySec, 2, 300, DEFAULT_RETRY_DELAY_SEC),
        cooldownDelaySec: clampInt(
          input.cooldownDelaySec ?? DEFAULT_COOLDOWN_DELAY_SEC,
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
          generateTotp(input.totpSecret.trim(), now(), {
            algorithm: nextItem.totpAlgorithm,
            digits: nextItem.totpDigits,
            period: nextItem.totpPeriod
          })
        } catch (err) {
          const msg =
            err instanceof Error && err.message.includes('Bạn đang nhập')
              ? err.message
              : 'TOTP Secret không hợp lệ (cần chuỗi Base32 hoặc URI otpauth://...).'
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

    orca.panels.handle('vpn.pickFile', async ({ kind }) => {
      try {
        const picked = await pickFile(kind)
        return { path: picked }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err)
        throw Object.assign(new Error(msg), { code: 'action_failed' })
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
