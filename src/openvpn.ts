import { spawn, spawnSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { connect as netConnect, createServer, Socket } from 'node:net'
import { dirname } from 'node:path'
import { classifyVpnError, type InstallCommandHint, type OpenVpnInstallHints } from './protocol'

export interface OpenVpnBinaryInfo {
  path: string | null
  kind: 'openvpn-community' | 'missing'
}

const INSTALL_HINTS: Record<'win32' | 'darwin' | 'linux', InstallCommandHint> = {
  win32: { os: 'Windows (winget)', command: 'winget install OpenVPNTechnologies.OpenVPN' },
  darwin: { os: 'macOS (Homebrew)', command: 'brew install openvpn' },
  linux: { os: 'Linux (Ubuntu/Debian)', command: 'sudo apt install openvpn' }
}

export function getOpenVpnInstallHints(
  platform: NodeJS.Platform = process.platform
): OpenVpnInstallHints {
  const key = platform === 'win32' || platform === 'darwin' ? platform : 'linux'
  const primary = INSTALL_HINTS[key]
  const others = (Object.entries(INSTALL_HINTS) as [string, InstallCommandHint][])
    .filter(([k]) => k !== key)
    .map(([, hint]) => hint)
  return { primary, others }
}

export interface OpenVpnCredentials {
  username: string
  passwordWithOtp: string
}

export interface OpenVpnSessionCallbacks {
  onReconnecting?: () => void
  getCredentials: () => Promise<OpenVpnCredentials>
  onConnected: (vpnIp: string | null) => void
  onAuthFailed: () => void
  onLog: (level: 'info' | 'warn' | 'error', message: string) => void
  onClosed: (reason: string, intentional: boolean) => void
}

export interface OpenVpnSession {
  disconnect: () => void | Promise<void>
}

export type OpenVpnStarter = (
  binaryPath: string,
  ovpnPath: string,
  callbacks: OpenVpnSessionCallbacks
) => Promise<OpenVpnSession>

const WINDOWS_CANDIDATES = [
  'C:\\Program Files\\OpenVPN\\bin\\openvpn.exe',
  'C:\\Program Files (x86)\\OpenVPN\\bin\\openvpn.exe'
]

const INTERACTIVE_SERVICE_PIPE = '\\\\.\\pipe\\openvpn\\service'

export function detectOpenVpnBinary(): OpenVpnBinaryInfo {
  if (process.platform === 'win32') {
    for (const candidate of WINDOWS_CANDIDATES) {
      if (existsSync(candidate)) {
        return { path: candidate, kind: 'openvpn-community' }
      }
    }
    const probe = spawnSync('where.exe', ['openvpn.exe'], { encoding: 'utf8', windowsHide: true })
    if (probe.status === 0 && probe.stdout) {
      const first = probe.stdout.split(/\r?\n/).find((line) => line.trim().length > 0)
      if (first && existsSync(first.trim())) {
        return { path: first.trim(), kind: 'openvpn-community' }
      }
    }
    return { path: null, kind: 'missing' }
  }

  const probe = spawnSync('which', ['openvpn'], { encoding: 'utf8' })
  if (probe.status === 0 && probe.stdout) {
    const first = probe.stdout.trim().split(/\r?\n/)[0]
    if (first) {
      return { path: first, kind: 'openvpn-community' }
    }
  }
  return { path: null, kind: 'missing' }
}

export function escapeManagementValue(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/[\r\n]/g, '')
}

export function isSupportedAuthPrompt(line: string): boolean {
  return line === ">PASSWORD:Need 'Auth' username/password"
}

export function sanitizeOpenVpnLog(message: string): string {
  if (/auth[-_ ]?token|password|passwd|secret|>PASSWORD|>CHALLENGE|>NEED-OK|MANAGEMENT: CMD|PUSH_REPLY|CRV1:|otpauth:\/\/\S+/i.test(message)) {
    return 'OpenVPN: đã ẩn nội dung xác thực hoặc thông báo nhạy cảm.'
  }
  return message
}

const DIAGNOSTIC_LOG_PATTERN =
  /RESOLVE:\s*Cannot resolve|TCP: connect to .* failed|Connection refused|Connection timed out|Connection reset|Inactivity timeout|Server poll timeout|TLS key negotiation failed|TLS handshake failed|Network is unreachable|No route to host|VERIFY ERROR|certificate verify failed|certificate has expired|Options error|Cannot load certificate|Cannot load private key|All TAP-Windows adapters|cannot open TUN\/TAP/i

export function quoteWindowsArg(value: string): string {
  return `"${value.replace(/"/g, '\\"')}"`
}

export function parseInteractiveServiceResponse(rawUtf16: string): {
  code: number
  pid: number | null
  message: string
} {
  const lines = rawUtf16
    .replace(/\0/g, '')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0)

  const codeHex = lines[0] ?? '0xffffffff'
  const code = Number.parseInt(codeHex, 16)
  const second = lines[1] ?? ''
  const third = lines[2] ?? ''

  if (code === 0 && third.toLowerCase().includes('process id')) {
    const pid = Number.parseInt(second, 16)
    return { code: 0, pid: Number.isFinite(pid) ? pid : null, message: 'OK' }
  }

  return {
    code: Number.isFinite(code) ? code : -1,
    pid: null,
    message: lines.slice(1).join(' ').trim() || `Interactive Service error (${codeHex})`
  }
}

async function allocateLocalPort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer()
    server.unref()
    server.on('error', reject)
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address()
      const port = typeof addr === 'object' && addr ? addr.port : 0
      server.close((err) => {
        if (err || !port) {
          reject(err ?? new Error('Cannot allocate local management port.'))
          return
        }
        resolve(port)
      })
    })
  })
}

export async function connectManagementSocket(port: number, timeoutMs: number): Promise<Socket> {
  const deadline = Date.now() + timeoutMs
  let lastError: Error = new Error('Management connection timeout')

  while (Date.now() < deadline) {
    try {
      const socket = await new Promise<Socket>((resolve, reject) => {
        const s = new Socket()
        const onErr = (err: Error) => {
          s.destroy()
          reject(err)
        }
        s.once('error', onErr)
        s.connect(port, '127.0.0.1', () => {
          s.off('error', onErr)
          resolve(s)
        })
      })
      return socket
    } catch (err) {
      lastError = err instanceof Error ? err : new Error(String(err))
      await new Promise((r) => setTimeout(r, 150))
    }
  }

  throw lastError
}

interface LaunchHandle {
  kind: 'interactive-service' | 'direct'
  onExit: (cb: (reason: string) => void) => void
  forceKill: () => void
  lastError: () => string | null
}

async function tryLaunchViaInteractiveService(
  ovpnPath: string,
  port: number,
  onLog: OpenVpnSessionCallbacks['onLog']
): Promise<LaunchHandle | null> {
  if (process.platform !== 'win32') return null

  const workDir = dirname(ovpnPath)
  const options = [
    '--config',
    quoteWindowsArg(ovpnPath),
    '--management',
    '127.0.0.1',
    String(port),
    '--management-hold',
    '--management-query-passwords',
    '--auth-nocache'
  ].join(' ')

  return new Promise<LaunchHandle | null>((resolve, reject) => {
    let settled = false
    let pid: number | null = null
    let exitCb: ((reason: string) => void) | null = null
    let lastServiceError: string | null = null
    let closed = false

    const pipe = netConnect(INTERACTIVE_SERVICE_PIPE)
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true
        pipe.destroy()
        resolve(null)
      }
    }, 3000)

    pipe.once('error', (err: NodeJS.ErrnoException) => {
      clearTimeout(timer)
      if (!settled) {
        settled = true
        if (err.code === 'ENOENT' || err.code === 'ECONNREFUSED') {
          resolve(null)
          return
        }
        resolve(null)
      } else if (!closed) {
        closed = true
        exitCb?.(lastServiceError ?? `OpenVPN Interactive Service ngắt kết nối (${err.message}).`)
      }
    })

    pipe.on('connect', () => {
      const payload = Buffer.from(`${workDir}\0${options}\0\0`, 'utf16le')
      pipe.write(payload)
    })

    pipe.on('data', (chunk: Buffer) => {
      const text = chunk.toString('utf16le')
      if (!settled) {
        clearTimeout(timer)
        settled = true
        const parsed = parseInteractiveServiceResponse(text)
        if (parsed.code !== 0) {
          pipe.destroy()
          reject(new Error(`OpenVPN Interactive Service từ chối: ${parsed.message}`))
          return
        }
        pid = parsed.pid
        onLog('info', 'Đã khởi chạy OpenVPN qua OpenVPN Interactive Service (không cần Admin).')
        resolve({
          kind: 'interactive-service',
          onExit: (cb) => {
            exitCb = cb
          },
          forceKill: () => {
            pipe.destroy()
            if (pid) {
              try {
                process.kill(pid)
              } catch {
                // Ignore if already exited.
              }
            }
          },
          lastError: () => lastServiceError
        })
        return
      }

      const parsed = parseInteractiveServiceResponse(text)
      if (parsed.code !== 0) {
        lastServiceError = parsed.message
      }
    })

    pipe.once('close', () => {
      clearTimeout(timer)
      if (settled && !closed) {
        closed = true
        exitCb?.(lastServiceError ?? 'OpenVPN đã dừng.')
      }
    })
  })
}

function launchDirectProcess(
  binaryPath: string,
  ovpnPath: string,
  port: number,
  onLog: OpenVpnSessionCallbacks['onLog']
): LaunchHandle {
  const args = [
    '--config',
    ovpnPath,
    '--management',
    '127.0.0.1',
    String(port),
    '--management-hold',
    '--management-query-passwords',
    '--auth-nocache'
  ]

  let lastStdoutError: string | null = null
  let exitCb: ((reason: string) => void) | null = null

  const child = spawn(binaryPath, args, {
    cwd: dirname(ovpnPath),
    windowsHide: true,
    stdio: ['ignore', 'pipe', 'pipe']
  })

  const handleOutputChunk = (raw: string) => {
    for (const line of raw.split(/\r?\n/)) {
      const trimmed = line.trim()
      if (!trimmed) continue
      if (
        /Access is denied|Administrator privileges|Wintun.*failed|CreateIpForwardEntry/i.test(
          trimmed
        )
      ) {
        lastStdoutError =
          'OpenVPN cần quyền Administrator để tạo card mạng ảo/route. Hãy bật OpenVPN Interactive Service hoặc chạy Orca bằng quyền Administrator.'
        onLog('error', lastStdoutError)
      } else if (/\bERROR\b|\bFATAL\b|Cannot open/i.test(trimmed) || DIAGNOSTIC_LOG_PATTERN.test(trimmed)) {
        lastStdoutError = classifyVpnError(trimmed, { defaultCode: 500 }).formatted
        onLog('error', lastStdoutError)
      }
    }
  }

  child.stdout?.on('data', (buf: Buffer) => handleOutputChunk(buf.toString('utf8')))
  child.stderr?.on('data', (buf: Buffer) => handleOutputChunk(buf.toString('utf8')))

  child.once('error', (err) => {
    exitCb?.(`Không khởi chạy được OpenVPN: ${err.message}`)
  })

  child.once('exit', (code, signal) => {
    exitCb?.(
      lastStdoutError ??
        `OpenVPN đã dừng (code=${code ?? 'null'}, signal=${signal ?? 'none'}).`
    )
  })

  return {
    kind: 'direct',
    onExit: (cb) => {
      exitCb = cb
    },
    forceKill: () => {
      if (!child.killed) {
        child.kill()
      }
    },
    lastError: () => lastStdoutError
  }
}

export interface ManagementCommander {
  enqueue: (command: string, onAck?: () => void) => void
  onLine: (line: string) => void
  clearAndSend: (command: string) => void
  dispose: () => void
}

/**
 * Sends OpenVPN management commands one at a time waiting for SUCCESS:/ERROR: acks.
 * OpenVPN 2.7.9 on Windows can drop pipelined writes like back-to-back username/password.
 */
export function createManagementCommander(
  writeLine: (line: string) => void,
  ackTimeoutMs = 1200
): ManagementCommander {
  const queue: Array<{ command: string; onAck?: () => void }> = []
  let inFlight: { command: string; onAck?: () => void; timer: ReturnType<typeof setTimeout> } | null =
    null
  let disposed = false

  const clearInFlightTimer = () => {
    if (inFlight) {
      clearTimeout(inFlight.timer)
    }
  }

  const pump = () => {
    if (disposed || inFlight || queue.length === 0) return
    const next = queue.shift()!
    const timer = setTimeout(() => {
      if (!inFlight || disposed) return
      const finished = inFlight
      inFlight = null
      finished.onAck?.()
      pump()
    }, ackTimeoutMs)
    timer.unref()
    inFlight = { ...next, timer }
    writeLine(`${next.command}\n`)
  }

  return {
    enqueue: (command, onAck) => {
      if (disposed) return
      queue.push({ command, onAck })
      pump()
    },
    onLine: (line) => {
      if (disposed || !inFlight) return
      if (line.startsWith('SUCCESS:') || line.startsWith('ERROR:')) {
        clearInFlightTimer()
        const finished = inFlight
        inFlight = null
        finished.onAck?.()
        pump()
      }
    },
    clearAndSend: (command) => {
      if (disposed) return
      queue.length = 0
      clearInFlightTimer()
      inFlight = null
      writeLine(`${command}\n`)
    },
    dispose: () => {
      disposed = true
      queue.length = 0
      clearInFlightTimer()
      inFlight = null
    }
  }
}

export const startOpenVpnSession = async (
  binaryPath: string,
  ovpnPath: string,
  callbacks: OpenVpnSessionCallbacks,
  launchForTest?: (port: number) => Promise<LaunchHandle>
): Promise<OpenVpnSession> => {
  const originalCallbacks = callbacks
  callbacks = { ...originalCallbacks,
    onLog: (level, message) => originalCallbacks.onLog(level, sanitizeOpenVpnLog(message)),
    onClosed: (reason, intentional) => originalCallbacks.onClosed(sanitizeOpenVpnLog(reason), intentional)
  }
  if (!existsSync(ovpnPath)) {
    throw new Error(`Không tìm thấy file cấu hình .ovpn: ${ovpnPath}`)
  }

  const port = await allocateLocalPort()
  let intentional = false
  let closedNotified = false
  let mgmtSocket: Socket | null = null
  let authBusy = false
  let holdReleased = false
  let holdFallbackTimer: ReturnType<typeof setTimeout> | null = null
  let lastMgmtError: string | null = null
  const closeWaiters: Array<() => void> = []

  const handle = launchForTest ? await launchForTest(port) :
    (await tryLaunchViaInteractiveService(ovpnPath, port, callbacks.onLog)) ??
    launchDirectProcess(binaryPath, ovpnPath, port, callbacks.onLog)

  const finish = (reason: string) => {
    if (closedNotified) return
    closedNotified = true
    if (holdFallbackTimer !== null) {
      clearTimeout(holdFallbackTimer)
      holdFallbackTimer = null
    }
    mgmtSocket?.destroy()
    mgmtSocket = null
    while (closeWaiters.length > 0) {
      closeWaiters.shift()?.()
    }
    callbacks.onClosed(
      intentional
        ? 'Đã ngắt kết nối theo yêu cầu.'
        : classifyVpnError(lastMgmtError ?? reason, { defaultCode: 500 }).formatted,
      intentional
    )
  }

  handle.onExit((reason) => finish(reason))

  try {
    mgmtSocket = await connectManagementSocket(port, 6000)
  } catch (err) {
    intentional = true
    handle.forceKill()
    throw new Error(
      `Không kết nối được OpenVPN management port: ${err instanceof Error ? err.message : String(err)}`
    )
  }

  let buffer = ''
  const commander = createManagementCommander((text) => {
    if (mgmtSocket && !mgmtSocket.destroyed) {
      mgmtSocket.write(text)
    }
  })

  const releaseHoldOnce = () => {
    if (holdReleased || !mgmtSocket || mgmtSocket.destroyed) return
    holdReleased = true
    if (holdFallbackTimer !== null) {
      clearTimeout(holdFallbackTimer)
      holdFallbackTimer = null
    }
    commander.enqueue('hold release')
  }

  const rejectUnsupportedPrompt = (promptLine?: string) => {
    lastMgmtError = classifyVpnError(promptLine ?? '>CHALLENGE:', { defaultCode: 400 }).formatted
    commander.clearAndSend('signal SIGTERM')
    handle.forceKill()
    finish(lastMgmtError)
  }

  mgmtSocket.on('data', (chunk: Buffer) => {
    buffer += chunk.toString('utf8')
    const lines = buffer.split(/\r?\n/)
    buffer = lines.pop() ?? ''

    for (const rawLine of lines) {
      const line = rawLine.trim()
      if (!line) continue

      commander.onLine(line)

      if (line.startsWith('>HOLD:')) {
        releaseHoldOnce()
        continue
      }

      if (line.startsWith('>PASSWORD:Need')) {
        if (!isSupportedAuthPrompt(line)) {
          rejectUnsupportedPrompt(line)
          return
        }
        if (authBusy) continue
        authBusy = true
        void callbacks
          .getCredentials()
          .then((creds) => {
            if (intentional || closedNotified || !mgmtSocket || mgmtSocket.destroyed) return
            commander.enqueue(`username "Auth" "${escapeManagementValue(creds.username)}"`)
            commander.enqueue(
              `password "Auth" "${escapeManagementValue(creds.passwordWithOtp)}"`,
              () => callbacks.onLog('info', 'Đã tự động gửi username + password + TOTP tới OpenVPN.')
            )
          })
          .catch((err) => {
            const detail = err instanceof Error ? err.message : ''
            lastMgmtError = classifyVpnError(detail || 'Không cấp thông tin xác thực', {
              defaultCode: 400
            }).formatted
            callbacks.onLog('warn', lastMgmtError)
            commander.clearAndSend('signal SIGTERM')
            handle.forceKill()
            finish(lastMgmtError)
          })
          .finally(() => {
            authBusy = false
          })
        continue
      }

      if (line.startsWith('>PASSWORD:Verification Failed')) {
        if (line.includes('CRV1:')) { rejectUnsupportedPrompt(line); return }
        lastMgmtError = classifyVpnError('AUTH_FAILED', { hadAuthFailure: true }).formatted
        callbacks.onAuthFailed()
        continue
      }

      if (line.startsWith('>CHALLENGE:') || line.startsWith('>NEED-OK:')) {
        rejectUnsupportedPrompt(line)
        return
      }

      if (line.startsWith('>PASSWORD:') || line.startsWith('>FATAL:')) {
        callbacks.onLog('warn', 'OpenVPN gửi thông báo xác thực; nội dung đã được ẩn.')
        continue
      }

      if (line.startsWith('ERROR:')) {
        const msg = line.slice('ERROR:'.length).trim()
        lastMgmtError = classifyVpnError(msg, { defaultCode: 500 }).formatted
        callbacks.onLog('error', lastMgmtError)
        continue
      }

      if (line.startsWith('>LOG:')) {
        const firstComma = line.indexOf(',', 5)
        const secondComma = firstComma >= 0 ? line.indexOf(',', firstComma + 1) : -1
        if (firstComma >= 0 && secondComma >= 0) {
          const flags = line.slice(firstComma + 1, secondComma)
          const msg = line.slice(secondComma + 1).trim()
          if (msg.includes('MANAGEMENT: CMD')) continue
          if (msg.includes('AUTH_FAILED') || /auth-failure/i.test(msg)) {
            lastMgmtError = classifyVpnError('AUTH_FAILED', { hadAuthFailure: true }).formatted
            callbacks.onAuthFailed()
            continue
          }
          if (flags.includes('F') || flags.includes('E') || /\b(ERROR|FATAL)\b/i.test(msg)) {
            lastMgmtError = classifyVpnError(msg, { defaultCode: 500 }).formatted
            callbacks.onLog('error', lastMgmtError)
          } else if (DIAGNOSTIC_LOG_PATTERN.test(msg)) {
            lastMgmtError = classifyVpnError(msg, { defaultCode: 500 }).formatted
            callbacks.onLog('warn', lastMgmtError)
          } else if (flags.includes('W')) {
            if (!msg.includes('Using --management on a TCP port WITHOUT passwords')) {
              callbacks.onLog('warn', msg)
            }
          } else if (
            /Initialization Sequence Completed|Peer Connection Initiated|Attempting to establish|TCP connection established|ovpn-dco device|TAP-Windows|Wintun|TEST ROUTES|Cannot|Restart/i.test(
              msg
            )
          ) {
            callbacks.onLog('info', msg)
          }
        }
        continue
      }

      if (line.startsWith('>STATE:')) {
        const parts = line.slice('>STATE:'.length).split(',')
        const stateName = parts[1] ?? ''
        const desc = parts[2] ?? ''
        const vpnIp = parts[3] && parts[3].length > 0 ? parts[3] : null
        if (stateName === 'CONNECTED' && desc === 'SUCCESS') {
          callbacks.onConnected(vpnIp)
        } else if (stateName === 'RECONNECTING') {
          callbacks.onReconnecting?.()
          callbacks.onLog('warn', 'OpenVPN đang yêu cầu kết nối lại.')
        } else if (stateName === 'EXITING') {
          callbacks.onLog('info', 'OpenVPN thoát phiên.')
        } else if (stateName === 'AUTH' || stateName === 'GET_CONFIG' || stateName === 'ASSIGN_IP' || stateName === 'ADD_ROUTES') {
          callbacks.onLog('info', `Trạng thái OpenVPN: ${stateName}`)
        }
      }
    }
  })

  mgmtSocket.on('error', (err) => {
    commander.dispose()
    finish(handle.lastError() ?? `Lỗi management socket: ${err.message}`)
  })

  mgmtSocket.once('close', () => {
    commander.dispose()
    finish(handle.lastError() ?? 'Phiên OpenVPN đã đóng.')
  })

  commander.enqueue('state on')
  commander.enqueue('log on')
  holdFallbackTimer = setTimeout(releaseHoldOnce, 250)
  holdFallbackTimer.unref()

  return {
    disconnect: () => {
      if (closedNotified) return Promise.resolve()
      intentional = true
      return new Promise<void>((resolve) => {
        closeWaiters.push(resolve)
        try {
          commander.clearAndSend('signal SIGTERM')
        } catch {
          // Ignore socket write errors during shutdown.
        }
        commander.dispose()
        setTimeout(() => {
          if (!closedNotified) {
            handle.forceKill()
            finish('Đã ngắt kết nối theo yêu cầu.')
          }
        }, 1800).unref()
      })
    }
  }
}
