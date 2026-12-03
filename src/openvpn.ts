import { spawn, spawnSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { createServer, Socket } from 'node:net'
import { dirname } from 'node:path'
import type { InstallCommandHint, OpenVpnInstallHints } from './protocol'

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
  getCredentials: () => Promise<OpenVpnCredentials>
  onConnected: (vpnIp: string | null) => void
  onAuthFailed: () => void
  onLog: (level: 'info' | 'warn' | 'error', message: string) => void
  onClosed: (reason: string, intentional: boolean) => void
}

export interface OpenVpnSession {
  disconnect: () => void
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

async function connectManagementSocket(port: number, timeoutMs: number): Promise<Socket> {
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

export const startOpenVpnSession: OpenVpnStarter = async (
  binaryPath: string,
  ovpnPath: string,
  callbacks: OpenVpnSessionCallbacks
): Promise<OpenVpnSession> => {
  if (!existsSync(ovpnPath)) {
    throw new Error(`Không tìm thấy file cấu hình .ovpn: ${ovpnPath}`)
  }

  const port = await allocateLocalPort()
  const args = [
    '--config',
    ovpnPath,
    '--management',
    '127.0.0.1',
    String(port),
    '--management-hold',
    '--management-query-passwords',
    '--auth-nocache',
    '--auth-retry',
    'interact'
  ]

  let intentional = false
  let closedNotified = false
  let mgmtSocket: Socket | null = null
  let lastStdoutError: string | null = null
  let authBusy = false

  const child = spawn(binaryPath, args, {
    cwd: dirname(ovpnPath),
    windowsHide: true,
    stdio: ['ignore', 'pipe', 'pipe']
  })

  const finish = (reason: string) => {
    if (closedNotified) return
    closedNotified = true
    mgmtSocket?.destroy()
    mgmtSocket = null
    callbacks.onClosed(reason, intentional)
  }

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
          'OpenVPN cần quyền Administrator để tạo card mạng ảo/route. Hãy chạy Orca bằng quyền Administrator.'
        callbacks.onLog('error', lastStdoutError)
      } else if (/\bERROR\b|\bFATAL\b|Cannot open/i.test(trimmed)) {
        lastStdoutError = trimmed
        callbacks.onLog('error', trimmed)
      }
    }
  }

  child.stdout?.on('data', (buf: Buffer) => handleOutputChunk(buf.toString('utf8')))
  child.stderr?.on('data', (buf: Buffer) => handleOutputChunk(buf.toString('utf8')))

  child.once('error', (err) => {
    finish(`Không khởi chạy được OpenVPN: ${err.message}`)
  })

  child.once('exit', (code, signal) => {
    const reason =
      lastStdoutError ??
      (intentional
        ? 'Đã ngắt kết nối theo yêu cầu.'
        : `OpenVPN đã dừng (code=${code ?? 'null'}, signal=${signal ?? 'none'}).`)
    finish(reason)
  })

  try {
    mgmtSocket = await connectManagementSocket(port, 6000)
  } catch (err) {
    intentional = true
    child.kill()
    throw new Error(
      `Không kết nối được OpenVPN management port: ${err instanceof Error ? err.message : String(err)}`
    )
  }

  let buffer = ''
  mgmtSocket.on('data', (chunk: Buffer) => {
    buffer += chunk.toString('utf8')
    const lines = buffer.split(/\r?\n/)
    buffer = lines.pop() ?? ''

    for (const rawLine of lines) {
      const line = rawLine.trim()
      if (!line) continue

      if (line.startsWith('>HOLD:')) {
        mgmtSocket?.write('state on\n')
        mgmtSocket?.write('hold release\n')
        continue
      }

      if (line.startsWith('>PASSWORD:Need')) {
        if (authBusy) continue
        authBusy = true
        void callbacks
          .getCredentials()
          .then((creds) => {
            if (!mgmtSocket || mgmtSocket.destroyed) return
            mgmtSocket.write(`username "Auth" "${escapeManagementValue(creds.username)}"\n`)
            mgmtSocket.write(
              `password "Auth" "${escapeManagementValue(creds.passwordWithOtp)}"\n`
            )
            callbacks.onLog('info', 'Đã tự động gửi username + password + TOTP tới OpenVPN.')
          })
          .catch((err) => {
            callbacks.onLog(
              'error',
              `Lỗi tạo thông tin đăng nhập TOTP: ${err instanceof Error ? err.message : String(err)}`
            )
          })
          .finally(() => {
            authBusy = false
          })
        continue
      }

      if (line.startsWith('>PASSWORD:Verification Failed')) {
        callbacks.onAuthFailed()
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
          callbacks.onLog('warn', `OpenVPN đang tự kết nối lại (${desc || 'network'}).`)
        } else if (stateName === 'EXITING') {
          callbacks.onLog('info', `OpenVPN thoát phiên (${desc || 'exiting'}).`)
        }
      }
    }
  })

  return {
    disconnect: () => {
      intentional = true
      try {
        mgmtSocket?.write('signal SIGTERM\n')
      } catch {
        // Ignore socket write errors during shutdown.
      }
      setTimeout(() => {
        if (!child.killed) {
          child.kill()
        }
      }, 1500).unref()
    }
  }
}
