import { execFile, type ExecFileException } from 'node:child_process'
import { statSync } from 'node:fs'
import { win32 } from 'node:path'
import type { FilePickerErrorCode, FilePickerKind, FilePickerResult } from './protocol'

export const PICKER_PROCESS_TIMEOUT_MS = 110_000

export function pickerFailure(code: FilePickerErrorCode): FilePickerResult {
  return { version: 1, status: 'error', path: null, code }
}

export function pickerProcessError(error: unknown): FilePickerResult {
  const code = (error as NodeJS.ErrnoException | null)?.code
  if (code === 'ENOENT') return pickerFailure('picker_unavailable')
  if (code === 'EACCES' || code === 'EPERM') return pickerFailure('picker_permission_denied')
  if (code === 'ABORT_ERR') return pickerFailure('picker_aborted')
  return pickerFailure('picker_process_failed')
}

function isFile(path: string): boolean {
  try { return statSync(path).isFile() } catch { return false }
}

export function resolveWindowsPowerShell(
  env: NodeJS.ProcessEnv = process.env,
  arch: string = process.arch,
  fileExists: (path: string) => boolean = isFile
): string | null {
  const readEnv = (key: string) => Object.entries(env).find(([name]) => name.toUpperCase() === key)?.[1]
  const root = readEnv('SYSTEMROOT')
  if (!root || !/^[a-z]:[\\/]/i.test(root) || /[\0\r\n]/.test(root)) return null
  if (root.split(/[\\/]/).some((part) => part === '.' || part === '..')) return null
  const directories = arch === 'ia32' && readEnv('PROCESSOR_ARCHITEW6432')
    ? ['Sysnative', 'System32'] : ['System32']
  return directories.map((directory) => win32.join(root, directory, 'WindowsPowerShell', 'v1.0', 'powershell.exe'))
    .find(fileExists) ?? null
}

export function buildWindowsPickerScript(kind: FilePickerKind): string {
  const title = kind === 'ovpn' ? 'Chọn file cấu hình OpenVPN v3 (.ovpn)' : 'Chọn ảnh chứa mã QR TOTP'
  const filter = kind === 'ovpn'
    ? 'OpenVPN config (*.ovpn)|*.ovpn|All files (*.*)|*.*'
    : 'Image files (*.png;*.jpg;*.jpeg;*.webp;*.bmp)|*.png;*.jpg;*.jpeg;*.webp;*.bmp|All files (*.*)|*.*'
  return [
    "$ErrorActionPreference = 'Stop'",
    "$ProgressPreference = 'SilentlyContinue'",
    '[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)',
    '$owner = $null; $dlg = $null',
    'try {',
    '  Add-Type -AssemblyName System.Windows.Forms',
    '  Add-Type -AssemblyName System.Drawing',
    '  $owner = New-Object System.Windows.Forms.Form',
    '  $owner.TopMost = $true',
    '  $owner.ShowInTaskbar = $false',
    '  $owner.Opacity = 0',
    '  $owner.StartPosition = [System.Windows.Forms.FormStartPosition]::Manual',
    '  $area = [System.Windows.Forms.Screen]::FromPoint([System.Windows.Forms.Cursor]::Position).WorkingArea',
    '  $owner.Location = New-Object System.Drawing.Point(($area.Left + [int]($area.Width / 2)), ($area.Top + [int]($area.Height / 2)))',
    '  $owner.Size = New-Object System.Drawing.Size(1, 1)',
    '  $owner.Show()',
    '  $dlg = New-Object System.Windows.Forms.OpenFileDialog',
    `  $dlg.Title = '${title}'`,
    `  $dlg.Filter = '${filter}'`,
    '  $dlg.RestoreDirectory = $true',
    '  if ($dlg.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) {',
    "    $result = @{version=1; status='selected'; path=$dlg.FileName}",
    '  } else {',
    "    $result = @{version=1; status='cancelled'; path=$null}",
    '  }',
    '  [Console]::Out.Write(($result | ConvertTo-Json -Compress))',
    '} catch {',
    "  [Console]::Out.Write('{\"version\":1,\"status\":\"error\",\"path\":null,\"code\":\"picker_init_failed\"}')",
    '  exit 1',
    '} finally {',
    '  if ($null -ne $dlg) { $dlg.Dispose() }',
    '  if ($null -ne $owner) { $owner.Dispose() }',
    '}'
  ].join('\n')
}

function stderrHasError(stderr: string): boolean {
  if (Buffer.byteLength(stderr, 'utf8') > 8192) return true
  const text = stderr.slice(0, 8192).trim()
  if (!text) return false
  if (text.startsWith('#< CLIXML')) return /S=["']Error["']/i.test(text)
  return true
}

export function parseWindowsPickerResult(stdout: string, stderr = ''): FilePickerResult {
  if (stderrHasError(stderr)) return pickerFailure('picker_process_failed')
  let raw: unknown
  try { raw = JSON.parse(stdout.replace(/^\uFEFF/, '').trim()) } catch { return pickerFailure('picker_invalid_response') }
  if (!raw || typeof raw !== 'object') return pickerFailure('picker_invalid_response')
  const result = raw as Record<string, unknown>
  if (result.version !== 1) return pickerFailure('picker_invalid_response')
  if (result.status === 'cancelled' && result.path === null) return { version: 1, status: 'cancelled', path: null }
  if (result.status === 'error' && result.code === 'picker_init_failed' && result.path === null) return pickerFailure('picker_init_failed')
  if (result.status !== 'selected' || typeof result.path !== 'string') return pickerFailure('picker_invalid_response')
  if (!win32.isAbsolute(result.path) || /[\0\r\n]/.test(result.path) || result.path.length > 32768) return pickerFailure('picker_invalid_response')
  return { version: 1, status: 'selected', path: result.path }
}

interface PickerProcess { kill: () => boolean }
export interface WindowsPickerOptions {
  env?: NodeJS.ProcessEnv
  arch?: string
  fileExists?: (path: string) => boolean
  timeoutMs?: number
  run?: (
    file: string, args: string[], options: { timeout: number; windowsHide: boolean; encoding: 'utf8'; maxBuffer: number },
    callback: (error: ExecFileException | null, stdout: string, stderr: string) => void
  ) => PickerProcess
}

export function createWindowsFilePicker(options: WindowsPickerOptions = {}) {
  const run: NonNullable<WindowsPickerOptions['run']> = options.run ?? ((file, args, settings, callback) => execFile(file, args, settings, callback))
  let cancel: (() => void) | null = null

  return {
    cancel: () => cancel?.(),
    pick: (kind: FilePickerKind, signal?: AbortSignal): Promise<FilePickerResult> => {
      if (cancel) return Promise.resolve(pickerFailure('picker_busy'))
      if (signal?.aborted) return Promise.resolve(pickerFailure('picker_aborted'))
      const executable = resolveWindowsPowerShell(options.env, options.arch, options.fileExists)
      if (!executable) return Promise.resolve(pickerFailure('picker_unavailable'))
      return new Promise((resolve) => {
        let child: PickerProcess | null = null
        let aborted = false
        let finished = false
        const finish = (result: FilePickerResult) => {
          if (finished) return
          finished = true
          signal?.removeEventListener('abort', abort)
          cancel = null
          resolve(result)
        }
        const abort = () => { if (!aborted) { aborted = true; child?.kill() } }
        cancel = abort
        signal?.addEventListener('abort', abort, { once: true })
        if (signal?.aborted) abort()
        try {
          child = run(executable, ['-NoProfile', '-NonInteractive', '-STA', '-EncodedCommand', Buffer.from(buildWindowsPickerScript(kind), 'utf16le').toString('base64')], {
            timeout: options.timeoutMs ?? PICKER_PROCESS_TIMEOUT_MS, windowsHide: true, encoding: 'utf8', maxBuffer: 64 * 1024
          }, (error, stdout, stderr) => {
            if (aborted) return finish(pickerFailure('picker_aborted'))
            if (error?.killed) return finish(pickerFailure('picker_timeout'))
            const result = parseWindowsPickerResult(stdout, stderr)
            if (error && !(result.status === 'error' && result.code === 'picker_init_failed')) return finish(pickerProcessError(error))
            finish(result)
          })
          if (aborted && !finished) child.kill()
        } catch (error) { finish(pickerProcessError(error)) }
      })
    }
  }
}
