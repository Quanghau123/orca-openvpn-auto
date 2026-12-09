import { assert, test } from 'orca/testing'
import {
  buildWindowsPickerScript, createWindowsFilePicker, parseWindowsPickerResult,
  PICKER_PROCESS_TIMEOUT_MS, resolveWindowsPowerShell, type WindowsPickerOptions
} from './file-picker'

const executable = 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'
const cancelled = '{"version":1,"status":"cancelled","path":null}'
const env = { SystemRoot: 'C:\\Windows', PATH: 'C:\\missing' }
const fileExists = (path: string) => path === executable

test('resolves absolute system PowerShell with no PATH and prefers Sysnative for 32-bit WOW64', () => {
  assert.equal(resolveWindowsPowerShell(env, 'x64', fileExists), executable)
  assert.equal(resolveWindowsPowerShell({ systemroot: 'C:\\Windows' }, 'x64', fileExists), executable)
  const native = executable.replace('System32', 'Sysnative')
  assert.equal(resolveWindowsPowerShell({ ...env, PROCESSOR_ARCHITEW6432: 'AMD64' }, 'ia32', (p) => p === native), native)
  for (const root of ['', 'Windows', 'C:Windows', 'C:\\Windows\\..\\other', 'C:\\Windows\n']) {
    assert.equal(resolveWindowsPowerShell({ SystemRoot: root }, 'x64', () => true), null)
  }
  assert.equal(resolveWindowsPowerShell(env, 'x64', () => false), null)
})

test('parses selected Unicode/spaces, cancellation and sanitized script errors', () => {
  const path = 'C:\\Dữ liệu thử\\cấu hình công ty.ovpn'
  assert.deepEqual(parseWindowsPickerResult('\uFEFF' + JSON.stringify({ version: 1, status: 'selected', path })), { version: 1, status: 'selected', path })
  assert.deepEqual(parseWindowsPickerResult(cancelled), { version: 1, status: 'cancelled', path: null })
  assert.deepEqual(parseWindowsPickerResult('{"version":1,"status":"error","path":null,"code":"picker_init_failed","message":"PRIVATE_SYNTHETIC"}'), { version: 1, status: 'error', path: null, code: 'picker_init_failed' })
})

test('rejects malformed/empty/unknown version or status, relative paths and control characters', () => {
  for (const raw of ['', 'not json', 'null', '{}', '{"version":2,"status":"cancelled","path":null}',
    '{"version":1,"status":"unknown","path":null}', '{"version":1,"status":"selected","path":"relative.ovpn"}',
    JSON.stringify({ version: 1, status: 'selected', path: 'C:\\bad\nname.ovpn' }),
    '{"version":1,"status":"error","path":null,"code":"PRIVATE_SYNTHETIC"}']) {
    assert.deepEqual(parseWindowsPickerResult(raw), { version: 1, status: 'error', path: null, code: 'picker_invalid_response' })
  }
})

test('does not swallow nonterminating stderr errors as cancel and permits CLIXML progress', () => {
  for (const stderr of ['SYNTHETIC_FAILURE', '#< CLIXML\n<Objs><S S="Error">SYNTHETIC_FAILURE</S></Objs>', 'x'.repeat(8193)]) {
    assert.deepEqual(parseWindowsPickerResult(cancelled, stderr), { version: 1, status: 'error', path: null, code: 'picker_process_failed' })
  }
  assert.equal(parseWindowsPickerResult(cancelled, '#< CLIXML\n<Objs><Obj S="progress"></Obj></Objs>').status, 'cancelled')
})

test('uses absolute exe and encoded STA script, bounded output and helper timeout below request deadline', async () => {
  const picker = createWindowsFilePicker({ env, fileExists, run: (file, args, options, callback) => {
    assert.equal(file, executable)
    assert.deepEqual(args.slice(0, 4), ['-NoProfile', '-NonInteractive', '-STA', '-EncodedCommand'])
    const script = Buffer.from(args[4], 'base64').toString('utf16le')
    assert.equal(script.includes("$ErrorActionPreference = 'Stop'"), true)
    assert.equal(script.includes('WorkingArea'), true)
    assert.equal(script.includes('-32000'), false)
    assert.equal(script.includes('$owner.Hide()'), false)
    assert.equal(script.includes('finally'), true)
    assert.equal(options.windowsHide, true)
    assert.equal(options.encoding, 'utf8')
    assert.equal(options.timeout, PICKER_PROCESS_TIMEOUT_MS)
    queueMicrotask(() => callback(null, cancelled, ''))
    return { kill: () => true }
  } })
  assert.equal((await picker.pick('ovpn')).status, 'cancelled')
  assert.equal(buildWindowsPickerScript('ovpn').includes('OpenVPN v3 (.ovpn)'), true)
  assert.equal(buildWindowsPickerScript('image').includes('Image files'), true)
})

test('maps ENOENT, permissions, process exit and timeout without command/stderr leakage', async () => {
  for (const [code, expected, killed] of [
    ['ENOENT', 'picker_unavailable', false], ['EACCES', 'picker_permission_denied', false],
    ['EPERM', 'picker_permission_denied', false], ['ETIMEDOUT', 'picker_timeout', true],
    ['UNKNOWN', 'picker_process_failed', false]
  ] as const) {
    const picker = createWindowsFilePicker({ env, fileExists, run: (_file, _args, _options, callback) => {
      queueMicrotask(() => callback(Object.assign(new Error('EncodedCommand PRIVATE_SYNTHETIC'), { code, killed }), '', 'PRIVATE_STDERR'))
      return { kill: () => true }
    } })
    assert.deepEqual(await picker.pick('ovpn'), { version: 1, status: 'error', path: null, code: expected })
  }
})

test('preserves structured init error on nonzero exit, rejects success with process failure', async () => {
  for (const [output, expected] of [
    ['{"version":1,"status":"error","path":null,"code":"picker_init_failed"}', 'picker_init_failed'],
    [cancelled, 'picker_process_failed']
  ]) {
    const picker = createWindowsFilePicker({ env, fileExists, run: (_f, _a, _o, callback) => {
      queueMicrotask(() => callback(Object.assign(new Error('synthetic'), { code: 1 }), output, ''))
      return { kill: () => true }
    } })
    assert.deepEqual(await picker.pick('ovpn'), { version: 1, status: 'error', path: null, code: expected })
  }
})

test('abort kills child once, holds single-active lock until process callback and then releases it', async () => {
  let kills = 0
  let calls = 0
  let callback: Parameters<NonNullable<WindowsPickerOptions['run']>>[3] = () => undefined
  const picker = createWindowsFilePicker({ env, fileExists, run: (_f, _a, _o, cb) => {
    calls += 1; callback = cb
    return { kill: () => { kills += 1; return true } }
  } })
  const controller = new AbortController()
  const pending = picker.pick('ovpn', controller.signal)
  controller.abort()
  picker.cancel()
  assert.equal(kills, 1)
  assert.deepEqual(await picker.pick('image'), { version: 1, status: 'error', path: null, code: 'picker_busy' })
  callback(null, cancelled, '')
  assert.deepEqual(await pending, { version: 1, status: 'error', path: null, code: 'picker_aborted' })
  const next = picker.pick('image')
  callback(null, cancelled, '')
  assert.equal((await next).status, 'cancelled')
  assert.equal(calls, 2)
})

test('pre-abort never launches, synchronous spawn failure releases the picker', async () => {
  let calls = 0
  const picker = createWindowsFilePicker({ env, fileExists, run: () => { calls += 1; throw Object.assign(new Error('synthetic'), { code: 'ENOENT' }) } })
  const controller = new AbortController(); controller.abort()
  assert.deepEqual(await picker.pick('ovpn', controller.signal), { version: 1, status: 'error', path: null, code: 'picker_aborted' })
  assert.equal(calls, 0)
  for (let i = 0; i < 2; i += 1) assert.deepEqual(await picker.pick('ovpn'), { version: 1, status: 'error', path: null, code: 'picker_unavailable' })
  assert.equal(calls, 2)
})
