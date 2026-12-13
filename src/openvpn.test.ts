import { createServer, type Socket } from 'node:net'
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, dirname, resolve } from 'node:path'
import { assert, test } from 'orca/testing'
import {
  connectManagementSocket,
  createManagementCommander,
  parseInteractiveServiceResponse,
  quoteWindowsArg,
  startOpenVpnSession
} from './openvpn'

test('parses OpenVPN Interactive Service success response with PID', () => {
  const res = parseInteractiveServiceResponse('0x00000000\n0x000010f8\nProcess ID\0')
  assert.equal(res.code, 0)
  assert.equal(res.pid, 0x10f8)
})

test('synthetic management TCP sends ordinary Auth, redacts token, rejects challenge without credentials', async () => {
  const dir = mkdtempSync(join(tmpdir(),'vpn-auth-test-'))
  const dummy = join(dir,'dummy.ovpn');writeFileSync(dummy,'synthetic test only')
  try {
    for (const prompt of [">PASSWORD:Need 'Auth' username/password", ">PASSWORD:Need 'Private Key' password", ">PASSWORD:Need 'Auth' username/password SC:1,otp", '>CHALLENGE:SYNTHETIC_CHALLENGE']) {
      let socket: Socket | undefined
      let connected!: () => void
      const accepted = new Promise<void>(resolve=>{connected=resolve})
      const commands: string[] = [], logs: string[] = []
      let credentials = 0, kills = 0
      const server = createServer(peer=>{
        socket=peer;peer.on('error',()=>undefined)
        let buffer=''
        peer.on('data', chunk=>{
          buffer+=chunk.toString()
          const lines=buffer.split('\n');buffer=lines.pop() ?? ''
          for (const line of lines) {
            commands.push(line)
            if (line === 'signal SIGTERM') peer.destroy()
            else peer.write('SUCCESS: accepted\r\n')
          }
        })
        connected()
      })
      const session = await startOpenVpnSession('never-executed',dummy,{
        getCredentials:async()=>{credentials++;return {username:'demo',passwordWithOtp:'123456PASS'}},
        onConnected:()=>undefined,onAuthFailed:()=>undefined,onLog:(_l,message)=>logs.push(message),onClosed:reason=>logs.push(reason)
      },async port=>{
        await new Promise<void>(resolve=>server.listen(port,'127.0.0.1',resolve))
        return {kind:'direct',onExit:()=>undefined,forceKill:()=>{kills++;socket?.destroy()},lastError:()=>null}
      })
      try {
        await accepted
        socket!.write(`>PASSWORD:Auth-Token:SYNTHETIC_TOKEN\r\n${prompt}\r\n`)
        const deadline=Date.now()+2000
        while (!kills && !commands.some(c=>c.startsWith('password ')) && Date.now()<deadline) await new Promise(resolve=>setTimeout(resolve,10))
        if (prompt === ">PASSWORD:Need 'Auth' username/password") {
          assert.equal(credentials,1)
          assert.equal(commands.includes('password "Auth" "123456PASS"'),true)
        } else {assert.equal(credentials,0);assert.equal(kills,1);assert.equal(commands.some(c=>c.startsWith('password ')),false)}
        assert.equal(logs.join(' ').includes('SYNTHETIC_TOKEN'),false)
        assert.equal(logs.join(' ').includes('SYNTHETIC_CHALLENGE'),false)
      } finally {
        const closing=session.disconnect();socket?.destroy();await closing
        await new Promise<void>(resolve=>server.close(()=>resolve()))
      }
    }
  } finally {
    assert.equal(dirname(resolve(dir)),resolve(tmpdir()))
    rmSync(dir,{recursive:true})
  }
})

test('parses OpenVPN Interactive Service error response', () => {
  const res = parseInteractiveServiceResponse('0x00000005\nAccess denied\0')
  assert.equal(res.code, 5)
  assert.equal(res.pid, null)
  assert.equal(res.message, 'Access denied')
})

test('quotes Windows arguments safely', () => {
  assert.equal(quoteWindowsArg('C:\\My Docs\\company.ovpn'), '"C:\\My Docs\\company.ovpn"')
})

test('connects to local management TCP socket at runtime', async () => {
  const srv = createServer((sock) => {
    sock.write('>INFO:OpenVPN Management\r\n')
    sock.on('error', () => undefined)
  })
  await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', resolve))
  const addr = srv.address()
  const port = typeof addr === 'object' && addr ? addr.port : 0

  const client = await connectManagementSocket(port, 2000)
  client.on('error', () => undefined)
  await new Promise<void>((resolve) => {
    client.once('data', (chunk) => {
      assert.equal(chunk.toString('utf8').includes('>INFO:OpenVPN Management'), true)
      resolve()
    })
  })
  client.destroy()
  await new Promise<void>((resolve) => srv.close(() => resolve()))
})

test('serializes OpenVPN management commands until SUCCESS/ERROR ack', () => {
  const sent: string[] = []
  let passwordAcked = false
  const commander = createManagementCommander((line) => sent.push(line))

  commander.enqueue('username "Auth" "hau.nq"')
  commander.enqueue('password "Auth" "pass123456"', () => {
    passwordAcked = true
  })

  assert.deepEqual(sent, ['username "Auth" "hau.nq"\n'])
  assert.equal(passwordAcked, false)

  commander.onLine("SUCCESS: 'Auth' username entered, but not yet verified")
  assert.deepEqual(sent, ['username "Auth" "hau.nq"\n', 'password "Auth" "pass123456"\n'])
  assert.equal(passwordAcked, false)

  commander.onLine("SUCCESS: 'Auth' password entered, but not yet verified")
  assert.equal(passwordAcked, true)
  commander.dispose()
})

test('captures DNS and TLS timeout errors from management >LOG lines and classifies as 500', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vpn-err-test-'))
  const dummy = join(dir, 'dummy.ovpn')
  writeFileSync(dummy, 'synthetic test only')
  try {
    for (const [logLine, pattern] of [
      ['>LOG:1700000000,N,RESOLVE: Cannot resolve host address: vpn.example.com:1194', /^\[500 · Lỗi phía Server\].*DNS/],
      ['>LOG:1700000000,E,TLS Error: TLS key negotiation failed to occur within 60 seconds', /^\[500 · Lỗi phía Server\].*TLS/]
    ] as const) {
      let socket: Socket | undefined
      let connected!: () => void
      const accepted = new Promise<void>((resolve) => { connected = resolve })
      let closedReason = ''
      let closedResolve!: () => void
      const closedDone = new Promise<void>((resolve) => { closedResolve = resolve })
      const server = createServer((peer) => {
        socket = peer
        peer.on('error', () => undefined)
        peer.on('data', () => peer.write('SUCCESS: ok\r\n'))
        connected()
      })
      const session = await startOpenVpnSession(
        'never-executed',
        dummy,
        {
          getCredentials: async () => ({ username: 'demo', passwordWithOtp: 'pass123456' }),
          onConnected: () => undefined,
          onAuthFailed: () => undefined,
          onLog: () => undefined,
          onClosed: (reason) => {
            closedReason = reason
            closedResolve()
          }
        },
        async (port) => {
          await new Promise<void>((resolve) => server.listen(port, '127.0.0.1', resolve))
          return { kind: 'direct', onExit: () => undefined, forceKill: () => socket?.destroy(), lastError: () => null }
        }
      )
      try {
        await accepted
        socket!.write(`${logLine}\r\n`)
        await new Promise((resolve) => setTimeout(resolve, 40))
        socket!.destroy()
        await closedDone
        assert.match(closedReason, pattern)
      } finally {
        await session.disconnect()
        await new Promise<void>((resolve) => server.close(() => resolve()))
      }
    }
  } finally {
    assert.equal(dirname(resolve(dir)), resolve(tmpdir()))
    rmSync(dir, { recursive: true })
  }
})
