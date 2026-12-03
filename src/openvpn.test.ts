import { createServer } from 'node:net'
import { assert, test } from 'orca/testing'
import {
  connectManagementSocket,
  createManagementCommander,
  parseInteractiveServiceResponse,
  quoteWindowsArg
} from './openvpn'

test('parses OpenVPN Interactive Service success response with PID', () => {
  const res = parseInteractiveServiceResponse('0x00000000\n0x000010f8\nProcess ID\0')
  assert.equal(res.code, 0)
  assert.equal(res.pid, 0x10f8)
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
