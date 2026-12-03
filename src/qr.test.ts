import { deflateSync } from 'node:zlib'
import { assert, test } from 'orca/testing'
import { decodePngRgba, decodeQrFromRgba, extractTotpFromQrText } from './qr'

function crc32(buf: Buffer): number {
  let c = 0xffffffff
  for (const byte of buf) {
    c ^= byte
    for (let k = 0; k < 8; k++) {
      c = (c >>> 1) ^ (c & 1 ? 0xedb88320 : 0)
    }
  }
  return (c ^ 0xffffffff) >>> 0
}

function pngChunk(type: string, data: Buffer): Buffer {
  const len = Buffer.alloc(4)
  len.writeUInt32BE(data.length, 0)
  const typeBuf = Buffer.from(type, 'ascii')
  const crc = Buffer.alloc(4)
  crc.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0)
  return Buffer.concat([len, typeBuf, data, crc])
}

function makeSolidRgbaPng(width: number, height: number, r: number, g: number, b: number, a: number): Buffer {
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])
  const ihdr = Buffer.alloc(13)
  ihdr.writeUInt32BE(width, 0)
  ihdr.writeUInt32BE(height, 4)
  ihdr[8] = 8
  ihdr[9] = 6 // RGBA

  const stride = width * 4
  const raw = Buffer.alloc((stride + 1) * height)
  for (let y = 0; y < height; y++) {
    const rowStart = y * (stride + 1)
    raw[rowStart] = 0 // filter None
    for (let x = 0; x < width; x++) {
      const px = rowStart + 1 + x * 4
      raw[px] = r
      raw[px + 1] = g
      raw[px + 2] = b
      raw[px + 3] = a
    }
  }

  return Buffer.concat([
    sig,
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', deflateSync(raw)),
    pngChunk('IEND', Buffer.alloc(0))
  ])
}

test('decodes valid RGBA PNG into pixel buffer', () => {
  const png = makeSolidRgbaPng(2, 2, 10, 20, 30, 255)
  const img = decodePngRgba(png)
  assert.equal(img.width, 2)
  assert.equal(img.height, 2)
  assert.equal(img.data[0], 10)
  assert.equal(img.data[1], 20)
  assert.equal(img.data[2], 30)
  assert.equal(img.data[3], 255)
})

test('extracts TOTP secret, username, issuer, and preview from otpauth QR text', () => {
  const res = extractTotpFromQrText(
    'otpauth://totp/CompanyVPN:demo.user?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=CompanyVPN&algorithm=SHA1&digits=6&period=30',
    59_000
  )
  assert.equal(res.suggestedUsername, 'demo.user')
  assert.equal(res.issuer, 'CompanyVPN')
  assert.equal(res.algorithm, 'sha1')
  assert.equal(res.digits, 6)
  assert.equal(res.period, 30)
  assert.equal(res.previewCode, '287082')
})

test('rejects non-TOTP QR payloads and blank images clearly', () => {
  assert.throws(() => extractTotpFromQrText('https://example.com'), /không phải mã xác thực TOTP/)
  const blank = decodePngRgba(makeSolidRgbaPng(16, 16, 255, 255, 255, 255))
  assert.throws(() => decodeQrFromRgba(blank), /Không tìm thấy mã QR/)
})
