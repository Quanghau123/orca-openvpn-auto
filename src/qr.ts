import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { inflateSync } from 'node:zlib'
import type { QrImportResult, TotpAlgorithm } from './protocol'
import { generateTotp, parseTotpInput } from './totp'

const require = createRequire(import.meta.url)
const jsQR = require('./vendor/jsqr.cjs') as typeof import('./vendor/jsqr').default

export interface RgbaImage {
  width: number
  height: number
  data: Uint8ClampedArray
}

function paethPredictor(a: number, b: number, c: number): number {
  const p = a + b - c
  const pa = Math.abs(p - a)
  const pb = Math.abs(p - b)
  const pc = Math.abs(p - c)
  if (pa <= pb && pa <= pc) return a
  if (pb <= pc) return b
  return c
}

export function decodePngRgba(buf: Buffer): RgbaImage {
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])
  if (buf.length < 24 || !buf.subarray(0, 8).equals(sig)) {
    throw new Error('Không phải file PNG hợp lệ.')
  }

  let offset = 8
  let width = 0
  let height = 0
  let bitDepth = 0
  let colorType = 0
  let palette: Buffer | null = null
  const idatChunks: Buffer[] = []

  while (offset + 8 <= buf.length) {
    const length = buf.readUInt32BE(offset)
    const type = buf.subarray(offset + 4, offset + 8).toString('ascii')
    const dataStart = offset + 8
    const dataEnd = dataStart + length
    if (dataEnd + 4 > buf.length) break
    const chunkData = buf.subarray(dataStart, dataEnd)

    if (type === 'IHDR') {
      width = chunkData.readUInt32BE(0)
      height = chunkData.readUInt32BE(4)
      bitDepth = chunkData[8]
      colorType = chunkData[9]
      const interlace = chunkData[12]
      if (bitDepth !== 8 || interlace !== 0) {
        throw new Error('PNG chưa hỗ trợ bit depth != 8 hoặc interlaced.')
      }
    } else if (type === 'PLTE') {
      palette = chunkData
    } else if (type === 'IDAT') {
      idatChunks.push(chunkData)
    } else if (type === 'IEND') {
      break
    }
    offset = dataEnd + 4
  }

  const channelsMap: Record<number, number> = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 }
  const bpp = channelsMap[colorType]
  if (!width || !height || !bpp || idatChunks.length === 0) {
    throw new Error('File PNG thiếu thông tin ảnh hợp lệ.')
  }

  const raw = inflateSync(Buffer.concat(idatChunks))
  const stride = width * bpp
  const decoded = new Uint8Array(height * stride)

  for (let y = 0; y < height; y++) {
    const inRowStart = y * (stride + 1)
    const filter = raw[inRowStart]
    const outRowStart = y * stride
    const prevRowStart = (y - 1) * stride

    for (let x = 0; x < stride; x++) {
      const val = raw[inRowStart + 1 + x]
      const a = x >= bpp ? decoded[outRowStart + x - bpp] : 0
      const b = y > 0 ? decoded[prevRowStart + x] : 0
      const c = y > 0 && x >= bpp ? decoded[prevRowStart + x - bpp] : 0

      let recon = val
      if (filter === 1) recon = (val + a) & 0xff
      else if (filter === 2) recon = (val + b) & 0xff
      else if (filter === 3) recon = (val + ((a + b) >> 1)) & 0xff
      else if (filter === 4) recon = (val + paethPredictor(a, b, c)) & 0xff
      decoded[outRowStart + x] = recon
    }
  }

  const rgba = new Uint8ClampedArray(width * height * 4)
  for (let i = 0; i < width * height; i++) {
    const dst = i * 4
    if (colorType === 6) {
      const src = i * 4
      rgba[dst] = decoded[src]
      rgba[dst + 1] = decoded[src + 1]
      rgba[dst + 2] = decoded[src + 2]
      rgba[dst + 3] = decoded[src + 3]
    } else if (colorType === 2) {
      const src = i * 3
      rgba[dst] = decoded[src]
      rgba[dst + 1] = decoded[src + 1]
      rgba[dst + 2] = decoded[src + 2]
      rgba[dst + 3] = 255
    } else if (colorType === 0) {
      const g = decoded[i]
      rgba[dst] = g
      rgba[dst + 1] = g
      rgba[dst + 2] = g
      rgba[dst + 3] = 255
    } else if (colorType === 4) {
      const src = i * 2
      const g = decoded[src]
      rgba[dst] = g
      rgba[dst + 1] = g
      rgba[dst + 2] = g
      rgba[dst + 3] = decoded[src + 1]
    } else if (colorType === 3) {
      const pIdx = decoded[i] * 3
      if (!palette || pIdx + 2 >= palette.length) {
        throw new Error('PNG thiếu bảng màu PLTE hợp lệ.')
      }
      rgba[dst] = palette[pIdx]
      rgba[dst + 1] = palette[pIdx + 1]
      rgba[dst + 2] = palette[pIdx + 2]
      rgba[dst + 3] = 255
    }
  }

  return { width, height, data: rgba }
}

function readImageViaWindows(source: { kind: 'clipboard' } | { kind: 'file'; path: string }): RgbaImage {
  const loadBitmapLine =
    source.kind === 'clipboard'
      ? '$img = [System.Windows.Forms.Clipboard]::GetImage(); if (-not $img) { Write-Error "NO_CLIPBOARD_IMAGE"; exit 2 }'
      : `$p = [Environment]::GetEnvironmentVariable("ORCA_QR_IMG_PATH"); if (-not (Test-Path -LiteralPath $p)) { Write-Error "FILE_NOT_FOUND"; exit 3 }; $img = [System.Drawing.Image]::FromFile($p)`

  const psScript = [
    'Add-Type -AssemblyName System.Drawing,System.Windows.Forms',
    loadBitmapLine,
    '$bmp = New-Object System.Drawing.Bitmap($img.Width, $img.Height, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)',
    '$g = [System.Drawing.Graphics]::FromImage($bmp)',
    '$g.DrawImage($img, 0, 0, $img.Width, $img.Height)',
    '$g.Dispose(); $img.Dispose()',
    '$rect = New-Object System.Drawing.Rectangle(0, 0, $bmp.Width, $bmp.Height)',
    '$bits = $bmp.LockBits($rect, [System.Drawing.Imaging.ImageLockMode]::ReadOnly, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)',
    '$bytes = New-Object byte[] ($bmp.Width * $bmp.Height * 4)',
    '[System.Runtime.InteropServices.Marshal]::Copy($bits.Scan0, $bytes, 0, $bytes.Length)',
    '$bmp.UnlockBits($bits)',
    '$header = [BitConverter]::GetBytes([int]$bmp.Width) + [BitConverter]::GetBytes([int]$bmp.Height)',
    '$bmp.Dispose()',
    '[Convert]::ToBase64String($header + $bytes)'
  ].join('; ')

  const res = spawnSync('powershell.exe', ['-NoProfile', '-STA', '-Command', psScript], {
    encoding: 'utf8',
    windowsHide: true,
    env: {
      ...process.env,
      ...(source.kind === 'file' ? { ORCA_QR_IMG_PATH: source.path } : {})
    },
    maxBuffer: 64 * 1024 * 1024
  })

  if (res.status !== 0) {
    const errText = `${res.stderr ?? ''}${res.stdout ?? ''}`
    if (errText.includes('NO_CLIPBOARD_IMAGE')) {
      throw new Error(
        'Clipboard hiện không có ảnh. Hãy chụp màn hình hoặc Copy ảnh mã QR trước rồi bấm lại.'
      )
    }
    if (errText.includes('FILE_NOT_FOUND')) {
      throw new Error('Không tìm thấy file ảnh QR theo đường dẫn đã nhập.')
    }
    throw new Error(`Không đọc được ảnh QR: ${errText.trim() || `exit ${res.status}`}`)
  }

  const raw = Buffer.from((res.stdout ?? '').trim(), 'base64')
  if (raw.length < 8) {
    throw new Error('Dữ liệu ảnh đọc từ Windows không hợp lệ.')
  }
  const width = raw.readInt32LE(0)
  const height = raw.readInt32LE(4)
  const bgra = raw.subarray(8)
  if (bgra.length < width * height * 4) {
    throw new Error('Kích thước pixel ảnh không khớp.')
  }

  const rgba = new Uint8ClampedArray(width * height * 4)
  for (let i = 0; i < width * height * 4; i += 4) {
    rgba[i] = bgra[i + 2]
    rgba[i + 1] = bgra[i + 1]
    rgba[i + 2] = bgra[i]
    rgba[i + 3] = bgra[i + 3]
  }
  return { width, height, data: rgba }
}

export function decodeQrFromRgba(image: RgbaImage): string {
  const result = jsQR(image.data, image.width, image.height, {
    inversionAttempts: 'attemptBoth'
  })
  if (!result || !result.data) {
    throw new Error(
      'Không tìm thấy mã QR trong ảnh. Hãy cắt gọn sát khung QR rõ nét hơn rồi thử lại.'
    )
  }
  return result.data.trim()
}

export function extractTotpFromQrText(qrText: string, nowMs: number = Date.now()): QrImportResult {
  const trimmed = qrText.trim()
  if (!trimmed) {
    throw new Error('Mã QR rỗng.')
  }

  let params: ReturnType<typeof parseTotpInput>
  let preview: ReturnType<typeof generateTotp>
  try {
    params = parseTotpInput(trimmed)
    preview = generateTotp(trimmed, nowMs)
  } catch {
    throw new Error('Mã QR này không phải mã xác thực TOTP (cần dạng otpauth://totp/... hoặc Base32).')
  }

  let suggestedUsername: string | undefined
  let issuer: string | undefined
  if (trimmed.toLowerCase().startsWith('otpauth://')) {
    try {
      const parsed = new URL(trimmed)
      const label = decodeURIComponent(parsed.pathname.replace(/^\/+/, ''))
      const colonIdx = label.indexOf(':')
      if (colonIdx >= 0) {
        issuer = label.slice(0, colonIdx).trim() || undefined
        suggestedUsername = label.slice(colonIdx + 1).trim() || undefined
      } else if (label) {
        suggestedUsername = label.trim()
      }
      const issuerParam = parsed.searchParams.get('issuer')?.trim()
      if (issuerParam) issuer = issuerParam
    } catch {
      // Ignore optional label extraction errors.
    }
  }

  return {
    totpSecret: trimmed,
    algorithm: params.algorithm as TotpAlgorithm,
    digits: params.digits,
    period: params.period,
    previewCode: preview.code,
    remainingSec: preview.remainingSec,
    ...(suggestedUsername ? { suggestedUsername } : {}),
    ...(issuer ? { issuer } : {})
  }
}

export function readAndDecodeQr(
  source: { source: 'clipboard' } | { source: 'file'; path: string },
  nowMs: number = Date.now()
): QrImportResult {
  let image: RgbaImage
  if (source.source === 'file') {
    const cleanPath = source.path.trim().replace(/^["']|["']$/g, '')
    if (!cleanPath || !existsSync(cleanPath)) {
      throw new Error('Không tìm thấy file ảnh QR theo đường dẫn đã nhập.')
    }
    if (cleanPath.toLowerCase().endsWith('.png')) {
      try {
        image = decodePngRgba(readFileSync(cleanPath))
      } catch {
        if (process.platform !== 'win32') {
          throw new Error('Không đọc được định dạng PNG này.')
        }
        image = readImageViaWindows({ kind: 'file', path: cleanPath })
      }
    } else if (process.platform === 'win32') {
      image = readImageViaWindows({ kind: 'file', path: cleanPath })
    } else {
      throw new Error('Trên hệ điều hành này hiện hỗ trợ file .png.')
    }
  } else if (process.platform === 'win32') {
    image = readImageViaWindows({ kind: 'clipboard' })
  } else {
    throw new Error('Đọc ảnh QR từ Clipboard hiện hỗ trợ trên Windows; hãy chọn đường dẫn file .png.')
  }

  const text = decodeQrFromRgba(image)
  return extractTotpFromQrText(text, nowMs)
}
