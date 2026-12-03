import { createHmac } from 'node:crypto'
import type { TotpAlgorithm } from './protocol'

export interface TotpParams {
  secret: string
  digits: number
  period: number
  algorithm: TotpAlgorithm
}

export interface TotpOverrides {
  algorithm?: TotpAlgorithm
  digits?: number
  period?: number
}

export interface TotpResult {
  code: string
  remainingSec: number
}

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'

function decodeBase32(raw: string): Buffer {
  const cleaned = raw.toUpperCase().replace(/[\s-]/g, '').replace(/=+$/, '')
  if (cleaned.length === 0) {
    throw new Error('TOTP secret is empty or not valid Base32.')
  }

  let bits = 0
  let value = 0
  const bytes: number[] = []

  for (const ch of cleaned) {
    const idx = BASE32_ALPHABET.indexOf(ch)
    if (idx === -1) {
      throw new Error(`Invalid Base32 character: ${ch}`)
    }
    value = (value << 5) | idx
    bits += 5
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff)
      bits -= 8
    }
  }

  return Buffer.from(bytes)
}

export function parseTotpInput(raw: string, overrides: TotpOverrides = {}): TotpParams {
  let trimmed = raw.trim().replace(/^["']|["']$/g, '')
  if (!trimmed) {
    throw new Error('TOTP secret is empty.')
  }

  if (/^\d{6,8}$/.test(trimmed)) {
    throw new Error(
      'Bạn đang nhập mã OTP tức thời (6–8 chữ số). Cần nhập khóa gốc Base32 hoặc URI otpauth://... (hoặc đổi Kiểu xác thực sang "Nhập mã OTP thủ công khi kết nối").'
    )
  }

  const otpauthMatch = trimmed.match(/otpauth:\/\/[^\s"']+/i)
  if (otpauthMatch) {
    trimmed = otpauthMatch[0]
  }

  const defaultDigits =
    overrides.digits && Number.isInteger(overrides.digits) && overrides.digits >= 6 && overrides.digits <= 8
      ? overrides.digits
      : 6
  const defaultPeriod =
    overrides.period && Number.isFinite(overrides.period) && overrides.period >= 10 && overrides.period <= 120
      ? Math.round(overrides.period)
      : 30
  const defaultAlg: TotpAlgorithm = overrides.algorithm ?? 'sha1'

  if (!trimmed.toLowerCase().startsWith('otpauth://')) {
    return { secret: trimmed, digits: defaultDigits, period: defaultPeriod, algorithm: defaultAlg }
  }

  const parsed = new URL(trimmed)
  const secret = parsed.searchParams.get('secret') ?? ''
  if (!secret) {
    throw new Error('otpauth URI is missing the secret parameter.')
  }

  const digitsRaw = Number(parsed.searchParams.get('digits') ?? String(defaultDigits))
  const periodRaw = Number(parsed.searchParams.get('period') ?? String(defaultPeriod))
  const algRaw = (parsed.searchParams.get('algorithm') ?? defaultAlg).toLowerCase()

  const algorithm: TotpAlgorithm =
    algRaw === 'sha256' || algRaw === 'sha512' ? algRaw : 'sha1'

  return {
    secret,
    digits: Number.isInteger(digitsRaw) && digitsRaw >= 6 && digitsRaw <= 8 ? digitsRaw : defaultDigits,
    period: Number.isFinite(periodRaw) && periodRaw >= 10 && periodRaw <= 120 ? periodRaw : defaultPeriod,
    algorithm
  }
}

export function generateTotp(
  rawInput: string,
  nowMs: number = Date.now(),
  overrides: TotpOverrides = {}
): TotpResult {
  const params = parseTotpInput(rawInput, overrides)
  const key = decodeBase32(params.secret)
  const epochSec = Math.floor(nowMs / 1000)
  const counter = Math.floor(epochSec / params.period)
  const remainingSec = params.period - (epochSec % params.period)

  const counterBuf = Buffer.alloc(8)
  counterBuf.writeBigUInt64BE(BigInt(counter))

  const digest = createHmac(params.algorithm, key).update(counterBuf).digest()
  const offset = digest[digest.length - 1] & 0x0f
  const binary =
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff)

  const mod = 10 ** params.digits
  const code = String(binary % mod).padStart(params.digits, '0')
  return { code, remainingSec }
}
