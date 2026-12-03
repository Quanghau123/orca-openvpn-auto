import { assert, test } from 'orca/testing'
import { generateTotp, parseTotpInput } from './totp'

// RFC 6238 ASCII "12345678901234567890" in Base32
const RFC_SECRET_B32 = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'

test('generates RFC 6238 TOTP matching standard vector', () => {
  const res = generateTotp(RFC_SECRET_B32, 59_000)
  assert.equal(res.code, '287082')
  assert.equal(res.remainingSec, 1)
})

test('parses otpauth URI with spaces and lowercase base32', () => {
  const params = parseTotpInput(
    `otpauth://totp/Company:hau?secret=${RFC_SECRET_B32.toLowerCase()}&digits=6&period=30`
  )
  assert.equal(params.digits, 6)
  assert.equal(params.period, 30)
  const spaced = generateTotp('gezd gnbv gy3t qojq gezd gnbv gy3t qojq', 59_000)
  assert.equal(spaced.code, '287082')
})

test('rejects invalid base32 secrets and warns clearly on 6-digit codes', () => {
  assert.throws(() => generateTotp('not-valid-secret-!!!', 59_000))
  assert.throws(
    () => generateTotp('514617', 59_000),
    /mã OTP tức thời/
  )
})
