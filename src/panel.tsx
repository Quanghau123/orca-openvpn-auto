import {
  atom,
  Badge,
  Button,
  Callout,
  Card,
  Code,
  Collapsible,
  EmptyState,
  Field,
  Heading,
  IconButton,
  Input,
  KeyValue,
  plugin,
  read,
  RelativeTime,
  Row,
  Select,
  Separator,
  set,
  Spinner,
  Stack,
  Switch,
  Text,
  type PanelContext
} from 'orca'
import type {
  AuthCombineMode,
  OtpPreview,
  TotpAlgorithm,
  VpnProfileSummary,
  VpnSnapshot,
  VpnStatusState
} from './protocol'

const snapshotAtom = atom<VpnSnapshot | null>(null)
const formOpenAtom = atom('formOpen', false)
const editingIdAtom = atom<string | null>('editingId', null)
const nameAtom = atom('formName', '')
const ovpnPathAtom = atom('formOvpnPath', '')
const usernameAtom = atom('formUsername', '')
const passwordAtom = atom('')
const totpSecretAtom = atom('')
const authModeAtom = atom<AuthCombineMode>('formAuthMode', 'pass_then_otp')
const totpAlgorithmAtom = atom<TotpAlgorithm>('formTotpAlg', 'sha1')
const totpDigitsAtom = atom('formTotpDigits', '6')
const totpPeriodAtom = atom('formTotpPeriod', '30')
const autoReconnectAtom = atom('formAutoReconnect', true)
const maxRetriesAtom = atom('formMaxRetries', '5')
const retryDelayAtom = atom('formRetryDelay', '5')

const formErrorAtom = atom<string | null>(null)
const formOtpTestAtom = atom<OtpPreview | null>(null)
const qrImagePathAtom = atom('')
const showSecretsAtom = atom(false)
const manualOtpByProfileAtom = atom<Record<string, string>>({})
const actionBusyAtom = atom(false)
const otpPreviewAtom = atom<{ profileName: string; data: OtpPreview } | null>(null)

function stateBadge(state: VpnStatusState): {
  label: string
  tone: 'neutral' | 'accent' | 'success' | 'warning' | 'danger'
} {
  switch (state) {
    case 'connected':
      return { label: 'Đã kết nối', tone: 'success' }
    case 'connecting':
      return { label: 'Đang kết nối...', tone: 'accent' }
    case 'reconnecting':
      return { label: 'Đang tự kết nối lại...', tone: 'warning' }
    case 'error':
      return { label: 'Lỗi kết nối', tone: 'danger' }
    default:
      return { label: 'Đã ngắt', tone: 'neutral' }
  }
}

function openCreateForm(): void {
  set(editingIdAtom, null)
  set(nameAtom, '')
  set(ovpnPathAtom, '')
  set(usernameAtom, '')
  set(passwordAtom, '')
  set(totpSecretAtom, '')
  set(authModeAtom, 'pass_then_otp')
  set(totpAlgorithmAtom, 'sha1')
  set(totpDigitsAtom, '6')
  set(totpPeriodAtom, '30')
  set(autoReconnectAtom, true)
  set(maxRetriesAtom, '5')
  set(retryDelayAtom, '5')
  set(formErrorAtom, null)
  set(formOtpTestAtom, null)
  set(formOpenAtom, true)
}

function openEditForm(profile: VpnProfileSummary): void {
  set(editingIdAtom, profile.id)
  set(nameAtom, profile.name)
  set(ovpnPathAtom, profile.ovpnPath)
  set(usernameAtom, profile.username)
  set(passwordAtom, '')
  set(totpSecretAtom, '')
  set(authModeAtom, profile.authMode)
  set(totpAlgorithmAtom, profile.totpAlgorithm)
  set(totpDigitsAtom, String(profile.totpDigits))
  set(totpPeriodAtom, String(profile.totpPeriod))
  set(autoReconnectAtom, profile.autoReconnect)
  set(maxRetriesAtom, String(profile.maxRetries))
  set(retryDelayAtom, String(profile.retryDelaySec))
  set(formErrorAtom, null)
  set(formOtpTestAtom, null)
  set(formOpenAtom, true)
}

function closeForm(): void {
  set(formOpenAtom, false)
  set(editingIdAtom, null)
  set(passwordAtom, '')
  set(totpSecretAtom, '')
  set(qrImagePathAtom, '')
  set(formErrorAtom, null)
  set(formOtpTestAtom, null)
}

async function importQr(source: { source: 'clipboard' } | { source: 'file'; path: string }): Promise<void> {
  if (read(actionBusyAtom)) return
  set(actionBusyAtom, true)
  set(formErrorAtom, null)
  set(formOtpTestAtom, null)
  try {
    const res = await plugin.request('vpn.decodeQr', source)
    set(totpSecretAtom, res.totpSecret)
    set(totpAlgorithmAtom, res.algorithm)
    set(totpDigitsAtom, String(res.digits))
    set(totpPeriodAtom, String(res.period))
    set(formOtpTestAtom, { code: res.previewCode, remainingSec: res.remainingSec })
    if (!read(usernameAtom).trim() && res.suggestedUsername) {
      set(usernameAtom, res.suggestedUsername)
    }
    if (!read(nameAtom).trim() && res.issuer) {
      set(nameAtom, res.issuer)
    }
  } catch (err) {
    set(formErrorAtom, err instanceof Error ? err.message : String(err))
  } finally {
    set(actionBusyAtom, false)
  }
}

async function testFormTotp(): Promise<void> {
  set(formErrorAtom, null)
  set(formOtpTestAtom, null)
  try {
    const res = await plugin.request('vpn.testTotp', {
      totpSecret: read(totpSecretAtom),
      algorithm: read(totpAlgorithmAtom),
      digits: Number(read(totpDigitsAtom)) || 6,
      period: Number(read(totpPeriodAtom)) || 30
    })
    set(formOtpTestAtom, res)
  } catch (err) {
    set(formErrorAtom, err instanceof Error ? err.message : String(err))
  }
}

async function saveProfile(): Promise<void> {
  if (read(actionBusyAtom)) return
  set(actionBusyAtom, true)
  set(formErrorAtom, null)
  try {
    const editingId = read(editingIdAtom)
    const password = read(passwordAtom)
    const totpSecret = read(totpSecretAtom)
    const payload = {
      ...(editingId ? { id: editingId } : {}),
      name: read(nameAtom),
      ovpnPath: read(ovpnPathAtom),
      username: read(usernameAtom),
      ...(password ? { password } : {}),
      ...(totpSecret ? { totpSecret } : {}),
      authMode: read(authModeAtom),
      totpAlgorithm: read(totpAlgorithmAtom),
      totpDigits: Number(read(totpDigitsAtom)) || 6,
      totpPeriod: Number(read(totpPeriodAtom)) || 30,
      autoReconnect: read(autoReconnectAtom),
      maxRetries: Number(read(maxRetriesAtom)) || 5,
      retryDelaySec: Number(read(retryDelayAtom)) || 5
    }
    const next = await plugin.request('vpn.saveProfile', payload)
    set(snapshotAtom, next)
    closeForm()
  } catch (err) {
    set(formErrorAtom, err instanceof Error ? err.message : String(err))
  } finally {
    set(actionBusyAtom, false)
  }
}

async function connectProfile(id: string): Promise<void> {
  if (read(actionBusyAtom)) return
  set(actionBusyAtom, true)
  try {
    const manualOtp = read(manualOtpByProfileAtom)[id]?.trim()
    const next = await plugin.request('vpn.connect', {
      id,
      ...(manualOtp ? { oneTimeOtp: manualOtp } : {})
    })
    set(snapshotAtom, next)
  } finally {
    set(actionBusyAtom, false)
  }
}

async function disconnectVpn(): Promise<void> {
  if (read(actionBusyAtom)) return
  set(actionBusyAtom, true)
  try {
    const next = await plugin.request('vpn.disconnect')
    set(snapshotAtom, next)
  } finally {
    set(actionBusyAtom, false)
  }
}

async function deleteProfile(id: string): Promise<void> {
  if (read(actionBusyAtom)) return
  set(actionBusyAtom, true)
  try {
    const next = await plugin.request('vpn.deleteProfile', { id })
    set(snapshotAtom, next)
    if (read(editingIdAtom) === id) {
      closeForm()
    }
  } finally {
    set(actionBusyAtom, false)
  }
}

async function previewOtp(profile: VpnProfileSummary): Promise<void> {
  const data = await plugin.request('vpn.previewOtp', { id: profile.id })
  if (!data) {
    set(otpPreviewAtom, null)
    return
  }
  set(otpPreviewAtom, { profileName: profile.name, data })
}

async function redetectBinary(): Promise<void> {
  const next = await plugin.request('vpn.redetectBinary')
  set(snapshotAtom, next)
}

function formatLogTime(ms: number): string {
  const d = new Date(ms)
  const hh = String(d.getHours()).padStart(2, '0')
  const mm = String(d.getMinutes()).padStart(2, '0')
  const ss = String(d.getSeconds()).padStart(2, '0')
  return `${hh}:${mm}:${ss}`
}

export function setup(ctx: PanelContext): void {
  ctx.subscriptions.push(plugin.on('vpn.snapshot', (next) => set(snapshotAtom, next)))
  void plugin.request('vpn.getSnapshot').then((next) => set(snapshotAtom, next))
}

export default function Panel() {
  const snap = read(snapshotAtom)
  if (!snap) {
    return (
      <Row gap="sm" align="center">
        <Spinner label="Đang tải VPN Auto" labelHidden />
        <Text muted size="sm">
          Đang tải trạng thái VPN...
        </Text>
      </Row>
    )
  }

  const badge = stateBadge(snap.state)
  const isBusy = read(actionBusyAtom)
  const isFormOpen = read(formOpenAtom)
  const editingId = read(editingIdAtom)
  const formError = read(formErrorAtom)
  const formOtpTest = read(formOtpTestAtom)
  const showSecrets = read(showSecretsAtom)
  const manualOtpMap = read(manualOtpByProfileAtom)
  const otpPreview = read(otpPreviewAtom)
  const authMode = read(authModeAtom)
  const totpDraft = read(totpSecretAtom).trim()
  const looksLikeOneTimeCode = /^\d{6,8}$/.test(totpDraft)
  const isRunning =
    snap.state === 'connected' || snap.state === 'connecting' || snap.state === 'reconnecting'

  const kvItems: { label: string; value: string }[] = []
  if (snap.activeProfileName) {
    kvItems.push({ label: 'Profile', value: snap.activeProfileName })
  }
  if (snap.vpnIp) {
    kvItems.push({ label: 'IP VPN', value: snap.vpnIp })
  }
  if (snap.retryCount > 0) {
    kvItems.push({ label: 'Thử lại', value: `${snap.retryCount}` })
  }

  return (
    <Stack gap="md">
      <Row justify="between" align="center">
        <Heading level={2}>VPN Auto</Heading>
        <Badge tone={badge.tone}>{badge.label}</Badge>
      </Row>

      {snap.binaryKind === 'missing' ? (
        <Callout tone="warning" title="Chưa thấy OpenVPN CLI" icon="warning">
          <Stack gap="xs">
            <Text size="xs">
              Cài OpenVPN Community gọn nhẹ cho {snap.installHints.primary.os}:
            </Text>
            <Code block>{snap.installHints.primary.command}</Code>
            <Collapsible title="Lệnh cho hệ điều hành khác" defaultOpen={false}>
              <Stack gap="xs">
                {snap.installHints.others.map((hint) => (
                  <Stack key={hint.os} gap="none">
                    <Text size="xs" weight="medium">
                      {hint.os}
                    </Text>
                    <Code block>{hint.command}</Code>
                  </Stack>
                ))}
              </Stack>
            </Collapsible>
            <Row gap="xs">
              <Button size="xs" variant="outline" icon="refresh" onPress={redetectBinary}>
                Kiểm tra lại
              </Button>
            </Row>
          </Stack>
        </Callout>
      ) : null}

      {snap.lastError ? (
        <Callout tone="danger" title="Lỗi gần nhất" icon="error">
          <Text size="xs">{snap.lastError}</Text>
        </Callout>
      ) : null}

      {(kvItems.length > 0 || snap.connectedAt !== null || snap.lastReconnectAt !== null) && (
        <Card>
          <Stack gap="xs">
            {kvItems.length > 0 ? <KeyValue items={kvItems} /> : null}
            {snap.connectedAt !== null ? (
              <Text size="xs" muted>
                Đã kết nối: <RelativeTime at={snap.connectedAt} />
              </Text>
            ) : null}
            {snap.lastReconnectAt !== null ? (
              <Text size="xs" muted>
                Tự đăng nhập lại gần nhất: <RelativeTime at={snap.lastReconnectAt} />
              </Text>
            ) : null}
            {isRunning ? (
              <Row gap="xs">
                <Button
                  size="sm"
                  tone="danger"
                  variant="outline"
                  icon="stop"
                  disabled={isBusy}
                  onPress={disconnectVpn}
                >
                  Ngắt kết nối
                </Button>
              </Row>
            ) : null}
          </Stack>
        </Card>
      )}

      {otpPreview ? (
        <Callout tone="accent" title={`TOTP Authenticator (${otpPreview.profileName})`} icon="check">
          <Row justify="between" align="center">
            <Text size="sm" weight="semibold">
              <Code>{otpPreview.data.code}</Code> (hiệu lực còn {otpPreview.data.remainingSec}s)
            </Text>
            <Button size="xs" variant="ghost" onPress={() => set(otpPreviewAtom, null)}>
              Ẩn
            </Button>
          </Row>
        </Callout>
      ) : null}

      <Row justify="between" align="center">
        <Heading level={3}>Danh sách Profile</Heading>
        {!isFormOpen ? (
          <Button size="xs" icon="add" variant="outline" onPress={openCreateForm}>
            Thêm profile
          </Button>
        ) : null}
      </Row>

      {snap.profiles.length === 0 && !isFormOpen ? (
        <EmptyState
          icon="globe"
          title="Chưa có profile VPN"
          description="Thêm file .ovpn, username, password tĩnh và TOTP Secret để tự động sinh OTP và kết nối."
        />
      ) : null}

      {snap.profiles.map((p) => {
        const isActive = snap.activeProfileId === p.id && isRunning
        return (
          <Card key={p.id} title={p.name} description={`${p.username} · ${p.ovpnPath}`}>
            <Stack gap="xs">
              <Row gap="xs" wrap>
                <Badge tone={p.hasPassword ? 'success' : 'warning'}>
                  {p.hasPassword ? 'Đã lưu pass' : 'Thiếu pass'}
                </Badge>
                <Badge tone={p.hasTotpSecret || p.authMode === 'password_only' || p.authMode === 'prompt_otp' ? 'success' : 'neutral'}>
                  {p.authMode === 'password_only'
                    ? 'Chỉ Password'
                    : p.authMode === 'prompt_otp'
                      ? 'OTP thủ công'
                      : p.hasTotpSecret
                        ? 'Có TOTP'
                        : 'Chưa có TOTP'}
                </Badge>
                <Badge tone={p.autoReconnect && p.authMode !== 'prompt_otp' ? 'accent' : 'neutral'}>
                  {p.authMode === 'prompt_otp'
                    ? 'Không tự reconnect'
                    : p.autoReconnect
                      ? `Auto-reconnect (${p.maxRetries}x)`
                      : 'Thủ công'}
                </Badge>
              </Row>
              {p.authMode === 'prompt_otp' && !isActive ? (
                <Field label="Mã OTP 6 số hiện tại">
                  <Input
                    label="Mã OTP 6 số"
                    labelHidden
                    placeholder="Nhập mã 6 số (VD: 514617)"
                    value={manualOtpMap[p.id] ?? ''}
                    onChange={(v) =>
                      set(manualOtpByProfileAtom, { ...read(manualOtpByProfileAtom), [p.id]: v })
                    }
                  />
                </Field>
              ) : null}
              <Row gap="xs" wrap>
                {isActive ? (
                  <Button
                    size="xs"
                    tone="danger"
                    variant="outline"
                    icon="stop"
                    disabled={isBusy}
                    onPress={disconnectVpn}
                  >
                    Ngắt
                  </Button>
                ) : (
                  <Button
                    size="xs"
                    tone="accent"
                    icon="play"
                    disabled={isBusy || snap.binaryKind === 'missing'}
                    onPress={() => connectProfile(p.id)}
                  >
                    Kết nối
                  </Button>
                )}
                {p.hasTotpSecret ? (
                  <Button size="xs" variant="ghost" onPress={() => previewOtp(p)}>
                    Xem OTP
                  </Button>
                ) : null}
                <IconButton
                  icon="edit"
                  label="Sửa profile"
                  size="xs"
                  variant="ghost"
                  onPress={() => openEditForm(p)}
                />
                <IconButton
                  icon="delete"
                  label="Xóa profile"
                  size="xs"
                  variant="ghost"
                  tone="danger"
                  onPress={() => deleteProfile(p.id)}
                />
              </Row>
            </Stack>
          </Card>
        )
      })}

      {isFormOpen ? (
        <Card
          title={editingId ? 'Sửa profile VPN' : 'Thêm profile VPN mới'}
          description="Mật khẩu và khóa TOTP được mã hóa qua Windows Credential Manager; plugin tự sinh mã OTP nội bộ."
        >
          <Stack gap="sm">
            {formError ? (
              <Callout tone="danger" title="Không hợp lệ">
                <Text size="xs">{formError}</Text>
              </Callout>
            ) : null}
            <Field label="Tên hiển thị" required>
              <Input
                label="Tên hiển thị"
                labelHidden
                placeholder="VD: VPN Công ty"
                value={read(nameAtom)}
                onChange={(v) => set(nameAtom, v)}
              />
            </Field>
            <Field label="Đường dẫn file .ovpn" required>
              <Input
                label="Đường dẫn file .ovpn"
                labelHidden
                placeholder="C:\\Users\\...\\company.ovpn"
                value={read(ovpnPathAtom)}
                onChange={(v) => set(ovpnPathAtom, v)}
              />
            </Field>
            <Field label="Username" required>
              <Input
                label="Username"
                labelHidden
                placeholder="username"
                value={read(usernameAtom)}
                onChange={(v) => set(usernameAtom, v)}
              />
            </Field>
            <Field
              label="Password tĩnh"
              required={!editingId}
              description={editingId ? 'Để trống nếu giữ nguyên mật khẩu đã lưu.' : undefined}
            >
              <Input
                label="Password tĩnh"
                labelHidden
                type={showSecrets ? 'text' : 'password'}
                placeholder={editingId ? '•••••••• (giữ nguyên nếu để trống)' : 'Nhập password tĩnh'}
                value={read(passwordAtom)}
                onChange={(v) => set(passwordAtom, v)}
              />
            </Field>
            <Field label="Kiểu xác thực">
              <Select
                label="Kiểu xác thực"
                labelHidden
                value={authMode}
                options={[
                  { value: 'pass_then_otp', label: 'Password + TOTP tự động (khuyên dùng)' },
                  { value: 'otp_then_pass', label: 'TOTP + Password tự động' },
                  { value: 'prompt_otp', label: 'Nhập tay mã OTP 6 số khi kết nối (chưa cần Secret)' },
                  { value: 'password_only', label: 'Chỉ dùng Password (không OTP)' }
                ]}
                onChange={(v) => set(authModeAtom, v as AuthCombineMode)}
              />
            </Field>
            <Switch
              label="Hiện mật khẩu & khóa TOTP khi nhập"
              checked={showSecrets}
              onChange={(checked) => set(showSecretsAtom, checked)}
            />
            {authMode === 'pass_then_otp' || authMode === 'otp_then_pass' ? (
              <Stack gap="sm">
                <Card
                  title="Nhập nhanh từ ảnh mã QR"
                  description="Chụp ảnh / Copy ảnh QR công ty cấp rồi bấm Dán từ Clipboard, hoặc nhập đường dẫn file ảnh (.png, .jpg)."
                >
                  <Stack gap="xs">
                    <Row gap="xs" wrap>
                      <Button
                        size="xs"
                        tone="accent"
                        variant="outline"
                        disabled={isBusy}
                        onPress={() => importQr({ source: 'clipboard' })}
                      >
                        Dán QR từ Clipboard
                      </Button>
                    </Row>
                    <Row gap="xs" align="center">
                      <Input
                        label="Đường dẫn file ảnh QR"
                        labelHidden
                        placeholder="C:\\Users\\...\\qr.png"
                        value={read(qrImagePathAtom)}
                        onChange={(v) => set(qrImagePathAtom, v)}
                      />
                      <Button
                        size="xs"
                        variant="outline"
                        disabled={isBusy || !read(qrImagePathAtom).trim()}
                        onPress={() => importQr({ source: 'file', path: read(qrImagePathAtom) })}
                      >
                        Đọc file QR
                      </Button>
                    </Row>
                  </Stack>
                </Card>
                <Field
                  label="TOTP Secret (Authenticator)"
                  description="Dán khóa gốc Base32 (VD: JBSWY3DPEHPK3PXP) hoặc URI otpauth://totp/... — không phải mã 6 số đang nhảy."
                  error={
                    looksLikeOneTimeCode
                      ? 'Bạn đang nhập mã 6–8 số tức thời (hết hạn sau 30s). Hãy dán khóa gốc Base32 / otpauth://... hoặc đổi Kiểu xác thực sang "Nhập tay mã OTP 6 số".'
                      : undefined
                  }
                >
                  <Input
                    label="TOTP Secret"
                    labelHidden
                    type={showSecrets ? 'text' : 'password'}
                    invalid={looksLikeOneTimeCode}
                    placeholder={
                      editingId
                        ? 'Để trống nếu giữ nguyên khóa TOTP đã lưu'
                        : 'Base32 secret hoặc otpauth://totp/...'
                    }
                    value={read(totpSecretAtom)}
                    onChange={(v) => set(totpSecretAtom, v)}
                  />
                </Field>
                {totpDraft.length > 0 ? (
                  <Row gap="xs" align="center" wrap>
                    <Button size="xs" variant="outline" onPress={testFormTotp}>
                      Thử sinh mã OTP
                    </Button>
                    {formOtpTest ? (
                      <Text size="xs" tone="success" weight="semibold">
                        Mã hiện tại: <Code>{formOtpTest.code}</Code> (còn {formOtpTest.remainingSec}s)
                      </Text>
                    ) : null}
                  </Row>
                ) : null}
                <Collapsible title="Cấu hình TOTP nâng cao (mặc định SHA1 · 6 số · 30s)" defaultOpen={false}>
                  <Stack gap="xs">
                    <Field label="Thuật toán Hash">
                      <Select
                        label="Thuật toán Hash"
                        labelHidden
                        value={read(totpAlgorithmAtom)}
                        options={[
                          { value: 'sha1', label: 'SHA-1 (chuẩn mặc định)' },
                          { value: 'sha256', label: 'SHA-256' },
                          { value: 'sha512', label: 'SHA-512' }
                        ]}
                        onChange={(v) => set(totpAlgorithmAtom, v as TotpAlgorithm)}
                      />
                    </Field>
                    <Row gap="sm">
                      <Field label="Số chữ số (6–8)">
                        <Input
                          label="Số chữ số"
                          labelHidden
                          value={read(totpDigitsAtom)}
                          onChange={(v) => set(totpDigitsAtom, v)}
                        />
                      </Field>
                      <Field label="Chu kỳ giây (30)">
                        <Input
                          label="Chu kỳ giây"
                          labelHidden
                          value={read(totpPeriodAtom)}
                          onChange={(v) => set(totpPeriodAtom, v)}
                        />
                      </Field>
                    </Row>
                  </Stack>
                </Collapsible>
              </Stack>
            ) : null}
            <Switch
              label="Tự động đăng nhập lại khi hết hạn / rớt mạng"
              checked={read(autoReconnectAtom)}
              onChange={(checked) => set(autoReconnectAtom, checked)}
            />
            <Row gap="sm">
              <Field label="Thử lại tối đa (lần)">
                <Input
                  label="Thử lại tối đa"
                  labelHidden
                  value={read(maxRetriesAtom)}
                  onChange={(v) => set(maxRetriesAtom, v)}
                />
              </Field>
              <Field label="Chờ mỗi lần (giây)">
                <Input
                  label="Chờ mỗi lần"
                  labelHidden
                  value={read(retryDelayAtom)}
                  onChange={(v) => set(retryDelayAtom, v)}
                />
              </Field>
            </Row>
            <Row gap="xs">
              <Button size="sm" tone="accent" disabled={isBusy} onPress={saveProfile}>
                Lưu profile
              </Button>
              <Button size="sm" variant="ghost" onPress={closeForm}>
                Hủy
              </Button>
            </Row>
          </Stack>
        </Card>
      ) : null}

      <Separator />

      <Collapsible title={`Nhật ký (${snap.logs.length})`} defaultOpen={false}>
        {snap.logs.length === 0 ? (
          <Text size="xs" muted>
            Chưa có nhật ký nào.
          </Text>
        ) : (
          <Stack gap="xs">
            {snap.logs.map((entry, idx) => (
              <Text
                key={`${entry.at}-${idx}`}
                size="xs"
                tone={
                  entry.level === 'error'
                    ? 'danger'
                    : entry.level === 'warn'
                      ? 'warning'
                      : 'neutral'
                }
              >
                [{formatLogTime(entry.at)}] {entry.message}
              </Text>
            ))}
          </Stack>
        )}
      </Collapsible>
    </Stack>
  )
}
