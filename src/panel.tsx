// Inactive components reference retained for picker regression comparison during HTML migration.
// The manifest registers panel/index.html; current UI behavior lives in html-panel.ts.
import {
  atom,
  Badge,
  Box,
  Button,
  Callout,
  Card,
  Checkbox,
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
  Tab,
  Tabs,
  Text,
  type PanelContext
} from 'orca'
import {
  authModeToFlags,
  describeAuthFlags,
  flagsToAuthMode,
  describePickerError,
  PICKER_REQUEST_TIMEOUT_MS,
  type FilePickerKind,
  type AuthFlags,
  type OtpPreview,
  type TotpAlgorithm,
  type VpnProfileSummary,
  type VpnSnapshot,
  type VpnStatusState
} from './protocol'

const snapshotAtom = atom<VpnSnapshot | null>(null)
const activeTabAtom = atom('activeTab', 'profiles')
const formOpenAtom = atom('formOpen', false)
const editingIdAtom = atom<string | null>('editingId', null)
const nameAtom = atom('formName', '')
const ovpnPathAtom = atom('formOvpnPath', '')
const usernameAtom = atom('formUsername', '')
const passwordAtom = atom('')
const totpSecretAtom = atom('')

const usePasswordAtom = atom('formUsePassword', true)
const useOtpAtom = atom('formUseOtp', true)
const autoTotpAtom = atom('formAutoTotp', true)

const totpAlgorithmAtom = atom<TotpAlgorithm>('formTotpAlg', 'sha1')
const totpDigitsAtom = atom('formTotpDigits', '6')
const totpPeriodAtom = atom('formTotpPeriod', '30')
const autoReconnectAtom = atom('formAutoReconnect', true)
const cooldownDelayAtom = atom('formCooldownDelay', '120')

const formErrorAtom = atom<string | null>(null)
const formOtpTestAtom = atom<OtpPreview | null>(null)
const qrImagePathAtom = atom('')
const showSecretsAtom = atom(false)
const manualOtpByProfileAtom = atom<Record<string, string>>({})
const actionBusyAtom = atom(false)
const pickerKindAtom = atom<FilePickerKind | null>(null)
const pickerErrorAtom = atom<{ kind: FilePickerKind; message: string } | null>(null)
let pickerRequest: AbortController | null = null
const otpPreviewAtom = atom<{ profileName: string; data: OtpPreview } | null>(null)

function readFormAuthFlags(): AuthFlags {
  return {
    usePassword: read(usePasswordAtom),
    useOtp: read(useOtpAtom),
    autoTotp: read(autoTotpAtom),
    otpFirst: false
  }
}

function stateBadge(
  state: VpnStatusState,
  cooldownUntil: number | null
): {
  label: string
  tone: 'neutral' | 'accent' | 'success' | 'warning' | 'danger'
} {
  if (state === 'reconnecting' && cooldownUntil !== null) {
    return { label: 'Nghỉ chống spam...', tone: 'warning' }
  }
  switch (state) {
    case 'connected':
      return { label: 'Đã kết nối', tone: 'success' }
    case 'connecting':
      return { label: 'Đang kết nối...', tone: 'accent' }
    case 'reconnecting':
      return { label: 'Đang thử lại...', tone: 'warning' }
    case 'error':
      return { label: 'Lỗi kết nối', tone: 'danger' }
    default:
      return { label: 'Đã ngắt', tone: 'neutral' }
  }
}

function openCreateForm(): void {
  set(pickerErrorAtom, null)
  set(editingIdAtom, null)
  set(nameAtom, '')
  set(ovpnPathAtom, '')
  set(usernameAtom, '')
  set(passwordAtom, '')
  set(totpSecretAtom, '')
  set(usePasswordAtom, true)
  set(useOtpAtom, true)
  set(autoTotpAtom, true)
  set(totpAlgorithmAtom, 'sha1')
  set(totpDigitsAtom, '6')
  set(totpPeriodAtom, '30')
  set(autoReconnectAtom, true)
  set(cooldownDelayAtom, '120')
  set(formErrorAtom, null)
  set(formOtpTestAtom, null)
  set(formOpenAtom, true)
}

function openEditForm(profile: VpnProfileSummary): void {
  set(pickerErrorAtom, null)
  const fallbackFlags = authModeToFlags(profile.authMode)
  set(editingIdAtom, profile.id)
  set(nameAtom, profile.name)
  set(ovpnPathAtom, profile.ovpnPath)
  set(usernameAtom, profile.username)
  set(passwordAtom, '')
  set(totpSecretAtom, '')
  set(usePasswordAtom, profile.usePassword ?? fallbackFlags.usePassword)
  set(useOtpAtom, profile.useOtp ?? fallbackFlags.useOtp)
  set(autoTotpAtom, profile.autoTotp ?? fallbackFlags.autoTotp)
  set(totpAlgorithmAtom, profile.totpAlgorithm)
  set(totpDigitsAtom, String(profile.totpDigits))
  set(totpPeriodAtom, String(profile.totpPeriod))
  set(autoReconnectAtom, profile.autoReconnect)
  set(cooldownDelayAtom, String(profile.cooldownDelaySec ?? 120))
  set(formErrorAtom, null)
  set(formOtpTestAtom, null)
  set(formOpenAtom, true)
}

function closeForm(): void {
  pickerRequest?.abort()
  set(formOpenAtom, false)
  set(editingIdAtom, null)
  set(passwordAtom, '')
  set(totpSecretAtom, '')
  set(qrImagePathAtom, '')
  set(formErrorAtom, null)
  set(formOtpTestAtom, null)
}

async function browseFile(kind: 'ovpn' | 'image'): Promise<void> {
  if (read(actionBusyAtom)) return
  set(actionBusyAtom, true)
  set(formErrorAtom, null)
  set(pickerErrorAtom, null)
  set(pickerKindAtom, kind)
  const controller = new AbortController()
  pickerRequest = controller
  try {
    const res = await plugin.request('vpn.pickFile', { kind }, { timeoutMs: PICKER_REQUEST_TIMEOUT_MS, signal: controller.signal })
    if (controller.signal.aborted || pickerRequest !== controller) return
    if (res.status === 'error') {
      if (res.code === 'picker_aborted') return
      const message = describePickerError(res.code)
      set(formErrorAtom, message)
      set(pickerErrorAtom, { kind, message })
      return
    }
    if (res.status !== 'selected') return
    if (kind === 'ovpn') {
      set(ovpnPathAtom, res.path)
    } else {
      set(qrImagePathAtom, res.path)
      pickerRequest = null
      set(pickerKindAtom, null)
      set(actionBusyAtom, false)
      await importQr({ source: 'file', path: res.path })
      return
    }
  } catch (err) {
    if (controller.signal.aborted) return
    const code = (err as { code?: string } | null)?.code
    const message = describePickerError(code === 'timeout' ? 'picker_timeout' : 'picker_process_failed')
    set(formErrorAtom, message)
    set(pickerErrorAtom, { kind, message })
  } finally {
    if (pickerRequest === controller) {
      pickerRequest = null
      set(pickerKindAtom, null)
      set(actionBusyAtom, false)
    }
  }
}

async function importQr(
  source: { source: 'clipboard' } | { source: 'file'; path: string }
): Promise<void> {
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
    const flags = readFormAuthFlags()
    const rawCooldown = Number(read(cooldownDelayAtom))
    const payload = {
      ...(editingId ? { id: editingId } : {}),
      name: read(nameAtom),
      ovpnPath: read(ovpnPathAtom),
      username: read(usernameAtom),
      ...(password ? { password } : {}),
      ...(totpSecret ? { totpSecret } : {}),
      authMode: flagsToAuthMode(flags),
      ...flags,
      totpAlgorithm: read(totpAlgorithmAtom),
      totpDigits: Number(read(totpDigitsAtom)) || 6,
      totpPeriod: Number(read(totpPeriodAtom)) || 30,
      autoReconnect: read(autoReconnectAtom),
      maxRetries: 3,
      retryDelaySec: 10,
      cooldownDelaySec: Number.isFinite(rawCooldown) ? rawCooldown : 120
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

function profileAuthBadges(p: VpnProfileSummary): {
  passLabel: string
  passTone: 'success' | 'warning' | 'neutral'
  otpLabel: string
  otpTone: 'success' | 'accent' | 'neutral'
  retryLabel: string
  retryTone: 'accent' | 'neutral'
} {
  const flags = {
    usePassword: p.usePassword ?? authModeToFlags(p.authMode).usePassword,
    useOtp: p.useOtp ?? authModeToFlags(p.authMode).useOtp,
    autoTotp: p.autoTotp ?? authModeToFlags(p.authMode).autoTotp,
    otpFirst: p.otpFirst ?? authModeToFlags(p.authMode).otpFirst
  }
  const passLabel = !flags.usePassword
    ? 'Không dùng pass'
    : p.hasPassword
      ? 'Đã lưu pass'
      : 'Thiếu pass'
  const passTone = !flags.usePassword ? 'neutral' : p.hasPassword ? 'success' : 'warning'

  let otpLabel = 'Không OTP'
  let otpTone: 'success' | 'accent' | 'neutral' = 'neutral'
  if (flags.useOtp && !flags.autoTotp) {
    otpLabel = 'OTP thủ công'
    otpTone = 'accent'
  } else if (flags.useOtp && flags.autoTotp) {
    otpLabel = p.hasTotpSecret ? 'Có TOTP' : 'Chưa có TOTP'
    otpTone = p.hasTotpSecret ? 'success' : 'neutral'
  }

  const isManualOtp = flags.useOtp && !flags.autoTotp
  const cooldown = p.cooldownDelaySec ?? 120
  const retryLabel = isManualOtp
    ? 'Không tự reconnect'
    : p.autoReconnect
      ? cooldown > 0
        ? `Auto ${p.maxRetries}x/${p.retryDelaySec}s · nghỉ ${cooldown}s`
        : `Auto ${p.maxRetries}x/${p.retryDelaySec}s`
      : 'Thủ công'
  const retryTone = p.autoReconnect && !isManualOtp ? 'accent' : 'neutral'

  return { passLabel, passTone, otpLabel, otpTone, retryLabel, retryTone }
}

export function setup(ctx: PanelContext): void {
  pickerRequest = null
  ctx.signal.addEventListener('abort', () => pickerRequest?.abort(), { once: true })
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

  const badge = stateBadge(snap.state, snap.cooldownUntil)
  const isBusy = read(actionBusyAtom)
  const pickerKind = read(pickerKindAtom)
  const pickerError = read(pickerErrorAtom)
  const isFormOpen = read(formOpenAtom)
  const editingId = read(editingIdAtom)
  const formError = read(formErrorAtom)
  const formOtpTest = read(formOtpTestAtom)
  const showSecrets = read(showSecretsAtom)
  const manualOtpMap = read(manualOtpByProfileAtom)
  const otpPreview = read(otpPreviewAtom)
  const flags = readFormAuthFlags()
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
  if (snap.retryCount > 0 || snap.retryCycle > 0) {
    kvItems.push({
      label: 'Phục hồi',
      value: `Đợt #${snap.retryCycle + 1} · lần ${snap.retryCount}`
    })
  }

  return (
    <Stack gap="md">
      <Box padding="sm" border radius="md" background="card">
        <Stack gap="xs">
          <Row justify="between" align="center">
            <Row gap="xs" align="center">
              <Heading level={2}>VPN Auto</Heading>
              <Badge tone={badge.tone}>{badge.label}</Badge>
            </Row>
            {isRunning ? (
              <Button
                size="xs"
                tone="danger"
                variant="outline"
                icon="stop"
                disabled={isBusy}
                onPress={disconnectVpn}
              >
                {snap.cooldownUntil !== null ? 'Hủy chờ' : 'Ngắt kết nối'}
              </Button>
            ) : null}
          </Row>

          {kvItems.length > 0 ? <KeyValue items={kvItems} /> : null}

          {snap.connectedAt !== null ? (
            <Text size="xs" muted>
              Đã kết nối: <RelativeTime at={snap.connectedAt} />
            </Text>
          ) : null}

          {snap.cooldownUntil !== null ? (
            <Text size="xs" tone="warning">
              Tạm nghỉ chống spam server; tự thử lại <RelativeTime at={snap.cooldownUntil} />
            </Text>
          ) : null}

          {snap.lastReconnectAt !== null ? (
            <Text size="xs" muted>
              Tự đăng nhập lại gần nhất: <RelativeTime at={snap.lastReconnectAt} />
            </Text>
          ) : null}
        </Stack>
      </Box>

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
        <Callout tone="danger" title="Thông báo gần nhất" icon="error">
          <Text size="xs">{snap.lastError}</Text>
        </Callout>
      ) : null}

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

      {isFormOpen ? (
        <Card
          title={editingId ? 'Sửa profile VPN' : 'Thêm profile VPN mới'}
          description="Mật khẩu và khóa TOTP được mã hóa qua Windows Credential Manager; plugin tự sinh mã OTP nội bộ."
        >
          <Stack gap="md">
            {formError ? (
              <Callout tone="danger" title="Không hợp lệ" icon="error">
                <Text size="xs">{formError}</Text>
              </Callout>
            ) : null}

            <Box padding="sm" border radius="md" background="muted">
              <Stack gap="sm">
                <Text size="xs" weight="semibold">
                  1. Thông tin kết nối
                </Text>
                <Field label="Tên hiển thị" required>
                  <Input
                    label="Tên hiển thị"
                    labelHidden
                    placeholder="VD: VPN Công ty"
                    value={read(nameAtom)}
                    onChange={(v) => set(nameAtom, v)}
                  />
                </Field>
                <Field
                  label="Đường dẫn file .ovpn (v3)"
                  required
                  description="Tải và nhập file cấu hình OpenVPN v3 (.ovpn) từ vpnportal. Bấm Chọn file... để duyệt trực tiếp từ máy hoặc dán đường dẫn."
                >
                  <Row gap="xs" align="center">
                    <Box grow>
                      <Input
                        label="Đường dẫn file .ovpn (v3)"
                        labelHidden
                        placeholder="C:\\Users\\...\\company-v3.ovpn"
                        value={read(ovpnPathAtom)}
                        onChange={(v) => set(ovpnPathAtom, v)}
                      />
                    </Box>
                    <Button
                      size="sm"
                      variant="outline"
                      icon="folder"
                      disabled={isBusy}
                      onPress={() => browseFile('ovpn')}
                    >
                      Chọn file...
                    </Button>
                  </Row>
                  {pickerKind === 'ovpn' ? (
                    <Row gap="xs" wrap>
                      <Text size="xs" muted>Hộp chọn file đang mở; kiểm tra cửa sổ Windows nếu chưa thấy.</Text>
                      <Button size="xs" variant="ghost" onPress={() => pickerRequest?.abort()}>Hủy chọn file</Button>
                    </Row>
                  ) : null}
                  {pickerError?.kind === 'ovpn' ? <Text size="xs" tone="danger">{pickerError.message}</Text> : null}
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
              </Stack>
            </Box>

            <Box padding="sm" border radius="md" background="muted">
              <Stack gap="sm">
                <Row justify="between" align="center" wrap>
                  <Text size="xs" weight="semibold">
                    2. Kiểu xác thực (tích chọn để kết hợp)
                  </Text>
                  <Badge tone="accent">{describeAuthFlags(flags)}</Badge>
                </Row>

                <Checkbox
                  label="Gửi kèm Password tĩnh"
                  description="Gửi kèm mật khẩu cố định của tài khoản VPN."
                  checked={flags.usePassword}
                  onChange={(checked) => set(usePasswordAtom, checked)}
                />

                {flags.usePassword ? (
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
                ) : null}

                <Checkbox
                  label="Ghép thêm mã OTP (2FA)"
                  description="Ghép thêm mã xác thực 6–8 số một lần khi đăng nhập VPN."
                  checked={flags.useOtp}
                  onChange={(checked) => set(useOtpAtom, checked)}
                />

                {flags.useOtp ? (
                  <Box padding="sm" border radius="sm" background="card">
                    <Stack gap="sm">
                      <Checkbox
                        label="Tự sinh OTP từ TOTP Secret / QR"
                        description="Bỏ tích nếu bạn muốn nhập tay mã 6 số mỗi khi bấm Kết nối."
                        checked={flags.autoTotp}
                        onChange={(checked) => set(autoTotpAtom, checked)}
                      />

                      {flags.autoTotp ? (
                        <Stack gap="sm">
                          <Separator />
                          <Text size="xs" weight="medium">
                            Nhập khóa TOTP từ ảnh QR công ty cấp
                          </Text>
                          <Row gap="xs" wrap>
                            <Button
                              size="xs"
                              tone="accent"
                              variant="outline"
                              icon="copy"
                              disabled={isBusy}
                              onPress={() => importQr({ source: 'clipboard' })}
                            >
                              Dán QR từ Clipboard
                            </Button>
                            <Button
                              size="xs"
                              variant="outline"
                              icon="folder"
                              disabled={isBusy}
                              onPress={() => browseFile('image')}
                            >
                              Chọn ảnh QR...
                            </Button>
                          </Row>
                          {pickerKind === 'image' ? (
                            <Row gap="xs" wrap>
                              <Text size="xs" muted>Hộp chọn ảnh đang mở.</Text>
                              <Button size="xs" variant="ghost" onPress={() => pickerRequest?.abort()}>Hủy chọn file</Button>
                            </Row>
                          ) : null}
                          {pickerError?.kind === 'image' ? <Text size="xs" tone="danger">{pickerError.message}</Text> : null}
                          <Row gap="xs" align="center">
                            <Box grow>
                              <Input
                                label="Đường dẫn file ảnh QR"
                                labelHidden
                                placeholder="Hoặc dán đường dẫn ảnh (.png, .jpg)"
                                value={read(qrImagePathAtom)}
                                onChange={(v) => set(qrImagePathAtom, v)}
                              />
                            </Box>
                            <Button
                              size="xs"
                              variant="outline"
                              disabled={isBusy || !read(qrImagePathAtom).trim()}
                              onPress={() => importQr({ source: 'file', path: read(qrImagePathAtom) })}
                            >
                              Đọc file QR
                            </Button>
                          </Row>

                          <Field
                            label="TOTP Secret (Authenticator)"
                            description="Dán khóa gốc Base32 (VD: JBSWY3DPEHPK3PXP) hoặc URI otpauth://totp/... — không phải mã 6 số đang nhảy."
                            error={
                              looksLikeOneTimeCode
                                ? 'Bạn đang nhập mã 6–8 số tức thời (hết hạn sau 30s). Hãy dán khóa gốc Base32 / otpauth://... hoặc bỏ tích "Tự sinh OTP".'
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
                              <Button size="xs" variant="outline" icon="zap" onPress={testFormTotp}>
                                Thử sinh mã OTP
                              </Button>
                              {formOtpTest ? (
                                <Text size="xs" tone="success" weight="semibold">
                                  Mã hiện tại: <Code>{formOtpTest.code}</Code> (còn{' '}
                                  {formOtpTest.remainingSec}s)
                                </Text>
                              ) : null}
                            </Row>
                          ) : null}

                          <Collapsible
                            title="Cấu hình TOTP nâng cao (mặc định SHA1 · 6 số · 30s)"
                            defaultOpen={false}
                          >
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
                              <Stack gap="xs">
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
                              </Stack>
                            </Stack>
                          </Collapsible>
                        </Stack>
                      ) : null}
                    </Stack>
                  </Box>
                ) : null}

                {flags.usePassword || (flags.useOtp && flags.autoTotp) ? (
                  <Switch
                    label="Hiện mật khẩu & khóa TOTP khi nhập"
                    checked={showSecrets}
                    onChange={(checked) => set(showSecretsAtom, checked)}
                  />
                ) : null}
              </Stack>
            </Box>

            <Box padding="sm" border radius="md" background="muted">
              <Stack gap="sm">
                <Text size="xs" weight="semibold">
                  3. Tự động đăng nhập lại (chống spam server)
                </Text>
                <Switch
                  label="Tự động đăng nhập lại khi hết hạn / rớt mạng"
                  checked={read(autoReconnectAtom)}
                  onChange={(checked) => set(autoReconnectAtom, checked)}
                />
                {read(autoReconnectAtom) ? (
                  <Stack gap="sm">
                    <Field
                      label="Thử lại mỗi đợt (lần)"
                      description="Cố định mặc định 3 lần để tránh spam server."
                    >
                      <Input label="Thử lại tối đa" labelHidden value="3" disabled />
                    </Field>
                    <Field
                      label="Chờ mỗi lần (giây)"
                      description="Khoảng nghỉ cố định giữa mỗi lần thử trong 1 đợt."
                    >
                      <Input label="Chờ mỗi lần" labelHidden value="10" disabled />
                    </Field>
                    <Field
                      label="Nghỉ giữa các đợt (giây)"
                      description="Mặc định 120s sau 3 lần thất bại; nhập 0 nếu muốn dừng hẳn sau 1 đợt."
                    >
                      <Input
                        label="Nghỉ giữa các đợt"
                        labelHidden
                        value={read(cooldownDelayAtom)}
                        onChange={(v) => set(cooldownDelayAtom, v)}
                      />
                    </Field>
                  </Stack>
                ) : null}
              </Stack>
            </Box>

            <Row gap="xs">
              <Button size="sm" tone="accent" icon="check" disabled={isBusy} onPress={saveProfile}>
                Lưu profile
              </Button>
              <Button size="sm" variant="ghost" onPress={closeForm}>
                Hủy
              </Button>
            </Row>
          </Stack>
        </Card>
      ) : (
        <Tabs
          label="Điều hướng VPN Auto"
          value={read(activeTabAtom)}
          onChange={(tab) => set(activeTabAtom, tab)}
        >
          <Tab value="profiles" label={`Profiles (${snap.profiles.length})`} icon="layers">
            <Stack gap="sm">
              <Row justify="between" align="center">
                <Text size="xs" muted>
                  Chọn một profile để kết nối nhanh hoặc chỉnh sửa cấu hình.
                </Text>
                <Button size="xs" icon="add" variant="outline" onPress={openCreateForm}>
                  Thêm profile
                </Button>
              </Row>

              {snap.profiles.length === 0 ? (
                <EmptyState
                  icon="globe"
                  title="Chưa có profile VPN"
                  description="Thêm file .ovpn, username và kiểu xác thực để tự động kết nối an toàn."
                />
              ) : null}

              {snap.profiles.map((p) => {
                const isActive = snap.activeProfileId === p.id && isRunning
                const badges = profileAuthBadges(p)
                const flagsForProfile = {
                  usePassword: p.usePassword ?? authModeToFlags(p.authMode).usePassword,
                  useOtp: p.useOtp ?? authModeToFlags(p.authMode).useOtp,
                  autoTotp: p.autoTotp ?? authModeToFlags(p.authMode).autoTotp,
                  otpFirst: p.otpFirst ?? authModeToFlags(p.authMode).otpFirst
                }
                const needsManualOtp = flagsForProfile.useOtp && !flagsForProfile.autoTotp
                return (
                  <Card key={p.id} title={p.name} description={`${p.username} · ${p.ovpnPath}`}>
                    <Stack gap="xs">
                      <Row gap="xs" wrap>
                        <Badge tone={badges.passTone}>{badges.passLabel}</Badge>
                        <Badge tone={badges.otpTone}>{badges.otpLabel}</Badge>
                        <Badge tone={badges.retryTone}>{badges.retryLabel}</Badge>
                      </Row>
                      {needsManualOtp && !isActive ? (
                        <Field label="Mã OTP 6 số hiện tại">
                          <Input
                            label="Mã OTP 6 số"
                            labelHidden
                            placeholder="Nhập mã 6 số (VD: 514617)"
                            value={manualOtpMap[p.id] ?? ''}
                            onChange={(v) =>
                              set(manualOtpByProfileAtom, {
                                ...read(manualOtpByProfileAtom),
                                [p.id]: v
                              })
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
                        {flagsForProfile.useOtp && flagsForProfile.autoTotp && p.hasTotpSecret ? (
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
            </Stack>
          </Tab>

          <Tab value="logs" label={`Nhật ký (${snap.logs.length})`} icon="terminal">
            <Box padding="sm" border radius="md" background="muted" maxHeight={320} scroll="y">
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
            </Box>
          </Tab>
        </Tabs>
      )}
    </Stack>
  )
}
