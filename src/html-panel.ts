import type {} from 'orca/frame'
import { authModeToFlags, authOrderFromFlags, describePickerError, flagsFromAuthOrder, PICKER_REQUEST_TIMEOUT_MS, validateAuthOrder, type AuthToken, type SaveProfileInput, type VpnProfileSummary, type VpnSnapshot } from './protocol.js'

const byId = <T extends HTMLElement>(id: string): T => {
  const element = document.getElementById(id)
  if (!element) throw new Error('Thiếu thành phần giao diện.')
  return element as T
}
const input = (id: string) => byId<HTMLInputElement>(id)
const text = (id: string, value: string) => { byId(id).textContent = value }
const show = (id: string, visible: boolean) => { byId(id).hidden = !visible }
const form = byId<HTMLFormElement>('profile-form')
let snapshot: VpnSnapshot | null = null
let profileRenderKey = ''
let editing: VpnProfileSummary | undefined
let order: AuthToken[] = ['password', 'otp']
let busy = false
let disposed = false
let formEpoch = 0
let picker: AbortController | null = null
const lifetime = new AbortController()
const requests = new Set<AbortController>()
let dragToken: AuthToken | null = null
let transientTimer: ReturnType<typeof setTimeout> | undefined

async function request<K extends keyof import('orca').PluginRequests>(name: K, ...args: undefined extends import('orca').PluginRequestInput<K> ? [payload?: import('orca').PluginRequestInput<K>, timeout?: number, signal?: AbortSignal] : [payload: import('orca').PluginRequestInput<K>, timeout?: number, signal?: AbortSignal]): Promise<import('orca').PluginRequestOutput<K>> {
  const [payload, timeoutMs = 30_000, signal] = args
  const controller = new AbortController()
  const abort = () => controller.abort()
  signal?.addEventListener('abort', abort, { once: true })
  if (signal?.aborted || disposed) controller.abort()
  requests.add(controller)
  try {
    // The facade is typed end to end; the tuple only adapts the generic optional-input overload.
    return await orca.plugin.request(name, ...([payload, { timeoutMs, signal: controller.signal }] as import('orca').PluginRequestArgs<K>))
  } finally {
    signal?.removeEventListener('abort', abort)
    requests.delete(controller)
  }
}

function errorMessage(error: unknown): string {
  const code = (error as { code?: string } | null)?.code
  if (code === 'timeout') return 'Yêu cầu hết thời gian. Hãy thử lại.'
  if (code === 'invalid_params') return 'Thông tin chưa hợp lệ. Kiểm tra tên, đường dẫn, username, mật khẩu và khóa TOTP.'
  return 'Không thực hiện được yêu cầu. Hãy thử lại hoặc kiểm tra trạng thái VPN.'
}

function setBusy(value: boolean): void {
  busy = value
  document.querySelectorAll<HTMLButtonElement>('button[data-action]').forEach(button => { button.disabled = value || button.dataset.available === 'false' })
  input('cancel-form').disabled = value && !picker
  input('cancel-picker').disabled = !picker
}

function available(button: HTMLButtonElement, enabled: boolean): void {
  button.dataset.available = String(enabled)
  button.disabled = busy || !enabled
}

async function action(run: () => Promise<void>): Promise<void> {
  if (busy || disposed) return
  setBusy(true)
  text('error', '')
  try { await run() } catch (error) { if (!disposed) text('error', errorMessage(error)) }
  finally { if (!disposed) setBusy(false) }
}

function applySnapshot(next: VpnSnapshot): void {
  if (disposed) return
  // Only known snapshot events from the bridge are used; no HTML from worker data is rendered.
  if (!next || !Array.isArray(next.profiles) || !Array.isArray(next.logs)) return
  snapshot = next
  const labels = {disconnected:'Đã ngắt', connecting:'Đang kết nối…', connected:'Đã kết nối', reconnecting:'Đang thử lại…', error:'Lỗi kết nối'}
  text('status', labels[next.state] ?? 'Chưa rõ trạng thái')
  byId('status').dataset.state = next.state
  const times = [next.connectedAt ? `Kết nối: ${new Date(next.connectedAt).toLocaleString()}` : '', next.lastReconnectAt ? `Đăng nhập lại: ${new Date(next.lastReconnectAt).toLocaleString()}` : '', next.cooldownUntil ? `Nghỉ đến: ${new Date(next.cooldownUntil).toLocaleString()}` : ''].filter(Boolean)
  text('connection', [next.activeProfileName, next.vpnIp, ...times, `Lần thử: ${next.retryCount} · đợt ${next.retryCycle + 1}`].filter(Boolean).join(' · '))
  text('last-error', next.lastError ?? '')
  show('disconnect', ['connected','connecting','reconnecting'].includes(next.state))
  show('binary', next.binaryKind === 'missing')
  text('install', `${next.installHints.primary.os}: ${next.installHints.primary.command}\n${next.installHints.others.map(h => `${h.os}: ${h.command}`).join('\n')}`)
  const logs = byId('logs')
  logs.replaceChildren(...next.logs.map(log => {
    const p = document.createElement('p'); p.className = log.level
    p.textContent = `[${new Date(log.at).toLocaleTimeString()}] ${log.message}`
    return p
  }))
  text('log-count', String(next.logs.length))
  const key = JSON.stringify([next.profiles, next.activeProfileId, next.state, next.binaryKind])
  if (profileRenderKey !== key) { profileRenderKey = key; renderProfiles(next) }
}

function button(label: string, run: () => void, accessibleLabel?: string): HTMLButtonElement {
  const b = document.createElement('button')
  b.type = 'button'; b.textContent = label
  if (accessibleLabel) b.setAttribute('aria-label', accessibleLabel)
  b.dataset.action = ''; b.disabled = busy
  b.addEventListener('click', run)
  return b
}

function renderProfiles(next: VpnSnapshot): void {
  const container = byId('profiles'); container.replaceChildren()
  if (!next.profiles.length) { container.textContent = 'Chưa có profile. Thêm profile để bắt đầu.'; return }
  for (const p of next.profiles) {
    const card = document.createElement('article'); card.className = 'card'
    const heading = document.createElement('h3'); heading.textContent = p.name
    const detail = document.createElement('p'); detail.className = 'muted'; detail.textContent = `${p.username} · ${p.ovpnPath}`
    const flags = p.authOrder ? flagsFromAuthOrder(validateAuthOrder(p.authOrder), p.autoTotp) : p
    const sequence = p.authOrder ?? authOrderFromFlags(flags)
    const note = document.createElement('p')
    note.textContent = `${sequence.map(tokenLabel).join(' → ') || 'Chỉ chứng chỉ'} · ${p.hasPassword ? 'Đã lưu mật khẩu' : 'Không có mật khẩu'} · ${flags.useOtp ? flags.autoTotp ? p.hasTotpSecret ? 'Đã lưu khóa TOTP' : 'Chưa lưu khóa TOTP' : 'OTP nhập tay' : 'Không OTP'} · ${p.autoReconnect && !(flags.useOtp && !flags.autoTotp) ? `Tự đăng nhập lại ${p.maxRetries}x/${p.retryDelaySec}s · nghỉ ${p.cooldownDelaySec}s` : 'Đăng nhập lại thủ công'}`
    card.append(heading, detail, note)
    const manual = document.createElement('input'); manual.type = 'password'; manual.inputMode = 'numeric'; manual.autocomplete = 'off'; manual.setAttribute('aria-label', `OTP hiện tại cho ${p.name}`)
    if (flags.useOtp && !flags.autoTotp) card.append(manual)
    const row = document.createElement('div'); row.className = 'row'
    const active = next.activeProfileId === p.id && ['connected','connecting','reconnecting'].includes(next.state)
    const connect = button(active ? 'Ngắt' : 'Kết nối', () => void action(async () => {
      const otp = manual.value; manual.value = ''
      applySnapshot(active ? await request('vpn.disconnect') : await request('vpn.connect', {id:p.id, ...(otp ? {oneTimeOtp:otp} : {})}))
    }))
    available(connect, active || next.binaryKind !== 'missing')
    row.append(connect, button('Sửa', () => openForm(p), `Sửa ${p.name}`), button('Xóa', () => {
      if (confirm('Xóa profile này và các secret đã lưu?')) void action(async () => { applySnapshot(await request('vpn.deleteProfile', {id:p.id})); if (editing?.id === p.id) closeForm() })
    }, `Xóa ${p.name}`))
    if (flags.useOtp && flags.autoTotp && p.hasTotpSecret) row.append(button('Xem OTP', () => void action(async () => {
      const preview = await request('vpn.previewOtp', {id:p.id})
      if (preview) displayOtp(preview)
    })))
    card.append(row); container.append(card)
  }
}

function tokenLabel(token: AuthToken): string { return token === 'password' ? 'PASSWORD' : 'TOTP' }
function renderOrder(focus?: AuthToken): void {
  const list = byId('auth-order'); list.replaceChildren()
  order.forEach((token, index) => {
    const item = document.createElement('li'); item.draggable = true; item.dataset.token = token; item.tabIndex = 0; item.className = 'token'
    const title = document.createElement('strong'); title.textContent = `⠿ ${tokenLabel(token)}`
    item.setAttribute('aria-label', `${tokenLabel(token)}, vị trí ${index + 1}. Kéo thả hoặc dùng nút lên xuống.`)
    item.addEventListener('dragstart', event => { if (busy) {event.preventDefault();return}; dragToken = token; event.dataTransfer?.setData('text/plain', token); if (event.dataTransfer) event.dataTransfer.effectAllowed = 'move'; item.classList.add('dragging') })
    item.addEventListener('dragover', event => { if (dragToken && dragToken !== token) { event.preventDefault(); if (event.dataTransfer) event.dataTransfer.dropEffect = 'move' } })
    item.addEventListener('drop', event => {
      event.preventDefault()
      if (!busy && dragToken && dragToken !== token && event.dataTransfer?.getData('text/plain') === dragToken) {
        const source = order.indexOf(dragToken); const target = order.indexOf(token)
        if (source >= 0 && target >= 0) { const moved = order.splice(source, 1)[0]; order.splice(target, 0, moved); renderOrder(moved) }
      }
      dragToken = null
    })
    item.addEventListener('dragend', () => { dragToken = null; item.classList.remove('dragging') })
    const up = button('↑', () => moveToken(index, -1), `${tokenLabel(token)} lên`); available(up,index > 0)
    const down = button('↓', () => moveToken(index, 1), `${tokenLabel(token)} xuống`); available(down,index < order.length - 1)
    item.append(title, up, down, button('Bỏ', () => { order = order.filter(t => t !== token); renderOrder() }, `Bỏ ${tokenLabel(token)}`))
    list.append(item)
  })
  text('order-preview', order.map(tokenLabel).join(' → ') || 'Chỉ chứng chỉ (.ovpn)')
  for (const token of ['password','otp'] as const) {
    const btn = byId<HTMLButtonElement>(`add-${token}`)
    const missing = !order.includes(token)
    available(btn, missing)
    btn.hidden = !missing
  }
  show('add-token-row', order.length < 2)
  show('password-section', order.includes('password'))
  show('otp-section', order.includes('otp'))
  show('totp-section', order.includes('otp') && input('auto-totp').checked)
  if (focus) list.querySelector<HTMLElement>(`[data-token="${focus}"]`)?.focus()
}

function moveToken(index: number, delta: number): void {
  if (busy) return
  const target = index + delta
  if (target < 0 || target >= order.length) return
  const token = order.splice(index, 1)[0]; order.splice(target, 0, token); renderOrder(token)
}

function openForm(profile?: VpnProfileSummary): void {
  if (busy) return
  closeForm(); editing = profile
  form.reset()
  text('form-title', profile ? 'Sửa profile VPN' : 'Thêm profile VPN mới')
  input('name').value = profile?.name ?? ''; input('ovpn-path').value = profile?.ovpnPath ?? ''; input('username').value = profile?.username ?? ''
  const flags = profile ?? authModeToFlags()
  order = profile?.authOrder ? validateAuthOrder(profile.authOrder) : authOrderFromFlags(flags)
  input('auto-totp').checked = flags.autoTotp
  input('auto-reconnect').checked = profile?.autoReconnect ?? false
  byId<HTMLSelectElement>('algorithm').value = profile?.totpAlgorithm ?? 'sha1'
  input('digits').value = String(profile?.totpDigits ?? 6); input('period').value = String(profile?.totpPeriod ?? 30)
  input('retries').value = String(profile?.maxRetries ?? 3); input('retry-delay').value = String(profile?.retryDelaySec ?? 10); input('cooldown').value = String(profile?.cooldownDelaySec ?? 120)
  input('password').placeholder = profile?.hasPassword ? 'Để trống để giữ mật khẩu đã lưu' : 'Mật khẩu tĩnh'
  input('totp-secret').placeholder = profile?.hasTotpSecret ? 'Để trống để giữ khóa đã lưu' : 'Base32 hoặc otpauth://…'
  show('retry-controls', input('auto-reconnect').checked); renderOrder(); show('form-card', true); input('name').focus()
}

function clearSensitive(): void {
  for (const id of ['password','totp-secret','qr-path']) input(id).value = ''
  input('show-secrets').checked = false; input('password').type = 'password'; input('totp-secret').type = 'password'
  clearTimeout(transientTimer); text('otp-preview', ''); show('otp-preview-card', false)
  text('qr-note','')
}
function closeForm(): void {
  formEpoch++; picker?.abort(); picker = null
  editing = undefined; clearSensitive(); show('form-card', false); text('error',''); text('picker-error',''); show('picker-pending',false)
}

async function browse(kind: 'ovpn' | 'image'): Promise<void> {
  const epoch = formEpoch; const controller = new AbortController(); picker = controller
  input('cancel-form').disabled = false
  show('picker-pending', true); text('picker-error', ''); input('cancel-picker').disabled = false
  try {
    const result = await request('vpn.pickFile', {kind}, PICKER_REQUEST_TIMEOUT_MS, controller.signal)
    if (controller.signal.aborted || epoch !== formEpoch || disposed) return
    if (result.status === 'error') { text('picker-error', describePickerError(result.code)); return }
    if (result.status !== 'selected') return
    if (kind === 'ovpn') input('ovpn-path').value = result.path
    else { input('qr-path').value = result.path; await importQr({source:'file',path:result.path}, epoch) }
  } catch (error) {
    if (!controller.signal.aborted && epoch === formEpoch) text('picker-error', describePickerError((error as {code?:string})?.code === 'timeout' ? 'picker_timeout' : 'picker_process_failed'))
  } finally {
    if (picker === controller) { picker = null; show('picker-pending',false) }
  }
}

async function importQr(source: {source:'clipboard'} | {source:'file';path:string}, epoch = formEpoch): Promise<void> {
  const result = await request('vpn.decodeQr', source)
  if (epoch !== formEpoch || disposed) return
  input('totp-secret').value = result.totpSecret
  byId<HTMLSelectElement>('algorithm').value = result.algorithm
  input('digits').value = String(result.digits); input('period').value = String(result.period)
  if (!input('username').value.trim() && result.suggestedUsername) input('username').value = result.suggestedUsername
  if (!input('name').value.trim() && result.issuer) input('name').value = result.issuer
  text('qr-note', 'Đã nhập khóa từ QR. Khóa được che trong ô nhập. Bấm Thử sinh mã OTP để kiểm tra.')
}

function displayOtp(result: {code:string;remainingSec:number}): void {
  text('otp-preview', `Mã OTP: ${result.code} (còn ${result.remainingSec}s)`)
  show('otp-preview-card', true)
  clearTimeout(transientTimer); transientTimer = setTimeout(() => { text('otp-preview',''); show('otp-preview-card', false) }, result.remainingSec * 1000)
}

form.addEventListener('submit', event => {
  event.preventDefault()
  void action(async () => {
    const payload: SaveProfileInput = {
      ...(editing ? {id:editing.id} : {}), name:input('name').value, ovpnPath:input('ovpn-path').value, username:input('username').value,
      authOrder:validateAuthOrder(order), autoTotp:input('auto-totp').checked,
      totpAlgorithm: byId<HTMLSelectElement>('algorithm').value as 'sha1'|'sha256'|'sha512', totpDigits:Number(input('digits').value), totpPeriod:Number(input('period').value),
      autoReconnect:input('auto-reconnect').checked, maxRetries:Number(input('retries').value), retryDelaySec:Number(input('retry-delay').value), cooldownDelaySec:Number(input('cooldown').value),
      ...(input('password').value ? {password:input('password').value} : {}), ...(input('totp-secret').value ? {totpSecret:input('totp-secret').value} : {})
    }
    const next = await request('vpn.saveProfile', payload)
    if (!disposed) { applySnapshot(next); closeForm() }
  })
})

const onClick = (id: string, run: () => void) => byId(id).addEventListener('click', run, {signal:lifetime.signal})
onClick('new-profile', () => openForm())
onClick('cancel-form', () => { closeForm() })
onClick('cancel-picker', () => picker?.abort())
onClick('pick-ovpn', () => void action(() => browse('ovpn')))
onClick('pick-image', () => void action(() => browse('image')))
onClick('qr-clipboard', () => void action(() => importQr({source:'clipboard'})))
onClick('qr-import', () => void action(() => importQr({source:'file',path:input('qr-path').value})))
onClick('test-totp', () => void action(async () => {
  const epoch = formEpoch
  const result = await request('vpn.testTotp', {totpSecret:input('totp-secret').value, algorithm:byId<HTMLSelectElement>('algorithm').value as 'sha1'|'sha256'|'sha512',digits:Number(input('digits').value),period:Number(input('period').value)})
  if (epoch === formEpoch && !disposed) displayOtp(result)
}))
onClick('hide-otp', () => { text('otp-preview',''); show('otp-preview-card', false); clearTimeout(transientTimer) })
onClick('disconnect', () => void action(async () => applySnapshot(await request('vpn.disconnect'))))
onClick('redetect', () => void action(async () => applySnapshot(await request('vpn.redetectBinary'))))
for (const token of ['password','otp'] as const) onClick(`add-${token}`, () => { if (!busy && !order.includes(token)) { order.push(token); renderOrder(token) } })
input('auto-totp').addEventListener('change', () => renderOrder())
input('auto-reconnect').addEventListener('change', () => show('retry-controls',input('auto-reconnect').checked))
input('show-secrets').addEventListener('change', () => { for (const id of ['password','totp-secret']) input(id).type = input('show-secrets').checked ? 'text' : 'password' })
const subscription = orca.plugin.on('vpn.snapshot', applySnapshot)
window.addEventListener('pagehide', () => {
  disposed = true; formEpoch++; picker?.abort(); lifetime.abort()
  requests.forEach(controller => controller.abort()); requests.clear(); subscription.dispose(); clearSensitive()
}, {once:true})
void action(async () => applySnapshot(await request('vpn.getSnapshot')))
