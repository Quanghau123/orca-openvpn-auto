// Isolated Windows native smoke. It never loads a plugin or reads VPN material.
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const cp = require('node:child_process')
const assert = require('node:assert/strict')
const { stripTypeScriptTypes } = require('node:module')

const cs = `using System; using System.Text; using System.Diagnostics; using System.Collections.Generic; using System.Runtime.InteropServices; using System.Threading; using System.IO;
public static class PickerProbe {
public delegate bool EnumProc(IntPtr h,IntPtr p);
[StructLayout(LayoutKind.Sequential)] public struct Rect{public int L,T,R,B;}
[DllImport("user32.dll")] static extern bool EnumWindows(EnumProc f,IntPtr p);
[DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h,out uint p);
[DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
[DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr h,out Rect r);
[DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetClassName(IntPtr h,StringBuilder s,int n);
[DllImport("user32.dll")] static extern bool PostMessage(IntPtr h,uint m,IntPtr w,IntPtr l);
public static List<string> Seen=new List<string>(); static Timer timer; static int ticks;
public static void Start(string mode,string shown){timer=new Timer((o)=>{ticks++;EnumWindows((h,p)=>{uint pid;GetWindowThreadProcessId(h,out pid);if(pid!=Process.GetCurrentProcess().Id)return true;var s=new StringBuilder(128);GetClassName(h,s,128);if(s.ToString()=="#32770" && IsWindowVisible(h)){Rect r;GetWindowRect(h,out r);string v=r.L+","+r.T+","+r.R+","+r.B;lock(Seen){if(!Seen.Contains(v))Seen.Add(v);}File.WriteAllText(shown,"visible");if(ticks>16&&mode=="select")PostMessage(h,0x111,new IntPtr(1),IntPtr.Zero);if(ticks>16&&mode=="cancel"||ticks>40)PostMessage(h,0x10,IntPtr.Zero,IntPtr.Zero);}return true;},IntPtr.Zero);},null,100,100);}
public static string Stop(){timer.Dispose();lock(Seen){return String.Join(";",Seen.ToArray());}}}`

function quoted(value) { return "'" + value.replaceAll("'", "''") + "'" }
function isGone(pid) { try { process.kill(pid, 0); return false } catch (error) { return error.code === 'ESRCH' } }

async function main() {
  assert.equal(process.platform, 'win32', 'This harness requires a real Windows desktop')
  const source = fs.readFileSync(path.join(process.cwd(), 'src/file-picker.ts'), 'utf8')
  const mod = await import('data:text/javascript;base64,' + Buffer.from(stripTypeScriptTypes(source)).toString('base64'))
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'vpn-picker-smoke-'))
  const dummy = path.join(temp, 'Cấu hình thử có khoảng trắng.ovpn')
  fs.writeFileSync(dummy, '')
  const evidence = []
  try {
    for (const mode of ['select', 'cancel', 'abort']) {
      const shown = path.join(temp, mode + '-shown.txt')
      const record = path.join(temp, mode + '-rect.txt')
      let pid
      const childEnv = { ...process.env, ELECTRON_RUN_AS_NODE: '1' }
      for (const key of Object.keys(childEnv)) if (key.toUpperCase() === 'PATH') delete childEnv[key]
      childEnv.PATH = 'C:\\missing-power-shell-path'
      const picker = mod.createWindowsFilePicker({ timeoutMs: 15000, run: (file, args, options, callback) => {
        let script = Buffer.from(args.at(-1), 'base64').toString('utf16le')
        const preamble = "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; Add-Type -TypeDefinition " + quoted(cs) + '; [PickerProbe]::Start(' + quoted(mode) + ',' + quoted(shown) + '); '
        script = script.replace('  if ($dlg.ShowDialog', '  $dlg.InitialDirectory=' + quoted(temp) + '; $dlg.FileName=' + quoted(dummy) + '; if ($dlg.ShowDialog')
        script += '; [IO.File]::WriteAllText(' + quoted(record) + ', [PickerProbe]::Stop())'
        const child = cp.execFile(file, [...args.slice(0, -1), Buffer.from(preamble + script, 'utf16le').toString('base64')], { ...options, env: childEnv }, callback)
        pid = child.pid
        return child
      } })
      const controller = new AbortController()
      const pending = picker.pick('ovpn', controller.signal)
      if (mode === 'abort') {
        const deadline = Date.now() + 10000
        while (!fs.existsSync(shown) && Date.now() < deadline) await new Promise((resolve) => setTimeout(resolve, 50))
        assert.equal(fs.existsSync(shown), true, 'Dialog must become visible before abort')
        controller.abort()
      }
      const result = await pending
      if (mode === 'select') { assert.equal(result.status, 'selected'); assert.equal(result.path, dummy) }
      if (mode === 'cancel') assert.equal(result.status, 'cancelled')
      if (mode === 'abort') assert.equal(result.code, 'picker_aborted')
      assert.equal(fs.existsSync(shown), true)
      assert.equal(isGone(pid), true, 'Native child must have exited before the picker completes')
      evidence.push({ mode, status: result.status, code: result.code, unicodeMatched: mode === 'select' ? result.path === dummy : undefined, visible: true, rect: fs.existsSync(record) ? fs.readFileSync(record, 'utf8') : 'aborted-before-finally-output', childExited: true, missingPath: true, electronEnv: true })
    }
    let timedPid
    const timed = mod.createWindowsFilePicker({ timeoutMs: 50, run: (file, args, options, callback) => {
      const child = cp.execFile(file, args, options, callback); timedPid = child.pid; return child
    } })
    const result = await timed.pick('ovpn')
    assert.equal(result.code, 'picker_timeout')
    assert.equal(isGone(timedPid), true)
    evidence.push({ mode: 'timeout', code: result.code, childExited: true })
    let failedPid
    const failed = mod.createWindowsFilePicker({ run: (file, args, options, callback) => {
      const script = Buffer.from(args.at(-1), 'base64').toString('utf16le').replace('  Add-Type -AssemblyName System.Windows.Forms', "  Write-Error 'SYNTHETIC_NONTERMINATING_INIT_FAILURE'")
      const child = cp.execFile(file, [...args.slice(0, -1), Buffer.from(script, 'utf16le').toString('base64')], options, callback)
      failedPid = child.pid
      return child
    } })
    const failedResult = await failed.pick('ovpn')
    assert.equal(failedResult.code, 'picker_init_failed')
    assert.equal(isGone(failedPid), true)
    evidence.push({ mode: 'nonterminating-init-error', code: failedResult.code, childExited: true })
    fs.mkdirSync('docs/Test/evidence', { recursive: true })
    fs.writeFileSync('docs/Test/evidence/windows-picker-native.json', JSON.stringify({ at: new Date().toISOString(), windows: true, evidence }, null, 2))
    console.log(JSON.stringify(evidence))
  } finally {
    // Only explicit files under the fresh temporary directory created above.
    for (const name of fs.readdirSync(temp)) fs.unlinkSync(path.join(temp, name))
    fs.rmdirSync(temp)
  }
}

main().catch((error) => { console.error(error); process.exitCode = 1 })
