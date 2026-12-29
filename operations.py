import json,math,os,queue,re,shutil,subprocess,threading,time,webbrowser
from collections import deque
from PySide6.QtCore import QObject,Signal,Qt
from PySide6.QtWidgets import QLabel
from qt_helpers import Button
from pathlib import Path
from security import BASE,BUNDLE,VERSION,key_storage,validate,save_account
from i18n import tr as t,set_language,language
from qt_helpers import messagebox,filedialog
PROJECT='https://github.com/RinTaigyoku/RhineSign'
APPLE_DEVICES='https://apps.microsoft.com/detail/9np83lwlpz9k'
SETTINGS=BASE/'.rhinesign-settings.json'
APPLE_NO_PROXY=('.apple.com','apple.com')

def read_settings(path=SETTINGS):
    try:
        data = json.loads(Path(path).read_text('utf8'))
        lang = data.get('language') if data.get('language') in ('zh', 'en') else 'zh'
        direct = data.get('direct_apple') if isinstance(data.get('direct_apple'), bool) else True
        app_groups = data.get('app_groups') if isinstance(data.get('app_groups'), bool) else True
        inc_mem = data.get('increased_memory_limit') if isinstance(data.get('increased_memory_limit'), bool) else False
        file_sharing = data.get('file_sharing') if isinstance(data.get('file_sharing'), bool) else False
        remove_dev = data.get('remove_device_limit') if isinstance(data.get('remove_device_limit'), bool) else False
        return {
            'language': lang,
            'direct_apple': direct,
            'app_groups': app_groups,
            'increased_memory_limit': inc_mem,
            'file_sharing': file_sharing,
            'remove_device_limit': remove_dev,
        }
    except (OSError, ValueError, TypeError, AttributeError):
        return {
            'language': 'zh',
            'direct_apple': True,
            'app_groups': True,
            'increased_memory_limit': False,
            'file_sharing': False,
            'remove_device_limit': False,
        }

def save_settings(lang=None, direct_apple=None, app_groups=None, increased_memory_limit=None, file_sharing=None, remove_device_limit=None, path=SETTINGS):
    path = Path(path)
    current = read_settings(path)
    payload = {
        'language': lang if lang in ('zh', 'en') else current['language'],
        'direct_apple': direct_apple if isinstance(direct_apple, bool) else current['direct_apple'],
        'app_groups': app_groups if isinstance(app_groups, bool) else current['app_groups'],
        'increased_memory_limit': increased_memory_limit if isinstance(increased_memory_limit, bool) else current['increased_memory_limit'],
        'file_sharing': file_sharing if isinstance(file_sharing, bool) else current['file_sharing'],
        'remove_device_limit': remove_device_limit if isinstance(remove_device_limit, bool) else current['remove_device_limit'],
    }
    temp = path.with_suffix('.json.tmp')
    try:
        temp.write_text(json.dumps(payload, ensure_ascii=False), 'utf8')
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)

def engine_path():
    return BUNDLE / 'engine' / 'rhinesign-engine.exe'

def has_system_proxy(base_env=None):
    env = os.environ if base_env is None else base_env
    for key in ('HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'ALL_PROXY', 'all_proxy'):
        if str(env.get(key, '')).strip():
            return True
    if os.name == 'nt':
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r'Software\Microsoft\Windows\CurrentVersion\Internet Settings') as k:
                enabled, _ = winreg.QueryValueEx(k, 'ProxyEnable')
                server, _ = winreg.QueryValueEx(k, 'ProxyServer')
                if int(enabled) != 0 and str(server).strip():
                    return True
        except OSError:
            pass
    return False

def child_env(command, direct_apple=True, base_env=None):
    env = dict(os.environ if base_env is None else base_env)
    if command == '--gui' and direct_apple:
        existing = []
        seen = set()
        for key in ('NO_PROXY', 'no_proxy'):
            for host in env.get(key, '').split(','):
                host = host.strip()
                if host and host.lower() not in seen:
                    seen.add(host.lower())
                    existing.append(host)
        for host in APPLE_NO_PROXY:
            if host.lower() not in seen:
                seen.add(host.lower())
                existing.append(host)
        merged = ','.join(existing)
        env['NO_PROXY'] = merged
        if os.name == 'nt':
            env.pop('no_proxy', None)
        else:
            env['no_proxy'] = merged
    return env

def spawn(command, direct_apple=True):
    return subprocess.Popen([str(engine_path()), command], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, encoding='utf-8', cwd=BASE, env=child_env(command, direct_apple), creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))

def cleanup_workspace(path, pid, base=BASE):
    if path is None:
        return
    folder = base / '临时构建'
    path = Path(path)
    if folder.is_symlink() or getattr(folder, 'is_junction', lambda: False)():
        return
    if path.is_symlink() or getattr(path, 'is_junction', lambda: False)():
        return
    if path.resolve().parent != folder.resolve() or not re.fullmatch('run-' + str(pid) + '-\\d+', path.name):
        return
    if path.is_dir():
        for attempt in range(3):
            try:
                shutil.rmtree(path)
                break
            except OSError:
                if attempt == 2 or not path.exists():
                    raise
                time.sleep(0.12)

class EngineEvents(QObject):
    """One queued GUI wake-up per burst; never merge progress across a prompt or stage."""
    ready = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self._lock = threading.Lock()
        self._items = deque()
        self._scheduled = False

    def put(self, event):
        with self._lock:
            if (self._items and event['type'] == self._items[-1]['type'] == 'progress'
                    and event['process'] is self._items[-1]['process']):
                self._items[-1] = event
            else:
                self._items.append(event)
            if self._scheduled:
                return
            self._scheduled = True
        self.ready.emit()

    def get_nowait(self):
        with self._lock:
            if self._items:
                return self._items.popleft()
            self._scheduled = False
            raise queue.Empty


def terminate_child(process):
    if process is not None and process.poll() is None:
        try:
            process.terminate()
        except OSError:
            if process.poll() is None:
                raise


class Operations:

    def open_bilibili(self):webbrowser.open('https://space.bilibili.com/630856108')

    def open_device_download(self):webbrowser.open(APPLE_DEVICES)

    def open_driver_help(self):webbrowser.open('https://support.apple.com/'+('zh-cn'if language()=='zh'else'en-us')+'/118290')

    def persist_account(self):
        if self.preview:return True
        try:
            if not self.remember.get():save_account()
            elif self.email.get().strip() and self.password.get():save_account(self.email.get(),self.password.get())
            return True
        except (OSError,ValueError,UnicodeError):
            messagebox.showerror('RhineSign',t('账号记忆设置保存失败，请检查程序目录权限。'),parent=self.root)
            return False

    def remember_changed(self,checked):
        self.persist_account()

    def direct_apple_changed(self, checked):
        if self.preview:
            return
        try:
            save_settings(direct_apple=bool(checked))
        except OSError:
            messagebox.showerror('RhineSign', t('网络设置保存失败。'), parent=self.root)

    def app_groups_changed(self, checked):
        if self.preview:
            return
        try:
            save_settings(app_groups=bool(checked))
        except OSError:
            messagebox.showerror('RhineSign', t('签名设置保存失败。'), parent=self.root)

    def increased_memory_changed(self, checked):
        if self.preview:
            return
        try:
            save_settings(increased_memory_limit=bool(checked))
        except OSError:
            messagebox.showerror('RhineSign', t('签名设置保存失败。'), parent=self.root)

    def file_sharing_changed(self, checked):
        if self.preview:
            return
        try:
            save_settings(file_sharing=bool(checked))
        except OSError:
            messagebox.showerror('RhineSign', t('签名设置保存失败。'), parent=self.root)

    def remove_device_limit_changed(self, checked):
        if self.preview:
            return
        try:
            save_settings(remove_device_limit=bool(checked))
        except OSError:
            messagebox.showerror('RhineSign', t('签名设置保存失败。'), parent=self.root)

    def switch_language(self):
        if self.running or self.aux or self.dialog:
            return
        selection = self.selector.current()
        set_language('en' if language() == 'zh' else 'zh')
        try:
            if not self.preview:
                save_settings(
                    lang=language(),
                    direct_apple=bool(self.direct_apple.get()),
                    app_groups=bool(self.app_groups.get()),
                    increased_memory_limit=bool(self.increased_memory_limit.get()),
                    file_sharing=bool(self.file_sharing.get()),
                    remove_device_limit=bool(self.remove_device_limit.get()),
                )
        except OSError:
            messagebox.showerror('RhineSign', t('语言设置保存失败。'), parent=self.root)
        self.root.title('RhineSign')
        self.build()
        self.selector.current(selection)

    def pick_ipa(self):
        value = filedialog.askopenfilename(parent=self.root, title=t('选择要签名的 IPA'), filetypes=[('IPA', '*.ipa')])
        if value:
            self.ipa.set(value)

    def pick_install(self):
        value = filedialog.askopenfilename(parent=self.root, title=t('选择已签名 IPA'), filetypes=[('IPA', '*.ipa')])
        if value:
            self.install_ipa.set(value)

    def open_output(self):
        path = BASE / '签名输出'
        path.mkdir(exist_ok=True)
        os.startfile(path)

    def open_license(self):
        path = BASE / 'LICENSE'
        if path.is_file():
            os.startfile(path)
        else:
            webbrowser.open(PROJECT + '/blob/main/LICENSE')

    def device_labels(self):
        return [f"iPhone / USB · {d['udid'][-8:]}" for d in self.devices]

    def selected_device(self):
        i = self.selector.current()
        return self.devices[i] if 0 <= i < len(self.devices) else None

    def refresh_devices(self):
        if self.running or self.aux:
            return
        self.auxiliary('--devices')

    def connect_device(self):
        d = self.selected_device()
        if not d:
            messagebox.showinfo('RhineSign', t('请先选择已连接的 iPhone。'), parent=self.root)
            return
        self.auxiliary('--connect-device', {'udid': d['udid']})

    def use_device(self):
        d = self.selected_device()
        if d:
            self.udid.set(d['udid'])
        else:
            self.show('install')
            self.refresh_devices()

    def set_aux_busy(self, busy):
        state = 'disabled' if busy else 'normal'
        for widget in (self.refresh, self.connect_button, self.langbutton, self.start_button, self.install_button):
            widget.configure(state=state)

    def auxiliary(self, command, payload=None):
        if self.running or self.aux or self.preview or self._closed or self.dialog:
            return
        try:
            self.aux = spawn(command)
        except OSError:
            self.device_status.set(t('设备引擎启动失败，请完整解压程序。'))
            return
        if payload:
            try:
                self.aux.stdin.write(json.dumps(payload) + '\n')
                self.aux.stdin.flush()
            except (OSError, ValueError):
                terminate_child(self.aux)
                self.aux = None
                self.device_status.set(t('设备引擎启动失败，请完整解压程序。'))
                return
        self.set_aux_busy(True)
        threading.Thread(target=self.read_events, args=(self.aux, 'aux'), daemon=True).start()

    def send(self, value):
        if self.child and self.child.poll() is None:
            try:
                self.child.stdin.write(json.dumps(value, ensure_ascii=False) + '\n')
                self.child.stdin.flush()
                return True
            except (OSError, ValueError):
                pass
        return False

    def check_signing_input(self, email, password, udid, ipa, consent, owner):
        issue = validate(email, password, udid, ipa, consent)
        if issue:
            messagebox.showerror('RhineSign', issue, parent=owner)
            return False
        try:
            space_low = shutil.disk_usage(BASE).free < Path(ipa).stat().st_size * 3
        except OSError:
            messagebox.showerror('RhineSign', t('无法读取 IPA 或输出目录，请检查文件位置和权限。'), parent=owner)
            return False
        if space_low:
            messagebox.showerror('RhineSign', t('空间不足，请预留 IPA 大小三倍的可用空间。'), parent=owner)
            return False
        return True

    def start(self):
        if self.running or self.aux or self._closed or self.dialog:
            return
        email, password = self.email.get().strip(), self.password.get()
        udid, ipa = self.udid.get().strip(), self.ipa.get()
        if not self.check_signing_input(email, password, udid, ipa, self.consent.get(), self.root):
            return
        if not self.persist_account():
            return
        install = self.auto_install.get()
        if install:
            d = self.selected_device()
            if not d or d['udid'].lower() != udid.lower():
                messagebox.showerror('RhineSign', t('安装目标与签名 UDID 不一致，请先读取目标设备。'), parent=self.root)
                return
            if not self.confirm_install(Path(ipa).name, d['udid']):
                return
            udid = d['udid']
        self.launch_signing(email, password, udid, ipa, install)

    def launch_signing(self, email, password, udid, ipa, install, direct_override=None, is_fallback=False):
        self.pending_install = None
        self.auto_request = udid if install else None
        self._sign_fallback_params = (email, udid, ipa, install)
        self._sign_fallback_used = bool(is_fallback)
        self._pending_route_fallback = None
        direct = (bool(self.direct_apple.get()) if hasattr(self, 'direct_apple') else True) if direct_override is None else bool(direct_override)
        self._sign_direct_used = direct
        app_groups = bool(self.app_groups.get()) if hasattr(self, 'app_groups') else True
        inc_mem = bool(self.increased_memory_limit.get()) if hasattr(self, 'increased_memory_limit') else False
        file_sharing = bool(self.file_sharing.get()) if hasattr(self, 'file_sharing') else False
        remove_dev = bool(self.remove_device_limit.get()) if hasattr(self, 'remove_device_limit') else False
        config = {'email': email, 'password': password, 'udid': udid, 'ipa': ipa,
                  'work_dir': str(BASE), 'consent': True, 'app_groups': app_groups,
                  'increased_memory_limit': inc_mem, 'file_sharing': file_sharing,
                  'remove_device_limit': remove_dev}
        try:
            launched = (
                self.launch('--gui', config)
                if direct_override is None
                else self.launch('--gui', config, direct_override=direct)
            )
            if not launched:
                self.auto_request = None
                self._sign_fallback_params = None
        finally:
            config['password'] = ''

    def confirm_install(self, name, udid, parent=None):
        return messagebox.askyesno(t('确认安装'), name + '\n\niPhone: ' + udid + '\n\n' + t('同包名应用可能被覆盖更新。程序不会先卸载现有 App。是否继续？'), default='no', parent=parent or self.root)

    def start_install(self):
        if self.running or self.aux or self._closed or self.dialog:
            return
        d = self.selected_device()
        path = Path(self.install_ipa.get())
        if not d:
            messagebox.showinfo('RhineSign', t('请先选择已连接的 iPhone。'), parent=self.root)
            return
        if not path.is_file() or path.suffix.lower() != '.ipa':
            messagebox.showerror('RhineSign', t('请选择一个存在的 IPA 文件。'), parent=self.root)
            return
        if self.confirm_install(path.name, d['udid']):
            self.launch('--install', {'udid': d['udid'], 'ipa': str(path), 'confirmed': True})

    def launch(self, command, config, direct_override=None):
        if self.preview or self.running or self.aux or self._closed or self._close_pending:
            return False
        try:
            direct = (bool(self.direct_apple.get()) if hasattr(self, 'direct_apple') else True) if direct_override is None else bool(direct_override)
            self.child = spawn(command, direct_apple=direct)
        except OSError:
            messagebox.showerror('RhineSign', t('设备引擎启动失败，请完整解压程序。'), parent=self.root)
            return False
        self.operation = command
        self.cancel_requested = False
        self.finished = False
        self.running = True
        self.stage = t('准备任务')
        self.status.set(self.stage)
        self.install_status.set(self.stage)
        self.add_log(self.stage)
        self.set_busy(True)
        if not self.send(config):
            self.cancel()
        self.progress.configure(value=0)
        self.install_progress.configure(value=0)
        threading.Thread(target=self.read_events, args=(self.child, 'main'), daemon=True).start()
        return True

    def read_events(self, process, channel):
        # Runs on the pipe reader, including large workspace cleanup after cancellation.
        workspace = None
        last_progress = None
        allowed = {'devices', 'connected', 'stage', 'error'} if channel == 'aux' else {
            'stage', 'code', 'teams', 'certificates', 'storage', 'progress',
            'done', 'error', 'installed', 'extensions', 'quota', 'workspace'
        }
        try:
            for line in process.stdout:
                if len(line) > 1024 * 1024:
                    continue
                try:
                    event = json.loads(line)
                    if not isinstance(event, dict) or event.get('type') not in allowed:
                        continue
                    kind = event['type']
                    data = event.get('data')
                    if not isinstance(data, list if kind in ('teams', 'certificates', 'devices') else dict):
                        continue
                    if kind == 'workspace':
                        if isinstance(data.get('path'), str):
                            workspace = data['path']
                        continue
                    if kind == 'progress':
                        value = float(data['value'])
                        if not math.isfinite(value):
                            continue
                        percent = round(max(0, min(100, value)))
                        if percent == last_progress:
                            continue
                        last_progress = percent
                        data = {'value': percent}
                    else:
                        last_progress = None
                    self.events.put({'type': kind, 'data': data, 'channel': channel, 'process': process})
                except (KeyError, ValueError, TypeError, OverflowError):
                    continue
        except (OSError, UnicodeError):
            # A broken pipe cannot deliver any further prompt or accept a response.
            terminate_child(process)
        finally:
            code = process.wait()
            if workspace and not self.preview:
                try:
                    cleanup_workspace(workspace, process.pid)
                except OSError:
                    pass
            self.events.put({'type': 'exit', 'data': code, 'channel': channel, 'process': process})

    def extension_dialog(self, data):
        counts = tuple(data.get(k) for k in ('count', 'dylibs', 'frameworks'))
        if not all(type(v) is int and 0 <= v <= 1_000_000 for v in counts) or not counts[0]:
            self.cancel()
            return
        def choose(action):
            if self.dialog is not dialog or self.cancel_requested or self._closed:
                return
            if action == 'cancel':
                self.cancel_requested = True
                self.pending_install = self.auto_request = None
            if not self.send({'action': action}):
                self.cancel()
                return
            self.dismiss_dialog()
        dialog, box = self.new_dialog(t('选择应用扩展处理方式'), lambda: choose('cancel'))
        dialog.setFixedWidth(520)
        def paragraph(text, style='muted'):
            label = QLabel(text)
            label.setWordWrap(True)
            label.setObjectName(style)
            box.addWidget(label)
        paragraph(t('检测到 {0} 个应用扩展、{1} 个动态库和 {2} 个框架。').format(*counts), 'cardtitle')
        paragraph(t('两种方式均保留主应用的动态库和框架，不会修改原始 IPA。'))
        for action, title, description in [
            ('keep', t('保留并分别签名'), t('每个扩展需独立描述文件，可能占用额外 App ID。部分功能还需要团队支持的权限。')),
            ('omit', t('仅签主应用'), t('只从输出副本中省略 PlugIns 下的 .appex。小组件、分享等扩展功能将不可用。')),
        ]:
            button = Button(title, lambda checked=False, value=action: choose(value))
            button.setAutoDefault(False)
            box.addWidget(button)
            paragraph(description)
        cancel = Button(t('取消'), lambda: choose('cancel'))
        box.addWidget(cancel)
        cancel.setDefault(True)
        dialog.show()
        cancel.setFocus()

    def set_busy(self, busy):
        self.password_reveal.setEnabled(not busy)
        for widget in self.entries + [self.remember_check, self.direct_apple_check, self.app_groups_check, self.increased_memory_check, self.file_sharing_check, self.remove_device_limit_check, self.browse, self.paste, self.check, self.auto, self.start_button, self.install_button, self.install_pick, self.install_entry, self.refresh, self.connect_button, self.langbutton]:
            widget.configure(state='disabled' if busy else 'normal')
        self.selector.configure(state='disabled' if busy else 'readonly')
        self.cancel_button.configure(state='normal' if busy else 'disabled')
        self.install_cancel.configure(state='normal' if busy else 'disabled')

    def poll(self):
        if self._closed:
            return
        if self._close_prompt:
            self.after(100, self.poll)
            return
        # Yield to Qt between bursts instead of draining an unbounded pipe on the UI thread.
        deadline = time.monotonic() + 0.005
        try:
            for _ in range(32):
                if time.monotonic() >= deadline:
                    break
                e = self.events.get_nowait()
                kind, data = e['type'], e['data']
                aux = e['channel'] == 'aux'
                if e['process'] is not (self.aux if aux else self.child):
                    continue
                if not aux and self.cancel_requested and kind != 'exit':
                    continue
                if kind == 'extensions':
                    self.extension_dialog(data)
                elif kind == 'quota':
                    needed, available = data.get('needed'), data.get('available')
                    if all(type(n) is int and n >= 0 for n in (needed, available)):
                        self.stage = t('需要新增 {0} 个 App ID，团队当前剩余 {1} 个。').format(needed, available)
                        self.status.set(self.stage)
                        self.add_log(self.stage)
                elif kind == 'stage':
                    self.stage = t(str(data.get('name', '')))
                    self.status.set(self.stage)
                    self.install_status.set(self.stage)
                    if aux:
                        self.device_status.set(self.stage)
                    else:
                        self.add_log(self.stage)
                elif kind == 'progress':
                    value = data['value']
                    if value != self.progress.value():
                        self.progress.configure(value=value)
                        self.install_progress.configure(value=value)
                elif kind == 'devices':
                    previous = self.selected_device()
                    self.devices = data if isinstance(data, list) else []
                    self.selector.configure(values=self.device_labels())
                    if len(self.devices) == 1:
                        self.selector.current(0)
                        self.udid.set(self.devices[0]['udid'])
                    elif previous:
                        match = next((i for i, d in enumerate(self.devices) if d['udid'] == previous['udid']), None)
                        if match is not None:
                            self.selector.current(match)
                        else:
                            self.selector.current(-1)
                    else:
                        self.selector.current(-1)
                    self.device_status.set(t('请选择设备并连接。') if self.devices else t('未发现 USB 设备。请检查数据线和 Apple 设备服务。'))
                elif kind == 'connected':
                    self.udid.set(data['udid'])
                    self.device_status.set(str(data.get('name', 'iPhone')) + ' · iOS ' + str(data.get('version', '')) + '\n' + data['udid'])
                elif kind in ('code', 'teams', 'certificates'):
                    getattr(self, {'code': 'code_dialog', 'teams': 'team_dialog', 'certificates': 'certificates_dialog'}[kind])(data)
                elif kind == 'storage':
                    try:
                        self.send({'ok': False} if self.preview else key_storage(data))
                    except (OSError, ValueError, UnicodeError):
                        self.send({'ok': False})
                elif kind == 'done':
                    self.finished = True
                    self.last_output = str(data['path'])
                    self.install_ipa.set(self.last_output)
                    self.status.set(t('签名完成'))
                    self.progress.configure(value=100)
                    if data.get('app_group'):
                        self.add_log(t('应用组：') + str(data['app_group']))
                    if data.get('increased_memory_limit'):
                        self.add_log(t('已启用大内存权限（Increased Memory Limit）'))
                    self.add_log(t('输出：') + self.last_output)
                    if self.auto_request:
                        self.pending_install = {'ipa': self.last_output, 'udid': self.auto_request, 'confirmed': True}
                    else:
                        messagebox.showinfo('RhineSign', t('签名完成') + '\n' + self.last_output, parent=self.root)
                elif kind == 'installed':
                    self.finished = True
                    self.install_status.set(t('iPhone 已确认安装完成'))
                    self.install_progress.configure(value=100)
                    messagebox.showinfo('RhineSign', t('iPhone 已确认安装完成'), parent=self.root)
                elif kind == 'error':
                    raw_msg = str(data.get('message', ''))
                    detail = t(raw_msg)
                    if aux:
                        self.device_status.set(detail)
                    elif (
                        self.operation == '--gui'
                        and not self.cancel_requested
                        and not getattr(self, '_sign_fallback_used', False)
                        and getattr(self, '_sign_fallback_params', None)
                        and raw_msg.startswith((
                            '无法连接 Apple 认证服务（GrandSlam',
                            'Apple 认证服务返回 HTTP 错误',
                            'Apple 认证服务限流（HTTP 429）',
                            'Apple 认证服务持续返回 HTTP 503',
                            'Apple 拒绝了当前认证环境身份（-29004）',
                            'Apple 认证服务临时返回异常（-332000）',
                        ))
                        and has_system_proxy()
                    ):
                        next_direct = not getattr(self, '_sign_direct_used', True)
                        self._pending_route_fallback = next_direct
                        self.finished = True
                        self.dismiss_dialog()
                        note = t('通过代理连接 Apple 认证服务失败，正在自动切换直连重试一次...') if next_direct else t('直连 Apple 认证服务失败，正在自动切换走系统代理重试一次...')
                        self.status.set(note)
                        self.add_log(detail)
                        self.add_log(note)
                    else:
                        self.finished = True
                        self.pending_install = None
                        self._pending_route_fallback = None
                        self._sign_fallback_params = None
                        self.dismiss_dialog()
                        self.status.set(detail)
                        self.install_status.set(detail)
                        self.add_log(detail)
                        messagebox.showerror(t('任务未完成'), self.stage + '\n\n' + detail, parent=self.root)
                elif kind == 'exit':
                    if aux:
                        self.aux = None
                        if not self.running:
                            self.set_aux_busy(False)
                        if self._close_pending:
                            self.close()
                    else:
                        fallback_direct = getattr(self, '_pending_route_fallback', None)
                        fallback_params = getattr(self, '_sign_fallback_params', None)
                        self._pending_route_fallback = None
                        self._sign_fallback_params = None
                        self.operation = None
                        if data != 0 or self.cancel_requested or self._close_pending:
                            self.pending_install = None
                        self.auto_request = None
                        self.child = None
                        self.running = False
                        self.dismiss_dialog()
                        self.set_busy(False)
                        if fallback_direct is not None and fallback_params and not self.cancel_requested and not self._close_pending and self.password.get():
                            self.launch_signing(
                                fallback_params[0], self.password.get(),
                                fallback_params[1], fallback_params[2], fallback_params[3],
                                direct_override=fallback_direct, is_fallback=True
                            )
                            if not self.running:
                                self.finished = False
                                self.status.set(t('任务已停止'))
                                self.install_status.set(t('任务已停止'))
                        else:
                            if fallback_direct is not None:
                                self.finished = False
                            if not self.finished or self.cancel_requested:
                                self.status.set(t('任务已停止'))
                                self.install_status.set(t('任务已停止'))
                            if self._close_pending:
                                self.close()
                            elif self.pending_install:
                                request = self.pending_install
                                self.pending_install = None
                                self.show('install')
                                self.launch('--install', request)
        except queue.Empty:
            return
        self.after(10, self.poll)

    def cancel(self):
        self.pending_install = None
        self.auto_request = None
        self._pending_route_fallback = None
        self._sign_fallback_params = None
        self.cancel_requested = True
        terminate_child(self.child)
        self.dismiss_dialog()
