import ast, json, os, re, tempfile, unittest
from pathlib import Path
import security, i18n

ROOT=Path(__file__).resolve().parents[1]

class DesktopTests(unittest.TestCase):
    def tearDown(self):i18n.set_language('zh')

    def test_driver_help_uses_official_pages(self):
        from operations import Operations
        from unittest.mock import patch
        from urllib.parse import urlparse
        target=Operations()
        with patch('operations.webbrowser.open')as opened:
            target.open_device_download();self.assertEqual(urlparse(opened.call_args.args[0]).hostname,'apps.microsoft.com')
            for lang in ('zh','en'):
                i18n.set_language(lang);target.open_driver_help()
                self.assertEqual(urlparse(opened.call_args.args[0]).hostname,'support.apple.com')

    def test_password_and_verification_code_visibility(self):
        from qt_helpers import Entry,add_visibility_toggle
        from PySide6.QtWidgets import QLineEdit
        import window
        app=window.create_application()
        for code in (False,True):
            entry=Entry();entry.setText('123456'if code else'synthetic-password')
            action=add_visibility_toggle(entry,code)
            self.assertEqual(entry.echoMode(),QLineEdit.Password)
            before=entry.text();action.setChecked(True)
            self.assertEqual(entry.echoMode(),QLineEdit.Normal);self.assertEqual(entry.text(),before)
            action.setChecked(False);self.assertEqual(entry.echoMode(),QLineEdit.Password)
            self.assertEqual(entry.text(),before);self.assertFalse(action.icon().isNull())
            entry.clear();entry.deleteLater()

    def test_signing_keeps_password_mask(self):
        import window
        from PySide6.QtWidgets import QLineEdit
        app=window.create_application();root=window.RhineWindow(preview=True)
        try:
            with tempfile.TemporaryDirectory()as folder:
                path=Path(folder)/'synthetic.ipa';path.write_bytes(b'synthetic')
                root.email.set('test@example.invalid');root.password.set('synthetic-password')
                root.udid.set('00008150-0000000000000000');root.ipa.set(str(path));root.consent.set(True)
                calls=[];root.launch=lambda command,config:calls.append(command)or True
                root.start();self.assertEqual(calls,['--gui'])
                self.assertEqual(root.password.get(),'synthetic-password')
                self.assertEqual(root.entries[1].echoMode(),QLineEdit.Password)
        finally:root.close();app.processEvents()

    @unittest.skipUnless(os.name=='nt','Windows DPAPI')
    def test_remember_account_is_encrypted_and_removable(self):
        with tempfile.TemporaryDirectory()as folder:
            base=Path(folder);email='remember@example.invalid';password='synthetic-password-123'
            self.assertIsNone(security.remembered_account(base))
            security.save_account(email,password,base)
            raw=(base/'.rhinesign-account.dpapi').read_bytes()
            self.assertNotIn(email.encode(),raw);self.assertNotIn(password.encode(),raw)
            self.assertEqual(security.remembered_account(base),{'email':email,'password':password})
            security.save_account(email,'updated-synthetic',base)
            self.assertEqual(security.remembered_account(base)['password'],'updated-synthetic')
            security.save_account(base=base)
            self.assertIsNone(security.remembered_account(base));self.assertEqual(list(base.iterdir()),[])

    def test_arbitrary_ipa(self):
        with tempfile.TemporaryDirectory()as folder:
            p=Path(folder)/'any-release.ipa';p.write_bytes(b'synthetic')
            args=['user@example.invalid','synthetic','00008150-0000000000000000',str(p),True]
            self.assertIsNone(security.validate(*args))
            for i,value in [(0,''),(1,''),(2,'bad'),(3,str(p.with_suffix('.exe'))),(4,False)]:
                bad=args.copy();bad[i]=value;self.assertIsNotNone(security.validate(*bad))

    @unittest.skipUnless(os.name=='nt','Windows DPAPI')
    def test_protected_storage_and_no_overwrite(self):
        with tempfile.TemporaryDirectory()as folder:
            base=Path(folder);key='b'*64+'/key';value='synthetic-local-test-only'
            self.assertIsNone(security.key_storage({'op':'retrieve','key':key},base)['value'])
            security.key_storage({'op':'store','key':key,'value':value},base)
            self.assertEqual(security.key_storage({'op':'retrieve','key':key},base)['value'],value)
            self.assertNotIn(value.encode(),next((base/'.签名密钥').iterdir()).read_bytes())
            with self.assertRaises(FileExistsError):security.key_storage({'op':'store','key':key,'value':'other'},base)
            with self.assertRaises(ValueError):security.key_storage({'op':'retrieve','key':'../escape'},base)

    def test_every_explicit_ui_translation(self):
        for name in ('window.py','qt_dialogs.py','qt_helpers.py','operations.py','security.py'):
            for node in ast.walk(ast.parse((ROOT/name).read_text('utf8'))):
                if isinstance(node,ast.Call)and isinstance(node.func,ast.Name)and node.func.id in ('t','_t')and node.args and isinstance(node.args[0],ast.Constant):
                    value=node.args[0].value
                    if isinstance(value,str)and re.search('[\u3400-\u9fff]',value):self.assertIn(value,i18n.EN,name+': '+value)

    def test_engine_messages_have_english(self):
        for f in (ROOT/'engine/src').glob('*.rs'):
            if f.name=='tests.rs':continue
            for value in re.findall(r'"([^"\n]*[\u3400-\u9fff][^"\n]*)"',f.read_text('utf8')):
                if value in ('临时构建','签名输出')or'离线自检通过'in value:continue
                self.assertIn(value,i18n.EN,f.name+': '+value)

    def test_dynamic_apple_codes(self):
        i18n.set_language('en')
        for template in (
            'Apple 认证返回码：{value}。这不是一律代表密码错误。',
            'Apple 开发服务返回码：{value}。未自动吊销任何证书。',
            'Apple 开发令牌服务返回状态码：{value}。请检查账号状态或稍后重试。',
        ):
            for value in (-22411,403,7460):
                source=template.format(value=value)
                self.assertIn(str(value),i18n.tr(source));self.assertNotRegex(i18n.tr(source),'[\u3400-\u9fff]')
        i18n.set_language('zh');self.assertEqual(i18n.tr('个人签名'),'个人签名')

    def test_privacy_boundaries(self):
        code=(ROOT/'window.py').read_text('utf8')+(ROOT/'operations.py').read_text('utf8');settings=(ROOT/'security.py').read_text('utf8')
        self.assertIn('CREATE_NO_WINDOW',code);self.assertIn('stderr=subprocess.DEVNULL',code)
        self.assertNotIn('logging.',code);self.assertNotIn('P12',code)
        self.assertIn('confirmed',code);self.assertIn('default=\'no\'',code)
        self.assertIn('crypt32',settings)

    def test_cleanup_is_limited_to_owned_workspace(self):
        from operations import cleanup_workspace
        with tempfile.TemporaryDirectory()as folder:
            base=Path(folder);owned=base/'临时构建/run-42-12345';owned.mkdir(parents=True);(owned/'partial').write_text('test')
            outside=base/'other';outside.mkdir();(outside/'keep').write_text('keep')
            cleanup_workspace(outside,42,base);self.assertTrue((outside/'keep').exists())
            cleanup_workspace(owned,99,base);self.assertTrue(owned.exists())
            cleanup_workspace(owned,42,base);self.assertFalse(owned.exists())

    def test_build_widgets_in_both_languages(self):
        import window
        app=window.create_application();root=window.RhineWindow(preview=True)
        self.assertFalse(root.remember.get());self.assertEqual(root.password.get(),'')
        self.assertFalse(hasattr(root,'companion_button'))
        self.assertFalse(hasattr(root,'receive_button'))
        try:
            for lang in ('zh','en'):
                i18n.set_language(lang);root.build();app.processEvents()
                for page in ('sign','install','settings'):root.show(page);app.processEvents()
                self.assertEqual(root.heading.text(),i18n.tr('设置与关于'))
                self.assertEqual(root.windowTitle(),'RhineSign')
                self.assertFalse(root.log.isHidden())
                self.assertTrue(root.windowFlags()&window.Qt.FramelessWindowHint)
                self.assertFalse(root.direct_apple_check.isHidden())
                root.email.set('synthetic@example.invalid')
                self.assertTrue(any(e.text()=='synthetic@example.invalid'for e in root.entries))
        finally:root.close();app.processEvents()

    def test_direct_apple_setting_and_child_env(self):
        import operations
        with tempfile.TemporaryDirectory()as folder:
            cfg=Path(folder)/'settings.json'
            self.assertEqual(operations.read_settings(cfg),{'language':'zh','direct_apple':True,'app_groups':True,'increased_memory_limit':False,'file_sharing':False,'remove_device_limit':False})
            operations.save_settings(lang='en',direct_apple=False,app_groups=False,increased_memory_limit=True,file_sharing=True,remove_device_limit=True,path=cfg)
            self.assertEqual(operations.read_settings(cfg),{'language':'en','direct_apple':False,'app_groups':False,'increased_memory_limit':True,'file_sharing':True,'remove_device_limit':True})
            operations.save_settings(lang='zh',path=cfg)
            self.assertEqual(operations.read_settings(cfg),{'language':'zh','direct_apple':False,'app_groups':False,'increased_memory_limit':True,'file_sharing':True,'remove_device_limit':True})
            operations.save_settings(app_groups=True,increased_memory_limit=False,file_sharing=False,remove_device_limit=False,path=cfg)
            self.assertEqual(operations.read_settings(cfg),{'language':'zh','direct_apple':False,'app_groups':True,'increased_memory_limit':False,'file_sharing':False,'remove_device_limit':False})
        env_on=operations.child_env('--gui',direct_apple=True)
        self.assertIn('.apple.com',env_on['NO_PROXY'])
        self.assertIn('apple.com',env_on['NO_PROXY'])
        env_dev=operations.child_env('--devices',direct_apple=True)
        self.assertEqual(env_dev.get('NO_PROXY'),os.environ.get('NO_PROXY'))
        env_off=operations.child_env('--gui',direct_apple=False)
        self.assertEqual(env_off.get('NO_PROXY'),os.environ.get('NO_PROXY'))
        merged=operations.child_env('--gui',direct_apple=True,base_env={'NO_PROXY':'localhost, .Apple.com','no_proxy':'127.0.0.1,localhost'})
        self.assertEqual(merged['NO_PROXY'],'localhost,.Apple.com,127.0.0.1,apple.com')
        if os.name=='nt':
            self.assertNotIn('no_proxy',merged)
        else:
            self.assertEqual(merged['no_proxy'],merged['NO_PROXY'])

    def test_repeated_switch_language_preserves_state_and_retranslates_idle_status(self):
        import window
        app=window.create_application();root=window.RhineWindow(preview=True)
        try:
            root.email.set('user@example.invalid')
            root.direct_apple.set(False)
            root.device_status.set('未发现 USB 设备。请检查数据线和 Apple 设备服务。')
            root.switch_language();app.processEvents()
            self.assertEqual(root.device_status.get(),i18n.EN['未发现 USB 设备。请检查数据线和 Apple 设备服务。'])
            self.assertFalse(root.direct_apple_check.isChecked())
            self.assertEqual(root.email.get(),'user@example.invalid')
            root.device_status.set('My iPhone · iOS 26.5.1\n00008150-0000000000000000')
            root.switch_language();app.processEvents()
            self.assertIn('My iPhone · iOS 26.5.1',root.device_status.get())
            root.direct_apple.set(True);root.email.set('after@example.invalid');app.processEvents()
            self.assertTrue(root.direct_apple_check.isChecked())
            self.assertTrue(any(e.text()=='after@example.invalid'for e in root.entries))
        finally:root.close();app.processEvents()

    def test_system_proxy_detection_and_grandslam_route_fallback(self):
        import operations, window
        from unittest.mock import patch
        self.assertTrue(operations.has_system_proxy(base_env={'HTTPS_PROXY':'http://127.0.0.1:7890'}))
        self.assertTrue(operations.has_system_proxy(base_env={'all_proxy':'socks5://127.0.0.1:7890'}))
        with patch.object(operations.os,'name','posix'):
            self.assertFalse(operations.has_system_proxy(base_env={}))
        app=window.create_application();root=window.RhineWindow(preview=True)
        try:
            with tempfile.TemporaryDirectory()as folder:
                ipa=Path(folder)/'synthetic.ipa';ipa.write_bytes(b'synthetic')
                root.email.set('user@example.invalid');root.password.set('synthetic-password')
                root.udid.set('00008150-0000000000000000');root.ipa.set(str(ipa));root.direct_apple.set(True)
                dummy=object();launches=[]
                def fake_launch(command,config,direct_override=None):
                    launches.append((command,direct_override))
                    root.operation=command;root.child=dummy;root.running=True;root.finished=False;root.cancel_requested=False
                    return True
                root.launch=fake_launch
                root.launch_signing('user@example.invalid','synthetic-password','00008150-0000000000000000',str(ipa),False)
                self.assertEqual(launches,[('--gui',None)])
                with patch('operations.has_system_proxy',return_value=True), patch('operations.messagebox.showerror') as errbox:
                    root.events.put({'type':'error','data':{'message':'Apple 认证服务返回 HTTP 错误（常见于代理节点触发 429 限流或 503）；请切换代理或直连 Apple 域名后重试。'},'channel':'main','process':dummy})
                    root.events.put({'type':'exit','data':1,'channel':'main','process':dummy})
                    root.poll();app.processEvents()
                    errbox.assert_not_called()
                    self.assertEqual(launches,[('--gui',None),('--gui',False)])
                    self.assertTrue(root._sign_fallback_used)
                    root.events.put({'type':'error','data':{'message':'无法连接 Apple 认证服务（GrandSlam，连接超时）；请检查网络、系统代理或防火墙设置。'},'channel':'main','process':dummy})
                    root.events.put({'type':'exit','data':1,'channel':'main','process':dummy})
                    root.poll();app.processEvents()
                    errbox.assert_called_once()
                    self.assertEqual(len(launches),2)
        finally:root.close();app.processEvents()

    def test_app_groups_toggle_config_and_done_log(self):
        import window
        from unittest.mock import patch
        app=window.create_application();root=window.RhineWindow(preview=True)
        try:
            self.assertTrue(root.app_groups.get())
            self.assertTrue(root.app_groups_check.isChecked())
            self.assertFalse(root.increased_memory_limit.get())
            self.assertFalse(root.increased_memory_check.isChecked())
            self.assertFalse(root.file_sharing.get())
            self.assertFalse(root.remove_device_limit.get())
            with tempfile.TemporaryDirectory()as folder:
                ipa=Path(folder)/'synthetic.ipa';ipa.write_bytes(b'synthetic')
                root.email.set('user@example.invalid');root.password.set('synthetic-password')
                root.udid.set('00008150-0000000000000000');root.ipa.set(str(ipa));root.consent.set(True)
                captured=[]
                root.launch=lambda command,config:captured.append((command,dict(config)))or True
                root.start()
                self.assertEqual(captured[-1][0],'--gui')
                self.assertIs(captured[-1][1]['app_groups'],True)
                self.assertIs(captured[-1][1]['increased_memory_limit'],False)
                self.assertIs(captured[-1][1]['file_sharing'],False)
                self.assertIs(captured[-1][1]['remove_device_limit'],False)
                root.app_groups.set(False);root.increased_memory_limit.set(True)
                root.file_sharing.set(True);root.remove_device_limit.set(True);app.processEvents()
                self.assertFalse(root.app_groups_check.isChecked())
                self.assertTrue(root.increased_memory_check.isChecked())
                self.assertTrue(root.file_sharing_check.isChecked())
                self.assertTrue(root.remove_device_limit_check.isChecked())
                root.start()
                self.assertIs(captured[-1][1]['app_groups'],False)
                self.assertIs(captured[-1][1]['increased_memory_limit'],True)
                self.assertIs(captured[-1][1]['file_sharing'],True)
                self.assertIs(captured[-1][1]['remove_device_limit'],True)
                root.switch_language();app.processEvents()
                self.assertEqual(root.logs[0],i18n.EN['等待选择 IPA。'])
                self.assertFalse(root.app_groups_check.isChecked())
                self.assertTrue(root.increased_memory_check.isChecked())
                self.assertTrue(root.file_sharing_check.isChecked())
                self.assertTrue(root.remove_device_limit_check.isChecked())
                dummy=object();root.child=dummy;root.running=True;root.finished=False;root.cancel_requested=False
                with patch('operations.messagebox.showinfo'):
                    root.events.put({'type':'done','data':{'path':str(ipa),'bundle':'com.test.app.TEAM','app_group':'group.com.test.app.TEAM','increased_memory_limit':True},'channel':'main','process':dummy})
                    root.events.put({'type':'exit','data':0,'channel':'main','process':dummy})
                    root.poll();app.processEvents()
                self.assertFalse(root.running)
                self.assertTrue(any('group.com.test.app.TEAM' in line for line in root.logs))
                self.assertTrue(any('Increased Memory Limit' in line for line in root.logs))
        finally:root.close();app.processEvents()

    @unittest.skipUnless(os.name=='nt','Windows DPAPI')
    def test_anisette_cache_is_encrypted_updatable_and_deletable(self):
        with tempfile.TemporaryDirectory()as folder:
            base=Path(folder)
            self.assertIsNone(security.key_storage({'op':'retrieve','key':'anisette_cache'},base)['value'])
            payload1='{"url":"https://ani.iloader.app","state":"synthetic-b64-1"}'
            security.key_storage({'op':'store','key':'anisette_cache','value':payload1},base)
            raw=(base/'.rhinesign-anisette.dpapi').read_bytes()
            self.assertNotIn(b'synthetic-b64-1',raw)
            self.assertEqual(security.key_storage({'op':'retrieve','key':'anisette_cache'},base)['value'],payload1)
            payload2='{"url":"https://new.ani.sidestore.io","state":"synthetic-b64-2"}'
            security.key_storage({'op':'store','key':'anisette_cache','value':payload2},base)
            self.assertEqual(security.key_storage({'op':'retrieve','key':'anisette_cache'},base)['value'],payload2)
            security.key_storage({'op':'delete','key':'anisette_cache'},base)
            self.assertIsNone(security.key_storage({'op':'retrieve','key':'anisette_cache'},base)['value'])
            self.assertEqual(list(base.iterdir()),[])

    def test_code_dialog_retry_prompt_and_429_route_fallback(self):
        import window
        from unittest.mock import patch
        from PySide6.QtWidgets import QLabel
        app=window.create_application();root=window.RhineWindow(preview=True)
        try:
            root.code_dialog({'numbers':[],'retry':True})
            labels=[w.text() for w in root.dialog.findChildren(QLabel)]
            self.assertTrue(any('上一次验证码未通过或已过期' in x for x in labels))
            root.dismiss_dialog()
            with tempfile.TemporaryDirectory()as folder:
                ipa=Path(folder)/'synthetic.ipa';ipa.write_bytes(b'synthetic')
                root.email.set('user@example.invalid');root.password.set('synthetic-password')
                root.udid.set('00008150-0000000000000000');root.ipa.set(str(ipa));root.direct_apple.set(True)
                dummy=object();launches=[]
                def fake_launch(command,config,direct_override=None):
                    launches.append((command,direct_override))
                    root.operation=command;root.child=dummy;root.running=True;root.finished=False;root.cancel_requested=False
                    return True
                root.launch=fake_launch
                root.launch_signing('user@example.invalid','synthetic-password','00008150-0000000000000000',str(ipa),False)
                with patch('operations.has_system_proxy',return_value=True), patch('operations.messagebox.showerror') as errbox:
                    root.events.put({'type':'error','data':{'message':'Apple 认证服务限流（HTTP 429）；若开启了代理请切换节点或对 Apple 域名直连，稍后重试。'},'channel':'main','process':dummy})
                    root.events.put({'type':'exit','data':1,'channel':'main','process':dummy})
                    root.poll();app.processEvents()
                    errbox.assert_not_called()
                    self.assertEqual(launches,[('--gui',None),('--gui',False)])
                    self.assertTrue(root._sign_fallback_used)
                    root.events.put({'type':'exit','data':0,'channel':'main','process':dummy})
                    root.poll();app.processEvents()
        finally:
            root.running=False;root.child=None;root.close();app.processEvents()

if __name__=='__main__':unittest.main()
