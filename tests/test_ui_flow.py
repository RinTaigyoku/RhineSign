"""Qt/engine flow tests with synthetic events only: no Apple account or iPhone."""
import json
import os
import queue
import threading
import unittest
from unittest.mock import Mock, patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
from PySide6.QtCore import QMimeData, Qt, QUrl
from PySide6.QtGui import QCloseEvent
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QPushButton

import i18n
import window
from operations import EngineEvents


COUNTS = {'count': 5, 'dylibs': 3, 'frameworks': 9}


class FlowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = window.create_application()

    def setUp(self):
        self.win = window.RhineWindow(preview=True)
        self.proc = Mock()
        self.proc.poll.return_value = None
        self.win.child = self.proc
        self.win.running = True
        self.win.send = Mock(return_value=True)
        self.win.launch = Mock(return_value=True)

    def tearDown(self):
        self.win.running = False
        self.win.child = None
        self.win.close()
        self.win.deleteLater()
        self.app.processEvents()
        i18n.set_language('zh')

    def send_event(self, kind, data, process=None):
        self.win.events.put({'type': kind, 'data': data, 'channel': 'main',
                             'process': process if process is not None else self.proc})

    def prompt(self):
        self.send_event('extensions', COUNTS)
        self.win.poll()
        d = self.win.dialog
        self.assertTrue(d.isModal())
        buttons = {b.text(): b for b in d.findChildren(QPushButton)}
        self.assertEqual([i18n.tr('取消')], [k for k, b in buttons.items() if b.isDefault()])
        return d, buttons

    def test_bilingual_explicit_extension_choices_are_single_use(self):
        for lang in ('zh', 'en'):
            i18n.set_language(lang)
            for label, action in [('保留并分别签名', 'keep'), ('仅签主应用', 'omit')]:
                with self.subTest(lang=lang, action=action):
                    self.win.send.reset_mock()
                    d, buttons = self.prompt()
                    self.win.send.assert_not_called()
                    buttons[i18n.tr(label)].click()
                    d.reject()  # a second queued close must not send another response
                    self.win.send.assert_called_once_with({'action': action})
                    self.assertIsNone(self.win.dialog)
                    self.assertFalse(self.win.cancel_requested)

    def test_return_escape_close_and_cancel_do_not_sign(self):
        for key in ('return', 'escape', 'close', 'cancel'):
            with self.subTest(key=key):
                self.win.send.reset_mock()
                self.win.cancel_requested = False
                self.win.auto_request = 'synthetic'
                d, buttons = self.prompt()
                if key == 'close':
                    d.close()
                elif key == 'cancel':
                    buttons[i18n.tr('取消')].click()
                else:
                    QTest.keyClick(d, Qt.Key_Return if key == 'return' else Qt.Key_Escape)
                self.win.send.assert_called_once_with({'action': 'cancel'})
                self.assertTrue(self.win.cancel_requested)
                self.assertIsNone(self.win.auto_request)
                self.assertIsNone(self.win.dialog)

    def test_malformed_counts_or_failed_send_stop_the_task(self):
        self.win.extension_dialog({'count': True, 'dylibs': 2, 'frameworks': 1})
        self.win.send.assert_not_called()
        self.proc.terminate.assert_called_once()
        self.win.cancel_requested = False
        self.win.send.return_value = False
        _, buttons = self.prompt()
        buttons[i18n.tr('仅签主应用')].click()
        self.assertEqual(2, self.proc.terminate.call_count)
        self.assertIsNone(self.win.dialog)
        self.assertTrue(self.win.cancel_requested)

    def test_quota_is_informational_only(self):
        self.send_event('quota', {'needed': 6, 'available': 3})
        self.win.poll()
        self.assertIn('6', self.win.status.get())
        self.assertIn('3', self.win.logs[-1])
        self.win.send.assert_not_called()

    def test_burst_collapses_progress_but_preserves_stage_and_process(self):
        events = EngineEvents()
        ready = Mock()
        events.ready.connect(ready)
        for index in range(10000):
            events.put({'type': 'progress', 'data': index, 'process': self.proc})
        events.put({'type': 'stage', 'data': 'next', 'process': self.proc})
        events.put({'type': 'progress', 'data': 0, 'process': self.proc})
        events.put({'type': 'progress', 'data': 12, 'process': object()})
        ready.assert_called_once()
        self.assertEqual([events.get_nowait()['data'] for _ in range(4)], [9999, 'next', 0, 12])
        with self.assertRaises(queue.Empty):
            events.get_nowait()
        events.put({'type': 'exit', 'data': 0, 'process': self.proc})
        self.assertEqual(ready.call_count, 2)

    def test_reader_wakes_qt_and_filters_bad_input(self):
        self.proc.stdout = ['bad json', '[]', '{"type":"exit","data":1}',
                            '{"type":"devices","data":[]}',
                            '{"type":"progress","data":{"value":"NaN"}}',
                            json.dumps({'type': 'progress', 'data': {'value': 42.8}})]
        self.proc.wait.return_value = 0
        reader = threading.Thread(target=self.win.read_events, args=(self.proc, 'main'))
        reader.start()
        reader.join(2)
        self.assertFalse(reader.is_alive())
        self.assertTrue(self.win.running)  # no widget access on the pipe thread
        self.app.processEvents()
        self.assertFalse(self.win.running)
        self.assertEqual(self.win.progress.value(), 43)
        self.assertEqual(self.win.install_progress.value(), 43)

    def test_reader_suppresses_repeated_percent_without_crossing_stages(self):
        progress = '{"type":"progress","data":{"value":45.3}}'
        self.proc.stdout = [progress] * 1000 + ['{"type":"stage","data":{"name":"next"}}', progress]
        self.proc.wait.return_value = 0
        with patch.object(self.win.events, 'put') as put:
            self.win.read_events(self.proc, 'main')
            kinds = [call.args[0]['type'] for call in put.call_args_list]
            self.assertEqual(kinds, ['progress', 'stage', 'progress', 'exit'])

    def test_close_during_device_query_waits_for_reader_without_blocking_qt(self):
        self.win.running = False
        self.win.child = None
        self.win.aux = self.proc
        event = QCloseEvent()
        self.win.closeEvent(event)
        self.assertFalse(event.isAccepted())
        self.proc.terminate.assert_called_once()
        self.proc.wait.assert_not_called()
        self.win.events.put({'type': 'exit', 'data': 1, 'channel': 'aux', 'process': self.proc})
        self.win.poll()
        self.assertTrue(self.win._closed)

    def test_events_yield_after_a_bounded_batch(self):
        for i in range(80):
            self.send_event('stage', {'name': str(i)})
        with patch.object(self.win, 'after') as after:
            self.win.poll()
            after.assert_called_once_with(10, self.win.poll)
        self.assertLessEqual(len(self.win.logs), 33)

    def test_cancel_and_stale_events_cannot_trigger_install(self):
        self.win.auto_request = 'synthetic'
        self.send_event('done', {'path': 'old.ipa'}, process=object())
        self.send_event('exit', 0, process=object())
        self.win.poll()
        self.assertTrue(self.win.running)
        self.assertIsNone(self.win.pending_install)
        self.send_event('done', {'path': 'current.ipa'})
        self.send_event('exit', 0)
        self.win.cancel()
        self.win.poll()
        self.win.launch.assert_not_called()
        self.assertIsNone(self.win.last_output)
        self.assertFalse(self.win.running)

    def test_install_requires_both_done_and_clean_exit(self):
        for code in (1, 0):
            self.win.running = True
            self.win.child = self.proc
            self.win.auto_request = 'synthetic'
            self.send_event('done', {'path': 'app.ipa'})
            self.win.poll()
            self.win.launch.assert_not_called()
            self.send_event('exit', code)
            self.win.poll()
            if code:
                self.win.launch.assert_not_called()
            else:
                self.win.launch.assert_called_once_with('--install', {
                    'ipa': 'app.ipa', 'udid': 'synthetic', 'confirmed': True})

    def test_close_does_not_block_on_worker_or_start_queued_install(self):
        self.win.pending_install = {'ipa': 'queued.ipa'}
        event = QCloseEvent()
        with patch('window.messagebox.askyesno', return_value=True):
            self.win.closeEvent(event)
        self.assertFalse(event.isAccepted())
        self.assertTrue(self.win._close_pending)
        self.proc.wait.assert_not_called()
        self.proc.terminate.assert_called_once()
        self.send_event('exit', 0)
        self.win.poll()
        self.win.launch.assert_not_called()
        self.assertTrue(self.win._closed)

    def test_drop_routes_one_local_ipa_to_the_current_page(self):
        mime = QMimeData()
        local = QUrl.fromLocalFile('E:/测试 files/example.IPA')
        mime.setUrls([local])
        self.assertIsNone(self.win.dropped_ipa(mime))  # task running
        self.win.running = False
        event = Mock()
        event.mimeData.return_value = mime
        self.win.dropEvent(event)
        self.assertEqual(self.win.ipa.get(), local.toLocalFile())
        self.assertEqual(self.win.install_ipa.get(), '')
        self.win.show('install')
        self.win.dropEvent(event)
        self.assertEqual(self.win.install_ipa.get(), local.toLocalFile())
        for urls in ([], [local, local], [QUrl('file://server/path/x.ipa')],
                     [QUrl('https://example.invalid/x.ipa')], [QUrl.fromLocalFile('file.txt')]):
            mime.setUrls(urls)
            self.assertIsNone(self.win.dropped_ipa(mime))
        mime.setUrls([local])
        self.win.show('settings')
        self.assertIsNone(self.win.dropped_ipa(mime))

    def test_preview_never_spawns_engine_or_reads_account_storage(self):
        with patch('operations.key_storage') as storage, patch('operations.spawn') as spawn, \
                patch('operations.save_account') as save:
            self.send_event('storage', {'op': 'read'})
            self.win.poll()
            self.win.send.assert_called_once_with({'ok': False})
            self.win.running = False
            self.win.refresh_devices()
            self.assertFalse(window.RhineWindow.launch(self.win, '--gui', {}))
            self.win.persist_account()
            spawn.assert_not_called()
            storage.assert_not_called()
            save.assert_not_called()


if __name__ == '__main__':
    unittest.main()
