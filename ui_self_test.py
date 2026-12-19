"""Credential-free UI checks for the desktop executable."""
from pathlib import Path
import json
from PySide6.QtCore import Qt
from PySide6.QtSvg import QSvgRenderer
from window import create_application, RhineWindow
from i18n import set_language, tr
from security import BUNDLE
from PySide6.QtWidgets import QLineEdit


def run(folder):
    folder = Path(folder).resolve()
    folder.mkdir(parents=True, exist_ok=True)
    application = create_application()
    window = RhineWindow(preview=True)
    window.resize(1120, 820)
    window.show()
    checks = []
    try:
        assert window.windowTitle() == 'RhineSign'
        assert window.windowFlags() & Qt.FramelessWindowHint
        checks.append('integrated_titlebar')
        assert not (window.windowFlags() & Qt.Tool) == Qt.Tool
        assert not hasattr(window, 'companion_button')
        assert not hasattr(window, 'receive_button')
        checks.append('desktop_only_clean_ui')
        window.minimize_button.click()
        application.processEvents()
        assert window.isMinimized()
        window.showNormal()
        application.processEvents()
        assert not window.isMinimized()
        checks.append('taskbar_minimize_restore')
        assert QSvgRenderer(str(BUNDLE / 'assets/check.svg')).isValid()
        checks.append('vector_checkbox_tick')
        for lang in ('zh', 'en'):
            set_language(lang)
            window.build()
            application.processEvents()
            assert not window.log.isHidden()
            checks.append(lang + '_details_default_expanded')
            for page in ('sign', 'install', 'settings'):
                window.show(page)
                application.processEvents()
                assert window.heading.text() == tr({'sign': '个人签名', 'install': '设备安装', 'settings': '设置与关于'}[page])
                if page == 'sign':
                    assert window.app_groups_check.isVisible()
                    assert window.app_groups_check.isChecked()
                    assert window.increased_memory_check.isVisible()
                    assert not window.increased_memory_check.isChecked()
                    assert window.file_sharing_check.isVisible()
                    assert not window.file_sharing_check.isChecked()
                    assert window.remove_device_limit_check.isVisible()
                    assert not window.remove_device_limit_check.isChecked()
                    assert window.logs[0] == tr('等待选择 IPA。')
                    checks.append(lang + '_entitlement_toggles')
                if page == 'settings':
                    assert window.direct_apple_check.isVisible()
                    checks.append(lang + '_direct_apple_toggle')
                window.grab().save(str(folder / (lang + '-' + page + '.png')))
                checks.append(lang + '_' + page)
            window.show('sign')
            window.check.setChecked(True)
            window.auto.setChecked(True)
            application.processEvents()
            window.grab().save(str(folder / (lang + '-checked.png')))
            password = window.entries[1]
            assert password.echoMode() == QLineEdit.Password
            window.password_reveal.setChecked(True)
            assert password.echoMode() == QLineEdit.Normal
            window.password_reveal.setChecked(False)
            assert password.echoMode() == QLineEdit.Password
            checks.append(lang + '_password_visibility')
            window.code_dialog({'numbers': []})
            application.processEvents()
            dialog = window.dialog
            entry = dialog.findChild(QLineEdit)
            assert entry.echoMode() == QLineEdit.Password
            dialog.grab().save(str(folder / (lang + '-two-factor.png')))
            entry.setText('123456')
            entry.actions()[0].setChecked(True)
            assert entry.echoMode() == QLineEdit.Normal and entry.text() == '123456'
            entry.actions()[0].setChecked(False)
            assert entry.echoMode() == QLineEdit.Password
            checks.append(lang + '_verification_code_visibility')
            window.dismiss_dialog()
        result = {
            'pass': True,
            'checks': checks,
            'count': len(checks),
            'credentials_used': False,
            'Apple_login_tested': False,
            'phone_install_tested': False,
            'rendered_by_actual_Qt_widgets': True,
        }
        (folder / 'result.json').write_text(json.dumps(result, indent=2) + '\n', 'utf8')
    finally:
        window.close()
