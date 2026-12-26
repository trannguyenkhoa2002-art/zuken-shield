"""Production entry point of the desktop application (`/usr/bin/shield`).

Opens the approved Command Center on the live agent. There is no option that
shows sample data here: the synthetic preview exists only in the development
command `python -m shield.ui.reference`.

`--classic` opens the full Shield window directly (the same window that the
Command Center opens for Settings, Incidents, Explorer, ...).
"""

from __future__ import annotations

import argparse
import logging
import sys

from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication

from shield.ui.i18n import current_lang, set_lang

logger = logging.getLogger("shield.ui")


def _settings() -> QSettings:
    return QSettings("zuken-shield", "command-center")


def build_window(*, animate: bool = True):
    from shield.ui.client import SocketClient
    from shield.ui.reference.summary import DashboardSummary
    from shield.ui.reference.window import MODE_LIVE, ReferenceWindow

    client, agent_error = None, ""
    try:
        client = SocketClient()
    except RuntimeError as exc:          # no safe socket path: shown, never replaced by samples
        agent_error = str(exc)
    window = ReferenceWindow(animate=animate, mode=MODE_LIVE, client=client, agent_error=agent_error)
    if client is not None:
        window.attach_summary(DashboardSummary(client, parent=window))
    return window


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="shield", description="Zuken Shield")
    parser.add_argument("--classic", action="store_true", help="open the full Shield window directly")
    parser.add_argument("--lang", choices=("en", "vi"), help="display language (remembered)")
    args = parser.parse_args(argv)

    app = QApplication.instance() or QApplication(sys.argv[:1])
    # Matches shield.desktop: GNOME/Wayland takes the window's icon and name from it.
    app.setApplicationName("Zuken Shield")
    app.setDesktopFileName("shield")  # type: ignore[attr-defined]
    settings = _settings()
    set_lang(args.lang or str(settings.value("language", current_lang())))
    try:
        if args.classic:
            from shield.ui import theme
            from shield.ui.__main__ import MainWindow

            app.setStyleSheet(theme.QSS)  # type: ignore[attr-defined]
            window = MainWindow()
            window.show()
        else:
            window = build_window()
            available = window.screen().availableGeometry()
            window.resize(min(1536, available.width()), min(1024, available.height()))
            if available.width() <= 1536 or available.height() <= 1024:
                window.showMaximized()
            else:
                window.show()
            if window.client is not None:
                window.client.start()
        return app.exec()
    finally:
        settings.setValue("language", current_lang())


if __name__ == "__main__":
    sys.exit(main())
