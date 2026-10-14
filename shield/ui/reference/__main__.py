"""Reference-locked command center entry point.

    python -m shield.ui.reference                         # synthetic preview (Stage A)
    python -m shield.ui.reference --data live             # existing agent IPC; dashboard queries only (B1)
    python -m shield.ui.reference --screenshot out.png --size 1536x1024 --time 2.0

`--data synthetic` (default) opens no database, no agent socket and no network
connection: every value comes from `shield.ui.reference.synthetic`.

`--data live` uses the existing `SocketClient` on the existing agent socket
(`SHIELD_SOCK`, else the agent's default path) and sends only the existing
search/detail query commands (the agent audits each one). The socket and the
full Shield application opened by navigation are NOT made read-only by this.
The dashboard opens no database itself; navigation to existing Shield screens
builds the existing main window (with its own client and Store) on demand.
"""

from __future__ import annotations

import argparse
import sys


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m shield.ui.reference")
    parser.add_argument("--screenshot", help="render one frame to this PNG and exit")
    parser.add_argument("--size", default="1536x1024", help="window size WIDTHxHEIGHT")
    parser.add_argument("--time", type=float, default=2.0, help="animation time of the frame")
    parser.add_argument("--data", choices=("synthetic", "live"), default="synthetic",
                        help="synthetic preview (default) or the existing agent IPC")
    parser.add_argument("--lang", choices=("en", "vi"), default=None, help="display language")
    parser.add_argument("--settle-ms", type=int, default=0,
                        help="screenshot: run the event loop this long before capturing")
    args = parser.parse_args(argv)
    width, height = (int(v) for v in args.size.lower().split("x"))

    from PySide6.QtWidgets import QApplication

    from shield.ui.reference.window import ReferenceWindow

    app = QApplication.instance() or QApplication(sys.argv[:1])
    if args.lang:
        from shield.ui.i18n import set_lang

        set_lang(args.lang)
    client, agent_error = None, ""
    if args.data == "live":
        from shield.ui.client import SocketClient

        try:
            client = SocketClient()
        except RuntimeError as exc:      # no safe socket path could be resolved
            agent_error = str(exc)
    window = ReferenceWindow(animate=args.screenshot is None, mode=args.data,
                             client=client, agent_error=agent_error)
    if client is not None:
        client.start()
    window.resize(width, height)
    if args.screenshot:
        window.setFixedSize(width, height)
        window.show()
        window.globe.set_time(args.time)
        if args.settle_ms > 0:
            from PySide6.QtCore import QEventLoop, QTimer

            loop = QEventLoop()
            QTimer.singleShot(args.settle_ms, loop.quit)
            loop.exec()
            window.globe.set_time(args.time)
        for _ in range(5):
            app.processEvents()
        image = window.grab()
        if image.width() != width or image.height() != height:
            print(f"unexpected capture size {image.width()}x{image.height()}", file=sys.stderr)
            return 2
        image.save(args.screenshot)
        window.close()
        return 0
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
