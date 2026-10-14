"""Stage A visual prototype entry point — isolated from Shield's backend.

    python -m shield.ui.reference                       # interactive window
    python -m shield.ui.reference --screenshot out.png --size 1536x1024 --time 2.0

It opens no database, no agent socket and no network connection, and starts no
process: every value shown comes from `shield.ui.reference.synthetic`.
"""

from __future__ import annotations

import argparse
import sys


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m shield.ui.reference")
    parser.add_argument("--screenshot", help="render one frame to this PNG and exit")
    parser.add_argument("--size", default="1536x1024", help="window size WIDTHxHEIGHT")
    parser.add_argument("--time", type=float, default=2.0, help="animation time of the frame")
    args = parser.parse_args(argv)
    width, height = (int(v) for v in args.size.lower().split("x"))

    from PySide6.QtWidgets import QApplication

    from shield.ui.reference.window import ReferenceWindow

    app = QApplication.instance() or QApplication(sys.argv[:1])
    window = ReferenceWindow(animate=args.screenshot is None)
    window.resize(width, height)
    if args.screenshot:
        window.setFixedSize(width, height)
        window.show()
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
