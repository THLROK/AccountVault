"""Windowless desktop launcher for AccountVault on Windows.

Launches the modern local desktop UI by default (standalone Edge App window
with isolated profile and zero extensions). Pass `--classic` to use the
legacy Tkinter UI.
"""

import sys


def main() -> None:
    if "--classic" in sys.argv:
        from app import main as classic_main
        classic_main()
    else:
        from server import launch_desktop_app
        launch_desktop_app()


if __name__ == "__main__":
    main()
