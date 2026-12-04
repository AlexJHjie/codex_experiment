from __future__ import annotations

import logging

_HANDLER_MARKER = "_syzrun_terminal_handler"


def configure_platform_logging(verbose: bool = False) -> None:
    """Print platform progress to the terminal with a leading timestamp."""

    level = logging.DEBUG if verbose else logging.INFO
    root = logging.getLogger()
    root.setLevel(level)

    for handler in root.handlers:
        if getattr(handler, _HANDLER_MARKER, False):
            handler.setLevel(level)
            return

    handler = logging.StreamHandler()
    handler.setLevel(level)
    handler.setFormatter(
        logging.Formatter(
            "[%(asctime)s] %(levelname)-8s %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
    )
    setattr(handler, _HANDLER_MARKER, True)
    root.addHandler(handler)
