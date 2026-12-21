"""Entry point:  python main.py"""

import sys

from app.config import ConfigError, Settings
from app.logging_setup import configure_logging
from app.server import create_app, run


def main() -> None:
    try:
        settings = Settings.from_env()
    except ConfigError as e:
        print(e, file=sys.stderr)
        sys.exit(2)
    configure_logging(settings.log_level)
    run(create_app(settings))


if __name__ == "__main__":
    main()