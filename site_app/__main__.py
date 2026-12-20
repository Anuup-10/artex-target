"""Allow `python -m site_app`."""
from .run import main

if __name__ == "__main__":
    raise SystemExit(main())
