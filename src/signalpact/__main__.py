"""Module entrypoint for `python -m signalpact`.

Baysöz Labs <baysozlabs@proton.me>
"""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
