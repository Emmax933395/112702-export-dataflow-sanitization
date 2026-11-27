"""本地审计入口的常见命名之一；实现见 audit.py。

用法：
    python3 check.py --format text
    python3 check.py --records <改版目录> --baseline <基线目录>
"""
from audit import *  # noqa: F401,F403
import audit as _audit


def __getattr__(name):
    return getattr(_audit, name)


def main(argv=None):
    return _audit.main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
