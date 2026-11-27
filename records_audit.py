"""兼容入口：与 records_view 命名风格对应的审计模块，实现见 audit.py。"""
from audit import *  # noqa: F401,F403
import audit as _audit


def __getattr__(name):
    return getattr(_audit, name)


def main(argv=None):
    return _audit.main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
