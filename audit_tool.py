"""兼容入口：审计核心实现位于 audit.py。"""
from audit import *  # noqa: F401,F403
import audit as _audit


def __getattr__(name):
    return getattr(_audit, name)


def main(argv=None):
    return _audit.main(argv)
