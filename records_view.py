"""读取独立的本地来源资料，并提供审计入口。"""
import argparse
import json
from pathlib import Path


def load_sources(directory):
    sources = {}
    for path in sorted(directory.glob("*.json")):
        rows = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
            raise ValueError(f"{path.name} 需要对象数组")
        identifiers = [row.get("id") for row in rows]
        if any(not isinstance(key, str) or not key for key in identifiers):
            raise ValueError(f"{path.name} 缺少记录标识")
        if len(identifiers) != len(set(identifiers)):
            raise ValueError(f"{path.name} 的记录标识重复")
        sources[path.stem] = rows
    if not sources:
        raise ValueError("没有本地资料")
    return sources


def describe(sources):
    return [{"source": name, "count": len(rows), "ids": [row["id"] for row in rows]}
            for name, rows in sources.items()]


def read_page(sources, name, offset, limit):
    if offset < 0 or not 1 <= limit <= 50:
        raise ValueError("分页范围无效")
    if name not in sources:
        raise ValueError("来源不存在")
    rows = sources[name]
    end = offset + limit
    return {"source": name, "records": rows[offset:end],
            "next_offset": end if end < len(rows) else None}


def main():
    # 审计入口，兼容三种写法：
    #   python3 records_view.py audit --format text
    #   python3 records_view.py --audit --format text
    #   python3 records_view.py --audit=text
    import sys
    argv = sys.argv[1:]
    if argv and argv[0] == "audit":
        import audit
        return audit.main(argv[1:])
    if argv and argv[0].startswith("--audit"):
        import audit
        rest = []
        handled = False
        for token in argv:
            if token == "--audit":
                handled = True
                continue
            if token.startswith("--audit="):
                rest += ["--format", token.split("=", 1)[1]]
                handled = True
                continue
            rest.append(token)
        if handled:
            return audit.main(rest)

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--records", type=Path, default=Path(__file__).with_name("records"))
    parser.add_argument("--source")
    parser.add_argument("--offset", type=int, default=0)
    parser.add_argument("--limit", type=int, default=20)
    args = parser.parse_args()
    try:
        sources = load_sources(args.records)
        result = (describe(sources) if args.source is None
                  else read_page(sources, args.source, args.offset, args.limit))
    except (ValueError, OSError) as error:
        parser.error(str(error))
    print(json.dumps(result, ensure_ascii=False))


# 让 `from records_view import audit_directory, ...` 等审计 API 可用，
# 同时避免普通读取路径承受额外导入顺序问题。
def __getattr__(name):
    if name.startswith("_"):
        raise AttributeError(name)
    import audit
    if name == "audit_main":
        return audit.main
    if hasattr(audit, name):
        return getattr(audit, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


if __name__ == "__main__":
    raise SystemExit(main())
