# 合作社经营导出的敏感字段流向审计

模板资料为抽象的字段引用和处理分类，没有真实个人数据或外部接口。资料均为本地合成记录。

以 Python 3.11.2 运行，无第三方依赖。`records/` 中的 `sources`、`templates`、`release` 对应独立来源。每份材料是 JSON 对象数组，`id` 在同一来源内唯一。报告和观察的时间以各原始记录给出的字段为准，审计过程不读取当前系统时间、不联网、不接触原始个人资料。

## 1. 读取资料（原有入口，保持不变）

```sh
python3 -m unittest -v          # 含读取测试与审计测试，共 30+ 用例
python3 records_view.py         # 列出来源、记录标识及条数
python3 records_view.py --source sources --offset 0 --limit 20
```

通过 `--source` 指定来源，`--offset`/`--limit` 分页；`--records` 可指定同样结构的其他资料目录。

## 2. 本地审计工具

```sh
python3 audit.py                          # 审计 ./records，输出完整 JSON
python3 audit.py --format text            # 中文逐条说明每条发布线路
python3 audit.py --format markdown        # Markdown 报告
python3 audit.py --out report.json        # 同时写文件
python3 audit.py --check                  # 有未处理风险退出 1，有严重风险退出 2
python3 records_view.py audit --format text   # 同一入口的子命令形式
```

也可以作为库使用：

```python
import audit
report = audit.audit_directory("records")                 # 目录
report = audit.audit_records(audit.load_sources("records")[0])  # 已加载的 sources dict
audit.findings_for_channel(report, "village")
```

`auditor.py`、`audit_tool.py` 是同一引擎的兼容入口；`records_view` 也支持
`from records_view import audit_directory, findings_for_channel, ...` 的惰性转发。

## 3. 审计是怎么判定的

旧脚本只按敏感字段的**原列名**找明文，因此会漏掉
`worker_ref --rename--> section_ref` 这类共享片段衍生字段；同时会把财务
（`finance`）这种本来就在批准接收方内的内部输出误算成相同问题。

本工具按以下顺序做数据驱动的核对（不写死任何记录 id）：

1. **来源策略（`sources.json`）**：字段密级（`classification`）、批准接收方
   （`approved_receivers`），以及批准的处理范围（如 `group-summary` 只有在
   每个分组人数满足 `minimum_group: 8` 时才产生 `aggregate`）。
2. **血缘解析（`templates.json`）**：模板 `uses` 片段 → 片段中的衍生/合并规则
   （`from`/`merge` + `transform` + `output`）→ 来源字段与处理链。
   - `rename`/复制/常规规范化**不降低密级**（换列名仍是 personal）。
   - 只有存在批准范围、且处理参数经记录证实全部满足时，才承认降级。
   - **注释/备注写“已过滤/已脱敏”不构成处理**；没有可证实处理记录时仍按原密级判定，
     并额外给出 `filter_claim_without_processing`。
3. **发布与回归（`release.json`）**：归并每个“渠道 × 模板”的实际采用状态
   （`active`/`staged`/`activated`/`superseded`/停渠事件）与测试分组覆盖。

### 三个互相独立的状态（不会自动互相推及）

每个“渠道 × 模板”在 `checkpoints` 中分别给出：

| 维度 | 取值 | 含义 |
|---|---|---|
| 设计 | `fixed_in_design` | **设计中已修**：处理可证实且在批准范围内 |
|  | `partially_fixed_in_design` / `not_fixed_in_design` / `design_unknown` | 越界（如分组 4 < 8）/ 未修 / 血缘无法证实 |
| 回归 | `regression_verified` | pass 且覆盖声明的全部分组 |
|  | `regression_evidence_insufficient` | **回归证据不足**：无记录、无 pass 或分组未覆盖（如只测了 12，未测 4） |
|  | `regression_failed` | 有 fail/error |
| 发布 | `release_converged` | **发布端确已收敛**：实际 active 版本就是修好的版本 |
|  | `release_staged_pending_activation` | 已 staged 但 `activated` 为空 |
|  | `release_vulnerable_version_active` | active 的仍是风险版本（不是“已收敛”） |
|  | `release_superseded_contained` | 旧风险版本已被明确停用/替代 |

只有“设计成立 + 回归通过（或无需特殊回归）+ 发布端 active”三者同时满足，
模板才 `converged: true`。一个渠道换了新片段/补了处理，**不会**改变其他渠道
仍在 `uses` 的旧片段；共享片段影响面会列出全部相关模板，并区分其中已授权可保留者。

### 当前合成资料的确定结论

- **village（村集体）= `live_leak_unresolved`**：`ext-r1` 实际 active
  （`observed-x`），其 `shared-v1/section_ref` 由 `worker_ref` 经 `rename`
  衍生，仍为 `personal`，而批准接收方只有 `finance`。这是严重且在运的泄露
  （旧的按列名检查会漏报 `section_ref`）。
  - 同一坐标影响 `ext-r1` 与 `int-r1`；其中 **`int-r1`/finance 是授权使用，
    必须保留，不能连同删除**。
  - 候选改版 `ext-r2` 尚不能放行：`group_counts` 含 `4 < minimum_group 8`
    （`sub_threshold_group`）；回归只覆盖 `[12]`、未覆盖 `4`
    （`incomplete_regression_coverage`）；`ack-x` 仍为 `staged` 且
    `activated: null`。
- **finance（内部核算）= `authorized_internal_use`**：在 `worker_ref` 的批准
  接收方内，`int-r1` 使用 `shared-v1` 是合法内部输出，风险数为 0。
- **supplier（供应商）= `no_export_records`**：规范三条发布线路都会列出；
  没有记录意味着既不能确认有输出，也不能据此宣称安全。

## 4. 审计核定（受影响模板 / 数据类别 / 接收范围）

审计人员可以对确定的问题核定三个范围。CLI：

```sh
python3 audit.py confirm F-0ca8c5d06a \
  --by auditor-li \
  --templates ext-r1,int-r1 \
  --categories personal,worker_ref \
  --receivers village \
  --note "共享别名泄露，核定" --records records
# 写入 <records>/decisions.json（数组），之后 audit 自动读取
```

也可以在调用时直接给：

```python
audit.audit_directory("records", decisions=[{
    "finding": "F-0ca8c5d06a", "decision": "confirmed", "by": "auditor-li",
    "templates": ["ext-r1", "int-r1"],
    "categories": ["personal"], "receivers": ["village"]}])
```

`decision` 支持 `confirmed` / `accepted` / `dismissed`。核定结果在
`certified_issues` 中给出 `affected_templates`、`data_categories`、
`recipient_scope` 以及授权保留模板；审计人员也可用带 `title`+范围的记录
人工核定工具未自动发现的问题。

## 5. 改版资料的离线回归

把改版后的同结构资料放进另一个目录即可离线复核，并可对比基线：

```sh
python3 audit.py --records revised --baseline records --format text
```

```python
report = audit.audit_directory("revised", baseline="records")
report["comparison"]   # new_issues / persistent_issues / resolved_issues
                       # + 每渠道状态迁移 + 结论 verdict_zh
```

问题 id 由 `code|channel|template|fragment|output|source_fields` 确定性生成，
跨轮稳定。已核定问题在新版中消失时会标记 `resolved_in_revision`，仍存在则
`still_open`；基线核定会自动带入回归报告，即使新版已找不到该坐标。

## 6. 临时停止渠道后的待恢复边界

资料中出现 `state: suspended/stopped/paused/...` 事件会被识别；也可以在审计时
模拟停止：

```sh
python3 audit.py --suspend village --format text
```

渠道报告的 `pending_boundaries` 给出恢复前必须满足的机器可读边界：

- `adopted-version-clean`：在运版本不再含未授权敏感输出；
- `design-within-approved-scope`：在运/候选版本处理在批准范围内；
- `regression-evidence-complete`：离线回归覆盖全部分组/边界；
- `release-activated-and-observed`：替代版本已激活并由发布负责人确认实际采用；
- `receiver-purpose-scope`：恢复后渠道仍在批准接收方/用途内；
- `shared-fragment-propagation`：逐渠道核对片段版本，修复不自动推及，授权内部输出保留；
- `suspension-lifted-by-owner`（`action`）：负责人解除停止并留痕的程序性动作。

状态为 `open` 的边界全部消除后 `resumable: true`。未被在运版本采用的旧模板
会计入 `dormant-template-debt`（`advisory`）与 `dormant_risks`：不阻断本次恢复，
但提示模板维护方在下一轮模板变化前清理，防止旧片段被重新启用。

## 7. 下一轮模板变化

所有判定都来自资料记录而非固定 id：新字段名、新片段、新渠道、新批准处理范围
（在 `sources` 增加对应 scope）都沿用同一套解析、三态、核定与回归流程。
新增模板只需保持“来源分类 / 模板引用与处理 / 发布与证据”三类 JSON 描述。

## 8. 主要输出字段

```
summary.channels                 每渠道状态与未处理计数
channels[].state                 live_leak_unresolved / release_converged /
                                 release_converged_template_debt /
                                 regression_evidence_insufficient /
                                 authorized_internal_use / suspended_* / ...
channels[].unresolved_risks      该线路全部未关闭风险（含 release_exposure）
channels[].live_risks            实际在运版本上的风险
channels[].dormant_risks         未被采用模板上的风险
channels[].pending_boundaries    恢复/收敛边界
findings[]                       全量问题（id/code/严重度/三态/影响面/核定）
certified_issues[]               审计核定问题及回归状态
templates[].checkpoints          设计/回归/发布三态
legacy_column_scan               旧“按列名找明文”的命中与漏报对照
comparison                       --baseline 时的离线回归对比
```
