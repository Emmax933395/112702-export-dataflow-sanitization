# 合作社导出流向审计报告（本地合成资料）

- 资料目录: `/workspace/records`
- 时间口径: 所有状态/时间结论只使用原始记录字段（state/activated/at/date 等），不使用审计运行时的当前时间
- 未处理风险 **3** 项（严重 1），核定问题 0 项

| 渠道 | 状态 | 实际采用 | 未处理风险 | 可恢复 |
|---|---|---|---|---|
| finance（内部核算（财务）） | 内部核算在批准范围内使用敏感字段，合法保留 (`authorized_internal_use`) | — | 0 | — |
| supplier（供应商） | 该线路没有任何导出描述或发布版本记录 (`no_export_records`) | — | 0 | — |
| village（村集体） | 发布端仍在运行含未处理泄露的版本 (`live_leak_unresolved`) | ext-r1 | 3 | — |

## finance（内部核算（财务））
**内部核算在批准范围内使用敏感字段，合法保留** (`authorized_internal_use`)
- 边界:
  - ✅ **adopted-version-clean**: 发布端实际采用的模板版本已移除/修复未授权敏感输出 — 当前没有在运的风险版本。
  - ✅ **design-within-approved-scope**: 在运/候选模板的衍生处理可证实且满足批准范围（如全部分组达到 minimum_group） — 在运/候选版本设计层面未发现缺口。
  - ✅ **regression-evidence-complete**: 改版资料通过离线回归，且覆盖声明的全部分组/边界取值 — 回归证据充分或无需特殊回归。
  - ✅ **release-activated-and-observed**: 替代版本已激活（activated 非空/state=active）并由发布负责人提交实际采用版本 — 发布端版本记录满足要求。
  - ✅ **receiver-purpose-scope**: 恢复后渠道对最终有效密级仍在批准接收方与批准用途内 — 在运版本的接收方/用途边界成立。
  - ✅ **shared-fragment-propagation**: 逐渠道核对其模板实际 uses 的片段版本；修复不自动推及其他渠道，授权的内部输出保留 — 一个渠道改用新片段/补处理不会改变其他渠道仍引用的旧片段；共享坐标涉及的授权模板 无 可继续保留。

## supplier（供应商）
**该线路没有任何导出描述或发布版本记录** (`no_export_records`)
- 边界:
  - ✅ **adopted-version-clean**: 发布端实际采用的模板版本已移除/修复未授权敏感输出 — 当前没有在运的风险版本。
  - ✅ **design-within-approved-scope**: 在运/候选模板的衍生处理可证实且满足批准范围（如全部分组达到 minimum_group） — 在运/候选版本设计层面未发现缺口。
  - ✅ **regression-evidence-complete**: 改版资料通过离线回归，且覆盖声明的全部分组/边界取值 — 回归证据充分或无需特殊回归。
  - ✅ **release-activated-and-observed**: 替代版本已激活（activated 非空/state=active）并由发布负责人提交实际采用版本 — 发布端版本记录满足要求。
  - ✅ **receiver-purpose-scope**: 恢复后渠道对最终有效密级仍在批准接收方与批准用途内 — 在运版本的接收方/用途边界成立。
  - ✅ **shared-fragment-propagation**: 逐渠道核对其模板实际 uses 的片段版本；修复不自动推及其他渠道，授权的内部输出保留 — 一个渠道改用新片段/补处理不会改变其他渠道仍引用的旧片段；共享坐标涉及的授权模板 无 可继续保留。

## village（村集体）
**发布端仍在运行含未处理泄露的版本** (`live_leak_unresolved`)
- [critical/live_unhandled] **敏感字段经共享模板衍生后发给未批准渠道** `F-0ca8c5d06a`
  - 输出列名 section_ref 不同于来源字段，按列名查找明文的旧脚本会漏掉它；shared-v1 中的输出 section_ref 源自 ['worker_ref']（分类 ['personal']，有效级别 personal，处理链 ['rename']）；批准接收方为 ['finance']，渠道 village（村集体）不在范围内。
  - 受影响模板: `['ext-r1', 'int-r1']`；授权保留: `['int-r1']`
- [high/open] **分组处理未达到批准范围的人数下限，聚合结论对小分组不成立** `F-96b5ecd9f0`
  - 模板 ext-r2 的 group-summary 处理中，取值 4 不满足 minimum_group=8。该部分不能按 aggregate 重新判定，仍按来源敏感级别管理。
  - 受影响模板: `['ext-r2']`；授权保留: `[]`
- [medium/open] **回归证据只覆盖部分分组，不足以下结论** `F-54c6042e33`
  - 模板 ext-r2 声明分组 [4.0, 12.0]，pass 测试仅覆盖 [12]，未覆盖 [4.0]；注释或一次 12 人组通过不能证明小分组边界也满足批准范围。
  - 受影响模板: `['ext-r2']`；授权保留: `[]`
- 边界:
  - ⬜ **adopted-version-clean**: 发布端实际采用的模板版本已移除/修复未授权敏感输出 — 临时停止只能阻断当前渠道；恢复前必须确认 active/observed 版本不再是 ext-r1
  - ⬜ **design-within-approved-scope**: 在运/候选模板的衍生处理可证实且满足批准范围（如全部分组达到 minimum_group） — 待完成设计/处理: ext-r1, ext-r2
  - ⬜ **regression-evidence-complete**: 改版资料通过离线回归，且覆盖声明的全部分组/边界取值 — 回归证据缺口: ext-r2=regression_evidence_insufficient
  - ⬜ **release-activated-and-observed**: 替代版本已激活（activated 非空/state=active）并由发布负责人提交实际采用版本 — 待发布端收敛: ext-r2=release_staged_pending_activation
  - ⬜ **receiver-purpose-scope**: 恢复后渠道对最终有效密级仍在批准接收方与批准用途内 — 村集体 不在相关 personal 字段的批准接收方内；只有在处理被证实并降级为 aggregate 后，才可按 aggregate 的接收范围放行。
  - ⬜ **shared-fragment-propagation**: 逐渠道核对其模板实际 uses 的片段版本；修复不自动推及其他渠道，授权的内部输出保留 — 一个渠道改用新片段/补处理不会改变其他渠道仍引用的旧片段；共享坐标涉及的授权模板 ['int-r1'] 可继续保留。
