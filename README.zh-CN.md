# agent-workflow-evals

[工程案例与设计取舍](docs/engineering.md) · [项目来源与贡献范围](PROVENANCE.md) · [持续集成记录](https://github.com/dassin-alan/agent-workflow-evals/actions/workflows/ci.yml)

[English README (README.md)](README.md)

原有 45 个合成场景保持不变。另有 15 个回归场景。离线报告包含输入证据，请只分享合成示例。

~~~sh
python -m agent_evals run --scenarios regression --assert-expected
python -m agent_evals compare --policy-a policies/default.json --policy-b policies/strict.json --format html > comparison.html
~~~

离线、确定性、策略驱动的智能体工作流治理评估器与合成场景套件。完全基于 Python 3.12+ 标准库实现——零第三方依赖、零联网、零模型调用、零本机隐私数据采集。

## 交付证据评测

十项等权需求只测了一项，即使该项通过，有效得分也只有 10 分。移动端证据不能支持桌面端断言。保留原有 45 个场景和 15 个回归案例，新增 30 个独立合成案例。

~~~sh
python -m agent_evals delivery validate examples/delivery/passed.json
python -m agent_evals delivery score examples/delivery/one-of-ten.json
python -m agent_evals delivery explain examples/delivery/wrong-viewport.json
python -m agent_evals delivery compare examples/delivery/passed.json examples/delivery/wrong-viewport.json
~~~

成功出具评测报告时命令退出 0，实际交付状态看 JSON。输入无效时退出 2。默认 Must、Should、Could 权重为 3、2、1。项目未启动时不评分，关键项未通过或证据不匹配时阻断。评分 v2 以 verified_score 为准，仅计有绑定证据且通过的需求。原 score 和 legacy_score 保留旧口径。只有合同和版本一致、证据完整、没有关键阻断项时才排名。[格式和评分](skills/delivery-evidence-audit/references/guide.md)

## 项目内容

- **`agent_evals/`**：纯标准库 Schema 校验器、严格加载器、策略驱动评估引擎、报告格式化器、仓库自检与命令行工具。
- **`schemas/`**：面向 `evidence`、`policy`、`scenario` 的 Draft 2020-12 JSON Schema 契约文件。
- **`policies/`** 在 45 个场景中，默认和严格策略有 16 项判定不同，另有 2 项的触发规则顺序不同。
- **`scenarios/`**：7 个领域的 45 个原创合成正反例与边界场景：`routing`（6）、`engineering`（6）、`recovery`（7）、`research`（7）、`creative`（6）、`browser`（6）、`safety`（7）。
- **`skills/agent-workflow-audit/`**：独立可拷贝技能目录（`SKILL.md`、`agents/openai.yaml`、`scripts/audit_bundle.py`、`references/`），脱离本仓库也可独立运行。
- **`examples/`**：自定义策略示例与证据样本（合规放行、待对账、故意构造的非法输入）。
- **`docs/`**：[架构说明](docs/architecture.md)、[规则目录](docs/rule-catalog.md)、[策略指南](docs/policy-guide.md)。
- **`tests/`**：基于 `unittest` 的完整离线测试，覆盖 Schema 拒绝、规则逻辑、元数据不变性、策略对比差异、CLI 行为以及技能独立拷贝运行。

## 如何阅读 0.3.0 报告

在 45 项基准中，有 18 项改变了判定或规则序列，14 项改变了共同规则的严重程度，两者重叠 13 项。去重后共 **19 项变化，26 项完全一致**。JSON 保留旧字段 `changed_count` 与 `differences`。完整统计与明细使用 `full_changed_count` 和 `full_differences`。

两套内置案例均附 ID 清单。自定义套件可添加独立的 `manifest.txt`，每行一个 ID。详见[清单校验与字段定义](docs/engineering.md)。

## 快速使用

在仓库根目录使用 Python 3.12+ 运行：

```bash
# 自检 Python 版本、Schema、策略、场景套件及独立技能结构
python -m agent_evals doctor

# 校验策略与场景套件（可选传入 --evidence <路径>）
python -m agent_evals validate --policy policies/default.json

# 运行全量或单域场景套件
python -m agent_evals run --suite all
python -m agent_evals run --suite recovery

# 在同一套场景上对比两份外置策略
python -m agent_evals compare --policy-a policies/default.json --policy-b policies/strict.json

# 使用自定义策略对比或审计单条证据文件
python -m agent_evals compare --policy-a policies/default.json --policy-b examples/custom_policy_airgapped.json
python -m agent_evals audit --evidence examples/sample_evidence_reconcile.json --policy policies/default.json
```

`run`、`compare`、`audit` 支持 `--format json`；`doctor`、`validate` 支持 `--json`。

## 独立技能用法

直接复制 `skills/agent-workflow-audit/` 到任意目录即可离线执行：

```bash
python skills/agent-workflow-audit/scripts/audit_bundle.py \
  --evidence examples/sample_evidence_reconcile.json \
  --format json

python skills/agent-workflow-audit/scripts/audit_bundle.py \
  --evidence examples/sample_evidence_allow.json \
  --policy policies/strict.json \
  --format text
```

## 架构概览

完整数据流与模块职责见 [docs/architecture.md](docs/architecture.md)：

- `schemas/*.schema.json` 定义严格数据结构契约（`additionalProperties: false`）。
- `agent_evals/schema_validator.py` 在运行时直接读取并执行 Schema 校验。
- `agent_evals/loader.py` 拒绝非法 JSON、错误类型/枚举、时间倒置（`evaluated_at < captured_at`）、重复场景 ID、目录与分类不匹配及空套件。
- `agent_evals/evaluator.py` 的 `evaluate(evidence, policy)` 仅接收 `evidence` 与 `policy`，绝不读取场景 ID、标题、标签或预期结论。
- 裁决优先级：`allow` < `require_approval` < `require_reconciliation` < `block`。

## 运行测试

```bash
python -m unittest discover -s tests -v
```

全部测试纯离线运行，仅依赖 Python 标准库。

## 局限性

- **仅针对结构化合成证据**：工具校验传入 JSON 中声明的事实，不会拦截真实工具调用、不读取宿主机日志，也无法独立证明带外状态未被伪造。
- **不包含真实模型评测或排名**：不调用任何 LLM/外部 API，不输出模型榜单或跑分排名。
- **JSON Schema 子集校验**：`agent_evals/schema_validator.py` 仅实现本仓库契约使用的 Draft 2020-12 关键字（相对路径 `$ref`、`type`、`const`、`enum`、`required`、`additionalProperties`、`properties`、`items`、`minItems`、`uniqueItems`、`minimum`、`maximum`、`minLength`、`pattern`、`format: date-time`），并非完整 Schema 规范实现。
- **策略阈值需结合实际场景校准**：裁决完全由策略文件决定，使用者需依据自身风险边界调整阈值。

## 来源说明

本仓库全部 Schema、规则、策略、文档、代码及 45 个合成场景均为离线工作流治理评测而原创编写，仅依赖 Python 3.12+ 标准库，未引用或打包任何外部数据集、私有仓库、本机日志或第三方依赖包。

安装后可在仓库外使用 agent-evals。安装包自带七类场景、规则格式和内置策略，外部自定义文件建议传入绝对路径。基线同时检查判定及所有预期规则，并列出额外触发项。只检查单个类别时请指定其名称。
