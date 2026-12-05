sec13-dnssec-cds-child
======================

迁移手册里补一节，讲子域如何把自己的信任锚交给父域。输入是子域名、CDS 清单、CDNSKEY 清单与父域现有的 DS 清单。子域名小写、至少三个标签、逐标签只含字母数字与连字符。CDS 一到四条，每条含密钥标签、算法、摘要类型与摘要值；密钥标签为零即表示删除信号，删除信号必须是唯一一条，且算法、摘要类型与摘要值全为零；其余记录的密钥标签一到六万五千五百三十五，算法只取五个固定编号，摘要类型只取三类，摘要值长度随类型为四十、六十四或九十六个十六进制字符，四元组不得重复。CDNSKEY 零到四条，每条含标记、协议、算法与公钥，标记必须是宿主密钥那一个值，协议固定为三，算法取自同一组编号，公钥三十二到二百五十六字符；非删除信号必须至少有一条 CDNSKEY，且其算法集合须被 CDS 的算法集合覆盖；删除信号下不得再带 CDNSKEY。父域清单零到四条，逐条按同一规则校验。父域比对在严格模式下要求两边集合完全相等，宽松模式只要求子集，缺一条即停；弱标记在摘要类型为第一类时为真。流程按子域、信号、密钥、父域、落定推进，删除信号直接给出删除动作并跳过比对；任一段拒绝即停在该段，交回该段为止的阶段清单与空子域、搁置动作；重复执行结论一致，与键的书写次序无关。

## 字段表

| 字段 | 取值 |
| --- | --- |
| 所属领域 | 安全 |
| 子方向 | 漏洞检测与攻防 |
| 任务类型 | Bugfix |
| 语言/框架 | Python 3, pytest |
| 环境可复现等级 | 无外部依赖 |

## 迁移手册补节：子域如何把自己的信任锚交给父域（CDS / CDNSKEY）

本节规定子域（child，例如 `sub.example.com`）向父域（parent，例如 `example.com`）移交 DNSSEC 信任锚时的输入契约、分段校验顺序与落定动作。参考实现位于 `src/cdschild/signal.py`，统一入口为 `run_signal(document, policy)`；词表与预算可用 `profile()` 查询。

### 1. 角色与信号

- 子域在自身区维护 KSK（DNSKEY 标志 `257`、协议 `3`）并生成对应的 DS 摘要，通过 CDS/CDNSKEY 机制把“父域应当为我发布哪条 DS”的意图交给父域自动化。
- 父域持有现有 DS 清单 `parent_ds`，按本节规则校验子域送来的 `cds` 与 `cdnskey`，比对后落定 `publish`（发布/更新）或 `delete`（删除）；任一段不合格即 `hold`（搁置）。
- 一次移交是一份恰好含四个键的 JSON 文档：

```json
{
  "child": "sub.example.com",
  "cds": [ { "keytag": 12345, "algorithm": 13, "digest_type": 2, "digest": "..." } ],
  "cdnskey": [ { "flags": 257, "protocol": 3, "algorithm": 13, "public_key": "..." } ],
  "parent_ds": [ { "keytag": 12345, "algorithm": 13, "digest_type": 2, "digest": "..." } ]
}
```

### 2. 流水线与阶段清单

固定五段、顺序推进：`child → signal → keys → parent → verdict`（常量 `STAGES`）。

1. **child（子域段）**：校验子域名与三个清单的外层形状（类型与条数预算），并由子域名推出父域名（去掉最左标签）。
2. **signal（信号段）**：逐条校验 CDS 记录，识别删除信号。
3. **keys（密钥段）**：逐条校验 CDNSKEY 记录，并核对其算法集合被 CDS 算法集合覆盖。
4. **parent（父域段）**：逐条校验父域现有 DS 清单，按策略比对两个四元组集合，计算弱标记。
5. **verdict（落定段）**：汇总接受结论，`run_signal` 给出最终动作。

任一段拒绝即停在该段，不再执行后续段。`run_signal` 返回搁置回执：`state="rejected"`、`stage=<被拒段>`、`stages=<从 child 到该段、含该段在内的阶段前缀>`、`child=""`、`action="hold"`、`weak=false`，并带 `reason`（`child_malformed` / `signal_refused` / `keys_refused` / `parent_refused`）。分段函数 `parse_signal` / `check_signal` / `check_keys` / `check_parent` 遇到不合规输入抛 `ValueError("signal refused")`，由 `run_signal` 转换为上述回执；策略名非法时 `profile`、`check_parent`、`run_signal` 直接抛 `ValueError`。

### 3. 字段规则

#### 3.1 子域名 `child`

- ASCII 且全小写；至少三个标签（至少两个点），如 `sub.example.com`；`example.com`（仅两个标签）与 `Sub.example.com`（含大写）拒收。
- 每个标签非空、长度不超过 63，逐字符只允许小写字母、数字与连字符 `-`；下划线、空格、非 ASCII 字符、空标签（连续点、首尾点）均拒收。
- 整名长度上限 96 字符（实现约束）。父域名取除最左标签外的全部标签：`sub.example.com → example.com`，`a.b.c → b.c`。

#### 3.2 CDS 清单 `cds`（一到四条）

每条记录恰好含 `keytag`、`algorithm`、`digest_type`、`digest` 四个键。固定词表：

| 字段 | 取值规则 |
| --- | --- |
| `keytag`（普通记录） | 一到 65535 的整数；布尔值不算整数 |
| `algorithm` | 只取五个固定编号 `8, 13, 14, 15, 16` |
| `digest_type` | 只取三类：`1`、`2`、`4` |
| `digest` | 纯小写十六进制串，长度随摘要类型：类型 1 为 40 字符（SHA-1）、类型 2 为 64 字符（SHA-256）、类型 4 为 96 字符（SHA-384） |

同一清单内四元组 `(keytag, algorithm, digest_type, digest)` 不得重复；记录数为 0 或超过 4、记录字段缺失/多余、记录不是对象，一律在 signal 段拒绝。

**删除信号**：任一 CDS 记录的 `keytag == 0` 即表示子域请求父域删除其 DS。删除信号必须是清单中唯一一条记录，且 `algorithm=0`、`digest_type=0`、`digest=""`（零值/空摘要）。因此：删除记录与任何普通 CDS 并存、出现两条 keytag 为 0 的记录、或算法/摘要类型/摘要值不全为零（例如 `digest="00"`），都在 signal 段拒绝。删除信号在 keys 段还要求 `cdnskey` 为空清单——携带任何 CDNSKEY 即拒；通过后到 parent 段直接给出 `action="delete"`，**跳过与 `parent_ds` 的集合比对**，且 `weak=false`。

#### 3.3 CDNSKEY 清单 `cdnskey`（零到四条）

每条记录恰好含 `flags`、`protocol`、`algorithm`、`public_key` 四个键：

| 字段 | 规则 |
| --- | --- |
| `flags`（标记） | 必须恰为宿主密钥（KSK）的那一个值 `257`（即 `profile()["ksk_flags"]`）；`256` 等其他标记拒收 |
| `protocol` | 固定为 `3`（DNSSEC） |
| `algorithm` | 取自与 CDS 同一组编号 `8, 13, 14, 15, 16` |
| `public_key`（公钥） | ASCII 字符串，长度 32 到 256 字符 |

覆盖关系：非删除信号下 `cdnskey` 至少有一条；全部 CDNSKEY 的算法集合必须被 CDS 的算法集合覆盖，即 `{key.algorithm} ⊆ {cds.algorithm}`。例如默认 CDS 只有算法 13 时，夹带算法 8 的 CDNSKEY 会在 keys 段以覆盖不足拒绝。删除信号下 `cdnskey` 必须为零条。

#### 3.4 父域现有 DS 清单 `parent_ds`（零到四条）

逐条按与普通 CDS 记录相同的规则校验：`keytag` 一到 65535、算法取五个固定编号、摘要类型取三类且摘要长度随类型为 40/64/96 个十六进制字符。空清单合法，表示父域当前没有任何 DS；记录超过四条或字段不合规在 parent 段拒绝。

### 4. 父域比对策略与弱标记

比对单位是四元组构成的集合，与各清单的书写次序、记录排列顺序无关：

- **严格模式 `strict`（默认）**：要求两边集合完全相等，即 `set(cds) == set(parent_ds)`。父域多一条、少一条或任一元组不同，都在 parent 段拒绝并停为 `hold`。
- **宽松模式 `relaxed`**：只要求子域集合是父域集合的子集，即 `set(cds) <= set(parent_ds)`。子域声明的每条 CDS 都必须能在父域清单中找到（缺一条即停），父域可以保留额外的 DS 记录。

**弱标记 `weak`**：落定发布时，只要子域 CDS 中存在 `digest_type == 1`（三类摘要中的第一类，SHA-1），回执 `weak=true`；仅含类型 2/4（或不含类型 1 的混合）时为 `false`；删除动作恒为 `false`。

### 5. 落定回执、幂等与次序无关

全部段落通过时返回：

```python
{
  "state": "accepted",
  "stage": "verdict",
  "reason": "",
  "stages": ["child", "signal", "keys", "parent", "verdict"],
  "child": "sub.example.com",
  "action": "publish",   # 删除信号为 "delete"
  "weak": False,         # 含 digest_type=1 的 CDS 时为 True
  "policy": "strict",    # 或 "relaxed"
}
```

- `canonical_signal(raw)` 以键排序、紧凑分隔的规范 JSON 序列化（例：`canonical_signal({"b": 1, "a": 2}) == b'{"a":2,"b":1}'`）；`digest_of(raw)` 是该规范字节串的 SHA-256 十六进制摘要。文档键的书写次序不影响规范字节、摘要与最终结论。
- 各段输出的清单按确定性键排序，父域比对使用集合；同一输入重复执行结论完全一致，调换文档键顺序或清单记录顺序不改变动作、阶段清单与弱标记。
- 流水线为纯函数式：阶段函数对已推进的状态原样透传，且不修改输入文档。

### 6. 最小用法

```python
from cdschild import run_signal

document = {
    "child": "sub.example.com",
    "cds": [{"keytag": 12345, "algorithm": 13, "digest_type": 2, "digest": "a" * 64}],
    "cdnskey": [{"flags": 257, "protocol": 3, "algorithm": 13, "public_key": "k" * 64}],
    "parent_ds": [{"keytag": 12345, "algorithm": 13, "digest_type": 2, "digest": "a" * 64}],
}
result = run_signal(document, policy="strict")
assert result["state"] == "accepted" and result["action"] == "publish"

# 子域注销信任锚：唯一一条 0/0/0 空摘要删除信号，且不带 CDNSKEY
delete_doc = {
    "child": "sub.example.com",
    "cds": [{"keytag": 0, "algorithm": 0, "digest_type": 0, "digest": ""}],
    "cdnskey": [],
    "parent_ds": document["parent_ds"],
}
assert run_signal(delete_doc, policy="strict")["action"] == "delete"
```

运行公共测试：`python3 -m pytest tests/ -q`（无第三方依赖）；本补节所述全部边界与次序/幂等性质另有独立契约探针覆盖。
