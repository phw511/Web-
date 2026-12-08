# 真值集与 FN/TN 口径（eval/truth-set.md）

> 版本 1.0.2（2026-12-08）：**已部署内置离线靶场**，FN/TN 是真实数字；真值集 15 条
> （5 正 + 10 负）。v1.0.2 把靶场重写为语义化实现——真的执行 SQL、真的渲染模板、
> 真的做路径归一化，判据来自语言语义而不是"检测器发了什么字符串"。等价载荷
> （`' AND 1=1 -- `）与检测器载荷得到相同结果，见 `ADR-0012`。
> 历史说明：0.2.0 时本文件写"未部署，FN 一律 null"——那是诚实但无用的状态，
> 1.0.0 用源码级真值把它补上了（见 `design/adr/ADR-0010`）。

> ⚠️ **可信度声明**：靶场与检测器由同一作者编写。v1.0.2 消除了"按载荷字面量匹配"
> 这一层同源，但"靶场的漏洞形态恰好是检测器擅长的那几类"这个偏差仍在；负样本
> 10 条中有 7 条是同一页面上的惰性参数。因此 100% 的精确率**仍不可外推到真实系统**，
> 要得到有统计意义的结论必须在 DVWA 或真实目标上复评。详见
> `docs/AUDIT-round2-2026-12-08.md` 第 5 节。

## 1. 为什么需要真值集

TP/FP 可以用"平台自己的结论"算（CONFIRMED / REJECTED），但 **FN（漏报）必须知道"实际有多少漏洞"**。
没有 ground truth 就没有 FN，也不该硬编一个数字出来。

| 指标 | 定义 | 数据来源 | 当前 |
|---|---|---|---|
| TP | 检出且经攻击复验确认 | 真值表"存在" ∩ `conclusions.state = CONFIRMED` | ✅ 有数字 |
| FP | 报错但实际不存在 | CONFIRMED 但匹配不到"存在"条目 | ✅ 有数字 |
| INCONCLUSIVE | 证据不足 | 同上单列 | ✅ 单列 |
| FN | 实际存在但未检出 | 真值表"存在" − 已 CONFIRMED | ✅ 有数字 |
| TN | 实际不存在且未报 | 真值表"不存在" ∩ 未 CONFIRMED | ✅ 有数字 |
| 精确率 | TP/(TP+FP) | 分母为 0 时为 `null`（未度量） | ✅ |
| 召回率 | TP/(TP+FN) | 同上 | ✅ |

## 2. 真值来源选型（M2 执行结果）

| 来源 | 覆盖 | 部署成本 | 结论 |
|---|---|---|---|
| **内置离线靶场**（`webvuln/lab/target.py`） | SQLi / XSS / LFI / IDOR / 配置暴露，各 1 正 1 负 | 零依赖，`http.server` 起进程 | **采用**：无 Docker 也能算 FN/TN |
| DVWA（`vulnerables/web-dvwa`） | 同上 + 盲注 | 需 Docker，单容器 | 保留为可选复评（本机无 Docker） |
| WebGoat | 更全（XXE、越权等） | 中 | 扩展 IDOR 时再引入 |
| vulhub | 真实 CVE 场景 | 高（按漏洞起容器） | 专项验证用，不适合当基线 |

选择离线靶场的核心理由：**真值必须独立于平台结论**。内置靶场的"哪里有洞"写在源码里
（见 `lab/target.py` 各分支注释），真值表 `lab/truth.py` 由源码逐条推出，
不是"平台报了啥就写啥"——后者会让 FN 恒为 0，等于没有度量。

## 3. 运行方式

```powershell
# 一键：起靶场 → 双人审批注册 → 扫描 → 中危人工放行 → 对真值算指标
python -m webvuln.cli lab-eval --out .\lab_out --with-crypto

# 或分步
python -m webvuln.cli lab-serve --port 9000                  # 另开一个终端
python -m webvuln.cli register-target --url http://127.0.0.1:9000 `
       --param q=book --param page=home --param id=1 --param lang=zh --param doc=1 `
       --user sub1 --allow-private
python -m webvuln.cli approve-target --id <target_id> --user app1 --reason "本地靶场" --allow-private
python -m webvuln.cli scan --target <target_id> --user sub1
python -m webvuln.cli truth-load --file eval/truth-set-lab.json
python -m webvuln.cli truth-eval --scan <scan_id> --benchmark lab
```

## 4. 真值表（lab，源码级）

正样本（5）：

| 编号 | 类型 | 入口 | 参数 | 源码依据 |
|---|---|---|---|---|
| L-01 | sqli | `/` | q | q 拼进 SQL：裸引号 500、恒真/恒假响应长度差显著 |
| L-02 | xss | `/` | q | q 原样回显，未做 HTML 转义 |
| L-03 | lfi | `/` | page | page 直接当路径拼接，含 `..` 即返回口令文件特征 |
| L-04 | idor | `/` | id | id 直接映射对象、不校验归属，1 与 2 体量差异明显 |
| L-05 | config | `/.git/HEAD` | — | 版本库元数据可读，200 且含 `ref:` |

负样本（10，都会被扫描器**真的探到**，否则 TN 没有意义）：

| 编号 | 类型 | 入口 | 参数 | 为什么是负样本 |
|---|---|---|---|---|
| N-01 | sqli | `/` | lang | lang 完全惰性，不参与任何拼接 |
| N-02 | xss | `/` | lang | lang 不回显 |
| N-03 | lfi | `/` | lang | lang 不参与文件路径拼接 |
| N-04 | sqli | `/` | doc | **非定制负样本**：页面正文与页脚写着 MySQL/SQLite，但不拼 SQL |
| N-05 | xss | `/` | doc | doc 的值完全不参与输出 |
| N-06 | lfi | `/` | doc | doc 不参与文件路径拼接 |
| N-07 | idor | `/` | doc | doc 是数字型参数（IDOR 会真的探），但取值不影响返回内容 |
| N-08 | config | `/.DS_Store` | — | 检测器会探该路径，靶场返回 404 |
| N-09 | config | `/.env` | — | 检测器会探该路径，靶场返回 404 |
| N-10 | config | `/server-status` | — | 检测器会探该路径，靶场返回 404 |

> 关于 N-04 ~ N-07：v1.0.0 的检测器把 `"mysql"`、`"sqlite"` 当报错特征，
> 任何页脚写着 "Powered by MySQL" 的正常站点都会被判成注入。这四条负样本
> 就是为这个误报建的——用旧关键字表跑同一靶场，检测器会报出
> `q, page, id, lang, doc` 五个候选，其中 4 个是误报。
>
> 关于删除的 `idor` + `lang` 条目：`IDORDetector.alt()` 只处理数字或含
> `id/user/doc` 等提示词的参数值，`lang="zh"` 直接被跳过——这条 TN 从未被真正检验，
> 属于"虚的负样本"，v1.0.1 已删除并改为 N-07。

## 5. 实测结果（2026-12-08）

```
TP=5  FP=0  FN=0  TN=10
PRECISION=1.0  RECALL=1.0
truth_total=15  truth_vulnerable=5
```

与 `webvuln/lab/truth.py::EXPECTED` 一致（`expected_match=true`），
且该断言被 `tests/test_lab_end_to_end.py` 固化——指标漂移会直接测试失败。

## 6. 计算方式（实现位置）

`webvuln/application/evaluation_service.py::EvaluationService.evaluate`

```
匹配规则：漏洞类型必须一致；真值 endpoint 非空时按"候选 endpoint 包含该片段"匹配；
         真值 parameter 非空时必须与候选参数完全一致。
TP = 真值"存在"且存在 CONFIRMED 结论的条目数
FP = CONFIRMED 结论中匹配不到任何"存在"条目的条数
FN = 真值"存在"但没有 CONFIRMED 结论的条目数（含 REJECTED/INCONCLUSIVE/未覆盖）
TN = 真值"不存在"且没有被 CONFIRMED 命中的条目数
```

## 7. 换靶场时怎么填

1. 新靶场的真值必须由**靶场源码或官方说明**确认，不能由平台结论反推；
2. 每条正/负样本都要写"为什么"（`notes` 字段）；
3. 导入：`python -m webvuln.cli truth-load --file <新真值.json> --benchmark dvwa`；
4. 跑完把数字写进 `eval/evidence-<日期>.md`，并在 `docs/COMPLETION.md` 第 6 节更新。
