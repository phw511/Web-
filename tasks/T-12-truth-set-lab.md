# T-12 离线靶场与真值集评测

- 状态：done
- 归属阶段：M2 / M6
- 依赖：T-03、T-04、T-06、T-11
- 关联需求：F9（可度量）、F10（报告指标）
- 关联测试：`tests/test_evaluation.py`（7）、`tests/test_lab_end_to_end.py`（3）

## 目标

让 FN/TN 从 `null` 变成**可复现的真实数字**，且真值独立于平台结论。

## 交付物

| 文件 | 职责 |
|---|---|
| `webvuln/lab/target.py` | 故意含漏洞的本地 HTTP 靶场（标准库，只监听 127.0.0.1） |
| `webvuln/lab/truth.py` | 源码级真值表（5 正 + 5 负）+ 期望指标 |
| `webvuln/lab/runner.py` | 一键评测：起靶场→双人审批→扫描→中危人工放行→算指标 |
| `webvuln/application/evaluation_service.py` | 匹配规则与 TP/FP/FN/TN 计算 |
| `eval/truth-set-lab.json` | 可直接 `truth-load` 导入的真值表 |
| `eval/truth-set.md` | 口径、选型、实测数字 |

## 验收标准（可判定）

1. `python -m webvuln.cli lab-eval --out ./lab_out` →
   `TP=5 FP=0 FN=0 TN=10`（v1.0.2 扩到 15 条）、`PRECISION=1.0 RECALL=1.0`、`expected_match=true`；
2. 负样本必须**被扫描器真的探到**（`lang` 参数进入 `base_params`、`/.DS_Store` 在检测器路径表里），
   否则 TN 无意义；
3. 中危（LFI）必须走人工审批：`pending_approval=1`，且审批理由写进证据链；
4. 没跑评测时报告里 FN 必须仍是 `null`（`test_report_keeps_fn_null_without_evaluation`）；
5. `--with-crypto` 时 32/32 条证据为密文、5 条结论验签通过。

## 未做/遗留

- 真值表只覆盖 5 类漏洞各 1 正 1 负，未覆盖盲注、存储型 XSS、二次注入；
- DVWA 真值表未填（本机无 Docker），换靶场的步骤写在 `eval/truth-set.md` §7。
