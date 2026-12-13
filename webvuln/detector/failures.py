"""检测器里"发不出去"与"自己出错"必须分开处理（健康项 4.3）。

v1.1.1 的 6 个检测器统一用 `except Exception: continue` 兜住探测调用。对网络
抖动来说这是对的，但对**安全工具**来说它有一个更坏的副作用：检测器自身的
编程错误（`TypeError`、属性名写错、判据函数返回非预期类型）也会被这一层吞掉，
最终表现出来就是"这个参数没有发现漏洞"。

用户看到的是"未发现漏洞"，而真相是"这个参数没检查成功"。漏报在扫描器里是最
不可接受的错误——它比误报更难被发现，因为没有人会觉得"少了什么"。因此这里的
口径是：

- `PROBE_FAILURES`：出口拒绝（未授权 / 超范围 / SSRF 拦截）与传输失败（连接
  中断、超时、TLS 错误）。含义是"这个参数这一次测不了"，跳过它是正确行为；
- 其余异常一律**不在检测器里兜**：让它冒到 `DetectorEngine`，由引擎逐个检测器
  记一条 `detector_fault` 证据，扫描结果里明示"有参数未被覆盖"。

`DetectorEngine` 那一层仍然是 `except Exception`，但它是全仓唯一的一处，且必须
写进证据链。"兜住"与"兜住之后留痕"是两件事，只有后者才不算静默漏报。
"""
from __future__ import annotations

from webvuln.contracts.authz import EgressDenied
from webvuln.contracts.transport import TransportError

# 探测阶段的"可跳过失败"：出口拒绝 + 传输失败。
# 新增传输实现时，应把自己的失败类型翻译成 `TransportError`（契约里已有），
# 而不是在这里追加——否则检测层会逐渐又变成"什么都兜"。
PROBE_FAILURES = (EgressDenied, TransportError)
