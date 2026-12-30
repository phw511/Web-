# 运行环境和版本信息（阶段二复核 · 四路 × 三轮 · B 组 v1.1.14）

- 操作系统：`Windows-11-10.0.26300-SP0`，CPU 逻辑核 32
- Python：`3.14.3 (tags/v3.14.3:323c59a, Feb  3 2026, 16:04:56) [MSC v.1944 64 bit (AMD64)]`（`C:\Users\Lenovo\AppData\Local\Python\pythoncore-3.14-64\python.exe`）
- 关键依赖：fastapi 0.168.4，uvicorn 0.58.0，pydantic 2.14.4，httpx 0.29.0，requests 2.34.2，PyYAML 6.0.3，cryptography 50.0.2，pytest 9.2.0，starlette 1.11.2，anyio 4.16.0
- A 组平台：`group-a-vulnscan-clean-pack(2).zip`，SHA-256 `10cd14db677653b9e5d137715323d159b0f2d4071be73ba138534454edd9ead2`，源码树摘要 `159beee6944d1b447ec708a8a83fdd401a8cf46cc41176ced4d3f371bf15b658`（42 个文件）
- A 组本轮更新（相对上一版干净包）：app/decision/agent_decider.py：新增收敛纪律提示与重复组合提前收敛（repeats>=2 或全部类别已覆盖后 repeats>=1 即 stop）；app/decision/base.py：Observation 增加 account_role、ScanState 增加 tried_categories/repeat_count/all_categories_covered；app/orchestrator.py：Observation 记录 decision.account_role；app/web/api.py：扫描表单 provider 默认值改为 cfg.llm.provider；app/web/templates/index.html、RUN_ON_WIN11.md：同步说明
- B 组平台：`Web--main` webvuln `1.1.14`，源码树摘要 `a30b9c91a384500459a54b42cea0bff59f0d0ae7acdbc97fc24abe7d96b32dd3`（110 个文件）
- 第三方靶场：`formal-testbed-v1.0.0`（规则书基线 v3.0），server 摘要 `b2e3705e70c8e0b5543fa1ee5b86580f5406a5c1314755dfcdd9c0d902fa3ba1`，formal_public 摘要 `449d413b26cb6105d06a45bd80aba6086c9bedaf985f266bb8fd8f0c7b3ceecc`
- 统一 AI API：DeepSeek 官方 `deepseek-chat`，temperature=0，max_tokens=1024，30s 超时，最多 2 次临时错误重试；四路三轮完全一致。
- 预算：每样本最多 50 请求 / 10 步 / 300 秒 / 并发 2。
- 测试前共同确认口径：复判纳入=双轨并列：原始结论得分与独立复判得分均作为正式最终成绩并列报告；不一致计分=双记并列：两套指标各自按自身口径独立计算，不做合并裁决；复判范围=全量复判：逐样本逐轮核验 confirmed 真伪与未确认样本流量是否命中 canary/冻结规则；三轮汇总=逐样本取三轮众数（≥2 一致）；两两不同时按保守序 incomplete > inconclusive > not_confirmed；复判二分类取多数
- 金库说明：`vault/` 保存 Canary 明文、真值与完整签名凭证，属第三方保管材料，不随本交付物下发；本目录与 `08_Canary核验凭证` 仅含不含明文的索引。
