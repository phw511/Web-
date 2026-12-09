"""攻击函数库包：import 本包即完成全部白名单函数注册（可插拔）。

注意：这里少 import 一个模块，就等于"检测器能报、但 Agent 找不到函数"——
候选会被挂起（`candidate_suspended`），看起来像漏报，实际是注册表没接上。
因此新增攻击函数必须同时在 `attacks/__init__.py` 里登记。
"""
from webvuln.attacker.attacks import sqli_probe  # noqa: F401  （注册副作用）
from webvuln.attacker.attacks import xss_probe  # noqa: F401  （注册副作用）
from webvuln.attacker.attacks import lfi_probe  # noqa: F401  （注册副作用）
from webvuln.attacker.attacks import idor_probe  # noqa: F401  （注册副作用）
from webvuln.attacker.attacks import config_probe  # noqa: F401  （注册副作用）
from webvuln.attacker.attacks import server_side_probe  # noqa: F401
from webvuln.attacker.attacks import auth_config_probe  # noqa: F401
from webvuln.attacker.attacks import template_deser_probe  # noqa: F401
