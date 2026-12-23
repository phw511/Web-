"""公开清单解析：把"别人的样本编号"变成"我们的目标定义"。

三层校验，缺一层都会让错误数据流到扫描阶段：

1. **结构**：JSON 能否解析、`samples` 是否存在、`sample_count` 与实际条数
   是否一致。清单是双方书面约定的交接物，条数对不上说明拿到的是半份文件
   或改过的副本，必须当场拒绝，不能"能跑多少跑多少"。
2. **授权**：`base_url` 主机必须落在 `allowed_hosts`；请求方法只允许书面授权
   里的 GET/HEAD/OPTIONS/POST；路径必须是以 `/` 开头的已登记形态。这几条
   对应对方 `written_authz_scope` 的原话（禁止 PUT/PATCH/DELETE、禁止未登记
   路径/主机），越权一次就毁掉整组实验的合法性。
3. **唯一性**：`sample_id` 与 `(method, path)` 都不允许重复。重复会让"样本级
   结论"无法回指到具体样本编号，事后复核时对不上账。

本模块只做解析与校验，不碰数据库、不发请求。
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from urllib.parse import urlsplit

# 与公开清单 `written_authz_scope` 一致：这四类之外一律不允许出现。
ALLOWED_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST"})

# 身份映射：清单里的 user_std 作为"身份 A"（越权判定里的"本人"），
# user_mgr 作为"身份 B"（被越权的另一方）。第三方给了恰好两个账号，
# 换成别的角色名会导致 IDOR 结论只能停在"疑似"。
DEFAULT_IDENTITY_A_ROLE = "user_std"
DEFAULT_IDENTITY_B_ROLE = "user_mgr"


class CatalogError(ValueError):
    """清单不可用（结构/授权/唯一性任一不通过）。"""


def _clean_markers(raw) -> list[str]:
    """把标记字段规整成去空、去重、保序的字符串列表；类型不符当空。"""
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, (list, tuple)):
        return []
    out: list[str] = []
    for item in raw:
        marker = str(item or "").strip()
        if marker and marker not in out:
            out.append(marker)
    return out


@dataclass
class CatalogSample:
    sample_id: str
    method: str
    path: str
    params: list[str] = field(default_factory=list)
    requires_auth: bool = False
    account_role: str | None = None
    request_template: str = ""
    input_description: str = ""
    # v1.1.9：清单侧可选声明的 LFI 成功标记。公开清单没有该字段时为空列表，
    # 由旁路标注文件（parse_lfi_markers）补齐，不改第三方封存的清单本体。
    lfi_markers: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "sample_id": self.sample_id, "method": self.method,
            "path": self.path, "params": list(self.params),
            "requires_auth": bool(self.requires_auth),
            "account_role": self.account_role,
            "request_template": self.request_template,
            "input_description": self.input_description,
            "lfi_markers": list(self.lfi_markers),
        }

    @classmethod
    def from_dict(cls, raw: dict) -> "CatalogSample":
        return cls(
            sample_id=str(raw.get("sample_id") or "").strip(),
            method=str(raw.get("method") or "GET").upper().strip(),
            path=str(raw.get("path") or "").strip(),
            params=[str(p) for p in (raw.get("params") or [])],
            requires_auth=bool(raw.get("requires_auth")),
            account_role=raw.get("account_role"),
            request_template=str(raw.get("request_template") or ""),
            input_description=str(raw.get("input_description") or ""),
            lfi_markers=_clean_markers(raw.get("lfi_markers")),
        )

    def param_map(self, default_value: str = "") -> dict[str, str]:
        """扫描请求要带的参数：参数名来自清单，值留空由探测层填 payload。"""
        return {p: default_value for p in self.params}


@dataclass
class CatalogBundle:
    """一份公开清单的全部可执行信息（不含真值，本来也没有）。"""

    mode: str
    testbed_version: str
    rules_version: str
    base_url: str
    samples: list[CatalogSample]
    allowed_hosts: list[str] = field(default_factory=list)
    registered_probes: list[str] = field(default_factory=list)
    written_authz_scope: str = ""
    accounts: list[dict] = field(default_factory=list)
    generated_at: str = ""
    source_name: str = ""
    source_sha256: str = ""

    @property
    def origin(self) -> str:
        parts = urlsplit(self.base_url)
        return f"{parts.scheme}://{parts.netloc}"

    def scope_paths(self) -> list[str]:
        """去重后的注册路径。扫描范围的唯一来源，不再靠人手填。"""
        seen: list[str] = []
        for sample in self.samples:
            if sample.path not in seen:
                seen.append(sample.path)
        return seen

    def auth_required_samples(self) -> list[CatalogSample]:
        return [s for s in self.samples if s.requires_auth]

    def all_lfi_markers(self) -> list[str]:
        """整批样本声明的 LFI 标记并集（去重保序）。"""
        out: list[str] = []
        for sample in self.samples:
            for marker in sample.lfi_markers:
                if marker not in out:
                    out.append(marker)
        return out

    def with_lfi_markers(self, mapping: dict[str, list[str]]) -> "CatalogBundle":
        """把旁路标注文件里的 sample_id → 标记合并进清单（不改原清单文件）。

        标注引用了清单中不存在的样本编号时直接拒绝：多半是抄错编号，
        静默忽略会让"以为标注生效了"变成漏报。
        """
        if not mapping:
            return self
        known = {s.sample_id for s in self.samples}
        unknown = sorted(sid for sid in mapping if sid not in known)
        if unknown:
            raise CatalogError(f"标注文件引用了清单中不存在的样本：{unknown}")
        merged: list[CatalogSample] = []
        for sample in self.samples:
            extra = [m for m in _clean_markers(mapping.get(sample.sample_id))
                     if m not in sample.lfi_markers]
            merged.append(replace(sample, lfi_markers=[*sample.lfi_markers, *extra])
                          if extra else sample)
        return replace(self, samples=merged)

    def summary(self) -> dict:
        return {
            "mode": self.mode, "testbed_version": self.testbed_version,
            "rules_version": self.rules_version, "base_url": self.base_url,
            "sample_count": len(self.samples),
            "auth_required": len(self.auth_required_samples()),
            "lfi_markers": self.all_lfi_markers(),
            "allowed_hosts": list(self.allowed_hosts),
            "registered_probes": list(self.registered_probes),
            "accounts": [
                {"role": a.get("role"), "username": a.get("username"),
                 "owns_resources": a.get("owns_resources") or []}
                for a in self.accounts
            ],
            "source_name": self.source_name,
            "source_sha256": self.source_sha256,
        }


def _require(cond: bool, message: str) -> None:
    if not cond:
        raise CatalogError(message)


def parse_catalog(raw: str | bytes | dict, source_name: str = "",
                  source_sha256: str = "") -> CatalogBundle:
    """解析并校验一份公开清单。任何不合规都抛 `CatalogError`（带具体原因）。"""
    if isinstance(raw, dict):
        data = raw
    else:
        text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
        try:
            data = json.loads(text)
        except (TypeError, ValueError) as exc:
            raise CatalogError(f"清单不是合法 JSON：{exc}") from exc
    _require(isinstance(data, dict), "清单顶层必须是 JSON 对象")

    samples_raw = data.get("samples")
    _require(isinstance(samples_raw, list) and bool(samples_raw),
             "清单缺少 samples（空清单不允许导入：0 个样本的实验没有意义）")
    declared = data.get("sample_count")
    _require(declared is None or int(declared) == len(samples_raw),
             f"sample_count={declared} 与实际条数 {len(samples_raw)} 不一致"
             "（文件可能被截断或改过，拒绝导入）")

    target = data.get("target") or {}
    _require(isinstance(target, dict), "清单 target 段必须是对象")
    base_url = str(target.get("base_url") or "").strip()
    _require(bool(base_url), "清单缺少 target.base_url")

    parts = urlsplit(base_url)
    _require(parts.scheme in ("http", "https") and bool(parts.netloc),
             f"base_url 不是合法的 http(s) 地址：{base_url!r}")
    _require(parts.path in ("", "/"),
             f"base_url 必须是站点根（不含路径）：{base_url!r}")
    host = parts.hostname or ""
    allowed_hosts = [str(h) for h in (target.get("allowed_hosts") or [])]
    if allowed_hosts:
        _require(host in allowed_hosts,
                 f"base_url 主机 {host!r} 不在 allowed_hosts {allowed_hosts} 内"
                 "（授权范围外的地址不能进平台）")

    samples: list[CatalogSample] = []
    seen_ids: set[str] = set()
    seen_routes: set[tuple[str, str]] = set()
    for index, raw_sample in enumerate(samples_raw, start=1):
        _require(isinstance(raw_sample, dict), f"第 {index} 条样本不是对象")
        sample = CatalogSample.from_dict(raw_sample)
        _require(bool(sample.sample_id), f"第 {index} 条样本缺少 sample_id")
        _require(sample.sample_id not in seen_ids,
                 f"sample_id 重复：{sample.sample_id}")
        _require(sample.method in ALLOWED_METHODS,
                 f"样本 {sample.sample_id} 的方法 {sample.method!r} 不在书面授权"
                 f"范围 {sorted(ALLOWED_METHODS)} 内")
        _require(sample.path.startswith("/"),
                 f"样本 {sample.sample_id} 的路径必须以 / 开头：{sample.path!r}")
        _require("://" not in sample.path,
                 f"样本 {sample.sample_id} 的路径不能带主机：{sample.path!r}")
        route = (sample.method, sample.path)
        _require(route not in seen_routes,
                 f"样本 {sample.sample_id} 与前面的样本重复登记同一端点 {route}")
        seen_ids.add(sample.sample_id)
        seen_routes.add(route)
        samples.append(sample)

    return CatalogBundle(
        mode=str(data.get("mode") or ""),
        testbed_version=str(data.get("testbed_version") or ""),
        rules_version=str(data.get("rules_version") or ""),
        base_url=base_url,
        samples=samples,
        allowed_hosts=allowed_hosts,
        registered_probes=[str(p) for p in (target.get("registered_probes") or [])],
        written_authz_scope=str(target.get("written_authz_scope") or ""),
        accounts=list(data.get("accounts_summary") or target.get("accounts") or []),
        generated_at=str(data.get("generated_at") or ""),
        source_name=source_name,
        source_sha256=source_sha256,
    )


def parse_credentials(raw: str | bytes | dict) -> dict[str, dict[str, str]]:
    """解析凭据文件：`{"accounts": {"<username>": {"Authorization": "..."}}}`。

    凭据与清单分开走（对方要求"独立渠道交接"），所以这里做成独立入口。
    只接受"用户名 → 请求头字典"，不接受用户名密码：平台不做登录，只重放
    会话，存密码等于凭空多一份要保护的东西。
    """
    if isinstance(raw, dict):
        data = raw
    else:
        text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
        try:
            data = json.loads(text)
        except (TypeError, ValueError) as exc:
            raise CatalogError(f"凭据文件不是合法 JSON：{exc}") from exc
    _require(isinstance(data, dict), "凭据文件顶层必须是 JSON 对象")
    accounts = data.get("accounts", data)
    _require(isinstance(accounts, dict), "凭据文件的 accounts 必须是对象")

    out: dict[str, dict[str, str]] = {}
    for username, headers in accounts.items():
        if not isinstance(headers, dict):
            raise CatalogError(f"账号 {username!r} 的凭据必须是请求头字典")
        cleaned = {str(k): str(v) for k, v in headers.items() if str(k).strip()}
        if cleaned:
            out[str(username)] = cleaned
    return out


def parse_lfi_markers(raw: str | bytes | dict) -> dict[str, list[str]]:
    """解析 LFI 旁路标注：`sample_id → 成功标记列表`。

    与公开清单分开交接：第三方封存的 `sample_catalog.json` 在 checksums 内且
    要求零泄密（不含类别/期望），所以标记不改清单本体，走独立标注文件，
    形状与凭据文件一致（`{"samples": {"PRAC-003": ["..."]}}`，也接受顶层
    直接就是 `sample_id → 标记` 的映射）。
    """
    if isinstance(raw, dict):
        data = raw
    else:
        text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
        try:
            data = json.loads(text)
        except (TypeError, ValueError) as exc:
            raise CatalogError(f"标注文件不是合法 JSON：{exc}") from exc
    _require(isinstance(data, dict), "标注文件顶层必须是 JSON 对象")
    mapping = data.get("samples", data)
    _require(isinstance(mapping, dict), "标注文件的 samples 必须是对象（样本编号 → 标记列表）")

    out: dict[str, list[str]] = {}
    for sample_id, markers in mapping.items():
        sid = str(sample_id or "").strip()
        _require(bool(sid), "标注文件存在空的样本编号")
        if isinstance(markers, str) or isinstance(markers, (list, tuple)):
            cleaned = _clean_markers(markers)
        else:
            raise CatalogError(
                f"样本 {sid} 的 LFI 标记必须是字符串或字符串列表")
        _require(bool(cleaned), f"样本 {sid} 的 LFI 标记为空")
        out[sid] = cleaned
    return out


_ID_NUMBER = re.compile(r"(?<![A-Za-z0-9_])(\d{1,9})(?![A-Za-z0-9_])")
_ID_RANGE = re.compile(
    r"(?<![A-Za-z0-9_])(\d{1,9})\s*(?:-|~|～|至|到)\s*(\d{1,9})(?![A-Za-z0-9_])")

# 说明文本可能很啰嗦，只取少量编号做对象发现线索，避免把探测预算耗在猜测上。
MAX_ID_HINTS = 5


def extract_id_hints(*texts, limit: int = MAX_ID_HINTS) -> list[str]:
    """从清单说明/请求模板中提取对象编号线索（去重、保序、限量）。

    支持单个编号与编号段（`1001-1003` / `1001~1003` / `1001至1003`）。只是
    线索而非结论：IDOR 检测器只在 1、2 均非 200 时才按这些编号探测。
    前置/后置字符不是字母数字，避免把 `v1`、`api2` 这类版本号当成编号。
    """
    out: list[str] = []

    def add(value: str) -> None:
        if value and value not in out and len(out) < max(int(limit), 0):
            out.append(value)

    for text in texts:
        source = str(text or "")
        if not source:
            continue
        spans: list[tuple[int, int]] = []
        for match in _ID_RANGE.finditer(source):
            spans.append((match.start(), match.end()))
            low, high = int(match.group(1)), int(match.group(2))
            if low <= high and high - low <= 50:
                for number in range(low, high + 1):
                    add(str(number))
                    if len(out) >= limit:
                        break
        for match in _ID_NUMBER.finditer(source):
            if any(start <= match.start() < end for start, end in spans):
                continue
            add(str(int(match.group(1))))
        if len(out) >= limit:
            break
    return out


def file_sha256(path: str | Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_checksum_dir(directory: str | Path, name: str = "checksums.sha256") -> dict:
    """按清单目录里的 `checksums.sha256` 逐项核对（有则核，无则说明）。

    第三方把哈希清单放在包里，就是为了让接收方在导入前能证明"拿到的样本
    目录没被改过"。不核这一步，后续所有指标都建立在一份来历不明的文件上。
    """
    root = Path(directory)
    listing = root / name
    if not listing.exists():
        return {"checked": 0, "failed": [], "missing": [], "listing_found": False}
    failed: list[str] = []
    missing: list[str] = []
    checked = 0
    for line in listing.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        want, rel = parts[0].lower(), parts[1].lstrip("*").strip()
        path = root / rel
        if not path.exists():
            missing.append(rel)
            continue
        checked += 1
        if file_sha256(path) != want:
            failed.append(rel)
    return {"checked": checked, "failed": failed, "missing": missing,
            "listing_found": True}
