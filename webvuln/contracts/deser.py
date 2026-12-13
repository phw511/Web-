"""不安全反序列化探测：三种语言的**合法序列化流**，只含数据、不含 gadget。

## 为什么不能再发标记串

v1.1.2 之前 `DESER_PAYLOADS` 是 `wvxss7k__reduce__` 这类标记串，判定看响应里有没有
`administrator`。这在真实端点上不可能成立：它不是任何语言的合法序列化格式，真正
调用 `pickle.loads` / `unserialize()` / `ObjectInputStream.readObject()` 的端点只会
回「格式错误」。历史上之所以能"命中"，是因为测试桩按标记串分支返回了管理员会话——
拿检测器发的字符串证明检测器有效。

## 现在发什么

每种语言发**一对**载荷，除了「一处结构性损坏」以外完全相同：

| 语言 | 合法流 | 损坏变体 | 损坏后的真实反应 |
|---|---|---|---|
| Python pickle（协议 0） | `(dp0...s.` 一个只含字符串的 dict | 末尾 STOP 换成不存在的操作码 `!` | `UnpicklingError: invalid load key, '!'` |
| PHP serialize | `O:8:"stdClass":1:{...}` | 字符串声明长度 `8` 改 `9` | `unserialize(): Error at offset ...` |
| Java 序列化 | `aced0005...` 一个 `java.util.HashMap` | 魔数 `aced0005` 改 `aced0004` | `StreamCorruptedException: invalid stream header: ACED0004` |

判定因此从"响应里有某个词"变成"**合法流被解析了，而同构损坏流没被解析**"。
这是差分，不是特征匹配：只有真的把字节喂给反序列化器的端点才会出现这个差别。
缺陷是它只能确认「端点在反序列化攻击者可控的字节」，不能确认「存在可利用的
gadget 链」——后者需要目标类路径上的具体类，通用扫描器无从得知。所以这类结论
的证据强度记为 `conditional`，严重度按 `high` 计（见 `schemas.severity_of`）。

## 为什么不构造 gadget

本项目的探测一律不执行代码，反序列化这条尤其不能破例：`__reduce__` / `GLOBAL`
类载荷等于把"扫描器能不能 RCE"当赌注。载荷里的对象图因此被限制在纯数据类型
（`SAFE_TYPES`），构造时校验、发送前可复核，站点侧（`lab/semantic_site.py`）也有
一个只认同一批类型的受限解析器——两侧白名单是同一条约束的两端。

## 传输形态

三种载荷的**线上形态都是 ASCII 文本**，可以直接放进 query 参数而不被 UTF-8
重编码破坏：pickle 用协议 0（文本协议），PHP 本来就是文本，Java 是二进制所以
base64。真实端点里 Java 反序列化入口大多也是 base64（如 rememberMe cookie）。
"""
from __future__ import annotations

import base64
import pickle
from dataclasses import dataclass
from typing import Any, Callable, Optional

from webvuln.contracts.verdict import DeserVerdict, deserialization_verdict

# 哨兵：写进对象图。合法流被解析后，服务端若回显对象内容就会带出它；
# 判定用它区分"解析后回显"与"原样回显字节"（见 deserialization_verdict）。
SENTINEL_KEY = "wvxss7k"
SENTINEL_VALUE = "deser-ok"

# 构造器白名单：载荷对象图里只允许出现这些类型。与站点侧的受限 Unpickler
# 是同一个约束的两端——这边保证"构造不出 gadget"，那边保证"解不出 gadget"。
SAFE_TYPES = frozenset({
    "dict", "list", "tuple", "set", "frozenset",
    "str", "bytes", "int", "float", "bool", "NoneType",
})


def assert_data_only(obj: Any, *, path: str = "<root>") -> None:
    """递归校验对象图里只有纯数据类型；任何自定义类/可调用对象一律拒绝。

    在**构造期**校验而不是发送前，是为了让"能不能构造出 gadget"变成一条
    代码约束，而不是一句口头承诺。
    """
    name = type(obj).__name__
    if name not in SAFE_TYPES:
        raise ValueError(
            f"反序列化载荷只允许纯数据类型，{path} 是 {name}；"
            "任何自定义类都可能构成 gadget，禁止进入探测载荷"
        )
    if isinstance(obj, dict):
        for key, value in obj.items():
            assert_data_only(key, path=f"{path}.key")
            assert_data_only(value, path=f"{path}[{key!r}]")
    elif isinstance(obj, (list, tuple, set, frozenset)):
        for index, item in enumerate(obj):
            assert_data_only(item, path=f"{path}[{index}]")


# --------------------------------------------------------------- Python pickle
# 协议 0 是文本协议，输出纯 ASCII（`V` 操作码 + 换行分隔），可以安全地放进
# query 参数；协议 2 以上是二进制，会被 UTF-8 编码破坏。
_PICKLE_OBJECT = {SENTINEL_KEY: SENTINEL_VALUE}
assert_data_only(_PICKLE_OBJECT)


def _build_pickle() -> str:
    return pickle.dumps(_PICKLE_OBJECT, protocol=0).decode("ascii")


PICKLE_VALID = _build_pickle()
# 同长度、同前缀，只把结尾的 STOP（`.`）换成不存在的操作码（`!`）：
# 合法流解析成功，损坏流报 `invalid load key`。长度不变，排除"因为长度不同"的干扰。
PICKLE_CORRUPT = PICKLE_VALID[:-1] + "!"

# --------------------------------------------------------------------- PHP
# `stdClass` + 一个字符串属性的数组，等价于 PHP 的 `['wvxss7k' => 'deser-ok']`。
PHP_VALID = (
    f'O:8:"stdClass":1:{{s:7:"{SENTINEL_KEY}";s:8:"{SENTINEL_VALUE}";}}'
)
# 声明的字符串长度为 9，实际只有 8 个字符——PHP 会读到 `";` 之前就错位，
# 报 `unserialize(): Error at offset 42 of 58 bytes`。这是 PHP 反序列化
# 最常见的一类畸形输入（长度与内容不一致），同长度、同前缀。
PHP_CORRUPT = (
    f'O:8:"stdClass":1:{{s:7:"{SENTINEL_KEY}";s:9:"{SENTINEL_VALUE}";}}'
)

# --------------------------------------------------------------------- Java
# 由 JDK 24 的 `ObjectOutputStream` 写 `new HashMap<>(){{put("wvxss7k","deser-ok")}}`
# 生成，并用 `ObjectInputStream` 回环验证过（脚本：`scripts/gen_java_deser.py`）。
# 结构：TC_OBJECT + TC_CLASSDESC("java.util.HashMap", suid=362498820763181265)
#      + 两个字段声明(loadFactor/threshold) + 字段数据 + TC_BLOCKDATA(capacity,size)
#      + 两个 TC_STRING + TC_ENDBLOCKDATA。
JAVA_VALID_HEX = (
    "aced0005"                                        # STREAM_MAGIC + VERSION
    "73"                                              # TC_OBJECT
    "72"                                              # TC_CLASSDESC
    "0011" "6a6176612e7574696c2e486173684d6170"        # "java.util.HashMap"
    "0507dac1c31660d1"                                # serialVersionUID
    "03"                                              # SC_SERIALIZABLE | SC_WRITE_METHOD
    "0002"                                            # 2 个字段声明
    "46" "000a" "6c6f6164466163746f72"                # 'F' "loadFactor"
    "49" "0009" "7468726573686f6c64"                  # 'I' "threshold"
    "78"                                              # TC_ENDBLOCKDATA（类注解结束）
    "70"                                              # TC_NULL（无父类描述符）
    "3f400000"                                        # loadFactor = 0.75f
    "0000000c"                                        # threshold = 12
    "7708" "00000010" "00000001"                      # 块数据：capacity=16, size=1
    "740007" "7776787373376b"                         # TC_STRING "wvxss7k"
    "740008" "64657365722d6f6b"                       # TC_STRING "deser-ok"
    "78"                                              # TC_ENDBLOCKDATA（自定义数据结束）
)
# 魔数末字节 05 -> 04：JVM 立刻报 `invalid stream header: ACED0004`。
# 与合法流仅差一个字节，且这是"错版本/错协议"的真实形态。
JAVA_CORRUPT_HEX = "aced0004" + JAVA_VALID_HEX[8:]


def _b64(hex_text: str) -> str:
    return base64.b64encode(bytes.fromhex(hex_text)).decode("ascii")


JAVA_VALID = _b64(JAVA_VALID_HEX)
JAVA_CORRUPT = _b64(JAVA_CORRUPT_HEX)


# --------------------------------------------------------------------- 探针表
@dataclass(frozen=True)
class DeserProbe:
    """一种语言的一对载荷 + 该语言解析失败时的响应特征。

    `parse_errors` 只收「反序列化器自己报的错」，不收泛化的 `error` / `invalid`
    ——后者在正常页面的表单校验、参数提示里遍地都是，把它们当特征就是在制造误报。
    """

    language: str
    valid: str
    corrupt: str
    parse_errors: tuple[str, ...]
    note: str
    wire: str = "text"          # 线上编码：text（原样文本）/ base64（二进制转写）

    def _decode(self, wire: str) -> bytes:
        # 显式声明编码，不做"猜"——猜错的代价是把 PHP 文本当 base64 解出垃圾字节，
        # 于是"合法流没被解析"变成检测器的缺陷，而这种错不会自己报错。
        if self.wire == "base64":
            return base64.b64decode(wire, validate=True)
        return wire.encode("latin-1")

    @property
    def valid_bytes(self) -> bytes:
        return self._decode(self.valid)

    @property
    def corrupt_bytes(self) -> bytes:
        return self._decode(self.corrupt)


DESER_PROBES: tuple[DeserProbe, ...] = (
    DeserProbe(
        language="python-pickle",
        valid=PICKLE_VALID,
        corrupt=PICKLE_CORRUPT,
        parse_errors=(
            "unpicklingerror", "pickle data was truncated", "invalid load key",
            "invalid opcode", "could not find mark", "unsupported pickle protocol",
            "ran out of input",
        ),
        note="协议 0 的 dict 对象；损坏变体把 STOP 换成不存在的操作码",
    ),
    DeserProbe(
        language="php-serialize",
        valid=PHP_VALID,
        corrupt=PHP_CORRUPT,
        parse_errors=(
            "unserialize()", "error at offset", "unexpected end of input",
            "malformed serialized data", "php_unserialize",
        ),
        note="stdClass 对象；损坏变体把字符串声明长度改错",
    ),
    DeserProbe(
        language="java-serialization",
        valid=JAVA_VALID,
        corrupt=JAVA_CORRUPT,
        parse_errors=(
            "streamcorruptedexception", "invalid stream header", "eofexception",
            "invalidclassexception", "unexpected end of block data",
            "classnotfoundexception",
        ),
        note="java.util.HashMap；损坏变体把流魔数改错",
        wire="base64",
    ),
)

PROBES_BY_LANGUAGE = {probe.language: probe for probe in DESER_PROBES}


# ------------------------------------------------------------------ 两阶段探测
def probe_streams(
    send: Callable[[str], Optional[tuple[int, str]]],
    probe: DeserProbe,
    *,
    sentinel: str = SENTINEL_KEY,
) -> DeserVerdict:
    """跑一对载荷并给出判定；判定成立后再重放两次确认页面稳定。

    `send(wire) -> (status_code, body) | None`：发送一次请求，失败返回 None
    （异常口径由调用方决定——检测器与攻击函数的出口不同，但判定必须相同）。

    两阶段而不是一次发四个请求，是为了让"没命中"的情况只花 2 个请求：
    绝大多数参数/格式组合在第一步就被排除，没必要为重放付双倍流量。
    判定成立才补重放——但补的那两次是**硬要求**，与 `differential_verdict`
    同规格：页面自己在变时，任何差异都不能当证据。
    """
    def call(wire: str) -> Optional[tuple[int, str]]:
        result = send(wire)
        if result is None:
            return None
        return int(result[0]), result[1] or ""

    valid = call(probe.valid)
    corrupt = call(probe.corrupt)
    if valid is None or corrupt is None:
        return DeserVerdict(
            False,
            f"{probe.language}：探测请求失败（出口拒绝或网络异常），未能取得可比响应",
        )

    common = dict(
        language=probe.language,
        valid_status=valid[0], valid_body=valid[1],
        corrupt_status=corrupt[0], corrupt_body=corrupt[1],
        parse_errors=probe.parse_errors,
        echoed=(probe.valid, probe.corrupt),
        sentinel=sentinel,
        label=f"{probe.language} 差分",
    )
    first = deserialization_verdict(**common)
    if not first.matched:
        return first

    valid_replay = call(probe.valid)
    corrupt_replay = call(probe.corrupt)
    if valid_replay is None or corrupt_replay is None:
        return DeserVerdict(
            False, f"{probe.language}：复验请求失败，差异无法确认可重放")
    return deserialization_verdict(
        **common, valid_replay=valid_replay, corrupt_replay=corrupt_replay)

