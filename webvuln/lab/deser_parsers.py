"""靶场侧的反序列化器：pickle / PHP serialize / Java 序列化流的受限实现。

这三个解析器存在的意义不是"支持三种格式"，而是让 `SemanticSite` 能真实地
区分**合法流**与**损坏流**——如果不真的按各自的语法读，站点就只能靠"载荷里
有没有某个词"来回应，那又回到了按载荷分支的桩。

## 三个实现各自的约束

- **pickle**：`_RestrictedUnpickler` 只放行 `builtins` 的基础类型。任何
  `GLOBAL`/`REDUCE`（即 gadget 的构造原语）在解析阶段就抛错。这条约束与
  `contracts/deser.py` 的构造期白名单是同一条约束的两端。
- **PHP**：实现 `unserialize()` 的严格子集（`N; b: d: i: s: a: O:`）。严格在
  两点上必须一致，否则测不出东西：
  1. 字符串声明长度与内容必须逐字节相符——长度不符是 PHP 反序列化最常见的
     畸形输入，报 `Error at offset N of M bytes`，偏移量与真实 PHP 一致；
  2. 类名只允许 `stdClass`（数据类），其他类名一律视为"需要加载应用类"→ 拒绝。
- **Java**：按 Java 对象序列化流规范读子集（`TC_OBJECT / TC_CLASSDESC /
  TC_STRING / TC_NULL / TC_BLOCKDATA / TC_ENDBLOCKDATA / TC_REFERENCE`），
  字段类型支持 `B C D F I J S Z L [`。魔数错、长度不足、类型码非法都抛
  `StreamCorruptedException` / `EOFException`，与 JVM 的报错形态一致
  （异常文本已用 JDK 24 实测对齐）。

三个解析器都**不执行任何用户可控代码**，也不访问文件系统或网络。
"""
from __future__ import annotations

import base64
import binascii
import io
import pickle
import re
import struct
from dataclasses import dataclass, field
from typing import Any, Optional

# =====================================================================  pickle


class _RestrictedUnpickler(pickle.Unpickler):
    """只允许基础类型的反序列化器：任何 `GLOBAL`/`REDUCE` gadget 一律拒绝。"""

    SAFE_BUILTINS = frozenset({"dict", "list", "tuple", "set", "str", "bytes",
                               "int", "float", "bool", "bytearray"})

    def find_class(self, module: str, name: str) -> Any:
        if module == "builtins" and name in self.SAFE_BUILTINS:
            return super().find_class(module, name)
        raise pickle.UnpicklingError(f"拒绝反序列化全局对象 {module}.{name}")


def load_pickle(data: bytes) -> Any:
    """解析 pickle 流；gadget 与畸形输入都会抛 `pickle.UnpicklingError`。"""
    return _RestrictedUnpickler(io.BytesIO(data)).load()


# ========================================================================  PHP


class PhpUnserializeError(ValueError):
    """`unserialize()` 的失败形态：带偏移量，与真实 PHP 警告同构。"""

    def __init__(self, offset: int, total: int, reason: str):
        self.offset = offset
        self.total = total
        self.reason = reason
        super().__init__(
            f"unserialize(): Error at offset {offset} of {total} bytes ({reason})")


# 允许实例化的类名：只有数据类。真实应用会在这里加载自己的类，
# 那属于"应用的类路径"，靶场不模拟，一律拒绝（宁可漏报不误判）。
PHP_DATA_CLASSES = frozenset({"stdclass"})


class _PhpReader:
    def __init__(self, text: str):
        self.text = text
        self.i = 0
        self.total = len(text)

    # -- 基础读取 ------------------------------------------------------
    def _fail(self, reason: str) -> None:
        raise PhpUnserializeError(self.i, self.total, reason)

    def _peek(self) -> str:
        if self.i >= self.total:
            self._fail("unexpected end of input")
        return self.text[self.i]

    def expect(self, ch: str) -> None:
        if self._peek() != ch:
            self._fail(f"expected {ch!r}, got {self._peek()!r}")
        self.i += 1

    def read_until(self, ch: str) -> str:
        end = self.text.find(ch, self.i)
        if end < 0:
            self._fail(f"expected {ch!r}")
        chunk = self.text[self.i:end]
        self.i = end + 1
        return chunk

    def read_int(self, terminator: str = ";") -> int:
        """读 `:<整数><终止符>`。

        PHP 的整数终止符不统一：取值（`i:42;`、`b:1;`）用 `;`，长度
        （`s:7:"…"`、`a:2:{`、`O:8:"…":1:{`）用 `:`。写死成一种会把合法流
        全部判失败——而"合法流被判失败"看起来完全像检测器的缺陷。
        """
        self.expect(":")
        start = self.i
        end = start
        while end < self.total and self.text[end] in "+-0123456789":
            end += 1
        raw = self.text[start:end]
        if not re.fullmatch(r"[-+]?\d+", raw):
            self.i = start
            self._fail(f"invalid integer {raw!r}")
        self.i = end
        self.expect(terminator)
        return int(raw)

    # -- 取值 ----------------------------------------------------------
    def value(self) -> Any:
        kind = self._peek()
        if kind == "N":
            self.i += 1
            self.expect(";")
            return None
        if kind == "b":
            self.i += 1
            return bool(self.read_int())
        if kind == "i":
            self.i += 1
            return self.read_int()
        if kind == "d":
            self.i += 1
            self.expect(":")
            raw = self.read_until(";")
            try:
                return float(raw)
            except ValueError:
                self._fail(f"invalid float {raw!r}")
        if kind == "s":
            self.i += 1
            return self._string()
        if kind == "a":
            self.i += 1
            return self._array()
        if kind == "O":
            self.i += 1
            return self._object()
        self._fail(f"unknown type {kind!r}")

    def _string(self) -> str:
        length = self.read_int(":")
        self.expect('"')
        if length < 0:
            self._fail("negative string length")
        # 长度越界：真实 PHP 会在读满之前碰到结尾，报 offset 错
        if self.i + length > self.total:
            self._fail("string length exceeds payload")
        chunk = self.text[self.i:self.i + length]
        self.i += length
        # 长度与内容必须严格对齐——多声明一个字符就会在这里错位
        self.expect('"')
        self.expect(";")
        return chunk

    def _array(self) -> dict:
        count = self.read_int(":")
        self.expect("{")
        out: dict = {}
        for _ in range(count):
            key = self.value()
            out[key] = self.value()
        self.expect("}")
        return out

    def _object(self) -> dict:
        name_len = self.read_int(":")
        self.expect('"')
        class_name = self.text[self.i:self.i + name_len]
        self.i += name_len
        self.expect('"')
        if class_name.lower() not in PHP_DATA_CLASSES:
            self._fail(f"class {class_name} not autoloadable (只允许数据类)")
        count = self.read_int(":")
        self.expect("{")
        props: dict = {}
        for _ in range(count):
            key = self.value()
            props[key] = self.value()
        self.expect("}")
        # stdClass 的属性就是对象内容，转成 dict 供站点取值
        return {"__class__": class_name, **props}


def load_php(data: str) -> Any:
    reader = _PhpReader(data)
    value = reader.value()
    if reader.i != reader.total:
        raise PhpUnserializeError(reader.i, reader.total, "trailing data after value")
    return value


# ======================================================================= Java
STREAM_MAGIC = 0xACED
STREAM_VERSION = 5

TC_NULL = 0x70
TC_REFERENCE = 0x71
TC_CLASSDESC = 0x72
TC_OBJECT = 0x73
TC_STRING = 0x74
TC_ARRAY = 0x75
TC_CLASS = 0x76
TC_BLOCKDATA = 0x77
TC_ENDBLOCKDATA = 0x78
TC_RESET = 0x79
TC_BLOCKDATALONG = 0x7A
TC_EXCEPTION = 0x7B
TC_LONGSTRING = 0x7C
TC_PROXYCLASSDESC = 0x7D
TC_ENUM = 0x7E

SC_WRITE_METHOD = 0x01
SC_SERIALIZABLE = 0x02
SC_EXTERNALIZABLE = 0x04

BASE_HANDLE = 0x7E0000

_PRIMITIVE_SIZES = {"B": 1, "C": 2, "D": 8, "F": 4, "I": 4, "J": 8, "S": 2, "Z": 1}


class JavaStreamError(Exception):
    """Java 流的解析失败；`kind` 对应真实异常类名，直接拼进站点响应。"""

    def __init__(self, kind: str, message: str = ""):
        self.kind = kind
        self.message = message
        detail = f": {message}" if message else ""
        super().__init__(f"java.io.{kind}{detail}")


@dataclass
class JavaObject:
    class_name: str
    fields: dict[str, Any] = field(default_factory=dict)
    # SC_WRITE_METHOD 的自定义数据：按出现顺序保存块数据（bytes）与对象
    custom: list[Any] = field(default_factory=list)

    def as_mapping(self) -> dict:
        """把常见容器类还原成 dict；其余类只暴露类名与字段。"""
        if self.class_name in ("java.util.HashMap", "java.util.LinkedHashMap",
                               "java.util.Hashtable", "java.util.TreeMap"):
            strings = [item for item in self.custom if not isinstance(item, bytes)]
            mapping = {}
            for index in range(0, len(strings) - 1, 2):
                mapping[strings[index]] = strings[index + 1]
            return {"__class__": self.class_name, **mapping}
        return {"__class__": self.class_name, **self.fields}


class _JavaReader:
    def __init__(self, data: bytes):
        self.data = data
        self.i = 0

    def read(self, n: int) -> bytes:
        if self.i + n > len(self.data):
            raise JavaStreamError("EOFException")
        chunk = self.data[self.i:self.i + n]
        self.i += n
        return chunk

    def u1(self) -> int:
        return self.read(1)[0]

    def u2(self) -> int:
        return struct.unpack(">H", self.read(2))[0]

    def u4(self) -> int:
        return struct.unpack(">I", self.read(4))[0]

    def u8(self) -> int:
        return struct.unpack(">Q", self.read(8))[0]

    def utf(self) -> str:
        length = self.u2()
        return self.read(length).decode("utf-8", errors="replace")

    def stream(self) -> Any:
        magic = self.u2()
        version = self.u2()
        if magic != STREAM_MAGIC or version != STREAM_VERSION:
            raise JavaStreamError(
                "StreamCorruptedException",
                f"invalid stream header: {self.data[:4].hex().upper()}")
        return self.content()

    def content(self) -> Any:
        tc = self.u1()
        if tc == TC_NULL:
            return None
        if tc == TC_REFERENCE:
            return f"<ref {self.u4():#x}>"
        if tc == TC_STRING:
            return self.utf()
        if tc == TC_OBJECT:
            return self.obj()
        if tc == TC_BLOCKDATA:
            return self.read(self.u1())
        if tc == TC_BLOCKDATALONG:
            return self.read(self.u4())
        if tc == TC_ENDBLOCKDATA:
            return _END
        if tc in (TC_ARRAY, TC_ENUM, TC_CLASS, TC_PROXYCLASSDESC):
            raise JavaStreamError(
                "StreamCorruptedException", f"unsupported type code {tc:#x}")
        raise JavaStreamError(
            "StreamCorruptedException", f"invalid type code: {tc:02X}")

    def obj(self) -> JavaObject:
        tc = self.u1()
        if tc != TC_CLASSDESC:
            # 同一类的第二个对象会用 TC_REFERENCE 引用已定义的描述符。
            # 子集只支持单对象流（本项目的探测载荷就是单对象），遇到引用
            # 如实报不支持，而不是猜一个描述符继续读——猜错会把合法流判成损坏流。
            raise JavaStreamError(
                "StreamCorruptedException",
                f"expected TC_CLASSDESC, got {tc:#04x}（本子集不支持共享描述符）")
        descriptor = self.class_desc()
        record = JavaObject(class_name=descriptor["name"])
        self.class_data(descriptor, record)
        return record

    def class_desc(self) -> dict:
        name = self.utf()
        self.u8()                       # serialVersionUID：只在 JVM 侧校验，这里记下不用
        flags = self.u1()
        field_count = self.u2()
        descriptors = []
        for _ in range(field_count):
            typecode = chr(self.u1())
            fname = self.utf()
            if typecode in ("L", "["):
                if self.u1() != TC_STRING:
                    raise JavaStreamError(
                        "StreamCorruptedException", "field type is not a string")
                self.utf()              # 字段的类名，本子集不解引用
            elif typecode not in _PRIMITIVE_SIZES:
                raise JavaStreamError(
                    "InvalidClassException",
                    f"{name}; invalid descriptor for field {fname}")
            descriptors.append((typecode, fname))
        while self.content() is not _END:      # 类注解
            pass
        parent = self.class_desc() if self._peek() == TC_CLASSDESC else None
        if parent is None and self._peek() == TC_NULL:
            self.i += 1
        return {"name": name, "flags": flags, "fields": descriptors,
                "parent": parent}

    def _peek(self) -> int:
        return self.data[self.i] if self.i < len(self.data) else 0

    def class_data(self, descriptor: dict, record: JavaObject) -> None:
        # 父类字段先写（Java 序列化规定父类在前）
        if descriptor["parent"]:
            self.class_data(descriptor["parent"], record)
        if descriptor["flags"] & SC_SERIALIZABLE:
            for typecode, fname in descriptor["fields"]:
                record.fields[fname] = self._field(typecode)
        if descriptor["flags"] & SC_WRITE_METHOD:
            while True:
                item = self.content()
                if item is _END:
                    break
                record.custom.append(item)

    def _field(self, typecode: str) -> Any:
        if typecode == "B":
            return struct.unpack(">b", self.read(1))[0]
        if typecode == "Z":
            return self.read(1)[0] != 0
        if typecode == "C":
            return chr(self.u2())
        if typecode == "S":
            return struct.unpack(">h", self.read(2))[0]
        if typecode == "I":
            return struct.unpack(">i", self.read(4))[0]
        if typecode == "J":
            return struct.unpack(">q", self.read(8))[0]
        if typecode == "F":
            return struct.unpack(">f", self.read(4))[0]
        if typecode == "D":
            return struct.unpack(">d", self.read(8))[0]
        return self.content()


class _End:
    """TC_ENDBLOCKDATA 的哨兵值（用对象身份比较，避免与数据混淆）。"""


_END = _End()


def load_java(data: bytes) -> Any:
    """读一个 Java 序列化流，返回顶层对象的映射表示。

    顶层不是 `TC_OBJECT`（例如只是一段字符串）时抛流异常，而不是让
    `AttributeError` 冒到站点层——后者会被站点当成"未知故障"，也就失去了
    "该语言解析器报错"这个判据。
    """
    top = _JavaReader(data).stream()
    if not isinstance(top, JavaObject):
        raise JavaStreamError(
            "StreamCorruptedException",
            f"top-level content is not TC_OBJECT (got {type(top).__name__})")
    return top.as_mapping()


# ============================================================== 格式识别


def sniff(data: str) -> Optional[str]:
    """按格式签名判断这是哪种序列化流；认不出返回 None。

    真实网关通常只配一种格式，但靶场用一个 `deserialize` 参数同时表达三种，
    所以按签名分流——分流本身也必须基于**格式特征**（魔数、类型前缀），
    而不是"载荷里有没有 wvxss7k"。
    """
    text = (data or "").strip()
    if not text:
        return None
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        raw = b""
    if raw[:2] == b"\xac\xed":
        return "java-serialization"
    if text[:1] in ("(", "\x80"):
        return "python-pickle"
    if text.startswith("N;") or (text[:1] in "abisOd" and ":" in text[:3]):
        return "php-serialize"
    return None
