#!/usr/bin/env python3
"""重新生成 `webvuln/contracts/deser.py` 里的 Java 序列化常量的**校验脚本**。

Java 序列化流不是能手搓的东西：类描述符、serialVersionUID、字段表、块数据
任何一处写错，流就只是"看起来像"。所以常量是用 `ObjectOutputStream` 生成、
再用 `ObjectInputStream` 回环验证的，本脚本把这一步固化下来，供复核时重跑。

用法（需要 JDK，`java`/`javac` 在 PATH 上）：

    python scripts/gen_java_deser.py            # 生成并回环验证，打印十六进制
    python scripts/gen_java_deser.py --check    # 与源码里的常量比对，不一致则退出码 1

脚本不修改源码，只输出结果：常量改了要人来看，不该由脚本顺手覆盖。
"""
from __future__ import annotations

import argparse
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

JAVA_SOURCE = """
import java.io.*;
import java.util.*;

public class GenDeser {
    public static void main(String[] args) throws Exception {
        Map<String, String> m = new HashMap<>();
        m.put("wvxss7k", "deser-ok");
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(bo);
        oos.writeObject(m);
        oos.close();
        byte[] b = bo.toByteArray();
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02x", x & 0xff));
        System.out.println("HEX=" + sb);
        Object o = new ObjectInputStream(new ByteArrayInputStream(b)).readObject();
        System.out.println("ROUNDTRIP=" + o + " CLASS=" + o.getClass().getName());
    }
}
"""

CONSTANT = pathlib.Path("webvuln/contracts/deser.py")


def build_hex() -> str:
    if not (shutil.which("java") and shutil.which("javac")):
        raise SystemExit("未找到 JDK：本脚本需要 javac/java 才能生成可信的序列化流")
    with tempfile.TemporaryDirectory() as tmp:
        src = pathlib.Path(tmp) / "GenDeser.java"
        src.write_text(JAVA_SOURCE, encoding="utf-8")
        subprocess.run(["javac", str(src)], check=True, cwd=tmp)
        out = subprocess.run(["java", "-cp", tmp, "GenDeser"], check=True,
                             cwd=tmp, capture_output=True, text=True).stdout
    hex_line = next(line for line in out.splitlines() if line.startswith("HEX="))
    roundtrip = next(line for line in out.splitlines() if line.startswith("ROUNDTRIP="))
    if "ROUNDTRIP={wvxss7k=deser-ok}" not in roundtrip:
        raise SystemExit(f"回环验证失败：{roundtrip}")
    return hex_line[len("HEX="):]


def constant_from_source() -> str:
    """把源码里 `JAVA_VALID_HEX` 的拼接片段还原成一段连续十六进制。"""
    text = CONSTANT.read_text(encoding="utf-8")
    block = re.search(r"JAVA_VALID_HEX = \((.+?)\)", text, re.S)
    if block is None:
        raise SystemExit("源码里找不到 JAVA_VALID_HEX")
    parts = re.findall(r'"([0-9a-fA-F]+)"', block.group(1))
    return "".join(parts).lower()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="与源码常量比对，不一致时退出码 1")
    args = parser.parse_args()

    generated = build_hex()
    if args.check:
        current = constant_from_source()
        if generated != current:
            print("不一致：JDK 生成的流与源码常量不同")
            print(f"  JDK : {generated}")
            print(f"  源码: {current}")
            return 1
        print(f"一致：{len(generated) // 2} 字节，且回环验证通过")
        return 0

    print(f"HEX={generated}")
    print(f"LEN={len(generated) // 2}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
