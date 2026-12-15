from webvuln.evidence.store import FileEvidenceStore


def test_chain_append_and_verify(container):
    s: FileEvidenceStore = container.evidence
    s.append("scan-1", "scan_start", {"a": 1})
    s.append("scan-1", "decision", {"b": 2})
    assert s.verify() is True
    assert s.verify_scan("scan-1") is True


def test_tamper_detected(container):
    s: FileEvidenceStore = container.evidence
    s.append("scan-1", "scan_start", {"a": 1})
    with open(s.chain_path, "r+", encoding="utf-8") as f:
        content = f.read()
        # 篡改链上明文字段（kind）：container 默认已开启证据加密，载荷是密文，
        # 不再固定去改明文 "a":1；改 kind 在加密/明文两种模式下都能验证哈希检测。
        tampered = content.replace('"scan_start"', '"scan_tampered"')
        assert tampered != content, "测试前提：链文件中应包含 kind=scan_start"
        f.seek(0)
        f.truncate()
        f.write(tampered)
    assert s.verify() is False
