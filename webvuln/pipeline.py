"""应用层兼容垫片：v0.2.0 的 `Pipeline` 现在叫 `ScanService`。

保留本模块是为了不让外部调用方（脚本、教学材料、旧分支）因为一次重命名而崩掉。
新代码请直接用 `webvuln.application.scan_service.ScanService`。
"""
from webvuln.application.scan_service import (  # noqa: F401
    STATUS_FAILED, STATUS_FINISHED, STATUS_INCOMPLETE, STATUS_RUNNING,
    STATUS_STOPPED_BUDGET, ScanService,
)

Pipeline = ScanService

__all__ = ["Pipeline", "ScanService", "STATUS_FAILED", "STATUS_FINISHED",
           "STATUS_INCOMPLETE", "STATUS_RUNNING", "STATUS_STOPPED_BUDGET"]
