"""离线靶场：不依赖 Docker 的可复现真值来源（见 `eval/truth-set.md`）。"""
from webvuln.lab.target import LabServer, serve
from webvuln.lab.truth import BASE_PARAMS, BENCHMARK, EXPECTED, TRUTH_ENTRIES

__all__ = [
    "BASE_PARAMS", "BENCHMARK", "EXPECTED", "LabServer", "TRUTH_ENTRIES", "serve",
]
