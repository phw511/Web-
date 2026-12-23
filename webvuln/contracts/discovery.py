"""站点发现契约：把"攻击面从哪来"从检测器里独立出来。

为什么不放在检测器里：检测器只该回答"这个参数有没有洞"，不该同时负责
"这个站有哪些页面、哪些参数"。v1.0.2 之前扫描面等于注册时手填的
base_params，既没有爬链接也没有提取表单——这是扫描器与验证器之间
最大的能力差距。把发现独立成一层后：

- 爬虫只做发现，产出 DiscoverResult（端点 + 参数 + 来源），不判漏洞；
- 检测器消费发现结果，逐个端点跑探测，不关心端点是怎么被找到的；
- 应用层编排两者，组合根决定用真爬虫还是空实现（离线测试可注入 NullDiscoverer）。

**出口依赖的注入位置**：爬虫在组合根构造时拿到 EgressGateway 并持有它，
契约方法签名只有 `discover(target)`。这样应用层不需要认识网关，也不违反
"application 只依赖 contracts"的架构守卫。
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

from webvuln.models.schemas import HttpSpec

if TYPE_CHECKING:
    from webvuln.models.schemas import TargetRegistration


class DiscoveredEndpoint:
    """一个被发现的端点：URL + 从链接查询串/表单字段提取的参数。

    `source` 记录发现来源（seed / link / form），让证据层能回答"这个
    端点是手填的还是爬出来的"；`depth` 是距种子页的跳数，便于审计爬取
    范围是否越界。
    """

    def __init__(
        self,
        url: str,
        params: dict[str, str],
        source: str = "seed",
        depth: int = 0,
        form_method: str = "GET",
        id_hints: list[str] | tuple[str, ...] = (),
    ):
        self.url = url
        self.params = dict(params)
        self.source = source
        self.depth = depth
        self.form_method = form_method
        # v1.1.10：清单说明/请求模板里解析出的对象编号提示（进程内元数据）。
        self.id_hints = tuple(str(h) for h in id_hints if str(h).strip())

    def to_spec(self) -> HttpSpec:
        return HttpSpec(url=self.url, params=dict(self.params),
                        method=self.form_method)

    def to_dict(self) -> dict:
        return {
            "url": self.url, "params": dict(self.params),
            "source": self.source, "depth": self.depth,
            "form_method": self.form_method,
            "id_hints": list(self.id_hints),
        }


class DiscoveryContract(ABC):
    """站点发现的可替换接口。应用层只依赖它，不认识具体爬虫实现。"""

    @abstractmethod
    def discover(self, target: "TargetRegistration") -> list[DiscoveredEndpoint]:
        """返回授权范围内的端点列表（至少包含种子端点）。

        实现必须保证：所有请求经构造时注入的 gateway.send()；不访问 scope
        外路径；受页数/深度上限约束；单个端点失败不影响其余端点。
        """


class CatalogEndpointSource(ABC):
    """导入过公开清单的目标，扫描面来自清单样本而不是爬虫（v1.1.8）。

    为什么要单列契约：实验口径是"一次运行 = 一个样本"，第三方还会在两次运行
    之间做受控恢复。若沿用爬虫顺手扩展的扫描面，一次运行会同时打到 40 个端点，
    既跑不完 300 秒预算，也让"哪个样本漏报"无法归因。
    """

    @abstractmethod
    def endpoints_for(self, target: "TargetRegistration",
                      sample_ids: list[str] | None = None) -> list[DiscoveredEndpoint]:
        """按样本编号取端点；`sample_ids` 为空表示取该目标登记的全部样本。"""
