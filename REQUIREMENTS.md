# ID-CELL 项目与需求梳理

设备厂商只需声明能力并接入实际读写函数，使用方只需声明对数据或动作的要求。**验收的关键是换一台满足同样要求的设备，主机仍能自动绑定、正确读写，异常时给出可解释的结果并按约定回落。** 主机无需为新型号增加专用分支。

[协议正文](id-cell-protocol-scope/id-cell-protocol-scope.html)是规范依据。本文按接入过程组织需求和验收建议，[逐条索引](REQUIREMENTS.csv)用于筛选原文、指标、验收方法和关联场景。文档版本为 v0.12，当前 Rust 与 C 在线帧版本为 v0.11（`0x0B`），v1 是发布目标。

## 谁需要什么

| 使用场景（[§02](id-cell-protocol-scope/id-cell-protocol-scope.html#sec-02)） | 成功条件 | 失败时观察什么 |
| --- | --- | --- |
| S1 机器人更换夹爪 | 主机按力反馈、方向、单位和周期接入替代设备 | 描述不完整时停止匹配，不使用残缺信息 |
| S2 工位更换传感器 | 配置需求即可换型，能解释每个候选为何合适 | 单位不可转换、精度不足、量程只部分重合时列出未满足项 |
| S3 两个控制器操作同一输出 | 同一资源同一时刻只有一个有效写入者 | 交接完成前拒绝新写，旧租约失效后拒绝旧写，输出不变 |
| S4 跨厂商或跨组织连接 | 双方能解释量值、来源与权限，代理逐跳判断授权 | 不因转发继承上游写权限，拒绝能定位到对象和权限差异 |
| S5 拔线或设备失联 | 数据过期可见，租约释放，按本地契约逐点回落 | 旧值不冒充新样本，只有显式允许 hold 的点可保持输出 |

同一设备可以在不同绑定中兼任提供方和需求方。仲裁域管资源所有权。注册表负责身份与凭证信任，设备本地注册能力点无需把业务交给中心服务。编排层使用契约，控制策略、业务流程、界面和主备切换留在[应用示例](APPLICATION_EXAMPLES.md)。Rust 的 `measured_object` 是安装配置，v0.11 帧不会把这个名称传给 C 设备。

## 从注册到提供

以[水温点](id-cell-lab/scenarios/capability_read.json)为例。传感器在 `2/0` 声明 `temperature / Cel / f64`、量程 −20 到 100 °C、生产周期 20 ms。读者要求覆盖 0 到 90 °C，希望 100 ms 读一次，500 ms 过期。链路最短周期 1 ms，双方应得到 `max(20, 100, 1) = 100 ms`。读到 25 °C 后，还要知道样本来自谁、何时产生、质量如何、是否过期。

| 环节 | 接入方要做什么 | 可复查的证据 |
| --- | --- | --- |
| 注册能力 | 提供方在 `caps` 或 `idcell_node_register_capability` 声明点。设备内以 `(index, sub)` 判重，拒绝保留点。设备类型单独注册，可省略 | [C 读示例](id-cell-refimpl/examples/capability.c)和[注册测试](id-cell-refimpl/tests/selftest.c)检查重复、保留点和版本变化 |
| 接入实际数据 | Rust 用 `values` 模拟采样。C 通过 `idcell_node_set_value_source` 提供值、采样时间和来源，另接质量回调。没有数据源时不伪造读数 | C 回环观察 25 GOOD 和 25.5 UNCERTAIN。Rust 检查读值、质量和新鲜度 |
| 注册需求 | 需求方用 `reqs` 或 `idcell_node_register_requirement` 指定语义和约束，不依赖提供方先上线，不以 DID 指定型号 | [按点号匹配](id-cell-lab/scenarios/match_index.json)、[约束匹配](id-cell-lab/scenarios/match_constraints.json)、[无匹配](id-cell-lab/scenarios/match_nomatch.json) |
| 接入并绑定 | 接好传输，C 应用循环调用 `idcell_node_poll`。协议负责发现、描述、匹配、协商、鉴权、绑定。公共视图完整才匹配，授权视图校验后才绑定。逐点确定单位、类型、周期、权限和失效动作 | [周期拒绝](id-cell-lab/scenarios/negotiate_reject.json)和[设备契约测试](id-cell-lab/crates/idcell-scenario/tests/device_contracts.rs)可检查失败后没有可用绑定 |
| 读与事件 | 区分周期读、按需读和变化事件。时间戳表示真实采样时刻，质量、来源与新鲜度分别判断 | [EDGE](id-cell-lab/scenarios/capability_event.json)观察 25 → 30 → 25，稳定时不重复。[综合场景](id-cell-lab/scenarios/capability.json)另测保持、查询和换算 |
| 计算能力 | 节点同时声明输入需求和输出能力，应用明确计算规则，协议按描述匹配来源 | [露点场景](id-cell-lab/scenarios/dew_point.json)区分同号的房间和电池温度。显示端按 `purpose=dew_point` 匹配且省略提供方和点号。[专项测试](id-cell-lab/crates/idcell-scenario/tests/dew_point.rs)检查独立启动中更换 DID 与点号，以及缺失、异常、过期和恢复 |
| 写与命令 | 提供方接 `idcell_node_set_setter`。需求方持有效令牌、携带意图发起写，等异步结果后核实实际值。命令的受理与完成也分开判断 | [C 写示例](id-cell-refimpl/examples/capability_write.c)无 setter 返回 E_NODEV，写 50 成功，写 150 返回 E_RANGE 且仍为 50。[C 命令示例](id-cell-refimpl/examples/capability_command.c)和[命令场景](id-cell-lab/scenarios/command_flow.json)检查 ACK、DONE、执行耗时和失败原因 |
| 运行与退出 | 分开处理心跳、样本过期、写租约到期。失联按本地契约处置，恢复后复核上下文是否有效 | [主动失效](id-cell-lab/scenarios/stale_notify.json)、[链路隔离](id-cell-lab/scenarios/partition.json)、[租约冲突](id-cell-lab/scenarios/lease_conflict.json) |

## 用途匹配的验收条件

本轮补充既有匹配需求的具体用例，原始需求编号和条数保持不变。

- 能力与需求可声明 `purpose`。需求指定用途时，缺失或不同用途的候选必须排除，即使量种、单位和数值范围均满足。
- 显示端只声明房间露点及读取约束。在两次独立启动中改变计算节点 DID、名称和输出点号，需求编码保持一致，并读到相同推导结果。
- [运行中换机](id-cell-lab/scenarios/dew_point_replace.json)覆盖已登记的替代节点。收到离线通知或心跳超时后，显示端重新发现并绑定不同 DID 和点号的露点来源。[时序测试](id-cell-lab/crates/idcell-scenario/tests/dew_point.rs)检查需求编码不变、旧读数过期、迟到应答隔离及异房间替代节点被拒绝。实机和未登记设备接入仍待验证。
- `measured_object` 继续作为本地安装约束。用途相同、房间不同也不能绑定。单凭温度单位或显示名称不能推断用途。
- Rust 和 C 均检查用途的合法长度、字符、重复字段及公开与授权描述。C 完整绑定链路等待已校验公开描述，Rust 客户端与 C 提供方会话验证 `setpoint` 和 `restore` 的选择。
- 带用途描述需要两端支持扩展。未标用途的旧编码保持原样，旧严格校验器及冻结的 Python 模型不能据此声称支持用途匹配。计算算法继续由应用明确配置。

## 需求范围与证据

[§11](id-cell-protocol-scope/id-cell-protocol-scope.html#sec-11)规定 v1 基线为 CL-1 数据点和 CL-2 协商绑定。OFFLINE、STALE 与失效声明属于基础安全。CL-3 是协同扩展，休眠、转发、可靠组播和单跳时延测绘等按声明的 profile 验收。[§23](id-cell-protocol-scope/id-cell-protocol-scope.html#sec-23)对应的 FR-074 至 FR-077 约束 SDK 或工具，FR-078 的异步写结果可由对端观察。评审时先确定角色、等级和启用的功能，再看强制性。

| 原始需求 | 条数 | MUST | SHOULD | MAY | 混合 | 有场景标注 | 无场景标注 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [功能 FR](id-cell-protocol-scope/id-cell-protocol-scope.html#sec-05) | 112 | 106 | 4 | 2 | 0 | 47 | 65 |
| [非功能 NFR](id-cell-protocol-scope/id-cell-protocol-scope.html#sec-06) | 63 | 47 | 7 | 0 | 9 | 15 | 48 |
| [安全 SEC](id-cell-protocol-scope/id-cell-protocol-scope.html#sec-07) | 79 | 73 | 4 | 0 | 2 | 14 | 65 |
| 合计 | 254 | 226 | 15 | 2 | 11 | 76 | 178 |

索引按 §05–07 原表逐行提取，排除 [§12](id-cell-protocol-scope/id-cell-protocol-scope.html#sec-12) 重复引用的 9 行。混合条目保留原来的两个等级。62 个 JSON 场景中有 44 个填写了非空 `covers`，关联 76 个不同编号（29.9%）。其中纯 MUST 关联 73 条，另有 153 条纯 MUST 未标注。索引是本次快照，正文行号仅供定位，更新时按编号核对。断言类型按场景汇总，同一场景的断言可能服务于多个需求。

**场景关联率无法衡量合规度。** 例如 FR-074 可查 C 注册测试。反过来，周期拒绝场景标注了 FR-018，却没有在已绑定后冻结采样时钟来排除旧值重发。命令场景有 NFR-006、007 标签，帧计数和先后顺序无法证明 P99 时延达标。

## 实现进展与待验收项

以下顺序按误用风险和互通影响排列，属于工程建议。代码检查聚焦能力主线，未逐条审计所有实现。

| 顺序与需求 | 本次核对发现 | 最小验收用例 |
| --- | --- | --- |
| 1 质量与失效 SEC-069、FR-085、038、046 | [Rust 普通值接收](id-cell-lab/crates/idcell-engine/src/device/data.rs)和[C 数据接收](id-cell-refimpl/src/idcell_node2.c)缺失、未知或重复的质量码按 UNCERTAIN 处理。C 的标量读取仅返回有效期内的 GOOD 样本 | 同一读数分别带 GOOD、缺码和 BAD。缺码应为 UNCERTAIN 且不得用于独占控制，BAD 执行本地失效动作。冻结采样后观察过期，保留原来源 |
| 2 可写点声明 FR-009、034、035、078 | [写示例](id-cell-refimpl/examples/capability_write.c)声明可逆和 off。[注册入口](id-cell-refimpl/src/idcell_node.c)拒绝不可逆可写点及非法动作。C 初始化时零值等于合法的 off，授权描述符另验字段完整性。Rust 场景要求显式声明动作和可逆性 | 正例显式声明可逆和失效动作。反例分别用不可逆可写点、线上缺失失效字段，验证拒绝及点号。声明 brake 后断链查制动，拒写查实际输出不变 |
| 3 周期读与事件 FR-018、037、041 | 两端由消费方按契约周期发起 READ。水温场景检查稳定读数与零实时事件，EDGE 单独检查变化。C 发送采样时间，接收端忽略重复样本 | 固定值持续三个周期，抓到消费方周期 READ 和对应响应，无重复状态 EVENT。改变一次并重复投递同一事件，按来源与序号只生效一次。冻结时间戳不能续鲜 |
| 4 匹配与多方契约 FR-014、015、019、100 | [Rust 发现路径](id-cell-lab/crates/idcell-engine/src/device/discovery.rs)记录全部命中及依据，按需求顺序和点号选择。[Rust 契约](id-cell-lab/crates/idcell-engine/src/device.rs)支持同一点两个独立读者，每个会话仍只绑定一个点。C 的去重状态已移到各绑定点，`find_match` 仍取首个匹配 | 同设备两点均命中，交换声明顺序后仍返回完整候选与依据。两个读者按 50 和 100 ms 读同一点，在共同到期时都能取到样本，解绑一个不影响另一个 |
| 5 命令与诊断 FR-039、059 | [C 回环](id-cell-refimpl/examples/capability_command.c)验证 500 ms 执行、失败回放、编号冲突和过期。[契约测试](id-cell-lab/crates/idcell-scenario/tests/device_contracts.rs)验证错配回执、重复投递、拒绝后继续使用绑定、失去租约和迟到结果。[命令互通](id-cell-lab/crates/idcell-scenario/examples/command_compare.rs)验证预置绑定下的双向认证帧和 64 位编号。[完整会话示例](id-cell-lab/crates/idcell-scenario/examples/session_compare.rs)验证自动发现、双点绑定、越界拒绝与命令完成前后的实际读数 | 同一命令分别成功和失败，关联请求、ACK、DONE 与原因。另验越权、越界的结构化错误和无副作用 |
| 6 发布证据 FR-091、NFR-020、024、038、047 | [Rust/C 金样本](id-cell-lab/crates/idcell-core/tests/golden.rs)共享 8 条帧与 9 条描述符样本，后者覆盖三种视图的旧编码、用途和长度上限，独立编码对照固定字节并检查能力摘要。软件仿真、资源估算与历史测试记录各有适用范围 | 留存独立帧向量、跨实现行为记录、目标板 RAM 和 Flash 数据、真实拔链至动作时延、第三方按正文独立接入记录 |

SEC-069 的“重复发送旧值伪装刷新”已改为引用 FR-018。FR-034 约束写令牌和意图。

## 通信接口如何验收

[架构与接入约定](ARCHITECTURE.md)区分介质、交付方式、拓扑与约束。以下测试补充 JSON 场景证据，未计入场景的 `covers` 统计。

| 需求 | 当前可复查的行为 | 仍需验收 |
| --- | --- | --- |
| FR-076、SEC-063 | [C 自测](id-cell-refimpl/tests/selftest.c)区分默认与已声明画像，检查非法绑定和画像副本。[仿真输入检查](id-cell-lab/crates/idcell-scenario/tests/transport.rs)拒绝未知介质和非法拓扑 | 实机核对画像和代发范围，验证 Host 退出和越权代答时的端到端身份与可达性 |
| FR-016、FR-017 | [跨介质测试](id-cell-lab/crates/idcell-scenario/tests/transport.rs)比对五种链路上双方的周期。501 ms 超出 500 ms 时收到协商错误，无契约、无读数 | 对照完整错误体中的各项周期数值与可读理由 |
| FR-090 | [双读者测试](id-cell-lab/crates/idcell-scenario/tests/transport.rs)检查提供侧各自的周期与 MTU 预算。[MTU 场景](id-cell-lab/scenarios/mtu_negotiate.json)检查受限链路上的类型和单位 | 多点单帧容量、真实分段重组和 C 与 Rust 跨端一致性 |

## 在哪里开发和验证

- [协议正文](id-cell-protocol-scope/id-cell-protocol-scope.html#sec-09)定义线上语义，[§24](id-cell-protocol-scope/id-cell-protocol-scope.html#sec-24)查量与单位，[§25](id-cell-protocol-scope/id-cell-protocol-scope.html#sec-25)查生命周期及历史进展，[§26](id-cell-protocol-scope/id-cell-protocol-scope.html#sec-26)查可选时延测绘。
- [C 公共接口](id-cell-refimpl/include/idcell.h)面向设备开发者，[回环示例](id-cell-refimpl/examples/)演示最小接入，[线上帧测试](id-cell-refimpl/tests/selftest_wire.c)检查字节。新增能力时同时给出正常和拒绝路径。
- [Rust 工作区](id-cell-lab/crates/)中，idcell-core 负责编解码，idcell-engine 推进设备和链路，idcell-scenario 加载场景并检查断言，idcell-lab 提供命令行和可视化。[Python 仿真器](id-cell-sim/idcell_sim.py)保留用于早期差分对照。
- 在仓库根目录运行 `.\verify.ps1` 复查现有回归。进入 `id-cell-lab` 后执行 `cargo run -q --locked -p idcell-lab -- coverage scenarios --spec ../id-cell-protocol-scope/id-cell-protocol-scope.html` 查看当前场景标注。该命令只统计关联，不生成索引。

[§01 的发布判据](id-cell-protocol-scope/id-cell-protocol-scope.html#sec-01)还要求第三方能独立按正文实现、零专用代码接入、能力自描述、失效安全、跨介质语义一致、越权可诊断，以及从场景到里程碑的完整追溯。建议先让同一组读写、失效用例在 C 与 Rust 中得到一致结果，再以独立设备和真实链路验证发布判据。
