# ID-CELL 设备间通信协议

ID-CELL 的目标是让设备靠能力描述符自动接入。以水温采集为例，传感器声明能提供摄氏温度、每 20 ms 生产一次数据，应用声明需要每 50 ms 读一次、超过 500 ms 视为过期。双方据此匹配和协商，应用无需预先知道传感器型号。

[协议规格](id-cell-protocol-scope/id-cell-protocol-scope.html)列出 v1 的验收目标。当前 Rust 和 C 的帧版本是 **v0.11**（`0x0B`），Cargo 工作区的 `0.1.0` 是软件包版本。

[项目与需求梳理](REQUIREMENTS.md)按接入过程说明角色、验收条件和实现差距。[需求索引](REQUIREMENTS.csv)可按编号、强制性和关联场景筛选。

[架构与接入约定](ARCHITECTURE.md)说明通信接口、能力分类和协商规则。[SDK 传输接口](id-cell-protocol-scope/id-cell-protocol-scope.html#transport-profile)给出收发约定。可在仓库根目录执行 `cargo test --locked --manifest-path id-cell-lab/Cargo.toml -p idcell-scenario --test transport`，验证同一水温点在五种介质上的读数、拒绝条件和双读者隔离。

## 能力注册与提供

双方可以分别注册。提供方用 `caps` 声明能力点，用 `values` 提供仿真值。需求方用 `reqs` 描述需要的能力。C 端先注册描述符，再为读写操作接入对应回调。设备类型注册可选。

| 接入步骤 | 可运行示例 | 验证结果 |
| --- | --- | --- |
| 注册与读取 | [C 水温点](id-cell-refimpl/examples/capability.c) · [单点仿真](id-cell-lab/scenarios/capability_read.json) | 同一设备按 index/sub 判重。对端绑定 2/0，协商周期为 100 ms。缺少取值函数时不会收到虚构读数 |
| 写入与回执 | [C 温度设定值](id-cell-refimpl/examples/capability_write.c) · [越界写入仿真](id-cell-lab/scenarios/write_range.json) | 在各自的 0–100 量程内写入 50 成功，写入 150 被拒，实际值仍为 50 |
| 变化上报 | [EDGE 场景](id-cell-lab/scenarios/capability_event.json) | 依次收到 25、30、25 °C，共 3 次。稳定期间不重复上报 |
| 命令执行 | [C 电机回环](id-cell-refimpl/examples/capability_command.c) · [Rust 命令场景](id-cell-lab/scenarios/command_flow.json) | ACK 表示受理，DONE 携带最终结果。C 示例还验证重复请求、参数冲突和执行过期 |
| 计算并提供能力 | [露点仿真](id-cell-lab/scenarios/dew_point.json) · [时序验证](id-cell-lab/crates/idcell-scenario/tests/dew_point.rs) | 显示端按 `purpose=dew_point` 请求房间露点，无需指定提供方或点号。25 °C、相对湿度 60% 得到 16.693 °C，输入过期后停供，恢复后重新提供 |
| 综合能力语义 | [多点场景](id-cell-lab/scenarios/capability.json) | 覆盖触发、保持、按需查询、单位换算和断链回落 |

参阅[规范 §23.4](id-cell-protocol-scope/id-cell-protocol-scope.html#capability-example)和[设备契约测试](id-cell-lab/crates/idcell-scenario/tests/device_contracts.rs)。`value_quality` 断言检查接收质量，0、1、2 分别表示 GOOD、UNCERTAIN、BAD。C 端取值回调给出采样时间，质量回调独立提供质量。写入结果以异步回调为准。

C 水温读写示例采用内置的 `f64/Cel` 结构。电机示例在两端注册同一个百分比扩展结构，同时绑定 8/0 转速和 9/0 命令。启动耗时 500 ms，期间仍能每 100 ms 读取转速。水温示例用周期 READ 获取当前值，EDGE 示例只在变化时发 EVENT。仿真断言 `reads_rx` 统计收到的读响应，`events_rx` 统计实时事件，`values_rx` 统计二者之和。

**旧场景迁移**。能力和需求的 `kind` 必须一致。0 表示状态，1 表示事件，2 表示命令。读写设定值使用 `kind=0, dir=3`，变化上报的状态使用 `kind=0, trigger=1`。命令点用 `kind=2, dir=2`。场景动作和断言的字符串 `kind` 保持原样。

接入可写点时，C 端明确设置 `invertible = 1` 和 `fail_action`，JSON 场景明确填写 `"invertible": true` 和 `"fail_action"`。旧的可写场景缺少这两个字段时会报错。仿真动作 0、1、2 分别表示不自动调整、回到量程下限和归零，这些值属于仿真配置，不能直接当作 C 端的失效枚举。C 的 `idcell_node_read` 只返回保鲜期内质量为 GOOD 的缓存值，需要观察质量变化时使用数据回调。

业务用途可用可选字段 `purpose` 明确区分。普通气温、露点和温度设定值即使同属 `temperature / Cel`，也不会满足指定了其他用途的需求。用途采用双方共享的稳定标识，按字节精确比较。省略需求用途时保持原有匹配条件。参阅[字段编码与迁移边界](id-cell-protocol-scope/id-cell-protocol-scope.html#purpose-field)。

露点示例的房间对象仍由本地安装清单 `measured_object` 指定，计算公式由应用显式配置。[运行中换机场景](id-cell-lab/scenarios/dew_point_replace.json)让原计算节点在 1.5 秒时离线，预先登记的替代节点在 4.2 秒时上线。显示端保持原需求，自动从旧设备的 8/0 点转到新设备的 47/0 点。进入 `id-cell-lab` 运行 `cargo run --locked -p idcell-lab -- run scenarios/dew_point_replace.json --trace target/replace.jsonl` 查看发现、匹配和读数变化。

在 `id-cell-lab` 运行 `cargo run --locked -q -p idcell-scenario --example replacement_timing`，可复现[换机等待时间实验](id-cell-lab/crates/idcell-scenario/examples/replacement_timing.rs)并输出 CSV。沿用上述场景的 1 ms 回环链路和种子 42，改变替代设备的上电时刻。两列等待时间都从新设备上电算起，按仿真毫秒观测。

| 上电时刻（ms） | 等待显示端绑定（ms） | 等待首个有效露点（ms） |
| ---: | ---: | ---: |
| 1600 | 984 | 989 |
| 2400 | 184 | 189 |
| 2700 | 6313 | 6318 |
| 4200 | 4813 | 4818 |
| 8000 | 1013 | 1018 |
| 9200 | 16104 | 16109 |

有效读数须来自已绑定的新设备 47/0 点，质量正常、未过期、来源为推导，且与 16.693 °C 的偏差不超过 0.01 °C。实验还检查旧设备断电前的读数有效、恢复时旧读数已过期。每组最多观察 20 秒，超时标记为 `timeout`，缺失的时间留空，批次返回失败。表中六次观测用于比较上电时机对恢复速度的影响，不能据此推断实机时限。

带用途的描述符要求两端支持该扩展，冻结的 Python 模型尚未跟进。

## 第一次跑通

在仓库根目录运行 `cargo run --locked --manifest-path id-cell-lab/Cargo.toml -p idcell-lab -- run id-cell-lab/scenarios/capability_read.json`。运行 `.\verify.ps1` 可同时验证 C 回环和 Rust 仿真。

在仓库根目录打开 PowerShell。需要 Rust 稳定工具链、Cargo 和对应平台的链接器。四个 crate 只依赖工作区内的代码。

```powershell
Set-Location .\id-cell-lab
cargo run -p idcell-lab -- run scenarios/ideal.json
```

[ideal.json](id-cell-lab/scenarios/ideal.json) 用 4 秒虚拟时间验证 5 条断言。检查应用和传感器都进入 `active`，至少完成一次绑定，收到至少 20 个读数，最后读到的温度不低于 19 °C。

继续在 `id-cell-lab` 下执行以下命令。第一条把写入场景的帧轨迹保存到 JSONL，第二条启动交互界面。

```powershell
cargo run -p idcell-lab -- run scenarios/write.json --trace target/write-trace.jsonl --json
cargo run -p idcell-lab -- serve scenarios/ideal.json --port 8787 --speed 1
```

浏览器打开 [拓扑画布](http://127.0.0.1:8787/) 或 [旧版监控面板](http://127.0.0.1:8787/panel)。按 Ctrl+C 停止服务。请通过服务打开画布，介质目录由服务端从仿真引擎注入。服务只监听本机，页面由 Rust 编译时嵌入，修改 HTML 后需要重新编译。

## 从场景追到代码

协议按 **发现 → 描述 → 匹配 → 协商 → 鉴权 → 绑定** 建立会话。绑定后可以读数据、订阅事件或请求写入。写权限需要单独判断，匹配成功只表明双方能交换该数据。

| 要弄清的问题 | 入口 | 关注点 |
| --- | --- | --- |
| 规则在哪里定义 | [协议规格](id-cell-protocol-scope/id-cell-protocol-scope.html) | §01 验收条件，§08.1 六段流程，§18 权限，§23 SDK，§24 单位与类型，§25 生命周期 |
| 怎么启动一次仿真 | [idcell-lab/main.rs](id-cell-lab/crates/idcell-lab/src/main.rs) · [server.rs](id-cell-lab/crates/idcell-lab/src/server.rs) | `run` 批量验证时逐个运行场景，`serve` 交互调试，`coverage` 汇总需求编号 |
| 场景如何构建和判定 | [model.rs](id-cell-lab/crates/idcell-scenario/src/model.rs) · [runner.rs](id-cell-lab/crates/idcell-scenario/src/runner.rs) · [checks.rs](id-cell-lab/crates/idcell-scenario/src/checks.rs) | 加载 JSON、校验、构建 World、推进时间、按时注入故障、评估断言 |
| 设备为什么进入某个状态 | [device.rs](id-cell-lab/crates/idcell-engine/src/device.rs) · [world/](id-cell-lab/crates/idcell-engine/src/world/) | 从 `Device::tick` 和 `on_frame` 看会话转移，从 World 看调度、路由、总线和介质传播 |
| 报文字节如何解释 | [idcell-core](id-cell-lab/crates/idcell-core/src/lib.rs) | 帧、TLV、CRC16、HMAC、描述符、数值编码与单位换算 |
| 真设备如何接入 | [C 公开接口](id-cell-refimpl/include/idcell.h) · [传输适配器](id-cell-refimpl/include/idcell_transport.h) · [quickstart.c](id-cell-refimpl/examples/quickstart.c) | 注册能力与需求、绑定回调、接入回环或串口，周期调用 `idcell_node_poll` |
| 如何对照早期设计 | [Python 仿真器](id-cell-sim/idcell_sim.py) | 已冻结在 v0.11，仍供 C 侧部分差分测试使用。新场景放在 Rust 的 [scenarios/](id-cell-lab/scenarios/) |

建议在跑通水温采集后，再看两个场景。

- [write.json](id-cell-lab/scenarios/write.json) 中，持有租约的应用在 2 秒时请求把阀门开度设为 65%，访客在 2.6 秒时请求设为 10%。两次请求都发到链路上，断言要求同时出现成功和拒绝。C 侧的 `idcell_node_write` 返回成功表示本地已发出请求，最终结果看 `robot_on_write_result` 回调。
- [partition.json](id-cell-lab/scenarios/partition.json) 演示链路隔离、数据过期和恢复发现。对照 [stale_notify.json](id-cell-lab/scenarios/stale_notify.json)，可以区分等待超时和提供方主动报告数据失效。

## 区分同类测量点

[双温度点场景](id-cell-lab/scenarios/match_index.json) 中同一设备先声明 1 号环境温度（22 °C），再声明 2 号电池温度（42 °C）。监控端在需求条目中设置 `"index": 2`，画布中的对应输入框是“指定点号”。引擎会在发现和提供方复核时检查点号。找不到目标点时，其他温度点不能替代它。用 `contract` 断言的 `index` 和 `sub` 字段可以检查最终绑定。

省略需求点号或使用 65535 表示不限点号，0 是有效点号。点号由设备定义，多台设备可以使用相同编号。运行示例时在 `id-cell-lab` 下执行 `cargo run -p idcell-lab -- run scenarios/match_index.json`。

在 `id-cell-lab` 运行 `cargo run --locked -p idcell-lab -- run scenarios/match_index.json --trace target/match.jsonl`。查看 `match_rejected` 可知环境温度点的索引为 1，需求指定了 2。`match_candidate` 列出通过初筛的点，`match` 记录同一提供方内按需求声明顺序、点号、子点号升序提交复核的首个候选。权限由提供方复核，最终绑定结果看会话状态。每份 HELLO 最多记录 8 组拒绝详情，`match_rejected_more` 汇总其余数量，全部点仍参与筛选。

[跨设备温度场景](id-cell-lab/scenarios/match_object.json) 中，环境和电池传感器都使用 2 号点。在电池传感器的能力点和监控端的需求点上分别填写 `"measured_object": "battery-01"`。监控端会等待电池传感器上线，再接收 42 °C。运行 `cargo run -p idcell-lab -- run scenarios/match_object.json` 可以验证数据来源。

测量对象是 Rust 仿真平台的安装配置。场景加载时按设备 DID、点号、子号建立对应关系。名称去除首尾空白后区分大小写。省略需求侧字段可接受任意对象，指定后只接受对象相同且其他条件同时满足的点。换设备时把对象标识配置到新设备的对应点上。配置在本地生效，v0.11 报文和 C 设备不会自动传递该字段。多个设备可为同一对象提供读数，联动规则可以指定来源优先顺序。

主备切换、控制目标过期和输出限速的配置见[可选应用示例](APPLICATION_EXAMPLES.md)。

## 调试场景时间线

命令行、Web 播放和单步共用 [ScenarioRunner](id-cell-lab/crates/idcell-scenario/src/runner.rs)。同一毫秒先处理引擎中已到期的事件，再按场景文件中的顺序注入定时操作。结束时刻仍结算引擎事件，定时操作只在结束之前执行。每次点击“步进”处理一个引擎事件或一条定时操作，因此连续两次步进可能显示相同的时间。

如果定时操作失败，命令行返回错误，Web 暂停并显示失败时间、操作和原因。继续或步进会重试失败的操作。重置从头运行原场景，修正配置后重新应用场景即可替换旧时间线。可用 [时间线测试](id-cell-lab/crates/idcell-scenario/tests/timeline.rs) 检查分段播放、单步与重置行为。

## 设备行为排查

从 [Device](id-cell-lab/crates/idcell-engine/src/device.rs) 的 `tick` 看周期任务顺序，从 `on_frame_inner` 看收到的帧分发给哪个处理函数。各模块通过同一个 Device 读写状态。

| 现象 | 代码入口 | 检查内容 |
| --- | --- | --- |
| 找不到设备或能力点 | [discovery.rs](id-cell-lab/crates/idcell-engine/src/device/discovery.rs) · [matching.rs](id-cell-lab/crates/idcell-engine/src/device/matching.rs) | 发现退避、描述符分片、候选筛选和约束复核 |
| 已有候选设备，绑定没有完成 | [negotiation.rs](id-cell-lab/crates/idcell-engine/src/device/negotiation.rs) · [auth.rs](id-cell-lab/crates/idcell-engine/src/device/auth.rs) · [binding.rs](id-cell-lab/crates/idcell-engine/src/device/binding.rs) | 协商周期与 MTU、会话鉴权、绑定提交与恢复 |
| 运行中断链或数据过期 | [session.rs](id-cell-lab/crates/idcell-engine/src/device/session.rs) · [data.rs](id-cell-lab/crates/idcell-engine/src/device/data.rs) | 心跳、重试、订阅、质量变化和历史补发 |
| 写入被拒或命令没有结束 | [control.rs](id-cell-lab/crates/idcell-engine/src/device/control.rs) · [commands.rs](id-cell-lab/crates/idcell-engine/src/device/commands.rs) | 租约、抢占、失效保护、配置与命令结果 |
| 查询或组播应答不全 | [query.rs](id-cell-lab/crates/idcell-engine/src/device/query.rs) · [group.rs](id-cell-lab/crates/idcell-engine/src/device/group.rs) | 应答收集、成员状态与超时 |
| 仿真值或执行器运动异常 | [simulation.rs](id-cell-lab/crates/idcell-engine/src/device/simulation.rs) | 采样、执行器运动、告警与联动规则 |

在 `id-cell-lab` 下执行 `cargo test -p idcell-scenario --test device_contracts`，可单独运行[设备契约测试](id-cell-lab/crates/idcell-scenario/tests/device_contracts.rs)。测试读取运行中和结束时的设备状态，检查断链恢复前后的绑定号、重协商后的发布周期、协商拒绝原因以及写入被拒后的阀门开度。

## 验证改动

在仓库根目录使用 Windows PowerShell 运行 [`./verify.ps1`](verify.ps1)，一次执行 Rust 工作区测试、全部 JSON 场景、C 示例与自测、金样本、Rust/C 选源对比、双向命令帧互通和从发现到读写的会话验证。需要 Cargo 和 C99 编译器，本地验证使用 Python 的 ziglang 包。脚本在临时目录编译 C，结束后清理该目录。设置了 `CARGO_TARGET_DIR` 时复用该目录中的 Rust 构建缓存。

在 `id-cell-lab` 下分别执行工作区测试、需求对照和场景回归。直接运行已编译的 CLI 时，退出码 0 表示通过，1 表示断言失败，2 表示参数、输入或执行错误。

```powershell
cargo test --workspace --locked
cargo run -p idcell-lab -- coverage scenarios --spec ../id-cell-protocol-scope/id-cell-protocol-scope.html
cargo build -p idcell-lab --locked
if ($LASTEXITCODE -ne 0) { throw "构建失败" }
Get-ChildItem -Path .\scenarios -Recurse -Filter *.json | ForEach-Object {
    & .\target\debug\idcell-lab.exe run $_.FullName --json
    if ($LASTEXITCODE -ne 0) { throw "场景失败 $($_.FullName)" }
}
```

以上脚本使用 Cargo 默认输出目录。若已设置 `CARGO_TARGET_DIR`，请相应调整可执行文件路径和轨迹输出路径。

当前 62 个场景中，44 个标注了需求。按 `covers` 去重，功能需求关联 47/112，非功能需求关联 15/63，安全需求关联 14/79，合计 **76/254**。该统计只检查编号，判断某条需求是否满足还要查看断言、C 侧测试和实机证据。

从仓库根目录另开 PowerShell 运行 C99 示例和自测。构建脚本优先探测 Python 的 `ziglang` 包，也会查找系统编译器。构建会写入 `id-cell-refimpl/build/`，其中有已被 Git 跟踪的文件。

```powershell
Set-Location .\id-cell-refimpl
.\build.ps1
.\build\capability.exe
.\build\capability-write.exe
.\build\capability-command.exe
.\build\quickstart.exe
.\build\selftest.exe
.\build\selftest-wire.exe
.\build\selftest-source.exe
.\build\source-monitor.exe
.\build\golden-vectors.exe
cargo run --locked --manifest-path ..\id-cell-lab\Cargo.toml -p idcell-scenario --example source_compare -- .\build\selftest-source.exe
cargo run --locked --manifest-path ..\id-cell-lab\Cargo.toml -p idcell-scenario --example command_compare -- .\build\command-peer.exe
cargo run --locked --manifest-path ..\id-cell-lab\Cargo.toml -p idcell-scenario --example session_compare -- .\build\session-provider.exe
```

[完整会话示例](id-cell-lab/crates/idcell-scenario/examples/session_compare.rs)启动 [C 温控设备](id-cell-refimpl/examples/session_provider.c)。设备通过公开 API 注册设定值和恢复命令。Rust 通过广播发现设备，按温度、单位、类别和用途（`setpoint` / `restore`）选点，校验描述摘要，协商周期并完成鉴权和两阶段绑定。两端仅预置演示凭证，分别从挑战和绑定结果派生会话密钥。

观察设定值从 25 °C 变为 42.5 °C。写 150 °C 返回 `E_RANGE`，读回仍为 42.5 °C。恢复命令受理时值保持不变，完成后读回 25 °C。原样重试只回放结果。C 进程退出时还会断言写回调和命令启动各执行一次。

[命令互通](id-cell-lab/crates/idcell-scenario/examples/command_compare.rs)使用本机管道和测试密钥，验证预置绑定后的认证帧。Rust 向 C 发送低 32 位相同的两个编号，分别收到成功和带原因的失败结果。越界请求收到 `E_RANGE`。C 向 Rust 发送 `UINT64_MAX` 和参数 25.5，C 回调依次收到 ACK、DONE。旧版 Rust 发送的 4 字节命令编号需要改成非零的 8 字节大端整数。

[跨语言对比](id-cell-lab/crates/idcell-scenario/examples/source_compare.rs) 从 Rust 场景的首条接收记录开始，逐事件将两路样本、离线通知和轮询时间交给 [C 自测程序](id-cell-refimpl/tests/selftest_source.c)。两端独立判定过期，对比来源下标、质量码和输出值（绝对误差不超过 `1e-9`）。覆盖常规回切、偏差阻断、偏差恰好等于上限、恢复中断、全部失效和备用断电。日志中的 0、1、-1 分别表示主源、备用、无可用来源。该测试验证本地选源行为，实机链路互通仍需单独验证。

改帧格式时，对照 [Rust 编解码测试](id-cell-lab/crates/idcell-core/tests/golden.rs) 和 [C 金样本测试](id-cell-refimpl/tests/golden_vectors.c)。两边共享 8 条完整帧和 9 条描述符固定样本。描述符按公开能力、授权能力、需求三种视图，分别验证省略用途、`dew_point` 和 48 字节用途边界。Rust 与 C 各自构造输入并编码，对照固定字节，另从固定字节解码。能力摘要还校验域标识与点号 47/0 的外层 `CAP_DESC`，需求不使用描述摘要。

固定期望值位于 [golden.rs](id-cell-lab/crates/idcell-core/src/golden.rs)，C 的共享头文件由 [golden_dump](id-cell-lab/crates/idcell-core/examples/golden_dump.rs) 导出。`verify.ps1` 会检查头文件是否与固定样本一致，避免只更新一端。修改字段时先核对规范，再审查固定样本及摘要的变化，不能直接用当前编码器输出替换期望值。测试通过说明这些固定输入的字节与摘要一致，旧实现的扩展兼容性和实机互通仍需单独验收。

修改会话行为时，再补充能触发该行为的场景、具体断言和对应的需求编号。
