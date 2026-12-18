# ID-CELL 架构与接入约定

目标是让同一份能力描述和需求在更换设备或通信介质后仍可使用。换介质时，允许协商周期、帧预算和可达性发生变化。量种、单位含义、授权条件和失效约定保持一致。规范依据见[协议 §10](id-cell-protocol-scope/id-cell-protocol-scope.html#sec-10)、[§19](id-cell-protocol-scope/id-cell-protocol-scope.html#sec-19) 和 [§23](id-cell-protocol-scope/id-cell-protocol-scope.html#sec-23)。

## 一次接入经过哪些模块

```text
设备提供方                                      需求方
注册能力点，接入采样和执行回调                    注册需求，接收样本或操作结果
           ↕                                            ↕
       协议节点  ← 发现 → 描述 → 匹配 → 协商 → 鉴权 → 绑定 →  协议节点
           ↕             按契约读写、上报和执行             ↕
      收发接口与链路画像  ←── 字节流或分组传输 ──→  收发接口与链路画像
```

- **设备接入**。同一设备可同时提供水温、请求阀门开度。型号注册可选，匹配不依赖型号。设备内用 `(index, sub)` 定位点，跨设备还需来源 DID。控制策略留在[应用示例](APPLICATION_EXAMPLES.md)。
- **协议节点**。检查描述符、选择匹配对象、建立契约，并在操作时检验权限、租约和有效期。适配器无权代替节点授权。C 入口见 [idcell.h](id-cell-refimpl/include/idcell.h)，Rust 分为[编码与描述符](id-cell-lab/crates/idcell-core/src/)和[会话处理](id-cell-lab/crates/idcell-engine/src/device/)。
- **通信适配**。C 用 [idcell_transport_t](id-cell-refimpl/include/idcell.h) 接入设备。Rust 的 [World](id-cell-lab/crates/idcell-engine/src/world/) 模拟传输与时钟，由 [LinkConfig](id-cell-lab/crates/idcell-engine/src/link.rs) 描述链路，向会话传递路径约束。场景、命令行和画布共用引擎。两套实现用相同语义验收，各自独立运行。

## 能力注册、需求注册与能力提供

以 [2/0 水温点](id-cell-lab/scenarios/capability_read.json)为例，提供方先注册 `temperature / Cel / f64` 和量程，再接入数据源。需求方独立声明量种、单位、范围和时效。绑定后，读请求才会触发实际取值，响应还需给出采样时间和质量。缺少数据源时不能用零值代替。参见 [C 完整示例](id-cell-refimpl/examples/capability.c)。

| 要表达的语义 | 字段 | 约定 |
| --- | --- | --- |
| 点的类别 | `kind` | 0 状态、1 事件、2 命令。能力与需求按类别匹配 |
| 允许的操作方向 | `dir` | 1 读、2 写、3 读写。方向不授予访问权限 |
| 状态如何更新 | `trigger` | 0 周期读、1 变化上报、2 两者兼有 |
| 测量什么、用什么单位 | `qty`、`unit` | 温度与摄氏度分别声明 |
| 同一物理量的业务含义 | `purpose` | 可选共享标识，如 `air_temperature`、`dew_point`、`setpoint`，按字节精确匹配 |
| 数值如何编码 | `dtype`、`scale` | 协商可接受的数值类型和缩放 |
| 写入失败或断链时怎么办 | `invertible`、`fail_action` | 可写点显式声明可逆性与失效动作，C 和仿真的动作编号分别解释 |

**自动匹配与计算能力**。协议根据已声明的能力和需求筛选来源并协商参数。设备可以同时声明输入需求和输出能力，按应用指定的算法生成新的状态点。计算节点与传感器、显示端分别绑定。算法由设备提供，协议不会从需求名称推断公式或规划计算路径。

[露点场景](id-cell-lab/scenarios/dew_point.json)中，计算节点按安装清单中的 `measured_object=room`、输入点号和用途匹配 2/0 气温、3/0 相对湿度，排除同号电池温度。输出注册为 `purpose=dew_point`、`qty=temperature`、`unit=Cel` 的推导状态点。显示端请求房间露点，省略提供方身份和点号，绑定后使用实际协商地址读取。相同房间中的普通温度、设定值和未标用途点均不能冒充露点。

`purpose` 进入线上公开描述、授权描述及其摘要。需求指定用途时，能力必须提供相同标识，显式点号仍作为附加约束。用途不根据显示名称推断，也不自动做近义词映射。双方共享词表，语法有效的扩展标识可由应用约定。`measured_object` 继续保留为 Rust 仿真的本地安装信息，尚无对应线上字段。

[替换测试](id-cell-lab/crates/idcell-scenario/tests/dew_point.rs)在独立启动中更换提供方 DID、名称和输出点号，逐字节核对显示端需求保持原样。[运行中换机](id-cell-lab/scenarios/dew_point_replace.json)使用同一显示端持续运行。Rust 仿真在收到离线通知或心跳超时后关闭旧会话，按原退避节奏交替尝试定向重连与广播发现。定向请求只发给原设备，广播不携带旧绑定信息。替换设备需在仿真安装清单中登记。当前帧版本仍为 v0.11，省略用途保持旧编码字节。启用用途需要两端支持该描述符扩展，旧严格校验器可能拒绝，冻结的 Python 模型尚未实现。字段长度、编码位置和拒绝规则见[协议用途字段](id-cell-protocol-scope/id-cell-protocol-scope.html#purpose-field)。

**迁移旧场景**。只检查 `caps` 和 `reqs` 中的类别，保留故障注入和断言的字符串 `kind`。读写设定值用 `kind=0, dir=3`，只在水温变化时发 EVENT 用 `kind=0, dir=1, trigger=1`。独立事件用 `kind=1`。命令点用 `kind=2, dir=2`，对应需求也填 `kind=2`。状态和事件匹配要求点可读，命令匹配要求点可写。WRITE 更新状态，CMD 通过 ACK 和 DONE 分别报告受理与完成。

[电机示例](id-cell-refimpl/examples/capability_command.c)演示同一契约内的两个点。提供方把 8/0 状态点接到采样函数，把 9/0 命令点接到 `idcell_node_set_command_handler`。双方分别协商出 100 ms 和 200 ms 周期。命令由需求方显式调用 `idcell_node_command` 触发，200 ms 不会触发周期执行。

需求方通过 `idcell_node_set_command_result_sink` 区分受理、完成、拒绝和本地超时。重试时保留对端、绑定、会话、命令编号和原请求内容。执行期间的重复请求只返回 ACK，完成后的重复请求只返回已保存的 DONE。同一编号改参数会被拒绝。收到失败 DONE 时检查原因，本地超时时执行结果仍未知。

C 节点每次执行一条命令，向同一对端发送时与 WRITE 共用未决槽。C 的写入和命令共用结果缓存，默认 32 项。Rust 场景允许多条命令同时等待完成，命令缓存上限为 32 项。缓存满时拒绝新操作。两端都用 8 字节大端无符号整数表示非零命令编号。WRITE 与 CMD 共用编号空间。旧版 Rust 的 4 字节命令编号需要升级，接收方会拒绝长度错误或重复的编号字段。

[命令互通测试](id-cell-lab/crates/idcell-scenario/examples/command_compare.rs)在 Rust 仿真绑定后，为 [C 测试节点](id-cell-refimpl/tests/command_peer.c)预置相应契约、租约及测试密钥。双向交换带认证的完整帧，校验点号、事务号、命令编号、绑定、会话和授权信息。测试使用单点 9/0、`f64`、结构引用 1。

[完整会话验证](id-cell-lab/crates/idcell-scenario/examples/session_compare.rs)由 Rust 示例客户端使用 `idcell-core` 收发帧，[C 提供方](id-cell-refimpl/examples/session_provider.c)通过 `idcell_transport_t` 接入本机管道。双方从空会话开始，按公开描述中的类别、量种、单位和用途选点，校验逐点周期和结构摘要，再完成挑战响应、PREPARE 和 COMMIT。PREPARED 中的授权描述必须满足原需求，COMMITTED 确认后才发起读写。该用例覆盖 Rust 需求方与 C 提供方，Rust 仿真引擎自身的握手流程仍独立运行。

## 通信接口的边界

| 维度 | 例子 | 由谁处理 |
| --- | --- | --- |
| 介质 | UART、RS-485、CAN、BLE、以太网、回环 | 适配器声明，仿真从介质目录取默认参数 |
| 交付方式 | 字节流、数据报、需分段重组的帧 | 适配器处理短写、数据报边界或重组。TCP、UDP 等实现选择无需新增能力类别或协议字段 |
| 拓扑与代发 | 点对点、共享总线、交换网络、主机代发 | 适配器声明实际拓扑和代发状态，端到端身份和权限由节点检查 |
| 传输约束 | 最短可用周期、MTU | 参与协商。丢包、抖动、排队等仿真参数留在链路模型 |

下面的接入片段假定调用方已实现两个收发函数，传入已初始化的节点和串口上下文。20 ms 和 512 B 是示例值。

```c
#include "idcell.h"

int attach_uart(idcell_node_t *node, void *port,
                int (*send_frame)(void *, const uint8_t *, size_t),
                int (*recv_bytes)(void *, uint8_t *, size_t, uint32_t))
{
    const idcell_link_profile_t profile = {
        .media = IDCELL_MEDIA_UART, .topology = IDCELL_TOPO_P2P,
        .t_link_min_ms = 20, .mtu = 512, .host_proxy = 0
    };
    const idcell_transport_t transport = {
        .send = send_frame, .recv = recv_bytes, .profile = &profile, .ctx = port
    };
    return idcell_node_set_transport(node, &transport);
}
```

绑定成功后节点保存画像副本。调用方负责保持 `ctx` 有效并周期调用 `idcell_node_poll`。一次 `send` 接受完整帧才返回 0，异步发送先复制字节。`recv` 允许短读，返回 0 表示暂无数据，负值表示错误，零超时立即返回。绑定校验失败保留旧适配器。现成实现见[回环和串口](id-cell-refimpl/src/idcell_transport.c)。

## 协商规则与验证

周期取生产周期、期望周期、两端及路径最短周期中的最大值。超过双方有效保鲜期上限时拒绝绑定。C 把本机下限纳入请求和应答，Rust 还会按实际投递路径累计限制。不同读者独立协商，重协商失败保留原契约。

Rust 在提供侧按非零 MTU 的最小值计算单点编码预算。0 表示该处不附加限制。仿真 `segment=true` 假定适配器负责分段重组，物理小帧大小不直接限制完整协议帧。设备端声明的完整帧限制仍有效。不能通过改变物理量含义来适配链路。

| 验证项 | 可复查的预期 |
| --- | --- |
| [同点换介质](id-cell-lab/crates/idcell-scenario/tests/transport.rs) | 生产 20 ms，期望 100 ms，按测试设定的回环、UART、以太网、CAN、BLE 下限，双方周期依次为 100、100、120、160、200 ms，均收到 25 °C、GOOD |
| [拒绝与隔离](id-cell-lab/crates/idcell-scenario/tests/transport.rs) | 501 ms 超出 500 ms 时无契约、无读数。双读者各自保持 130 ms / 512 B 和 200 ms / 800 B 的提供侧预算 |
| [设备契约](id-cell-lab/crates/idcell-scenario/tests/device_contracts.rs) | 类别不匹配不能绑定。命令点不发起周期读。变化上报与周期读取分开计数 |
| [C 自测](id-cell-refimpl/tests/selftest.c) | 非法画像不覆盖原绑定，队满时回环不写入半帧，持续有数据时轮询能返回 |

在仓库根目录运行以下命令，第一条只查通信和设备契约，第二条执行完整回归。

```powershell
cargo test --locked --manifest-path id-cell-lab/Cargo.toml -p idcell-scenario --test transport --test device_contracts
.\verify.ps1
```

**实现边界**。C 自带回环和串口。介质目录不代表硬件驱动清单，Zigbee 和 custom 仅提供配置入口。Rust 每个会话当前只绑定一个点，C 匹配仍取首个合适候选。多点打包、真实分段重组、主机代发权限、目标板时序与第三方互操作仍需独立验收。详见[需求与证据](REQUIREMENTS.md)。
