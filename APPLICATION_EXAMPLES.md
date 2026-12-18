# 可选应用示例

[返回协议入口](README.md)。以下仅说明本地应用如何利用协议数据。

## 控制目标过期与多来源数据

[阀门超时场景](id-cell-lab/scenarios/target_timeout.json) 通过能力点的 `target_timeout_ms` 指定设备收到有效写入后可以保持目标的时长。最后一次成功写入在 1301 ms 到达，350 ms 后开度从 75% 回到量程下限 5%。心跳和被拒绝的写入都不能延长目标有效期。新的合法写入可以重新启动计时。限时点的远程写入要求租约与该点地址一致。正在执行的旧行程会被取消。

在 Web 能力点卡片中填写“目标超时 ms”，并选定“失效动作”。留空不启用独立计时。启用时要求点可写，`fail_action` 取 1 表示量程下限，取 2 表示归零，量程必须允许该回落值。超时依据仿真设备的本地受理时间，独立于报文有效期和控制权租约。该配置只在 Rust 仿真器中生效。

[同号来源场景](id-cell-lab/scenarios/source_isolation.json) 让两台设备使用同一个 2 号点。读数按来源 DID、点号、子号保存。场景的 `value`、`value_stale`、`value_prov` 断言可用 `peer` 指定来源设备名。过期为 1，有效为 0。多个来源同号时，省略来源的读取会返回空，仿真联动规则也会跳过该输入。Web 快照用 `source` 标明接收值所属的设备。直接调用 Rust 引擎时，`Device.recv` 的键已改为 `(Did, u16, u8)`，可通过 `received_from(Some(did), index, sub)` 查询。

在 `id-cell-lab` 下运行以下命令可以复现实验。

```powershell
cargo run -p idcell-lab -- run scenarios/target_timeout.json
cargo run -p idcell-lab -- run scenarios/source_isolation.json
cargo test -p idcell-scenario --test output_and_sources
```

## 单输入规则的主备切换

[主备温度场景](id-cell-lab/scenarios/source_failover.json) 让两台探头都测量同一个电池。规则设置 `"input": "2.0"`、`"source_peers": ["main", "backup"]` 和 `"recover_ms": 500`。Web 画布中在设备行为的“输入来源”填写 `main, backup`。只填一个设备名即可固定来源。省略该字段时继续按唯一来源读取。

候选设备需要提供相同点号和子号，量种、单位和测量对象必须一致。规则只使用活跃会话中未过期、质量正常的数值。当前来源失效时立即选择首个可用来源。备用仍可用时，主源恢复后要持续提供合格样本，到达回切等待期后凭新样本切回。期间再次失效会重新计时。默认等待时间为 0。切换事件可在轨迹中查找 `source_selected` 和 `source_lost`。

全部来源失效时，本地派生点质量标为 BAD，远端控制规则停止发送新目标。远端执行器的回落仍须独立配置。只配置等待时间时，两个探头之间的数值偏差仍会造成阶跃。

在 `id-cell-lab` 目录运行 `cargo run -p idcell-lab -- run scenarios/source_failover.json --trace target/switch.jsonl` 查看过程，运行 `cargo test -p idcell-scenario --test source_failover` 检查切换时序和异常恢复。

## 限制主备切换时的数值跳变

[温度连续性场景](id-cell-lab/scenarios/source_continuity.json) 中主探头为 42 °C，备用为 36 °C。两项配置均可省略。可在画布的设备行为卡片中填写，或直接写入规则。

- `max_return_delta` 为允许回切的最大输入偏差，单位与输入相同。当前来源仍健康时，偏差大于 2 °C 就继续使用备用并清零恢复计时，轨迹中记录 `source_deviation`。偏差回到范围内后重新等待 `recover_ms`。当前来源失效时优先接管。
- `max_output_rate` 用于指定来源的单输入平均值规则。示例设置每秒 10 °C，按实际经过时间计算，每次只计最多一个发布周期。100 ms 周期下每次最多变化 1 °C。该限制只作用于规则输出，原始读数仍可分别查看。首次获取有效数据和所有来源失效后重新获取数据时，使用当前样本重新建立基准。

在 `id-cell-lab` 下运行 `cargo run -p idcell-lab -- run scenarios/source_continuity.json --trace target/continuity.jsonl` 查看切换过程。

### 越界读数、失效保护与自动替换

[电池加热保护场景](id-cell-lab/scenarios/source_protection.json) 同时配置主探头、备用探头、后上电的替换探头和环境探头。运行 `cargo run --locked -p idcell-lab -- run scenarios/source_protection.json --trace target/protection.jsonl` 可查看 `source_range`、`source_selected`、`source_lost` 和 `fail_safe` 事件。画布中选中 heater 可查看被排除的原始读数。

- 规则填写 `"source_object": "pack"` 时，设备需要唯一一条对应点号和测量对象的需求。加载场景时，按设备声明顺序选出同对象、同点号和子号、同量种、同单位的可读来源。运行时必须有有效契约和合格的新鲜样本。也可以用 `source_peers` 手工指定来源，两种方式互斥。
- `"input_range": [-30, 90]` 为可选的应用层有效范围，含两个端点。越界读数在接收记录中保留，不能驱动这条规则。此范围仅用于示例，不能代替独立的过温告警。
- 本地可写输出配置 `target_timeout_ms` 和 `fail_action` 后，全部候选失效时立即执行一次回落，质量置 BAD。示例加热功率归零。持续收到已选来源的合格样本时，即使输出值相同也刷新期限。远端执行器按其自身超时策略保护。
- C 端可用 `idcell_source_candidates` 从已确认可读的本地安装清单生成候选列表，在初始化前配置 `limit_input`、`input_min` 和 `input_max`。设备应用负责根据 BAD 质量执行具体保护动作。两端均需事先登记替换设备，测量对象不随 v0.11 报文传输。

### 在 C 设备上使用同一套选源策略

[双探头回环示例](id-cell-refimpl/examples/source_monitor.c) 用两个提供节点和一个消费节点验证绑定、断流、回切、租约释放、重协商以及休眠。消费节点在数据回调中调用 `idcell_source_receive`，在每轮 `idcell_node_poll` 后调用 `idcell_source_sync`。两个接口使用同一目标单位和节点时钟，检查在线状态、租约、点号和契约身份。契约更换后要收到新样本才能恢复。示例中的毫秒数取决于 C 端的轮询步长和握手时序。

要观察仿真过程，在 `id-cell-lab` 下运行 `cargo run -p idcell-lab -- serve scenarios/source_continuity.json --port 8787 --speed 0.25`，在画布中选中 `monitor`。节点显示当前来源和规则输出，设备详情按优先级显示各探头的输入、可用状态和回切阻断原因。切换到 `source_failover.json` 可观察恢复倒计时，倒计时结束后需等到新样本确认。

[idcell_source.h](id-cell-refimpl/include/idcell_source.h) 提供可选的本地选源模块。每个派生点由调用方持有一个 `idcell_source_t`，无需动态分配。以下配置对应温度连续性场景，`main_did`、`backup_did` 是已确认测量同一对象、使用相同单位的两个探头。

```c
idcell_source_t temperature;
idcell_source_config_t cfg = {0};
cfg.index = 2;
cfg.count = 2;
cfg.peers[0] = (idcell_source_peer_t){main_did, 300};
cfg.peers[1] = (idcell_source_peer_t){backup_did, 300};
cfg.recover_ms = 500;
cfg.limit_return = 1;
cfg.max_return_delta = 2;
cfg.max_output_rate = 10;
int rc = idcell_source_init(&temperature, &cfg);
```

以下为手动管理契约的接入方式，和上面的节点接口二选一。

1. 初始化成功后，在 `idcell_node_set_data_sink` 注册的回调里用 `idcell_node_get_contract` 取得该 DID 的契约，并自行确认在线状态、租约有效性和单位。按回调的 `index/sub` 找到契约点 `pt`，调用 `idcell_source_sample(&temperature, now_ms, peer, pt, value, quality)`。使用当前轮询的本地毫秒时间，发布周期取自 `pt->t_pub_ms`。坏质量也要传入，以便立即停用该来源。
2. 契约撤销、点位变更或确认离线时，调用 `idcell_source_invalidate(&temperature, now_ms, peer)`。每轮 `idcell_node_poll` 后都调用 `idcell_source_poll(&temperature, now_ms)`，即使没有数据也能判定过期。轮询间隔决定了断流检测延迟。
3. 检查返回码。仅当 `temperature.quality == IDCELL_QUALITY_GOOD` 时，才使用 `temperature.value` 和 `cfg.peers[temperature.selected]`。全部失效时下标为 -1，质量为 BAD，应用按设备的失效策略处置。恢复后首个合格样本重新建立输出基线。

`limit_return = 0` 关闭偏差检查，开启后偏差上限可设为零。`max_output_rate = 0` 在 C 中关闭限速，对应 Rust 场景省略该字段。以上配置均在消费端生效。
