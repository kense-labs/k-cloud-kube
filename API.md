# 集群资源客户端接口草案

建议导入名为 `cloud_kube`。以下为讨论用伪签名，未承诺 K ABI。

```text
list_resources(input, options) -> Result
kube_diagnostic(error) -> Diagnostic
```

| 契约 | 含义 |
| --- | --- |
| 输入 | 资源声明及服务快照，首个夹具使用「为集群资源客户端构造最小有效资源声明及服务快照，调用 list_resources。对照组覆盖首次创建和相同声明再次执行」 |
| 成功 | 返回变更集与状态，可按[验收用例](ACCEPTANCE.md)复核 |
| 失败 | 保留错误分类和出错上下文。服务拒绝时不伪造成功状态 |
| 生命周期 | 调用方持有输入。跨调用保存的数据须显式复制或转移所有权 |

### 节点注册、Ready 和 Lease

以 Node 的 name 和 machine 初始化状态。name 是小写 DNS 子域名，machine 是调用方维护的稳定非敏感机器标识，写入 kense.io/machine-id 注解。它只用于发现同名冲突，不能替代认证。通过可信 HTTP/1.1 端点调用 pulse(host, port, ms, now_us, duration, ready, state)。此入口使用明文，限可信端点。直连使用下述双向认证接口。

- now_us 是 Unix 微秒，duration 为 1 到 86400 秒的租期，ms 是每次连接和读写的毫秒预算。调用方负责定时驱动、时钟和健康判断。ready 取 0 时只更新租约，1 表示就绪，2 表示未就绪。Node 状态时间按秒写入，同一状态保留原转换时间。未收集资源容量、地址或容器运行时健康情况。
- 每轮先读 Node，未绑定 UID 且返回 404 时才注册。随后查询 kube-node-lease 下的同名 Lease，核对 holderIdentity 及唯一的 Node 所有者。只在未绑定 Lease UID 且返回 404 时创建。已有对象消失或被替换时拒绝自动接管。资源版本只按不透明字符串比较，更新使用 UID 和 resourceVersion 前置条件。409 时最多进行三轮读取与重试。
- 仅整轮成功才更新调用方状态。失败不回滚服务端已经生效的单次写入，重试前应重新查询。对象间不存在原子事务，节点查询后到租约更新前仍可能发生替换。-6 表示对账时发现过期时间，-4 表示内容或身份不匹配，-1 包括参数或连接错误，非成功 HTTP 错误码直接返回。
- node_rpc(fd, host, op, now_us, value, timeout, state) 消费已连接套接字。read-node、register、read-lease 忽略时间和 value。status 的 value 为 1 或 2，create-lease 和 renew 的 value 是租期秒数。accept_node 检查单次响应，status 的时间须已按秒截断。响应正文上限 1 MiB，分块编码不支持扩展和尾部字段。

## 节点双向 TLS 入口

- `node_mtls(fd, server, op, now_us, value, timeout, trust, leaf, seed, utc, state)` 接管套接字并在返回时关闭。操作同 node_rpc，TLS 认证失败返回 -7，不回退到明文。
- `pulse_mtls(host, port, ms, now_us, duration, ready, server, trust, leaf, seed, utc, state)` 按 pulse 的读写顺序与冲突规则，在每个请求上重新双向认证。host 是连接地址，server 为小写 DNS 名或 P-256 证书中的 IPv4 地址，用作证书校验及 Host，仅 DNS 名发送 SNI。仅在整个周期成功后提交本地状态，已生效的远程更新无法跨资源回滚。
- trust 为服务端直接签发者的 Ed25519 原始公钥或显式配置的 P-256 DER CA 证书，leaf 是单张 DER 客户端证书，seed 是配套的 32 字节 Ed25519 种子或 121 字节 P-256 SEC1 DER。utc 使用可信 UTC 整数 YYYYMMDDhhmmss，区别于业务时间 now_us。调用方管理证书和种子。依赖的[实验性 TLS 子集](https://github.com/kense-labs/k-crypto-tls/blob/04fe63c7e6e3faeb77b2eff4e83a3592fbaf7f09/API.md)不支持常规 K3s 的全部证书配置。读写超时按套接字操作设置，未提供整个周期的硬截止时间。

node_anchor 只检查本地信任材料的入口条件。显式配置的 DER CA 必须在有效期内，携带关键 CA 约束和签发用途。信任材料不可从未认证的对端自动获取。握手中进一步验证签名、名称、用途和至多一层中间证书，客户端支持 Ed25519 或 P-256。

## 进程内更新节点证书

`NodeIdentity` 保存单张 DER 叶证书 leaf、签名材料 key 和调用方维护的正整数 generation。调用方负责从可信来源取得新材料、选择更新时机并串行访问状态。

`rotate_mtls(host, port, ms, now_us, duration, server, trust, utc, candidate, active, state)` 要求新版本严格递增、证书改变，已有节点与租约均有 UID 和资源版本。候选身份读取并核对现有 Node 与 Lease，再以资源版本为条件续租。只在确认续租成功时替换 active 与 state，保留 Ready 状态更新逻辑给正常心跳。准入失败返回 -7，服务端拒绝返回 HTTP 状态码。远程已提交但应答丢失时需重新读取。方法不会持久化版本、申请或撤销证书，不能保证进程重启后防回退。身份是否获授权由对端判定，未验证旧证书与新证书的主体相同。实验接口不保证内存擦除。

## 同密钥续签恢复

每个集群和节点独占一个可信私有目录，调用方串行管理写入和时间戳，独立保管密钥及最低可信代次。仅向接口传入已经校验节点身份、有效期、密钥匹配和签发链的公开 DER 叶证书。日志按原样存储传入的叶证书字节，不验证或加密它们，不保存 NodeIdentity.key。

1. 在心跳成功后用空 NodeJournal 调用 start_journal(root, active, node, journal)。该快照绑定两个 UID 和租约版本。
2. 用 prepare_renewal(root, fresh, target_us, seconds, journal) 记录唯一的后续时间戳和候选。期间暂停其他心跳。
3. 进程重启时用 reopen_journal(root, name, machine, floor, journal) 加载。pending 非空且目标仍适合续租时调用 recover_renewal(root, host, port, ms, server, trust, utc, key, journal)。它以候选身份读回节点和租约，只在原版本、时间和时长未变时发送条件更新。新版本的时间和时长精确匹配目标时确认，无需重发。成功后代次加一，清空候选。正常心跳前重新读取 Ready 等易变字段。租约随后有其他进展时，须从当前可信状态重新建立独立快照。
4. 返回 -8 表示日志或参数无效，-9 表示写入冲突或无法重核本地快照，-4 表示资源不匹配，409 表示租约冲突。遇到不确定网络结果先重读再判定，不创建资源。日志最多 4096 个版本，不自动回收。无跨写入者精确一次、断电持久化、离线防篡改或回滚保护保证。

## K3s 节点证书传输

supervisor_post(fd, server, port, ms, trust, utc, node, ips, password, mode, credential, leaf, key, csr, pem) 接管已连接套接字。使用预配置的节点服务端信任锚和 TLS 主机名验证，固定向 /v1-k3s/client-kubelet.crt 提交带空主体和有效 P-256 签名的 DER 请求。超时单位为毫秒，分别作用于套接字操作与响应读取。主机名和节点名使用小写 DNS 形式，IP 可为单地址或逗号分隔的双栈地址，节点密码为 32 个十六进制字符。

| mode | credential | leaf 和 key |
|---|---|---|
| basic | node 用户的密码，1 至 1024 个非空格可见 ASCII 字符 | 留空 |
| bearer | 六位标识、英文句点和十六位密文，均为小写字母或数字 | 留空 |
| mtls | 留空 | 当前客户端证书与签名材料 |

调用方持有密钥并用 k-identity-mtls 生成 csr。pem 须为空。返回 0 仅表示收到至多 49152 字节且带证书前缀的原始响应。调用方必须以独立配置的客户端 CA、节点名、时间和本地密钥调用 accept_bundle 或 stage_renewal 完成验证后才能使用。错误保留输出。非 200 状态原样返回，拒绝重定向和自动降级。服务端请求可选客户端证书时，首次申请发送空证书列表，双向 TLS 仍要求客户端证明。该传输接口本身不负责令牌解析和信任引导。未实现 401 回退、内存擦除或通用 TLS。隔离联测使用独立签发夹具，未连接真实 K3s Supervisor。

## K10 安全令牌引导

join_supervisor(host, server, port, ms, utc, node, ips, password, join, csr, trust, pem) 接收独立可信来源的完整 K10 令牌。host 用于连接，server 用于验证 TLS 主机名。要求两个独立且为空的输出缓冲区。调用者提供当前 UTC、节点密码和已签名的请求。

1. join_offset 校验 K10、64 个小写十六进制摘要字符、双冒号和凭据。支持 node 或 server 用户密码以及标准引导令牌。与 agent 一样，Basic 请求固定以 node 身份发出。拒绝无摘要短令牌。
2. bootstrap_ca 接管首次连接。验证服务器证书主机名、时间、握手签名与 Finished 后，仅发送不含认证信息的 GET /cacerts。此时路径尚未受信。响应限 49152 字节。pinned_ca 对单张 P-256 自签根校验原始 PEM 的 SHA-256，对按中间证书、根证书排列的两张 CA 校验证书链和根 DER 的 SHA-256。验证根签名、有效期、路径限制及与握手所用服务端链的一致性后才交付根 DER。
3. 重新建立校验该根的新 TLS 连接，使用 supervisor_post 申请证书。返回 0 才同时交付服务端根和原始客户端证书包。须另用可信客户端 CA 调用 accept_bundle。失败保留输出。网络操作各自计时，无整体期限。
4. 仅支持本库的 P-256 TLS 和证书子集。服务器须发送所需中间证书。没有系统 CA 回退、额外证书排序、任意长度证书链、短令牌、不可信令牌来源保护或自动更新令牌。内部发现通道没有完成路径验证，禁止用于任何其他请求。

## Agent 控制配置及 CA 分发

agent_join(host, server, port, ms, utc, node, ips, password, join, csr, candidate, pem) 复用 K10 引导规则。公开 CA 验证通过后，以独立受信 TLS 连接依次获取 /v1-k3s/config、client-ca.crt 和 server-ca.crt，后两者使用同一前缀。三个 GET 仅携带令牌认证头。再次核对服务端 CA 摘要和初始根后，才向 client-kubelet.crt 提交签名申请及节点信息。

- candidate 为 AgentBootstrap，包含控制配置 control、服务端根 server_ca 和客户端签发根 client_ca。后者限单张自签 P-256 CA。pem 输入须为空。失败保留原候选和输出。返回 0 后必须用 k-identity-mtls 的 accept_bundle 核对 client_ca、节点名、时间和本地密钥，成功后才启用。网络失败不撤销服务端已经接受的请求。
- agent_control(body, out) 解析最多 256 KiB、顶层最多 256 个唯一属性的 JSON。要求合法的 HTTPSPort、SupervisorPort、ClusterDomain、ClusterDNS 和 ClusterIPRange。ClusterDNSs 与复数网段如有值，第一项须与单数项一致，第二项须属另一地址族。API 端口由 api_port(control, connected) 选择，同端口部署保留连接端口，分离部署取 HTTPSPort。
- pods 和 services 保存逗号分隔的 CIDR。按 Go IPNet 的 IP 与 Base64 Mask 形式解析，校验连续掩码和零主机位。默认启用网络策略，此时还要求 ServiceIPRange 和 ServiceNodePortRange。first_port 与 last_port 为闭区间。DisableNPC 为真时可缺省服务网段或端口，缺省端口以 0 表示。
- 本接口不修改主机网络，不校验网段之间是否重叠，不实现完整控制配置、证书落盘或 K3s 服务端。受信端点必须由调用方正确配置。控制配置可能含敏感值，接口仅提取所列字段，不提供内存擦除保证。

## 集群节点列表与有限时长 Watch

node_feed(fd, server, ms, trust, utc, identity, cursor, seconds, body) 接管已连接套接字，要求双向 TLS，并固定使用 /api/v1/nodes。空游标加 0 秒获取列表。非空游标为 1 至 255 个可见 ASCII 字节，按查询参数编码，Watch 时长为 1 至 30 秒，允许书签。调用方提供有相应 list 和 watch 权限的客户端身份。超时须大于请求的 Watch 时长且不超过 60000 毫秒。

返回 HTTP 状态码或负数错误。body 须为空，仅在 200 时交付完整响应，最多 1 MiB。响应未结束前不交付事件。使用者负责校验列表完整性、事件、游标及 410 后的重列。未实现不限时流、自动重试或分页。

## 可恢复的节点订阅

每个服务端、身份和本地快照使用独立 NodeFeed，由单一调用者串行驱动。时间戳取单调时钟毫秒数。begin_feed(now, state) 在可发送时返回正请求编号，仍在等待、已有请求、已停止或编号耗尽时返回 0。

对每个新编号调用一次 fetch_nodes(host, port, server, ms, trust, utc, identity, seconds, ticket, state, body)。首次及过期后获取完整列表，其余请求用已确认游标建立 1–30 秒的 Watch。ms 须大于 Watch 时长且不超过 60000，每次新连接都校验双向 TLS。每批最多 1 MiB，调用方校验 JSON 并应用到候选快照。

完成时调用 finish_feed(ticket, now, status, applied, state)。仅在快照确认后传 200 和有效游标。空 Watch 批次传原游标。拒绝应用的批次传 200 和空串。HTTP 410 与流内 410 都传 410。所有非 200 状态均传空串。

| 返回 | 后续动作 |
| --- | --- |
| 0 | 已提交游标，可继续 Watch |
| 1 | 沿用现有请求类型及旧游标，等待 ready_ms 后重试 |
| 2 | 保留旧游标供核对，下次从完整列表重建 |
| 3 | 停止。检查授权、参数或时钟上界 |
| 4 | 拒绝过期编号、时间倒退或矛盾的结果，原请求状态不变 |

408、429、5xx、连接或协议失败、超时及 TLS 失败采用 100–6400 毫秒退避。已建立订阅后的传输错误至少等待 1 秒。401 和 403 停止订阅。调用者负责整体重试上限与取消。存储只在内存中，重启需重新列举。未实现分页或无期限的单连接事件流。

## 控制平面版本

check_control_versions 接管已连接套接字，以双向 TLS 请求 control-plane=true 的 Node 列表。control_versions 也可单独处理同样的 JSON。完整列表符合 1.28.0 下限时返回 0（空列表也通过，请另查 checked）。按服务端顺序首个过旧节点返回 -1，非法版本字符串返回 -2。这三种结果替换报告中的资源版本、已检查数量和首个失败节点名。结构错误或分页返回 -4，传输或 HTTP 错误返回 -5，参数或本地身份校验失败返回 -7，均保留上次报告。响应上限 1 MiB。信任服务端的筛选完整性和名称唯一性。检查结果只描述读取时的快照。

## API Server 指标读取

scrape_metrics(fd, server, ms, trust, utc, identity, limit, out) 接管已连接的套接字，使用双向 TLS 请求 GET /metrics 和 text/plain 0.0.4。预算 0 到 8 MiB，其他请求仍限 1 MiB。仅当状态为 200、正文非空且以 LF 结束时替换 out 并返回 0。预算错误返回 -2，正文不完整返回 -4，网络或响应状态失败返回 -5，身份参数无效返回 -7。调用者另行解析指标。commit_metrics 供已完成传输的响应使用。

## Node 标签和注解

node_metadata(fd, server, ms, trust, utc, identity, name, edits, snapshot) 接管已连接套接字，使用双向 TLS 访问 /api/v1/nodes/{name}。空 edits 表示 GET，非空表示从上次确认的完整 Node JSON 生成 application/json-patch+json。每次调用使用新连接。成功返回 0，替换 snapshot。失败保留本地快照，HTTP 拒绝原样返回状态码。遇到 409 或 422 应重新 GET 并按最新状态重新决策。发送后断连时远端结果未知。

MetadataEdit 的四个字段依次为 labels、key、value、remove。labels 为真时操作标签，否则操作注解。remove 为真时 value 必须为空，删除已缺失的键会跳过。新增与替换均采用 add。标签允许空字符串或最长 63 字节的字母数字及内部点、连字符、下划线。键可带 DNS 子域前缀，路径中的斜线编码为 ~1。批内同一字段不得重复。父映射缺失时只创建一次。

metadata_patch(name, snapshot, edits, patch, uid) 先放置 UID、resourceVersion 两个 test 操作，再写入变更。非法操作返回 -1，编码后超过 16 KiB 返回 -2，无效快照返回 -4。失败保留两个输出。accept_metadata(name, uid, edits, status, body, out) 检查 HTTP 200、v1 Node 身份、非删除状态、映射类型及每项变更的结果。对新增空值要求键存在。非空 edits 必须提供原 UID。

输入上限为 1 MiB Node 正文、每个受检对象 256 项、64 个变更、单值 16 KiB。暂不支持其他资源、状态子资源和任意 JSON Pointer。调用方负责决定业务阶段和已计算的摘要，不在此接口生成摘要或持久化文件。

## K3s 配置阶段记录

以受信任的单写入者目录 root 为边界。配置固定为 encryption-config.json，状态文件为 encryption-state.json。状态内容为阶段、一个连字符和 64 位小写十六进制 SHA-256，不附换行。支持 start、prepare、rotate、rotate_keys、reencrypt_request、reencrypt_active 和 reencrypt_finished。由调用方决定阶段顺序。

- config_record(phase, data, out) 对 1 至 1048576 字节原始数据计算摘要，含空白、换行。stage_from_disk(root, phase, out) 读取普通文件后调用。成功返回 0，参数错误 -1，读取失败 -8，失败保留 out。
- save_stage(root, record) 在目录内创建 0700 暂存目录，写入文件后设为 0600，复查配置再重命名。restore_stage(root, out) 仅接受权限 0600 的普通文件和匹配当前配置的完整记录。读写或格式失败 -8，复核配置失败 -9。目录必须可信，禁止并发替换目录、配置或状态。未提供跨进程锁或断电持久性保证。
- publish_stage(fd, server, ms, trust, utc, identity, name, root, phase, skip_file, snapshot) 基于已有节点快照更新 k3s.io/encryption-config-hash。空阶段表示从文件恢复，不重写文件。非空阶段先计算摘要，节点确认后才落盘。skip_file 为真时仅更新节点。节点操作的错误沿用 node_metadata。-18 表示节点确认后本地写入失败，-19 表示确认后配置复核失败。两者均保留已确认的远端快照，必须重读并协调后重试，不能认定远端回滚。
- stage_agreement(body, local, record) 核对完整控制平面 NodeList。check_stages(fd, server, ms, trust, utc, identity, local, root, phase) 从本地配置构造期望值，按 control-plane=true 查询并核对。最多 256 个节点和 1 MiB。允许加入中的其他节点尚无该注解。发现不同记录返回 -9，本机缺失或未标注返回 -10，格式错误、重复节点、分页或删除中的节点返回 -4。成功仅描述该次读取。

恢复时强制验证摘要与文件权限，阶段精确匹配。这些检查比上游直接重放文件更严格。未实现密钥管理、加密算法、数据重写和完整阶段编排。

## K3s 实例元数据和节点地址

instance_exists() 固定返回 true，instance_shutdown() 固定返回 false。instance_metadata(name, body, result) 从完整的 v1 Node 解析 Instance。默认 provider 为 k3s:// 加节点名，machine_type 为 k3s，分别以 spec.providerID 和稳定实例类型标签覆盖。读取稳定区域、可用区标签。按内部 IP、外部 IP、内部 DNS、外部 DNS、主机名顺序读取 k3s.io 注解。IP 和主机名允许回退到旧标签，DNS 仅读取注解。除主机名外的非空注解按逗号拆分，保留原始顺序。缺内部 IP 返回 -11。

provider_ip(s, out) 将 IP 解为 4 或 16 字节，接受十进制前导零并归一化 IPv4 映射地址。out 是至少 16 字节的调用方暂存区，失败返回 0，此时内容不可用。select_addresses(provided, source, result) 按 alpha.kubernetes.io/provided-node-ip 顺序匹配单 IP 或双栈 IP 对，保留每个地址的所有匹配类型，随后按原顺序追加未被选中的类型。同族双地址、含未指定地址的双栈对、空白或未匹配输入返回 -12。

instance_plan(name, snapshot, patch, expected) 回退到现有状态中的 Hostname，应用上述优先地址规则，按类型和值逐项比较。相同返回空补丁，变化时生成含 UID 和资源版本的 JSON Merge Patch。若仍有外部云控制器初始化污点，返回 -13。reconcile_addresses(fd, server, ms, trust, utc, identity, name, snapshot, changed) 接管连接，使用双向 TLS 更新 Node 的 /status。无需写入时 changed 为 false。accept_addresses 核对 HTTP 200、名称、UID、地址类型、顺序和值后才更新快照和 changed。HTTP 拒绝保留状态码，409 后须重新读入 Node。失败保留原输出。网络中断时远端结果未知。

上限为 1 MiB Node、16 KiB 补丁、64 条地址，每条地址 255 字节、类型 32 字节。provider 最多 1024 字节，机型、区域和可用区各 63 字节。未验证所有原始注解的业务含义。未实现节点初始化、污点清理、持续控制器调度或云负载均衡器。

## 云节点初始化与标签修复

cloud_plan(name, body, out, result) 为 v1 Node 生成 JSON Patch 及 CloudPlan。bound_cloud_plan 增加原 UID 约束。若有 node.cloudprovider.kubernetes.io/uninitialized 污点，先检查内部地址及提供的优先 IP。保留已有 providerID，缺失时使用 k3s:// 加节点名。按实例类型、区域和可用区写入 beta 及稳定标签，按索引从大到小删除全部云初始化污点。未初始化的节点缺内部地址返回 -11，优先 IP 不匹配返回 -12。无初始化污点时仅以已存在的 beta 标签修复对应的稳定标签。空补丁表示无需写入。失败时保留 out 和 result。

cloud_ack(name, plan, status, body, snapshot) 只在 HTTP 200、节点身份、预期标签、providerID、初始化污点删除及其余污点内容都确认后替换快照。其他污点按原顺序核对 key、effect、value 和 timeAdded。最多 64 个污点，正文最多 1 MiB，补丁最多 16 KiB。HTTP 拒绝保留状态码，无效资源或响应返回 -4。

sync_cloud(host, port, server, ms, trust, utc, identity, name, snapshot, report) 使用双向 TLS。空快照先 GET，非空快照作为首次计划依据。补丁测试 UID 和 resourceVersion。遇到 409 或 422，等待 50–99 毫秒后重读，仅在同 UID 且版本已变化时重算，最多 20 次尝试。UID 改变返回 -14。ms 是每次交换的超时参数。初始化写入确认后立即调用 /status 更新节点地址，后续标签修复不触发地址更新。

参数有效后 CloudSync 报告尝试和冲突次数以及已确认的 spec_written、status_written。首次写入已确认而地址更新失败时保留已确认快照，调用方应重新读取并用 reconcile_addresses 补做地址同步。断连时远端结果可能未知。本接口处理一次同步，不负责持续监听、事件记录、删除后的队列管理或自定义云标签。

## K3s ServiceLB 入口状态

lb_name(name, uid) 返回 svclb-、最多 48 字节的服务名前缀、连字符和 UID 前八个十六进制字符。截断时去掉末尾连字符。无效输入返回空。

lb_plan(ns, name, lb_ns, service, pods, nodes, slices, rootless, patch, result) 读取 Service、PodList、NodeList 和 Local 策略所需的 EndpointSliceList，输出带 UID 和资源版本的状态合并补丁以及 ServiceView。仅处理没有指定其他控制器类的 LoadBalancer。匹配负载均衡命名空间及服务名、服务命名空间标签，要求 Pod 已绑定节点、具有 PodIP 且 Ready=True。Local 模式还要求该节点有显式就绪且 targetRef.kind 为 Pod 的服务端点。

所有候选节点只要存在外部 IP 就统一选用外部集合，否则使用内部集合。按原字符串去重并在各地址族内按字节排序，按 Service 指定的地址族顺序拼接。若筛选得到非空列表且 rootless 为真，则使用 127.0.0.1。允许清空入口。已一致时返回空补丁。lb_confirm 验证响应 HTTP 状态、Service 身份和有序 IP 列表。

sync_lb(host, port, server, ms, trust, utc, identity, ns, name, lb_ns, rootless, result, changed) 通过双向 TLS 重新读取各资源并按需更新 Service 的 /status。成功返回 0，changed 表示是否确认了写入。失败时保留两个输出。无效名称返回 -1，无效资源或分页返回 -4，非目标服务返回 -15，HTTP 拒绝保留原状态码。冲突时应重新同步。单个响应不超过 1 MiB，补丁不超过 16 KiB，最多 256 个候选节点、每节点 64 条地址、内外 IP 各 128 个。不同列表间没有事务快照。未管理 DaemonSet 和实际转发，仅比较 IP，未同步其他入口属性。

## ServiceLB DaemonSet

ds_manifest(ns, name, lb_ns, service, enabled, image, out) 从 v1 Service 构造 apps/v1 DaemonSet，支持双栈、Cluster、Local、两种池标签、优先级和附加 tolerations。最多 32 个端口、32 条附加容忍规则，输出上限 15000 字节。ds_selector 只接受完整 NodeList，任一节点带有 enablelb 标签即启用选择器。镜像由调用方提供。

sync_daemon(host, port, server, ms, trust, utc, identity, ns, name, lb_ns, image, retired, changed) 使用双向 TLS。retired 为空时读取 Service 和节点并创建或更新，其余情况由调用者提供已退役 Service 的完整 UID 请求清理。只管理带匹配 kense.io/service-uid 注解、服务名称和命名空间标签的对象。更新整体替换 spec，其他控制器不应共同管理这个字段。无变化时保留 API 默认值。更新和删除检查对象 UID 和资源版本，遇到冲突由调用者重新读取。返回 0 后 changed 表示写入是否被接受。删除成功可能仍在后台执行。失败返回负错误码或 HTTP 状态，保留 changed。响应丢失时服务器可能已接受操作。未实现跨资源事务、事件循环、Pod 调度或数据面。

## ServiceLB 控制器

lb_round(host, port, server, ms, trust, utc, identity, scope, lb_ns, image, rootless, report) 确保 lb_ns 与 svclb 服务账号存在，读取 DaemonSet 和 Service 全量列表，清理已退役的服务对象，逐服务同步工作负载和入口状态。scope 为空时处理所有命名空间，否则仅处理指定命名空间。每份列表限 1 MiB，最多接纳 256 条匹配记录。拒绝分页、重复和结构异常的清单，保留原报告。初始化操作可能已经生效。

清理需要原服务命名空间、名称、完整 UID 和工作负载归属吻合，并再次读取 Service 确认其消失、重建、退出管理或正在删除。多个 API 请求间没有事务隔离，调用者应限制对应标签和注解的写权限。单个服务同步失败时继续其他服务。LBRound 记录候选数、已接受的清理、部署和状态更新次数、失败数及首个错误。无错误返回 0。

run_lb(host, port, server, ms, trust, identity, scope, lb_ns, image, rootless, interval, rounds, last) 每轮重新取得 UTC 时间。间隔单位为毫秒，范围 50 至 60000。失败时翻倍至多 60000，成功后恢复。rounds 为正数时执行指定轮次并返回末轮结果，为 0 时持续轮询直到进程退出。此模式没有持久游标、选主、凭据轮换或进程内取消。慢请求和失败退避会延后整轮进度。

## ServiceLB 事件队列

run_lb_events(host, port, server, ms, trust, identity, scope, lb_ns, image, rootless, steps, last) 提供串行 Watch 控制器。ms 为 1500 至 60000 毫秒。steps 为零时运行至进程退出，正数限定步骤并返回末步结果。一步为一次初始化或一次短 Watch，以及就绪项处理。last 仅描述末步。原有 run_lb 继续支持轮询。

lb_seed 先获取 Pod、EndpointSlice 和 Node 列表的资源版本，再完整列出 DaemonSet 和 Service，按服务命名空间及名称合并当前和待清理对象。lb_watch 按服务、Pod、EndpointSlice、DaemonSet、节点轮转，每次请求一秒，采用五个独立的正整数资源版本。lb_batch 接收完整的换行分隔 JSON，拒绝逆序、截断、超限和异类事件。相同版本可承载多个事件。游标与队列一起提交。节点事件、过期版本、解码错误和溢出触发重新列举，正常运行每分钟检查一次重建条件。重建时恢复仍存在任务的延时。

lb_drain 按入队顺序跳过未到期的任务，按键限制读取范围，每项独立更新部署和入口。成功移除，失败移至队尾，首次等待 250 毫秒，随后翻倍，上限一分钟。重复通知保留原截止时间。LBQueue 最多 512 个键，响应上限 1 MiB。操作只允许一个工作线程。高频变更可能导致频繁重建，服务端超时和单轮处理时间影响延迟。未实现并发 Watch、租约选主或无界事件流活性保证。

## ServiceLB 分页恢复

lb_seed 追加可选的 limit 参数，默认每页 64 条，范围 1 至 256。它通过 lb_scan 完整读取 Service 和 DaemonSet 两份清单。每份清单最多 64 页、256 个匹配对象，每页响应上限 1 MiB。其他三类资源只需要列举版本。所有扫描成功后一起发布队列和五个游标。原有 lb_round 的单次清单处理仍拒绝非空续页令牌。

lb_page(state, scope, lb_ns, stream, requested, code, data) 接收单页。stream 为 0 或 3。LBPages 的首个请求使用空令牌，后续使用原始 cursor。lb_page_query 对至多 2048 字节的可见 ASCII 令牌进行百分号编码。各页必须有相同的列表版本、资源类型及命名空间范围。拒绝循环令牌和跨页重复的匹配身份。HTTP 410 锁定当前草稿，下一次遍历须从空状态开始。仅 complete 为真时可以消费完整清单。lb_scan 自动保存私有草稿，失败保留调用方输出。

库内模块使用 kube_ 前缀，以便同一 K 程序同时导入 cloud_kube 和 kv_etcd。

## ServiceLB 重启恢复

run_lb_events 追加可选参数 root。空字符串使用内存队列。非空时使用由单个控制器独占的可信目录，在读取 kube-system 命名空间 UID 后核对集群、服务器名和端口、信任根摘要、服务范围、负载均衡命名空间、镜像及 rootless 设置。该模式需要读取 kube-system 命名空间的权限。缺少状态文件时重新列举。文件损坏、配置不匹配或读写失败返回 -8。改变部署配置时可使用新的空目录启动。

lb_save 和 lb_restore 在 servicelb.state 中一起保存五个游标、下次流位置、队列顺序、退避和重建标志。lb_pack 和 lb_unpack 接受毫秒墙钟和单调时钟，恢复时扣除停机时间，时钟回退或距上次完整扫描已达一分钟时要求重建。状态文件按 SHA-256 校验，不含证书或密钥。摘要只能检测意外损坏。读者需要信任目录和写入者。

处理队列前原子替换检查点，处理后再次保存。中断时可能重放已执行的操作，依靠按身份和版本重新读取及幂等同步收敛。未验证断电持久性、多进程并发写入或跨主机时钟偏差。EndpointSlice 的 endpoints 字段为 null 或空数组时都按零个端点处理，缺字段和其他类型仍然拒绝。

## K3s Addon

AddonClient 使用目标地址、TLS 名称、DER 根、NodeIdentity 和每次请求超时。addon_open(client, source, create, out) 按文件名第一个点前的部分在 kube-system 读取 Addon。create 为真时缺失则创建。拒绝同名不同来源或正在删除的对象。addon_current 比较清单原始字节的 SHA-256。

addon_commit(client, addon, manifest, kinds, applied) 仅在调用方确认应用成功后，以 UID、resourceVersion 和来源为前置条件提交摘要与 GVK 注解。kinds 以分号分隔，例如 /v1, Kind=ConfigMap。addon_delete 使用 UID 和版本条件删除 Addon，缺失视为成功。删除前调用方负责清理相关资源，返回 0 也可能表示 API 已接受删除。

sync_addon_map(client, source, manifest, force, out) 驱动单个同名 kube-system ConfigMap。只接受 JSON，根字段仅 apiVersion、kind、metadata 和非空字符串映射 data，元数据仅 name 和 namespace。最多 256 个键，请求体最多 16384 字节。只更新唯一所有者与 Addon 匹配的现有对象。force 为真时即使摘要相同也核对远端内容。成功返回 0，HTTP 失败透传状态，负数代表本地校验或传输失败。失败保留调用方输出。多个 API 请求不具备整体事务性，失败后应重新读取并重试。未实现任意多资源 YAML、文件监听、跨命名空间所有权、旧资源剪枝或完整控制器。

## ETCDSnapshotFile

使用 AddonClient 访问集群级 k3s.cattle.io/v1 资源。SnapshotFile 的 node 是源节点，bucket 非空表示 S3。文件名与绝对 file:/// 或 s3:// 位置必须对应，失败的本地快照允许空位置。compressed 必须匹配 .zip 后缀。源节点限 63 字节。时间为 Unix 秒，大小为非负整数字节，ready 要求大小为正且没有错误。message 仅供可公开的错误摘要。snapshot_name 根据节点和位置生成六位 SHA-256 后缀。

snapshot_sync(client, file, out) 读取后创建或更新 status，重放跳过相同状态。更新使用 UID 和 resourceVersion 条件，冲突或并发删除最多尝试三轮。snapshot_get 比对完整文件身份。snapshot_list(client, limit, out) 每页 1 到 256 条，最多 64 页和 4096 条，按固定资源版本遍历，拒绝重复对象和游标。失败保留原输出，410 需重新遍历。

snapshot_prune(client, record, now, complete, missing, intentional) 仅适用于调用方已经完成源存储盘点且确认缺失的记录。失败记录按错误时间保留一天，S3 成功记录从 API 创建时起保留一分钟，显式删除可跳过等待。缺少错误时间的未就绪记录默认保留。返回 1 表示保留，0 表示 API 接受删除或记录不存在。只删除 API 对象，调用方管理文件。未验证远程对象实际存在性。

支持整数及带 k/M/G/T/P/E 或 Ki/Mi/Gi/Ti/Pi/Ei 后缀的整数字节数。暂不支持小数、科学计数法和完整 Quantity 语法。S3 仅写入桶和前缀。已有额外元数据通过仅修改 status 保留，本地盘点可导入旧元数据，支持从 kube-system Secret 读取 S3 配置并按桶和目录前缀盘点 S3 快照记录。尚未实现事件通知。

## 本地快照盘点

snapshot_scan(root, node, out) 对专用的绝对路径执行按目录排序的广度优先扫描，保留嵌套文件真实位置。拒绝符号链接、特殊文件、空文件和读取失败。忽略 .part 文件与 .metadata 目录。去掉 .zip 后读取末尾 Unix 秒，非数字后缀回退到修改时间。目录深度至多 16 层，总目录数 4096，文件数 1024，单个目录名列表最多 1 MiB。调用方须信任根路径及其上级目录，使用 UTF-8 且无换行的文件名。扫描检查属性，不校验快照内容。

snapshot_reconcile(client, root, node, now, limit, report) 执行一轮盘点。先读磁盘，按节点标签分页查询 API，再创建或更新记录。重新扫描并对照路径、大小、修改时间及附加元数据后，才清理本节点本目录下缺失的记录。无位置的本节点失败记录按保留期处理。删除前再次检查路径及对应 .part 文件，使用 UID 和版本条件，仅删除 API 对象。其他节点、S3 和其他目录的记录不参与清理。报告只在整轮成功时发布，错误不会撤销此前成功的 API 操作。调用方负责周期调度和串行管理目录。两次扫描不能排除最后一次检查后发生的文件变化。

创建时优先读取快照所在目录的上一级 .metadata 目录下的同名 JSON 字符串映射，最多 8192 字节。缺失时从 kube-system/k3s-etcd-snapshots 中按 local- 键读取 Base64 编码的映射，要求原文件名、位置和节点一致。忽略无法匹配或解码的旧条目，磁盘元数据损坏则中止。已有记录不回填，也不反写旧 ConfigMap。snapshot_list 可传入第四个参数 node 限定查询，snapshot_sync 可传入第四个参数 extra 作为新对象元数据。

## S3 配置 Secret 与远程快照盘点

snapshot_s3_load_secret(client, secret_name, out) 读取 kube-system 中的 S3 配置 Secret（etcd-s3-* 键）及可选 CA ConfigMap（etcd-s3-endpoint-ca-name），校验桶名、超时时长、保留份数、目录段、寻址模式和规范 Base64，失败保留输出。snapshot_list_s3 按 s3 标签分页查询集群级 ETCDSnapshotFile，拒绝混入本地记录。snapshot_s3_reconcile(client, bucket, prefix, before, after, now, limit, report) 要求两次完整远程清单一致且全部条目归属目标桶和目录前缀，发布或更新记录后仅在满足 60 秒新创建保护期与 24 小时失败保留期且仍缺失时按 UID 和版本清理，隔离本地、其他桶及相近前缀记录。

## Kubernetes Bootstrap Token Secret 与 SelfSubjectReview

bootstrap_secret_doc(bt, now, ttl_s) 与 bootstrap_secret_decode(raw, out) 编解码 kube-system 下的 bootstrap.kubernetes.io/token Secret，要求名称精确匹配 bootstrap-token-<token-id>、6+16 小写字母数字格式、RFC3339 过期时间，且所有 auth-extra-groups 须以 system:bootstrappers: 开头。bootstrap_token_create、bootstrap_token_get、bootstrap_token_list（按类型字段筛选分页）与 bootstrap_token_delete（按 UID 与版本条件删除）直接管理集群引导令牌。bootstrap_token_review 以仅校验服务端的 TLS 1.3 连接携带 Bearer 令牌调用 /apis/authentication.k8s.io/v1/selfsubjectreviews 核验服务端身份与组。

## 动态服务端证书 Secret（dynamiclistener）

`DynCertSecret` 表示 `kube-system/k3s-serving` 等 `kubernetes.io/tls` 类型的动态证书 Secret，包含 `ns`、`name`、`uid`、`revision`、`fingerprint`、`is_static` 与换行分隔的 SAN 列表 `sans`。`dyn_cn_key(cn, out)`、`dyn_san_covered(cn, existing_nl)` 与 `dyn_merge_sans(existing_nl, requested_nl, allow_nl, allow_wildcard, prune_stale, max_sans, out_nl, changed)` 实现 `dynamiclistener` 的 `listener.cattle.io/cn-*` 注解键哈希、RFC 6125 单标签通配符覆盖、运行时通配符拦截、陈旧 SAN 剪枝（FilterExisting）与 `MaxSANs` 上限控制。`dyn_plan_action` 决策 `0(NOOP)`、`1(CREATE)`、`2(UPDATE)` 或 `3(STATIC_SKIP)`，对带 `listener.cattle.io/static=true` 注解的静态证书始终返回 `STATIC_SKIP` 禁止覆盖。`dyn_secret_doc`、`dyn_secret_decode`、`dyn_secret_get`、`dyn_secret_create` 与 `dyn_secret_update` 通过 `resourceVersion` 乐观并发读写 `kubernetes.io/tls` Secret。
