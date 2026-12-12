# k-cloud-kube

K0981 · 集群资源客户端 · **实验性实现** · [MIT](LICENSE) · [生态目录](https://github.com/kense-labs/kense/tree/main/ecosystem)

通过已连接的 HTTP/1.1 套接字获取单命名空间资源列表，读取名称和资源版本，明确拒绝分页响应与重复资源名。调用即接管套接字，超时或服务拒绝保留旧快照。以本机服务重复返回同一资源验证收敛。列表接口不提供凭据、TLS 或 watch。 通过可信端点登记 Node、更新 Ready 和续租同名 Lease，核对机器标识、UID、所有者、持有者和时间。 新增独立节点双向 TLS 入口，验证错误参数或明文对端时拒绝请求并保留状态。支持 Ed25519 单证书或 P-256 服务端链与 Ed25519 客户端证书，未覆盖通用 PKIX 或正式 K3s 证书。

## 使用与验证

在消费项目运行 `k add kense-labs/k-cloud-kube` 和 `k lock`，然后在源码中使用 `import cloud_kube;`。

[实现](cloud_kube.k) · [端到端示例](tests/e2e.k) · [验证记录与反例](verification/README.md)

~~~sh
k install --locked --offline
k test --locked --offline
k verify
k build --locked --offline
~~~

列表长度 0 至 34、是否重复名称、HTTP 200、403、500 共 210 项。端到端另测服务超时、两次相同列表、失败和独立重放。 保留原 210 项，分别对 Node 和 Lease 枚举 16 类回复、3 种操作、4 种状态码、2 种历史或时间条件，各增加 384 项。边界增至 977、978。未证明网络调度、认证、并发一致性、时钟可靠性或控制面存活。 保留原 978 项，新增 read-node 与 renew 在信任公钥长度、种子长度、证书是否为空、主机名格式组合下连接回环明文服务的 32 项。检查是否发出 ClientHello、拒绝明文响应和本地状态不变。成功的 API Server 交互另行实测。 保留前 1010 项，增加 6 种显式配置的信任材料与 4 组时间的 24 个组合。检查原始公钥和 DER CA 的入口条件、叶证书与截断数据拒绝及输入保留，共 1034 项。

[设计](DESIGN.md)、[接口草案](API.md)和[验收规划](ACCEPTANCE.md)保留立项时的约定。已验证边界以当前证据为准。
