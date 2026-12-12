# 有限域契约验证

- 实现提交 `d455a5c9487b9bc8e8b494c5f0bd6ce566a98f63`，工具 `k v0.4.1-65-gaa152f5 (runtime ad0b647c1a57)`
- [端到端程序](../tests/e2e.k) 通过。验证范围为通过已连接的 HTTP/1.1 套接字获取单命名空间资源列表，读取名称和资源版本，明确拒绝分页响应与重复资源名。调用即接管套接字，超时或服务拒绝保留旧快照。以本机服务重复返回同一资源验证收敛。列表接口不提供凭据、TLS 或 watch。 通过可信端点登记 Node、更新 Ready 和续租同名 Lease，核对机器标识、UID、所有者、持有者和时间。 新增独立节点双向 TLS 入口，验证错误参数或明文对端时拒绝请求并保留状态。支持 Ed25519 单证书或 P-256 服务端链与 Ed25519 或 P-256 客户端证书，进程内换证需递增版本、固定节点和租约 UID，候选凭据成功续租后才启用。未覆盖持久化、自动签发、通用 PKIX 或正式 K3s 证书。
- [独立判据及枚举](model.k) 生成 1290 个观察值，期望为真的有 63 个，为假的有 1227 个。
- 输入边界为列表长度 0 至 34、是否重复名称、HTTP 200、403、500 共 210 项。端到端另测服务超时、两次相同列表、失败和独立重放。 保留原 210 项，分别对 Node 和 Lease 枚举 16 类回复、3 种操作、4 种状态码、2 种历史或时间条件，各增加 384 项。边界增至 977、978。未证明网络调度、认证、并发一致性、时钟可靠性或控制面存活。 保留原 978 项，新增 read-node 与 renew 在信任公钥长度、种子长度、证书是否为空、主机名格式组合下连接回环明文服务的 32 项。检查是否发出 ClientHello、拒绝明文响应和本地状态不变。成功的 API Server 交互另行实测。 保留前 1010 项，增加 6 种显式配置的信任材料与 4 组时间的 24 个组合。检查原始公钥和 DER CA 的入口条件、叶证书与截断数据拒绝及输入保留，共 1034 项。 保留原 1034 项，增加 256 组版本、证书重复、密钥长度与四项资源标识组合。检查换证准入和无效端口时旧状态保留，共 1290 项。实际 RBAC 拒绝与成功续租另行联测。
- 契约文件 SHA-256 为 `1e88139c6c088e160d2ccd51f55f76adba009cd66d34aa6218b70a8a57ebd1a4`。

## 结果

```text
states: 2579 generated, 1290 distinct, 0 left on queue, depth 2
actions (times enabled): Done=1289 Evaluate=1289
VERDICT: PASS
states: 2581 generated, 1291 distinct, 0 left on queue, depth 2
actions (times enabled): Done=1290 Evaluate=1290
VERDICT: PASS
```

TLC 穷举前 N−1 和全部 N 个观察值。每个编号由 K 测试程序的循环确定。每行包含编号、独立预期、实际判定与后置条件。模型校验判定相符且后置条件成立。检查对象是实际 K 代码在有限域内的结果表，不覆盖未枚举输入、真实并发交错、编译器正确性或外部服务行为。

## 反例

在临时副本把 `candidate.generation <= active.generation` 改为 `candidate.generation < active.generation` 后，第 1035 号观察值出现反例。预期 0，实际 1，后置条件 0。模型中反转 Observed 判断也触发 ContractHolds 违规。原始源码未被更改。

## 复核

运行 `k run tests/e2e.k` 和 `k run verification/model.k`。正式复核使用 kense 主仓库的 [验证脚本](https://github.com/kense-labs/kense/blob/main/ecosystem/verify.py) 和 dmoka/skills 的 model-check-design 工具。
