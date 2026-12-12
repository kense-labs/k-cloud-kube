# 有限域契约验证

- 实现提交 `5c83f2971b4d36a03ffeabb0e87c6fd6b689c9fc`，工具 `k v0.4.1-65-gaa152f5 (runtime ad0b647c1a57)`
- [端到端程序](../tests/e2e.k) 通过。验证范围为通过已连接的 HTTP/1.1 套接字获取单命名空间资源列表，读取名称和资源版本，明确拒绝分页响应与重复资源名。调用即接管套接字，超时或服务拒绝保留旧快照。以本机服务重复返回同一资源验证收敛。不提供凭据、TLS 或 watch。 通过可信端点登记 Node、更新 Ready 和续租同名 Lease，核对机器标识、UID、所有者、持有者和时间。
- [独立判据及枚举](model.k) 生成 978 个观察值，期望为真的有 55 个，为假的有 923 个。
- 输入边界为列表长度 0 至 34、是否重复名称、HTTP 200、403、500 共 210 项。端到端另测服务超时、两次相同列表、失败和独立重放。 保留原 210 项，分别对 Node 和 Lease 枚举 16 类回复、3 种操作、4 种状态码、2 种历史或时间条件，各增加 384 项。边界增至 977、978。未证明网络调度、认证、并发一致性、时钟可靠性或控制面存活。
- 契约文件 SHA-256 为 `f605fae2050eb8d9e3ba0c214eb08bf7e2d27b3ed51de5f0f85dbc071ec86e0e`。

## 结果

```text
states: 1955 generated, 978 distinct, 0 left on queue, depth 2
actions (times enabled): Done=977 Evaluate=977
VERDICT: PASS
states: 1957 generated, 979 distinct, 0 left on queue, depth 2
actions (times enabled): Done=978 Evaluate=978
VERDICT: PASS
```

TLC 穷举前 N−1 和全部 N 个观察值。每个编号由 K 测试程序的循环确定。每行包含编号、独立预期、实际判定与后置条件。模型校验判定相符且后置条件成立。检查对象是实际 K 代码在有限域内的结果表，不覆盖未枚举输入、真实并发交错、编译器正确性或外部服务行为。

## 反例

在临时副本把 `text_of(owner, "uid") != n.uid[..]` 改为 `text_of(owner, "uid").len == 0` 后，第 219 号观察值出现反例。预期 0，实际 1，后置条件 0。模型中反转 Observed 判断也触发 ContractHolds 违规。原始源码未被更改。

## 复核

运行 `k run tests/e2e.k` 和 `k run verification/model.k`。正式复核使用 kense 主仓库的 [验证脚本](https://github.com/kense-labs/kense/blob/main/ecosystem/verify.py) 和 dmoka/skills 的 model-check-design 工具。
