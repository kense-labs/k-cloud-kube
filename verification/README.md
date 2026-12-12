# 有限域契约验证

- 实现提交 `8f9c2ddaf9120c28f9ce8fa3193321912a04dfa2`，工具 `k v0.4.1-65-gaa152f5 (runtime ad0b647c1a57)`
- [端到端程序](../tests/e2e.k) 通过。验证范围为通过已连接的 HTTP/1.1 套接字获取单命名空间资源列表，读取名称和资源版本，明确拒绝分页响应与重复资源名。调用即接管套接字，超时或服务拒绝保留旧快照。以本机服务重复返回同一资源验证收敛。不提供凭据、TLS、写操作或 watch。
- [独立判据及枚举](model.k) 生成 210 个观察值，期望为真的有 35 个，为假的有 175 个。
- 输入边界为列表长度 0 至 34、是否重复名称、HTTP 200、403、500 共 210 项。端到端另测服务超时、两次相同列表、失败和独立重放。
- 契约文件 SHA-256 为 `bff876331d20be3bd35078dac9a91f26225b4e7bd838484a4757612fb22a2c65`。

## 结果

```text
states: 419 generated, 210 distinct, 0 left on queue, depth 2
actions (times enabled): Done=209 Evaluate=209
VERDICT: PASS
states: 421 generated, 211 distinct, 0 left on queue, depth 2
actions (times enabled): Done=210 Evaluate=210
VERDICT: PASS
```

TLC 穷举前 N−1 和全部 N 个观察值。每个编号由 K 测试程序的循环确定。每行包含编号、独立预期、实际判定与后置条件。模型校验判定相符且后置条件成立。检查对象是实际 K 代码在有限域内的结果表，不覆盖未枚举输入、真实并发交错、编译器正确性或外部服务行为。

## 反例

在临时副本把 `count > 32` 改为 `count >= 32` 后，第 192 号观察值出现反例。预期 1，实际 0，后置条件 0。模型中反转 Observed 判断也触发 ContractHolds 违规。原始源码未被更改。

## 复核

运行 `k run tests/e2e.k` 和 `k run verification/model.k`。正式复核使用 kense 主仓库的 [验证脚本](https://github.com/kense-labs/kense/blob/main/ecosystem/verify.py) 和 dmoka/skills 的 model-check-design 工具。
