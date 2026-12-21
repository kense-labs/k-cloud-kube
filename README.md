# k-cloud-kube

English | [简体中文](README.zh-CN.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE) [![K >= 0.8.5](https://img.shields.io/badge/K-%3E%3D0.8.5-0f766e.svg)](https://github.com/kense-labs/klang) [![Version](https://img.shields.io/badge/version-v0.2.2-1d4ed8.svg)](CHANGELOG.md) [![E2E Coverage](https://img.shields.io/badge/E2E%20Coverage-100.00%25-16a34a.svg)](tests/e2e.k) [![TLC Verified](https://img.shields.io/badge/TLC%201.7.4-PASS%20x2-16a34a.svg)](verification/README.md)

**K0981** · Pure-K **集群资源客户端** library (`开发与运维 / 云平台与编排`) for the [Kense K Language Ecosystem](https://github.com/kense-labs/kense/tree/main/ecosystem).

## Overview

通过已连接的 HTTP/1.1 套接字获取单命名空间资源列表，读取名称和资源版本，明确拒绝分页响应与重复资源名。调用即接管套接字，超时或服务拒绝保留旧快照。以本机服务重复返回同一资源验证收敛。列表接口不提供凭据、TLS 或 watch。 通过可信端点登记 Node、更新 Ready 和续租同名 Lease，核对机器标识、UID、所有者、持有者和时间。 新增独立节点双向 TLS 入口，验证错误参数或明文对端时拒绝请求并保留状态。支持 Ed25519 单证书或 P-256 服务端链与 Ed25519 或 P-256 客户端证书，进程内换证需递增版本、固定节点和租约 UID，候选凭据成功续租后才启用。同密钥续签可在可信目录保留公开证书和条件续租意图，核对远端状态后再提交。未覆盖断电、外部密钥保管、自动签发、通用 PKIX 或正式 K3s 证书。 新增 K3s 节点客户端证书申请的 TLS 传输。固定 POST 目标，区分 Basic、Bearer 和双向 TLS。只交付 200 且符合前缀和长度约束的原始响应，实际证书验证由 k-identity-mtls 完成。 K10 安全令牌引导。单张自签根按原 PEM 校验，多张限中间与自签根两张，按根 DER 校验。仅固定公开 GET 允许延后校验路径，验证摘要和同一握手的服务端链后重新建立受信 TLS 才提交申请。 Agent 获取控制配置、客户端 CA 和服务端 CA 后申请节点身份。解析端口、双栈地址、网络策略所需网段和 NodePort 范围。所有步骤成功才向调用方交付候选，证书主体和密钥由身份库验证。 通过双向 TLS 获取集群 NodeList 或定时结束的 Node Watch 响应。仅在 HTTP 200 时交付完整响应，由调用方解析。 增加按已应用游标订阅节点、单请求编号、退避重试、410 重新列举和授权失败停止。 双向 TLS 控制平面列表与 1.28.0 版本下限判断。 支持双向 TLS 抓取 API Server 的 /metrics，正文上限 8 MiB。 支持双向 TLS 读取 Node 和带 UID、resourceVersion 前置检查的标签及注解 JSON Patch。 新增 K3s 配置阶段摘要、确认后原子落盘与启动恢复、控制平面一致性检查。仅支持受信任的单写入者目录。 支持 K3s InstancesV2 元数据、单栈及双栈优先地址筛选、Node 地址状态更新与结果核对。 支持 K3s 云节点初始化、污点清理、标签修复与版本冲突重读。 支持 K3s ServiceLB 的状态选择及双向 TLS 写回，不含 DaemonSet 创建及流量转发。 ServiceLB DaemonSet 按完整服务 UID 和标签匹配归属，保留冲突前的输出，按流量策略映射端口并移除过时的节点选择条件。 ServiceLB 按命名空间或全局循环同步，启动时确保命名空间和服务账号存在，按新鲜读取结果确认清理资格。 ServiceLB 短 Watch 按命名空间与服务名合并任务，失败后独立延时，完整批次才提交队列及游标。 ServiceLB 的 Service 与 DaemonSet 分页重建固定资源版本、范围与续页令牌，拒绝跨版本提交和复用过期状态。 ServiceLB 进程重启恢复五路游标、队列顺序和剩余退避时间，隔离不同集群和损坏文件。EndpointSlice 的空值和空数组都表示没有端点。 K3s Addon 创建、读取、按 UID 和版本提交清单摘要及 GVK 注解、条件删除。单个同名 kube-system ConfigMap 支持创建、更新、重放和强制漂移修复，仅管理唯一匹配 Addon UID 的对象。未实现通用 Wrangler 应用及剪枝。 K3s 集群级 ETCDSnapshotFile 命名、状态登记、分页和有条件删除，区分本地与 S3 元数据，失败及远程记录按保留期清理。 本地快照按节点和目录盘点，二次检查后清理缺失记录，创建时优先读取磁盘元数据并可从旧 ConfigMap 导入。 新增 K3s S3 配置 Secret 与可选 CA ConfigMap 解析，以及按桶与目录前缀隔离的 S3 ETCDSnapshotFile 二次盘点与条件清理。 新增 Kubernetes cluster-bootstrap 令牌 Secret 编解码、按类型分页列举、条件删除及仅校验服务端的 Bearer TLS SelfSubjectReview 核验。 新增面向 dynamiclistener 的 kubernetes.io/tls Secret 编解码、listener.cattle.io/cn-* SAN 合并与剪枝、listener.cattle.io/static=true 静态证书保护及乐观并发读写。

## Architecture

- **Public Facade**: [`cloud_kube.k`](cloud_kube.k) (`namespace cloud_kube;`) exposes stable domain types, diagnostics, and primary APIs.
- **Isolated Internals**: [`internal/`](internal/) (`kube_crypto_ecdsa.k, kube_crypto_tls.k, kube_crypto_x509.k, kube_digest_sha2.k, kube_http_client.k, kube_join_pem.k, kube_lb_yaml.k, kube_modular.k, kube_net_ip.k, kube_node_civil.k, kube_node_semver.k, kube_node_stamp.k, kube_storage_checkpoint.k, kube_val.k`) encapsulates core algorithms and invariants in package-scoped namespaces for collision-free multi-package imports.
- **Zero Native/FFI Dependencies**: 100% pure K (`>=0.8.5`), offline-lockable via `k.kcl` + `k.lock`.

## Installation & Usage

Install via the K package manager (`k >= 0.8.5`) with SemVer range resolution:

```sh
k add kense-labs/k-cloud-kube --version "^0.2.2"
k lock
k audit
```

Import the root module in your K source file:

```k
import cloud_kube;
```

See [`tests/e2e.k`](tests/e2e.k) for complete runnable end-to-end examples covering normal flows, error diagnostics, and isolated replay.

## Verification & Quality Gates

| Gate | Status | Evidence |
| --- | --- | --- |
| Pure-K Purity | **PASS** (zero FFI / foreign code) | [`cloud_kube.k`](cloud_kube.k) |
| End-to-End Tests | **PASS** (**100.00%** `.k` line coverage via `clang --coverage` + `llvm-cov`) | [`tests/e2e.k`](tests/e2e.k) |
| Formal Verification | **PASS x2** (9009 bounded observations, TLC 1.7.4 `Prefix` & `Full`, `able-to-fail`, `escape-hatches: 0`) | [`verification/README.md`](verification/README.md) |
| Mutation Testing | **KILLED** (single-site source mutant caught with recorded counterexample) | [`verification/contract.json`](verification/contract.json) |
| Package & SemVer | **PASS** (`k lock`, `k audit`, `k build -O3 --lto --cpu=native`, `k publish --dry-run`, consumer install verified) | [`k.kcl`](k.kcl) · [`CHANGELOG.md`](CHANGELOG.md) |
| Performance | **PASS** (`-O3 --lto --cpu=native`, BCE-optimized pure K) | [`k.kcl`](k.kcl) |


Run all checks locally:

```sh
k task ci
```

Verification domain: 列表长度 0 至 34、是否重复名称、HTTP 200、403、500 共 210 项。端到端另测服务超时、两次相同列表、失败和独立重放。 保留原 210 项，分别对 Node 和 Lease 枚举 16 类回复、3 种操作、4 种状态码、2 种历史或时间条件，各增加 384 项。边界增至 977、978。未证明网络调度、认证、并发一致性、时钟可靠性或控制面存活。 保留原 978 项，新增 read-node 与 renew 在信任公钥长度、种子长度、证书是否为空、主机名格式组合下连接回环明文服务的 32 项。检查是否发出 ClientHello、拒绝明文响应和本地状态不变。成功的 API Server 交互另行实测。 保留前 1010 项，增加 6 种显式配置的信任材料与 4 组时间的 24 个组合。检查原始公钥和 DER CA 的入口条件、叶证书与截断数据拒绝及输入保留，共 1034 项。 保留原 1034 项，增加 256 组版本、证书重复、密钥长度与四项资源标识组合。检查换证准入和无效端口时旧状态保留，共 1290 项。实际 RBAC 拒绝与成功续租另行联测。 增加 192 组恢复判定，枚举名称、机器、两个 UID、租约版本和时长是否改变以及旧值、目标和更晚三个时间。共 1482 项。仅原状可发送，仅版本改变且精确命中目标可确认。另测截断、目录重开和过期写入者，不穷举文件系统和网络交错。 保留 1482 项。增加 8 种 IP、8 种认证与 8 种主机、节点名、密码条件的 512 项组合，以及 8 种状态、4 种正文和 2 种输出状态的 64 项响应检查，共 2058 项。端到端另测签名请求逐字节变异与截断、明文拒绝。未证明 TLS 协议、证书授权、任意网络时序或真实 K3s 服务端互操作。 保留 2058 项。新增 4 种前缀、4 种摘要形态、8 种凭据的 128 项组合，以及 8 种 CA 文件、2 种摘要、2 个时刻和 2 种输出状态的 64 项组合，共 2250 项。正式模型仅检查令牌分段、CA 选择与保存。网络顺序由隔离联测另查。未验证任意证书、加密算法或真实 Supervisor。 保留 2250 项。新增 8 种 HTTPS 端口、8 种 NodePort 范围、4 种 DNS 和两种策略模式的 512 项组合，独立列举 IPv4 掩码第三字节全部 256 个值，再检查 8 种 CA 文件、2 个时刻和 2 个输出状态的 32 项组合，共 3050 项。端到端另测双栈、截断及拒绝后旧状态。未覆盖任意控制配置、真实网段分配、路由或服务端授权。 新增资源版本全部 256 个单字节输入和 8 个时长与 8 个长度组合，检查拒绝、转义及固定查询路径，共 3370 项。另测参数错误时套接字关闭且输出不变。未穷举网络调度、TLS、RBAC 和多字节输入。 保留 42ccd1a 的 3370 项及其结果。两组 Cases 分别增加 2048 项。16 种响应、4 种游标、2 种已提交历史、4 种请求有效性与 4 种失败次数组合，核对返回值、游标、待处理状态、重列、停止及时间。未证明任意长执行、并发交错、底层传输、停机时间或进程重启恢复。 增加 128 行双节点版本组合及分页拒绝，校验报告隔离和首个失败。两组边界 5545、5546。网络仅单独实测。 指标提交另有 90 项，覆盖五种状态、三种正文和六种预算，检查返回码及失败保留。网络由实测覆盖。 增加 108 个补丁编码组合和 240 个响应确认组合。两组边界 5983、5984。实际并发和网络由隔离服务测试补充。 新增 60 个原始字节与阶段组合、60 个阶段记录格式组合及 64 个双节点顺序与分页组合，两组边界 6167、6168。文件系统与实际服务另做端到端测试。 新增 60 个元数据来源组合、48 个地址筛选组合和 80 个响应组合，两组边界 6355、6356。未穷举所有 IP 写法及传输故障。 新增 96 个初次与后续标签组合、32 个身份和优先地址组合、80 个服务确认组合。两组边界 6563、6564。未证明任意并发及永久故障下的进展。 新增 256 个就绪与本地策略组合、48 个地址来源及排序组合、40 个响应组合。两组边界 6907、6908。 增加 24 组归属与漂移检查（3 种 UID、命名空间、版本存在性、选择器漂移），24 组端口检查（3 种协议、Local、nodePort、选择器）。不涵盖调度和流量转发。 新增 96 条清理确认、8 条资源身份、12 条退避上限及 16 条服务清单选择与分页隔离检查。未覆盖跨资源原子性和无限运行活性。 新增 120 条事件路由与资源版本检查、18 条批次原子性与响应状态检查、12 条去重和退避检查。未覆盖无限事件流、公平调度或分布式选主。 新增 384 条分页检查，组合两种资源、四种 HTTP 状态、三种列表版本、四种续页标记、范围及请求令牌匹配。未验证无界列表或跨资源事务。 新增 240 条检查点组合（5 个流位置、是否重建、6 个时间偏移、4 种输入）和 7 种端点表示。未覆盖多写者或断电持久性。 新增 96 项提交前置条件、48 项 Addon 解码和 32 项 ConfigMap 所有者及内容检查。联测验证冲突、同名重建和不可变对象拒绝。 256 项存储类型、失败、完整清单、缺失、显式删除和时间边界组合，96 项资源身份与字节数量检查。未验证实际 S3 上传及全量对象存储盘点。 64 项目录、节点、部分文件与存储类型组合，64 项盘点差异及 36 项旧元数据检查。假定专用可信目录、无换行文件名和外部串行调度。 新增 64 项 S3 桶与前缀范围检查、64 项 Secret 配置解析检查及 64 项 CA ConfigMap 合并检查，共 8753 项。真实对象存储交互与网络并发由独立联测覆盖。 新增 64 项 Bootstrap Secret 编码检查和 64 项解码及名称绑定检查，共 8881 项。真实 kube-apiserver 引导令牌鉴权由独立联测覆盖。 新增 64 项动态证书计划决策（存在、静态保护、过期、通配符权限、陈旧剪枝、MaxSANs）及 64 项 kubernetes.io/tls Secret 编解码检查，共 9009 项。真实 kube-apiserver 并发冲突与 OpenSSL 交叉验签由独立联测覆盖。

## Versioning & Documentation

This package follows [SemVer 2.0.0](https://semver.org/) and the [K Ecosystem Versioning Policy](https://github.com/kense-labs/kense/blob/main/ecosystem/VERSIONING.md).

- [CHANGELOG](CHANGELOG.md) · [Architecture & Design](DESIGN.md) · [API Specification](API.md) · [Acceptance Criteria](ACCEPTANCE.md)

## License

Licensed under the [MIT License](LICENSE).
