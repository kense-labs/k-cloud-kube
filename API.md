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
