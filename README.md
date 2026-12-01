# Web 整改复验与证据核验

读取已导出的响应头样例，判断加固是否修复旧问题、是否引入回退，并留下可追溯的验收材料。整套流程处理本地 JSON。

## 第一次打开

对照整改前后的本地证据，判断原有保护有没有被改坏。 第一次整改修好了 HTTPS 保护，却遗漏了嵌入限制，结果为 BLOCK。补回后使用同样的检查标准，结果为 PASS。

在仓库目录先运行这条命令。

~~~sh
python test_retake.py
~~~

[查看完整运行步骤](#运行)

## 新增功能

- 按工单核对资产、授权状态和两次采集的带时区时间。范围外记录只列编号；范围内缺证据或超时的工单会被阻断。
- 区分已修复、持续通过、回退和仍需整改。重点项失败输出 BLOCK，只有非重点问题或需复核记录时输出 REVIEW。
- 同时生成 JSON 与 Markdown。报告保存授权文件及两次证据原始字节的 SHA-256，可重新计算并比对。
- `--enforce` 可接入本地验收流程，正常通过返回 0，BLOCK 或 REVIEW 返回 2，输入错误返回 1。

## 运行

只需 Python 3.10+，在项目目录执行。

```sh
python verify.py
python test_retake.py
python retake.py assess --scope examples/scope.json --before examples/before.json --after examples/after.json --out demo-output
python retake.py verify --scope examples/scope.json --before examples/before.json --after examples/after.json --report demo-output/report.json
```

第一个样例出现 1 项回退、1 项修复和 1 项持续通过，关键项回退使结论为 BLOCK。将命令中的 `examples/after.json` 换成 `examples/accepted.json` 可演示 PASS，建议用另一个输出目录保留两份报告。

原版单次对比继续使用 `python main.py`。本练习的 HSTS 时间门槛是演示基线，检查规则说明见 [OWASP Secure Headers Project](https://secure-headers-project.owasp.org/response-headers/)。代码从原作品集的简历29项目2延伸。
