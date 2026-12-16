# 护栏指令模板（贴进任何新仓库的 AGENTS.md）

把下面这一段复制到新项目的 `AGENTS.md`（或等价的 agent 指令文件）里，路径按需改。
它解决的是 12-14 的教训：框架建好三周后，新站点开工时没人读它——**指令必须写进 agent 每次都会读的文件里**。

```markdown
## 开发护栏（webdev-harness）——每次动手前必读

本仓库受 `E:\agent\AI_words\webdev-harness` 护栏框架约束（九层规则 R1–R22）。

1. **开工前**：读 `webdev-harness/CHECKLIST.md`（规则）和 `RECIPES.md`（配方），不要凭记忆重造
   限速器/钥匙/缓存/索引——照配方来，配方末尾是实战踩过的坑。
2. **每次提交前**：跑 `python ../webdev-harness/audit.py .`（pre-commit 钩子会自动跑；
   `--no-verify` 绕过必须说明理由）。报告提交结果时附上审计器的一行结论。
3. **数据库相关改动**：必须附查询计划守卫测试（RECIPES 配方 18）——公开读路径出现
   `SCAN <表>` 即测试失败；新页面先算成本账（配方 15）。
4. **秘密纪律**：永不读取或打印任何 `.env*` 文件；新凭证只进平台后台和本地被忽略的文件，
   绝不经过聊天；进过聊天/回显/转录的凭证立刻登记 `webdev-harness/secrets-registry.json`（72 小时内轮换）。
5. **上线前**：`python ../webdev-harness/platform_env_check.py . --project <name>` 核对平台环境变量；
   对照 CHECKLIST 各层的"人工"是非题逐条回答。
6. **每次事故后 48 小时内**：新坑回填 CHECKLIST + RECIPES + audit.py + selftest.py（负向夹具），
   用事故前的提交回放证明新规则能拦住，然后跑 `python ../webdev-harness/selftest.py`（必须 exit 0）。
```

> 注意：`platform_env_check.py` 只读变量**名字**，永远不请求、不打印值。
