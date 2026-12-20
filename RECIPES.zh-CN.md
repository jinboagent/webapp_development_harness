# 模块配方(附已知坑)

27 个配方,按"新项目搭建顺序"排列;18–25 来自 2026-12-16 的读额度事故,26 来自分享栏,27 来自游戏站的边缘闸门(12-20)。代码片段为
TypeScript/Next.js App Router 语境,活参考实现指向 `ai-neologism/src/lib/*`。每条末尾列出实战中踩过的坑。
**凡标了"12-16 修订"的地方,旧版配方给过相反或有害的建议。**

---

## 1. 安全响应头(第一件事)

在 `next.config.ts` 集中设置,全站生效:`Content-Security-Policy`(default-src 'self';脚本 self + 统计域;object/iframe/base-uri 全关)、HSTS(max-age 2 年 + includeSubDomains)、X-Content-Type-Options、X-Frame-Options DENY、Referrer-Policy、Permissions-Policy。
**坑**:基于 nonce 的 CSP 会迫使所有页面放弃静态渲染——公开内容站用 "no-nonce + unsafe-inline" 官方方案换取 ISR(实测决策,N1);开发环境要额外放 `unsafe-eval`,生产必须去掉。

## 2. fail-closed 数据库背书限速器

进程内 Map 在 serverless 上无效(每实例一份、冷启动清零,并行即绕过)。配额表入库
`(identity, window_start) → count`,主键天然防重复行。

```ts
export async function rateLimit(identity: string, max: number, windowMs: number) {
  const start = Math.floor(Date.now() / windowMs) * windowMs;
  try {
    await qRun("INSERT OR IGNORE INTO rate_limits (identity, window_start, count) VALUES (?, ?, 0)", [identity, start]);
    const row = await qGet<{ count: number }>("UPDATE rate_limits SET count = count + 1 WHERE identity = ? AND window_start = ? RETURNING count", [identity, start]);
    return (row?.count ?? 0) <= max;
  } catch {
    return false; // fail-closed:限速器够不到库时,拒绝而不是放行(F3)
  }
}
```

**坑**:限速器 catch 里 `return true` 是最常见的自我废功;窗口表要随测试/迁移一起清。
**12-16 修订**:fail-closed 只解决了"不放行",没解决"看得见"——限速器存储挂掉时调用方一律 429,
故障期的流量从日志里消失。正确做法见配方 24。

## 3. 客户端 IP 与代理信任

`X-Forwarded-For` 只有在**自己平台确实设置它**时才可信:环境变量 `TRUST_PROXY=true` 时取
**最后一跳**(代理追加的那个);否则一律视为同一本地身份。

**坑**:取 XFF 第一跳 = 客户端随便伪造(spoof-immunity 测试就是测这个);不设开关直接信 = 整个限速体系可被头部绕过。
**12-16 实测**:线上一直没设 `TRUST_PROXY`——投票、造钥匙、管理员登录的"每 IP"限速,实际上是**全站共用一个桶**。
开关留在代码里不算数,要去平台上核对名字(配方 23)。

## 4. 贡献钥匙(无账号体系的身份)

钥匙 `ck_` + 24 随机字节,**只存 SHA-256 哈希**(库泄露也不伤持钥者);响应里只出现一次
("shown only once");浏览器同时种 bearer cookie(httpOnly + SameSite + 生产 secure)。
提交时自带但未注册的钥匙要 `INSERT OR IGNORE` 落库——**坑(11-21 实战)**:不落库则
accepted_words 永远是 0,晋升阶梯对这类用户静默失效。
**12-16 补充(12-20 已修)**:这条登记也意味着"投稿接口每钥匙 10 次/小时"的限速可以用换钥匙无限绕开,
还会顺带拿到读门资格。**修复:每条按钥匙的限速之下都加一条按地址的下限**(words 投稿 20/h、seeds 60/h、读门 600/min,env 可调),并在**铸钥匙之前**检查——回归测试在 tests/api/ip-floors.test.ts。外部评审 2026-12-20 发现 1+2;前提配方 3 做对了才行(12-20 同时修了 voterFingerprint 的 VERCEL 自动探测)。

## 5. 钥匙化读接口(readGate)

写接口限速不够——读也能拖库。所有公开 GET 过同一道门:

```ts
export async function readGate(req: Request, limit = 120, windowMs = 60_000): Promise<ReadGate> {
  const keyHash = await validReadKey(req);          // resolveKeyHash + 库内存在性校验
  if (!keyHash) return { ok: false, response: ouch401() };   // 401 body 教对方怎么领钥匙
  if (!(await rateLimit(`read:${keyHash}`, limit, windowMs)))
    return { ok: false, response: ouch429() };
  return { ok: true, keyHash };
}
```

**坑 ①**:只哈希不验存在 = 随便编个字符串都能过门;**坑 ②**:401 响应体要写 onboarding
(`POST /api/key`),不然生态冷启动没人知道怎么进来;**坑 ③**:vote 这类"只返回调用者自己状态"
的端点保持开放——网站组件靠它,它也没有批量价值。
**12-16 实测**:这道门是管用的(16 天外部调用 53 次,成功读取 0 次)——但数据是从**公开页面**整库拿走的。
钥匙保护的是接口,不是页面;页面的成本靠配方 15、18、20 守。

## 6. 服务端权威核验

凡是"客户端说他验证过了"的数据一律丢弃,服务端重跑(新颖性搜索、评分、判定)。
**坑**:信任客户端判定 = 任何人 POST 一个 `verdict:"NEW"` 绕过整个信任链(P4)。

## 7. 出站边界 toPublic()

每条 API 出站路径统一过 `toPublic()`:剥 `contributor_key_hash` / `contact_email` /
`editor_key_hash` 等。配一组泄漏测试(对每类响应断言私有字段 absent)。
**坑**:对象 spread 会绕过 TS 的 excess-property 检查——先解构剥离再展开(P 系列实测泄漏);
_admin 端点同样要过_,不能因为"只有管理员看"就裸奔。

## 8. 缓存纪律(公开 ISR vs 钥匙 no-store)

公开页 ISR(时长要算账,见配方 15)+ 每次写操作 `revalidatePath("/", "layout")`;
**带钥匙的 API 响应必须 `private, no-store`**。

**坑(11-21 实战)**:Vercel CDN **不按自定义请求头区分缓存**(Vary 白名单)——给钥匙接口加
`s-maxage` 等于把 A 的数据缓存在边缘递给无钥匙的人。公开数据想借边缘挡爬虫,只对"无身份
差异"的 GET 开 s-maxage。
**12-16 补充**:ISR 不只是省钱,也是容灾——数据库被封时 ISR 页面继续供旧页,`force-dynamic`
页面直接 500。

## 9. 服务器端抓取防 SSRF

凡是替用户抓 URL:先 scheme 白名单(http/https),再 **DNS 预解析**——`dns.lookup` 全部地址,
任一命中私网/回环/链路本地即拒;抓取过程禁重定向跟随到私网。

**坑**:只挡 `localhost` 字符串没用,攻击者用 `localtest.me`→127.0.0.1 或 DNS rebinding
(测试向量:mock 一个解析到 127.0.0.1 的域名,P5 实战)。

## 10. 输入净化:写入时消毒 + 渲染时再查

字段上限集中在 `limits.ts`(**client-safe 模块**——见坑②)逐字段声明;URL 只允许
http(s)(`javascript:`/`data:` 在写入即拒,渲染时 anchor 再查一次);数组字段逐项钳位;
枚举类目白名单。
**坑 ①**:上限只写在前端 = 没写;**坑 ②**(本项目踩过两次!):client 组件 import 一个
server 模块,其值导出把 db 拖进浏览器 bundle → 全站 500。客户端要的常量单独放
client-safe 文件(limits/categories 模式)。

## 11. 管理员凭证

密码 **hash 后恒定比较**(不是明文 `===`);登录限速(10/15min,fingerprint 含 UA);
会话 = HMAC 签名 httpOnly cookie(7d,生产 secure);登出即删。
**坑**:登录暴力破解测试会污染同指纹的后续测试——测试用每次唯一的 UA。

## 12. 事务参数归一化(数据完整性)

libsql 的 `Transaction.execute` **静默丢弃第二个 args 参数**:本地 sqlite3 驱动两参都收,
远程 Hrana 收单参 → 位置参数全部未绑定。在 withTx 咽喉点归一:

```ts
execute: (stmtOrSql, args?) => typeof stmtOrSql === "string"
  ? tx.execute(args === undefined ? stmtOrSql : { sql: stmtOrSql, args })
  : tx.execute(stmtOrSql),
```

**坑**:本地测试全绿也掩不住("works locally, 404s on prod" 先查这里,4f33c53 实战,
19 天写路径静默损坏);`db.batch()` 无此问题。

## 13. 秘密卫生

`.env*` 全忽略 + `!.env.example` 白名单模板(纯占位符);平台分环境(Vercel dashboard vs
本地);发布前审计:token 格式 grep(AKIA/sk-/JWT/高熵赋值)、git 历史检查、README/示例文件扫真实值。
**12-16 修订**:"凡在本地文件明文存过的凭证视为已泄露"漏了最常见的一条通道——**贴进聊天**
(以及终端回显、agent 转录)。暴露即登记进 harness 的 `secrets-registry.json`(名字、位置、
日期、渠道,永不含值),审计器 R22 会一直提醒直到标记 `rotated_at`;期限 72 小时。
**坑**:`.env.example` 里顺手填了真值(11-01 差点提交);提交身份含真实邮箱(发布前改
noreply,推后只能重写历史)。

## 14. schema 自收敛 + 文件锁重试(12-16 修订)

`ensureSchema`:IF NOT EXISTS 逐条 + 缺列自迁移(PRAGMA table_info)+ 每进程一次;
`CREATE INDEX` 等写型 DDL 外包一层重试 + `PRAGMA busy_timeout`(多进程/构建 worker 共享
同一文件库时 SQLITE_BUSY)。

**成本——旧版没说的那一半**:"每进程一次"在 serverless 上就是**每次冷启动一次**。
启动路径只许 DDL 和 PRAGMA(每条默认计 1 行)。任何回填/探针式 `SELECT` 都必须能命中索引:

```ts
// 回填探针。没有对应的索引时它全表扫描——约 1 万行,每次冷启动、每个路由都付。
const pending = await db.execute("SELECT id, word FROM words WHERE concept_id IS NULL ORDER BY id");
// 修复:部分索引,让它变成一次空查找(查询的 WHERE 必须蕴含索引的 WHERE)。
`CREATE INDEX IF NOT EXISTS idx_words_concept_null ON words(concept_id) WHERE concept_id IS NULL`
```

一次性回填更适合放进部署时跑一次的迁移脚本;留在启动路径上就要有查询计划守卫测试(配方 18)。

**坑**:next build 的 prerender worker 会并发跑 ensureSchema——首次建索引时互相锁死构建;
已填充的表上建索引按行计费一次(约 1 万行,可忽略,但要知道)。

## 15. ISR 与边缘缓存(12-16 修订)

公开数据页一律 ISR(`export const revalidate = N`),写操作后 `revalidatePath("/", "layout")`
打掉缓存。**先算账,再定 N**:

```
每月读取 ≈ 行/次 × 语种数 × 86400 ÷ N × 30      应 ≤ 月额度的 5%
首页:18,000 行 × 4 × 288 次/天 × 30 ≈ 6.2 亿/月(额度 25 亿的 25%)
修复后:2,600 行 × 4 × 24 次/天 × 30 ≈ 750 万/月
```

**坑 ①**:`force-dynamic` = 每次访问都查库;语料翻倍,每次的价格也翻倍(11-21、12-16 两次实战)。
**坑 ②**:读 `searchParams` 的页面**天生不能 ISR**——把参数挪进路径(`/popularity/trending`)、
或挪到客户端(`useSearchParams` + Suspense)、或接受逐请求渲染但保证查询全是索引点查。
**坑 ③**:**查询藏在导入的组件里一样算**。12-16 事故里 `/index` 的 page.tsx 只有一行
`<IndexPage />`,查询在组件里,审计器看页面文件本身,一个月没报警(现为 R17)。
**坑 ④**:next build 的 prerender worker 会并发跑 ensureSchema——新索引首次创建时要
busy_timeout + 重试,否则构建锁死。

**坑 ⑤(12-20 实战,极隐蔽):路由目录别叫 `index/`。** App Router 里 `app/page.tsx`("/")
和 `app/index/page.tsx`("/index")的预渲染产物**同名**——都是 `.next/server/app/index.html`
(+ index.rsc/index.segments),谁后渲染谁占,另一条路由就在构建输出里被静默覆盖。本地 `next
build` 全绿、逐部署复现、清缓存/升级框架都治不了,因为撞的是产物本身。症状:一条路由显示另一条
路由的内容。把 /index 从 force-dynamic 改成 ISR 后才触发(动态页不产文件,撞车睡着)。修法:换
URL + 308 重定向(本次 /index → /browse)。**新增路由前先想一遍它的产物文件名**。
**坑 ⑥(12-20)**:动态路由段到货时是**百分号编码**的——URL 里的字面 Ä 在线上是 %C3%84。归一化函数必须先 decodeURIComponent 再匹配;e2e 里放一个字面变音字母断言就能抓到。

## 16. 热路径复合索引

索引设计口诀:**过滤列在前、排序列在后**——`(language, status, published_at DESC)` 一条
索引同时服务列表分页、计数、最新榜;`ORDER BY` 命不中索引 = 全表排序,每行都计费。
索引进 `ensureSchema` 的 `IF NOT EXISTS` 清单,下次冷启动自动生效(成本见配方 14)。
**12-16 修订**:旧版说"`COUNT(*)` 给它配缓存而不是硬扛"——错。聚合走了索引也按**扫过的行**计费,
根本办法是不在请求路径上现算(配方 19)。索引建好不等于被选中:一个 `badge IN (…)` 计数明明能走
语言索引(2.5 千行),优化器却选了 badge 索引扫 1 万行——用 `EXPLAIN QUERY PLAN` 确认(配方 18)。

## 17. 聚合缓存 + 写路径失效(12-16 修订)

进程内 `Map<key, {at, value}>` 加 TTL,**成对规则**:有缓存就必须有失效——投票成功、发布、
下架、删除各自调用同一个 `bustPublicCache()`(清聚合 + revalidatePath)。
**它不是成本问题的答案**(旧版把它写成了答案):进程内缓存在 serverless 上只是**实例内**的优化,
每个实例各一份、冷启动清零(配方 2 讲限速器时说过的同一件事)。跨实例、跨地区的缓存只有两种:
ISR 页面缓存,或平台数据缓存。要省钱的聚合,要么合并(配方 19),要么放进被 ISR 缓存的页面。
**坑 ①**:测试环境必须旁路(NODE_ENV=test → TTL 0),否则测试读到脏缓存;
**坑 ②**:`next/cache` 要**动态 import + try/catch**——vitest 直接导入 route handler,
静态 import 会把测试炸掉;**坑 ③**:失效函数忘挂写路径 = "批了新词首页半天不更新"。

## 18. 读成本守卫测试(12-16 新增)

Turso 按查询**扫过的行**计费。把公开读路径发出的每条 SQL 录下来,逐条跑 `EXPLAIN QUERY PLAN`,
出现 `SCAN words` 就失败——不管缺的索引藏在哪个函数里。参考实现:`ai-neologism/tests/lib/read-cost.test.ts`。

```ts
const seen = [];                                   // 用一个记录包装替掉 globalThis.__neologismDb
await alphabetIndex("en");                         // ……然后照常调用各个读路径
for (const { sql, args } of seen) {
  const plan = await db.execute({ sql: `EXPLAIN QUERY PLAN ${sql}`, args });
  for (const row of plan.rows) expect(String(row.detail)).not.toMatch(/^SCAN words\b/);
}
```

**坑 ①**:"没有全表扫描"≠ 便宜。`SEARCH … USING INDEX` 照样可能读一万行。最终数字只能在
真实引擎上实测——远程 Turso 的响应里带 `rows_read`(本地 libsql 恒为 0):

```ts
const r = await db.execute({ sql, args });   // 每条语句各跑一次,合计约 2 万行,可忽略
console.log(r.rows_read);
```
**坑 ②**:守卫要覆盖启动路径(`ensureSchema`)、页面渲染、读 API、搜索,以及那些写进路由文件、
私有函数里的字面量 SQL(按文本单独断言,免得漂移)。**坑 ③**:几行种子数据的测试库查不出
优化器在大表上的选择——上线后用真实数字复核一遍(配方 21 的 `vercel metrics` + Turso 用量页)。

## 19. 一次扫描出多个数字(12-16 新增)

首页要四个数字,旧代码跑四个聚合、各扫一遍(其中 `badge IN (…)` 那个扫 1 万行)≈ 18k 行/次。
合并成一条带条件求和的 `GROUP BY`,一遍出全部:

```sql
SELECT UPPER(SUBSTR(word, 1, 1)) AS letter, COUNT(*) AS n,
       SUM(CASE WHEN badge IN ('new','near_existing') THEN 1 ELSE 0 END) AS verified,
       SUM(CASE WHEN published_at >= datetime('now','-7 days') THEN 1 ELSE 0 END) AS weekly
FROM words WHERE status = 'published' AND language = ? GROUP BY letter
```

同类手法:
- **逐字母循环 → 一次取全、JS 分组**:`/index` 原来 1 + 25~30 次分区扫描 ≈ 7 万行/次,现在 1 次。
- **榜单预探针**:七天内没人投票时,"热门榜"的 JOIN 结果就是"最新榜",却要扫完整个分区才知道。
  先用一次索引点查问"七天内有没有票",没有就走便宜的那条。
- **OFFSET 上限**:OFFSET 分页每次读 `offset + limit` 行,`page` 不设上限 = 一个请求扫完整本词典(封顶 200)。

**坑**:合并后的函数要和被替换的旧函数做**等价测试**(同样数据、同样结果),否则省了钱、错了数。

## 20. 额度与封库运行手册(12-16 新增)

每个仓库一份 `docs/RUNBOOK.md`(审计器 R20 找不到就警告)。模板:

```markdown
# 运行手册
## 供应商与配额
| 资源 | 计量单位 | 月额度 | 重置 | 到 100% 时 | 超额 |
| Turso(Developer 档) | 行读取 | 25 亿 | 每月 1 日 | 封库,读取全部返回 BLOCKED | 需手动开启,约 $1 / 十亿行 |
## 暴露面(匿名访问一次能带走什么)
| 路由 | 每次带走的记录数 | 缓存 | 每次成本 |
| /index | 一个语种全部词条(2,500) | ISR 1h | 约 2,600 行 |
## 数据库被封 / 故障
1. 识别:查询返回 BLOCKED,词条页 500 → 看 Turso 用量页
2. 解封:Turso 后台 → Billing → 开启 Overages(或升级)
3. 期间若有部署失败:Vercel → Deployments → Redeploy(构建要读库,见配方 25)
4. 验证:词条页 200;vercel metrics 里 5xx 归零;次日用量回落
5. 事后:查出是哪条路由(配方 21),修掉并加守卫测试(配方 18)
## 告警
每家后台设 50% / 80% 用量告警,并验证一次它送得到人
```

**坑 ①**:额度按自然月还是按账单日重置、超额是自动扣费还是封库——各家不同,**不知道就是事故的一部分**。
**坑 ②**:暴露面表要包括**页面**。12-16 的数据是从 `/index` 页面整库拿走的,接口那边一直是 0。
**坑 ③**(12-20):轮询 `vercel ls` 盯构建状态——部署一完成表格行就移位;跟**部署 URL**,别跟行号(连着三趟都读错行)。**坑 ④**(12-20):Turso 的 SQL-over-HTTP 接口要 **https://**,不是驱动用的 `libsql://` 连接串——把 `libsql://` 喂给 urllib/curl 报的是 "unknown url type",不是鉴权错误。

## 21. 谁在访问我的站(12-16 新增)

接口报错**不会**出现在 `vercel logs` 里(函数日志只有页面渲染错误),所以"日志里没有 API 流量"
证明不了没人刷 API。请求数要从 Vercel 的统计接口拿:

```bash
vercel metrics vercel.request.count -p <项目名> --scope <账号> -e production \
  --since 2026-12-01T00:00:00Z --granularity 1d --limit 300 --group-by route --json
# 常用维度:route / requestPath / pathType / httpStatus / clientUserAgent /
#           botName / botCategory / asnName / clientIpCountry / edgeNetworkRegion
# 过滤语法:--filter 'requestPath = /api*'      (带引号)
```

 Always take `--json` and sum the per-day buckets; limit × buckets has a size cap.
每周看一次三件事:**谁**(botCategory、asnName——云厂商机房 = 爬虫)、**打哪条路由**(按 route 汇总)、
**多少 5xx**。机房流量超过两成,或某条贵页面请求数异常,就去配方 22。

**坑**:`vercel logs <url> --json --scope … --project …` 能看页面渲染错误里的 `requestPath`,可以当"正在报错的路由"的抽样,
但别把它当全量访问日志。

## 22. 爬虫策略(12-16 新增)

公开站的默认流量是机器人,不是读者(12-16:16 天 60 万请求,GoogleOther、ClaudeBot、Meta、
ElevenLabs 占三成,另有 68% 来自腾讯云/华为云机房里轮换 Chrome UA 的抓取程序)。先决定,再写下来:

| 手段 | 挡得住 | 挡不住 | 代价 |
|---|---|---|---|
| robots 里按爬虫 Disallow | 守规矩的 AI 爬虫 | 机房抓取程序 | 被 Disallow 的 AI 回答里不再出现你的内容 |
| Vercel Firewall:按 botCategory / ASN 拦 | 机房流量、未识别机器人 | 住宅 IP 的爬虫 | 规则要维护,误伤云上的真实访客 |
| Attack Challenge Mode(一键) | 几乎所有自动化流量 | — | 真人也要过一次挑战 |
| 把贵页面变成 ISR(配方 15) | **成本** | 内容被拿走 | 首页数字最多晚一小时 |

**取舍**:公开内容被复制是公开本身的性质,挡不住;能守住的是**成本**和**服务器**。先做 ISR 和守卫测试,
再看用量决定拦不拦。**一页带走整个数据集的路由**(总表页、全量导出)要么分页,要么 ISR,要么上门——这是个要写下来的产品决定。

**坑 ④(12-18 实战):ASN 不是身份。** 一波 36 倍的函数调用激增来自 "Google LLC" 网络,ASN 层面看就是
Google——但 Vercel 的爬虫识别(botName,带验证)显示真 googlebot 只有 105 次,那 7.2 万次全是
`botCategory=unknown` + 伪装桌面 Chrome UA:**抓取程序把虚拟机租在了谷歌云上**,故意选一个
"为了保住真爬虫就不敢封"的网络。判定三步:① 查 botName/botCategory——ASN 只回答"哪个机房",不回答"谁";
② 对来源 IP 反向 DNS——真 Google 爬虫 100% 有 `*.googlebot.com` PTR,没有即一票否决(官方验证法);
③ 单 IP 集中度(本例 98.5% 的流量来自一个 IP)。处置:`firewall ip-blocks block <ip>` 封具体 IP(可逆),
**不封整个 ASN**;成本无虞的根子见配方 15——ISR 之后它啃的是缓存,不是数据库。

防火墙本身可以用 CLI 操作且发布即生效、无需部署:自定义规则先暂存草稿
(`vercel firewall rules add <名称> --action deny --condition '{"type":"geo_as_number","op":"eq","value":<ASN>}'`),
`vercel firewall diff` 审阅、`vercel firewall publish -y` 发布;托管规则用
`vercel firewall rules update ai-bots --action deny` 切换;单 IP 用
`vercel firewall ip-blocks block <ip>`;`status` / `rules list` / `traffic` /
`bot-management` 只读。

## 23. 平台环境变量核对(12-16 新增)

代码里的 `process.env.X` 只是"期望";审计器 R18 把清单列出来,`platform_env_check.py` 拿它和平台**实际定义的名字**比对
(只比名字,值永远不请求、不打印):

```bash
python platform_env_check.py ../ai-neologism --project ai-neologism
```

12-16 实测结果:代码要 `TRUST_PROXY`(没设 → 全站一个限速桶)和 `CRON_SECRET`(没设 → 夜间造词连续 15 晚 401)。
**坑 ①**:用字面量比较的开关(`TRUST_PROXY === "true"`)不设时**静默**失效,不报错——这类变量要么设上,要么让它在生产里启动即报错。
**坑 ③**:在平台后台设置环境变量**不会**自动重新部署——运行中的部署继续用旧值,
要 `vercel redeploy <生产地址>` 或任意新部署才生效(12-16 实测:游客系统上线花了两轮部署)。
**坑 ②**:定时任务要有**死人开关**——`cron_runs(job, status, ran_at)` 表,距上次成功超过 25 小时就告警;再加一个 `/api/health`
返回"各必需变量是否已设置"(名字和布尔值,不出值)、数据库连通性、上次任务时间,给外部拨测用。

## 24. 限速器失败要看得见 + 密钥暴露登记(12-16 新增)

fail-closed 的限速器在存储挂掉时应返回**"我不工作了"**,而不是"你超限了":

```ts
export async function rateLimit(identity: string, max: number, windowMs: number) {
  try { /* … */ return { allowed: count <= max, down: false }; }
  catch (error) {
    console.error("limiter_down", { identity: identity.slice(0, 12) });   // 进错误上报
    return { allowed: false, down: true };                                  // 调用方回 503 + Retry-After
  }
}
```

测试里注入存储故障,断言 503 和那条日志。
密钥一侧:任何凭证一旦进过聊天/终端回显/agent 转录,立刻登记进 `secrets-registry.json`
(`{"name","where","how","exposed_at","rotated_at"}`,永不含值),审计器 R22 每次提交都会提醒,
轮换完把 `rotated_at` 填上。新值只进平台后台和本地被忽略的文件。
**坑(12-20)**:`vercel link` 会静默改写仓库的 `.env.local`(拉入项目环境,含 VERCEL_OIDC_TOKEN)——link 前先备份该文件。

## 25. 不连数据库也能构建 + 降级页面(12-16 新增)

`next build` 会预渲染 ISR 页面并读数据库——数据库被封时,**修复本身部署不上去**。两条底线:

1. CI 里用一份空的本地 SQLite 跑 `next build`,必须通过(数据相关的预渲染要么容错,要么改成按需 ISR:
   `generateStaticParams() { return []; }`,首个访客再渲染)。
2. 数据库故障时的页面行为是设计出来的:ISR 页继续供旧页;动态页给一张静态降级页("稍后再试"),
   而不是 500。测试里让数据库抛错,断言公开页不是 500。

**坑**:数据库侧的故障往往和"要部署的正是数据库相关修复"同时发生——运行手册里必须写明解封后重新部署(配方 20)。
**坑 ③(12-20, Windows)**:`vercel deploy --prebuilt` 上传含 `[locale]` 方括号目录的产物会失败
(CLI 把方括号当通配符)——别重试,直接修构建。git 推送的部署报适配器 `ENOENT …/.segment.rsc`
而本地 `vercel build --prod` 一切正常 = 项目构建缓存有毒;依赖升级(或后台 Redeploy 时关闭构建缓存)能清掉;
最直接的 CLI 重锤:`vercel deploy --prod --force` 从零构建(force 即丢弃构建缓存,`--with-cache` 才保留)——
12-20 就是用它清掉的毒缓存。

## 26. 分享栏:纯链接、单一来源、拷贝时注入(12-20 新增)

分享按钮是把全世界请进门的按钮——让这扇门保持"一条普通链接"的形状。活参考实现:
`ai-neologism/src/lib/share.ts`(React 版)和 `neologos-ludens/scripts/share_row.py`
(静态 HTML 版,由同步脚本在拷贝时注入)。

1. **链接,不是挂件。** 每个目标都是一条指向平台自己"编写页"的 `<a>`
   (`x.com/intent/tweet?text=…&url=…`、`sharer/sharer.php?u=…`、`wa.me/?text=…`、
   `bsky.app/intent/compose`、`threads.com/intent/post`、`share-offsite?url=…`、
   `t.me/share/url`、`reddit.com/submit`、`mailto:`)。不加载任何第三方脚本,
   点击之前什么都不发,CSP 不用为新域名开口。每个参数值都必须 URL 编码——
   带 `&` 或 `#` 的释义必须老老实实待在自己的参数里。
2. **文字型与卡片型。** X/WhatsApp/Bluesky/Threads/Telegram/Reddit/邮件把
   `"词" — 释义` 放进消息;Facebook 和 LinkedIn 只收网址,卡片完全由页面的
   Open Graph 标签画出来——所以 OG 是否齐全(标题、描述、1200×630 的
   `og:image`)决定每一次分享长什么样。先审计这些标签,再上线分享栏。
3. **标记单一来源。** 分享栏由一个模块生成,页面带不了的就"拷贝时注入":
   站点自有页面直接内嵌;实验室构建的页面由同步脚本注入,且**必须幂等**
   (已带分享栏的副本原样通过)——这样实验室重做游戏后,下一次同步分享栏自己
   回来。改平台链接时重新生成,绝不逐页手改。
4. **只许自家脚本,且只在该用的地方。** 复制按钮和手机系统分享面板需要 JS——
   用站点自己的,永不引平台 SDK。粗指针 + 支持 Web Share API 的手机 → 系统
   面板替代各平台链接(装了哪个 App 一跳直达);没有 JavaScript 时纯链接照常
   能用。页面因此第一次有了脚本,所有"本页无脚本"的断言要在同一次改动里更新。
5. **打印页藏起分享栏**(`@media print { display: none }`)——为打印而生的
   页面不该把一排分享按钮印进纸里。另外 `display: flex` 这条类规则**会压过
   `hidden` 属性**:要把 `[hidden] { display: none }` 再写一遍,否则"自动复制
   失败"的兜底框在复制成功时也会冒出来(12-20,截图抓到的)。

**坑**:平台会悄悄改编写页地址、废掉参数(Facebook 的 `quote=` 已死;Threads 的
intent 没有官方文档——当它可有可无、排在最后);未登录的 Facebook 分享页给的是
登录页,对脚本请求回 400 是反爬——验证分享链接要用真浏览器,别用 curl;预览
爬虫的抓取是一条成本通道(ai-neologism 的卡片图曾每次抓取重渲染一次——上 ISR
缓存,而带参数的路由只写 `revalidate` 没有 `generateStaticParams` 是不生效的,
配方 15 一家);测试里重建实验室副本时要剥掉的**恰好是注入的那一个换行**——
实验室文件是 `\r\n` 而注入内容是 `\n`(12-20,来回修了两趟才对)。

## 27. 边缘限速:洪水在门口就死掉(12-20 新增)

数据库限速器计数在**应用内**:每个洪水请求在被拒**之前**先烧一次函数调用加两次计数写——攻击者分文不花,额度却在烧(12-16 事故的形状)。Vercel 防火墙可以在边缘限速,请求死在碰到任何代码和数据库之前。参考实现:`ai-neologism`(规则 `api-rate-limit-floor`,/api/ 300 次/60 秒)和 `neologos-ludens`(同规则 100 次/60 秒 + 托管 AI Bots 拒绝)。

1. **分层。** 边缘规则是**洪水地板,不是策略本体**:限额要宽于应用层每一条配额(应用里按游客/路由的细限速仍是权威),又低于任何持续攻击;共用出口 IP 的人(学校、公司 NAT)共享这份额度,要留余量。
2. **CLI 流程**(不用重新部署,秒级生效,可撤销):`vercel firewall rules update <名字> --action rate_limit --rate-limit-requests 100 --rate-limit-window 60 --rate-limit-keys ip` → 草稿 → `vercel firewall diff` → `vercel firewall publish -y`(`firewall discard` 撤销草稿)。
3. **把规则的来历写进它自己的 `--description`**——哪次评审第几条、哪一天。平台侧规则对 git 不可见;没有描述,理由就无处安放,README 里没有带日期的一句,下一个读的人就会把它"改掉"(12-20:README 说闸门没开,实际上线了好几个小时 → R24)。
4. **robots.txt 是请求,防火墙是执行。** 托管 `ai-bots` 规则用 `vercel firewall rules update ai-bots --action deny` 切换——站点条款已经叫 AI 训练爬虫别来时,就该打开。

**坑 ①**:`vercel firewall rules update` 只带限速参数时静默回答 "No changes detected",什么都不改——必须显式带上 `--action rate_limit`(12-20 白跑两趟)。**坑 ②**:轮询 `vercel ls` 要跟部署 URL,表格行会移位,跟行号读到的是旧行。
