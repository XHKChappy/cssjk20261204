## v1.0.8

- 修复 Cloudflare Workers Web Crypto 不支持 PBKDF2 310,000 次迭代导致首次注册失败的问题。Worker 端密码哈希统一使用 100,000 次 PBKDF2-SHA256；注册、登录和系统设置二次验证共用同一参数。
- 保留浏览器端私密索引保险库的 PBKDF2 参数独立设置，不混用 Worker 端密码哈希参数。
- 增加密码哈希参数兼容性回归检查，并更新版本信息与验证记录。

## v1.0.5

- 将 Cloudflare 系统表 `_cf_KV` 纳入受保护的系统表白名单，不再误报为非本项目表。
- 安装向导在结构检查被拦截时仍显示「强制安装」按钮。
- 安装接口支持 `{force:true}`：跳过未知表/结构预检拦截，直接尝试逐条迁移；不会删除未知表或既有数据。实际 SQL 冲突仍会明确失败。

## v1.0.4

- 重构 D1 安装器：逐条执行 SQL，避免单次多语句执行失败后无法定位。
- 修复内嵌初始化 SQL 与历史迁移重复添加 `files` 字段的问题；执行 `ALTER TABLE ADD COLUMN` 前检查字段是否存在。
- 支持从任意 SQL 语句中断点安全恢复；`CREATE` / `INSERT OR IGNORE` 可重复执行。
- 增加安装互斥锁，避免重复点击或并发请求同时初始化。
- 安装后逐表核对核心字段、迁移记录和默认设置，不满足条件不报告成功。
- 对本项目部分初始化表提供恢复路径；遇到未知表或不兼容的迁移表结构时停止并返回诊断信息。
- 安装失败响应包含当前数据库检测状态，前端展示具体表、字段和迁移缺失项。
- 重复安装流程改用同一套可恢复迁移执行器。

## v1.0.3

- D1 首次安装检测不再把存储占用量或单独的 d1_migrations 记录误判为业务数据；按本项目业务表判断。
- 增加后台重复安装开关，默认关闭；开启后必须通过设置二次验证、输入 RESET_DATABASE 并确认数据清空，才可重建数据库结构。
- 首次安装向导明确管理员登录账号与设置二次验证账号的分工。

# Changelog

## v1.0.2
- 初次部署不再要求 D1 binding/database_id；Worker 和静态界面可先部署成功。
- 新增安装状态 API，自动检测 D1 绑定、迁移状态和三个 Secrets。
- 新增浏览器安装向导：依次引导绑定 D1、执行迁移、配置 Secrets、创建管理员。
- 新增 D1 Dashboard Console 初始化 SQL，并写入 Wrangler migration bookkeeping。
- 新增后续 Wrangler 部署用 D1 配置示例。

## v1.0.0
- 首次完整版本。


## v1.0.2
- 修复安装流程：绑定 D1 后可在网页中点击「一键安装数据库」。
- Worker 服务端通过 D1 binding 自动执行内置 migrations 0001–0006。
- 自动验证迁移记录及业务表；非空/部分初始化数据库会被安全拦截。
- 不再要求用户复制 SQL 到 Cloudflare D1 Console。


## v1.0.6
- 修复首次管理员初始化 `INVALID_SETUP`：移除手工初始化令牌和三个必填 Worker Secrets。
- 首次管理员创建 API 要求 Cloudflare Access 注入的 `Cf-Access-Jwt-Assertion`，并检查同源 Origin。
- 自动生成独立的 SESSION/APP 运行密钥并保存到 D1；保留可选 Worker Secrets 覆盖兼容能力。
- 两套管理员用户名至少 3 位、密码至少 6 位，登录与设置凭据必须彼此不同。
- 创建管理员后自动签发登录 Cookie，直接进入程序；网盘 API 配置留到系统设置。
- 更新首次安装 UI、Access 配置教程、密钥安全边界和迁移备份说明。


## v1.0.7
- 首次管理员注册取消 Cloudflare Access 强制要求，部署后可直接填写两套管理员凭据。
- 保留同源 Origin 校验；使用 `app_users.id=1` 主键约束并发首次注册，确保最多一个请求创建成功。
- 首次管理员创建后，注册接口自动关闭，后续请求返回 `ALREADY_INITIALIZED`。
- 更新安装向导、API 文档、部署教程和验证脚本，明确公开注册的抢先注册风险。

## v1.0.9

- Reorganized the admin navigation around Overview, Drive Overview, Search, Settings, Logs, and dynamically generated category/board tabs.
- Added per-board file/article views and moved article creation/editing into a dedicated full-page editor.
- Replaced the editable JSON ID-prefix mapping with individual labeled fields; the application still stores the structured mapping internally.
- Added site-name setting and made drive type selection explain the role of each drive before saving.
- Added consistent click-in-progress feedback and mutation-success feedback.
- Kept Worker PBKDF2 at the Cloudflare-compatible 100,000 iteration limit (the 310,000 browser vault KDF is separate).
- Renamed the documentation files to correctly decoded UTF-8 Chinese filenames.

### Not yet implemented in v1.0.9

- Apple Passkey / WebAuthn registration and authentication are not implemented. The existing login remains password-based; do not treat the UI redesign as delivery of passkey authentication. A correct implementation requires credential storage, challenge lifecycle, RP/origin configuration, and server-side attestation/assertion signature verification.
