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
