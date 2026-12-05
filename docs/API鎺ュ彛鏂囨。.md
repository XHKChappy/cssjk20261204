# Worker API v1

除安装状态/安装、`/api/health`、`/api/setup`、`/api/login`、`/api/session` 外，所有 `/api/*` 均要求有效登录 Cookie。首次管理员初始化接口还要求整个网站域名由 Cloudflare Access 保护，并且必须存在 `Cf-Access-Jwt-Assertion` 请求头。设置敏感写入还要求 `X-Settings-Token`。

| 路径 | 方法 | 权限 | 说明 |
|---|---|---|---|
| `/api/installation/status` | GET | 公开 | 检查 D1 绑定、迁移和首次初始化状态（运行密钥自动生成） |
| `/api/installation/install` | POST | 公开、需同源请求 | Worker 服务端自动执行内置 D1 迁移；允许恢复本项目部分初始化状态；默认模式按预检执行；`force:true` 跳过预检拦截并尝试迁移（不删除未知表），已安装时幂等返回 |
| `/api/health` | GET | 公开 | Worker 进程健康 |
| `/api/setup` | POST | 一次性初始化（Access 保护） | `username, password, settings_username, settings_password`；必须通过 Cloudflare Access，服务端要求 `Cf-Access-Jwt-Assertion` 请求头 |
| `/api/login` | POST | 公开 | 登录并设置 HttpOnly Cookie；同一 IP 哈希 15 分钟最多 10 次失败尝试 |
| `/api/logout` | POST | 登录 | 退出 |
| `/api/session` | GET | 公开 | 初始化/登录状态 |
| `/api/settings/unlock` | POST | 登录 | 二次验证并返回 10 分钟设置令牌 |
| `/api/vault/verifier` | GET/POST | 登录 | 设置/校验浏览器端私密索引口令的密文验证标记 |
| `/api/settings` | GET/POST | 登录/二次验证 | 读取/更新设置 |
| `/api/drives` | GET/POST | 登录/二次验证 | 读取/配置网盘 |
| `/api/drives/{id}` | DELETE | 二次验证 | 删除网盘配置 |
| `/api/drives/health` | POST | 登录 | Worker 服务端 + 浏览器域名状态汇总 |
| `/api/folders` | GET/POST | 登录/二次验证 | 文件夹编码映射 |
| `/api/folders/migrate` | POST | 二次验证 | 写入历史迁移记录，可更新文件/文章当前 folder_code，不改 ID |
| `/api/files/id` | POST | 登录 | 预留 ID 生成接口；上传 API 自动生成 ID |
| `/api/files` | GET | 登录 | 文件中央索引 |
| `/api/files/upload` | POST multipart | 登录 | 加密文件转发到用户勾选的多个数据盘 |
| `/api/files/{id}/download` | GET | 登录 | Worker 代理下载加密 blob，浏览器解密 |
| `/api/files/{id}/metadata` | PUT | 登录 | 更新浏览器加密后的元数据 |
| `/api/files/{id}/delete` | POST | 登录 | 默认移入回收站并保留 PHP blob；`permanent:true` 需二次设置令牌才调用 PHP 删除 |
| `/api/trash` | GET | 登录 | 回收站列表 |
| `/api/files/{id}/restore` | POST | 登录 | 从回收站恢复索引记录 |
| `/api/articles` | GET/POST | 登录 | 文章列表/新建文章 |
| `/api/articles/{id}` | PUT | 登录 | 更新文章密文与附件关系 |
| `/api/relations?file_id=...` | GET | 登录 | 一层文章附件和关联文件查询 |
| `/api/search/index` | GET | 登录 | 返回密文索引供浏览器解密检索 |
| `/api/logs` | GET | 登录 | 操作日志 |
| `/api/sync/run` | POST | 二次验证 | 手动主备同步 |
| `/api/backup/export` | POST | 二次验证 | 完整 D1 + PHP 数据盘 blob ZIP，上传备份盘 |
| `/api/backup/import` | POST multipart | 二次验证 | 导入 ZIP（可选择 D1 表）并恢复 blob |
| `/api/backup/list` | GET | 登录 | 查询系统备份盘归档 |
| `/api/backup/download` | GET | 登录 | 代理下载只读备份 ZIP |

## PHP API v1 对接

Worker 直接使用配套 PHP 网盘文档定义的动作：`health`、`upload`、`download`、`delete`、`sync-export`、`sync-start`、`sync-file`、`sync-commit`、`backup-upload`、`backup-list`、`backup-download`。普通文件/健康/备份使用 `X-Drive-Secret` 普通密钥；同步动作使用 `X-Drive-Secret` 同步密钥。

### 上传安全语义

`/api/files/upload` 的 multipart 字段：

- `file`：浏览器 AES-GCM 加密后的 blob；可选 `file_id` 用于消费 `/api/files/id` 预留的 ID；
- `folder_code`、`extension`、`kind`、`category`；
- `metadata_cipher`：浏览器加密元数据；
- `targets`：用户勾选的数据盘 ID 数组；
- `client_status`：每个网盘每个域名的浏览器 ping 结果；
- `confirm_partial`：只有用户明确确认部分上传时才为 `true`。ID 前缀映射优先匹配扩展名键（例如 `mp3:B`），再匹配 `kind` 键（例如 `audio:B`），最后使用 `default`。

若任意选中网盘服务端不可用或用户端所有域名不可达，且 `confirm_partial` 不为 `true`，返回 HTTP 409，且不会向任何盘上传。确认后逐盘返回 `success` / `failed` / `skipped`，跳过项标记 `user_confirmed=true`。若所有目标盘均失败，不创建 D1 文件记录。

## 加密格式

文件 blob：`PDB1` 4 字节头 + 12 字节 AES-GCM IV + AES-GCM ciphertext/tag。私密索引口令由浏览器 PBKDF2-SHA256 派生 AES-256-GCM Key。D1 中仅保存 `v1.<base64(iv)>.<base64(ciphertext)>` 元数据密文。Worker 不具备该口令。


`POST /api/installation/install` 可选请求体 `{ "force": true }`。强制模式跳过未知表/不兼容字段的预检阻断并尝试执行迁移，不会删除非项目表；数据库真实结构冲突仍会导致安装失败。
