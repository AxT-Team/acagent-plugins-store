# 提交与维护插件

本仓库采用**官方插件库内维护、第三方插件独立仓库 + PR 索引收录**的模式。完整的插件运行机制、环境变量与页面 SDK 说明见 [ACAgent 插件文档](https://github.com/AxT-Team/ACAgent/blob/main/docs/PLUGINS.md)。

## 第三方开发者：提交插件收录（PR 到索引）

第三方插件源码和发布包由开发者自行维护在自己的 GitHub 仓库（或其他稳定的 `https://` 地址），只需向本仓库提交 PR 登记索引：

1. 在你的独立仓库中开发插件，构建符合 ACAgent 规范的 `.zip` 插件包，并发布到稳定的 `https://` 下载地址（推荐 GitHub Releases），同时公开源码与构建方式方便用户核对 `sha256`。
2. 计算插件包的 `sha256` 和字节大小：
   ```bash
   sha256sum my-plugin-1.0.0.zip
   wc -c my-plugin-1.0.0.zip
   ```
3. 在 `registry/external.json` 的 `plugins` 数组中添加或更新条目（字段值必须与压缩包内 `plugin.json` 完全一致）：
   ```json
   {
     "name": "my-plugin",
     "title": "我的插件",
     "version": "1.0.0",
     "description": "一句话说明功能",
     "author": "your-name",
     "homepage": "https://github.com/owner/my-plugin",
     "url": "https://github.com/owner/my-plugin/releases/download/v1.0.0/my-plugin-1.0.0.zip",
     "sha256": "<64位小写十六进制 sha256>",
     "size": 12345
   }
   ```
4. 重新生成 `index.json` 并执行校验（含远程下载校验）：
   ```bash
   make build
   make validate-remote
   ```
5. 提交 `registry/external.json` 和更新后的 `index.json`，发起 Pull Request。CI 会自动下载你填写的 `url`，核对 `sha256`、`size` 以及压缩包内的 `plugin.json`。

## 官方插件维护（AxT-Team）

官方插件统一维护在本仓库 `plugins/<name>/` 目录下：

1. 在 `plugins/<name>/` 放置 `plugin.json` 及相关脚本、页面文件（目录名须与 `manifest.name` 一致）。
2. 运行 `make build && make validate`，生成确定性的 `packages/<name>-<version>.zip` 并更新 `index.json`。
3. 提交变更并推送。

## `plugin.json` 校验规则

`scripts/validate.py` 与 ACAgent 服务端 `internal/plugin/plugin.go` 保持一致：

| 字段 | 要求 |
| --- | --- |
| `name` | 必填，1～40 位小写字母、数字和连字符（`^[a-z0-9][a-z0-9-]{0,39}$`），且不能与已有插件重名 |
| `version` | 必填，非空，最多 32 字节 |
| `title` / `author` | 选填，最多 64 字节（UTF-8） |
| `description` | 选填，最多 1024 字节（UTF-8） |
| `homepage` | 选填，最多 256 字节，非空时必须为 `http://` 或 `https://` |
| `mode` | 选填，`interval`（默认）或 `daemon` |
| `interval_s` | 选填，5～86400（默认 60） |
| `timeout_s` | 选填，1～600（默认 `min(interval_s, 30)`） |
| `command` | 与 `page` 至少填一个；按平台映射为非空 `argv` 字符串数组 |
| `page` | 选填，包内相对路径 HTML 文件（单个文件不超过 16 MB） |
| `config_schema` | 选填，声明面板配置表单字段（支持 `string`/`text`/`secret`/`number`/`integer`/`boolean`/`select`/`string_list`/`list`，`secret` 不可设置 `default`，详见 ACAgent 文档 3.1.1 节） |

压缩包限制：zip 不超过 64 MB，解包后不超过 256 MB，最多 2000 个文件，不允许符号链接、绝对路径或 `..`。

> 官方插件的 `signature` 字段由仓库 CI 使用 `ACAGENT_SIGNING_KEY` 自动签发 Ed25519 签名（详见 ACAgent 文档 3.5.1 节）；第三方插件在 `registry/external.json` 中不需要也不能填写 `signature`。

## 安全规范

- **不要把配置值当作命令或路径执行**：`ACAGENT_PLUGIN_CONFIG` 来自面板，避免命令注入或任意文件读取。
- **页面防 XSS**：渲染上报数据时使用 `textContent` 或 `acagent.h(...)`，不要直接拼接 `innerHTML`。
- **源码可审计**：建议在独立仓库公开完整源码与打包方式，方便主机管理员在 `acagent plugin trust` 前核验。
