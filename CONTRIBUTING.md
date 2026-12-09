# 提交与维护插件

欢迎向 `acagent-plugins-store` 提交新插件或更新现有插件。完整的插件运行机制、环境变量与页面 SDK 说明见 [ACAgent 插件文档](https://github.com/AxT-Team/ACAgent/blob/main/docs/PLUGINS.md)。

## 两种收录方式

### 方式一：源码托管在本仓库（推荐）

适合脚本类、纯前端页面类或轻量插件：

1. 在 `plugins/<name>/` 下新建目录，目录名必须与 `plugin.json` 中的 `name` 一致。
2. 放入 `plugin.json` 及所需脚本、页面资源文件。
3. 运行：
   ```bash
   make build
   make validate
   ```
4. 提交源码、`packages/<name>-<version>.zip` 和更新后的 `index.json`，发起 Pull Request。

### 方式二：外部托管的插件包

适合包含多平台预编译二进制文件、独立维护发版的插件：

1. 将构建好的 `.zip` 发布到稳定的 `https://` 地址（例如 GitHub Releases），建议公开源码与构建脚本。
2. 在 `registry/external.json` 的 `plugins` 数组中添加条目：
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
3. 运行 `make build && make validate` 更新 `index.json` 并提交 PR。

## `plugin.json` 校验规则

`scripts/validate.py` 与 ACAgent 服务端 `internal/plugin/plugin.go` 保持一致：

| 字段 | 要求 |
| --- | --- |
| `name` | 必填，1～40 位小写字母、数字和连字符（`^[a-z0-9][a-z0-9-]{0,39}$`） |
| `version` | 必填，非空，最多 32 字节 |
| `title` / `author` | 选填，最多 64 字节（UTF-8） |
| `description` | 选填，最多 1024 字节（UTF-8） |
| `homepage` | 选填，最多 256 字节，非空时必须为 `http://` 或 `https://` |
| `mode` | 选填，`interval`（默认）或 `daemon` |
| `interval_s` | 选填，5～86400（默认 60） |
| `timeout_s` | 选填，1～600（默认 `min(interval_s, 30)`） |
| `command` | 与 `page` 至少填一个；按平台映射为非空 `argv` 字符串数组 |
| `page` | 选填，包内相对路径 HTML 文件（单个文件不超过 16 MB） |

压缩包限制：zip 不超过 64 MB，解包后不超过 256 MB，最多 2000 个文件，不允许符号链接、绝对路径或 `..`。

## 安全规范

- **不要把配置值当作命令或路径执行**：`ACAGENT_PLUGIN_CONFIG` 来自面板，避免命令注入或任意文件读取。
- **页面防 XSS**：渲染上报数据时使用 `textContent` 或 `acagent.h(...)`，不要直接拼接 `innerHTML`。
- **可复现构建**：本仓库内插件由 `scripts/build.py` 统一使用固定时间戳和排序生成 zip，CI 会校验源码重打的字节与 `packages/` 完全一致。
