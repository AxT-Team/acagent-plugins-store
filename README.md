# acagent-plugins-store

**ACAgent 官方插件仓库。** 提供可直接接入 [ACAgent](https://github.com/AxT-Team/ACAgent) 面板的插件索引（`index.json`）、确定性构建的插件包，以及插件提交与自动校验工具。

[简体中文](README.md) · [English](README.en.md) · [贡献与提交指南](CONTRIBUTING.md) · [ACAgent 插件开发文档](https://github.com/AxT-Team/ACAgent/blob/main/docs/PLUGINS.md)

> **安全提示：** 被信任的插件会在主机上以 `acagent` 服务权限运行，没有独立沙箱；带页面的插件可读取当前用户在面板中有权查看的监控数据。安装或执行 `acagent plugin trust <sha256>` 前，请先核对源码与包内文件。

## 在 ACAgent 中使用

打开 ACAgent 面板 → **插件商店** → **插件仓库**，填入本仓库的 `index.json` 地址（仓库公开后即可直接访问）：

- **GitHub Raw**：
  ```text
  https://raw.githubusercontent.com/AxT-Team/acagent-plugins-store/main/index.json
  ```
- **jsDelivr CDN**：
  ```text
  https://cdn.jsdelivr.net/gh/AxT-Team/acagent-plugins-store@main/index.json
  ```
- **GitHub Pages**（在仓库 Settings → Pages 启用 GitHub Actions 并运行 `pages` 工作流后）：
  ```text
  https://axt-team.github.io/acagent-plugins-store/index.json
  ```

`index.json` 中使用相对路径指向 `packages/` 下的压缩包，面板会自动基于索引地址解析下载链接并校验 `sha256`。

## 已收录插件

| 名称 | 标题 | 版本 | 类型 | 说明 |
| --- | --- | --- | --- | --- |
| [`fleet-report`](plugins/fleet-report) | 负载报告 | `1.0.0` | 仅面板页面 | 读取面板各主机最近 24 小时指标，汇总平均与峰值 CPU、内存峰值，不在主机运行程序 |
| [`hello`](plugins/hello) | 示例插件 | `1.0.0` | 主机采集 + 页面 | 每 30 秒上报主机登录用户数、1 分钟负载和内核版本 |

## 仓库结构

```text
plugins/<name>/          仓库内维护的插件源码（根目录包含 plugin.json）
packages/                由 scripts/build.py 确定性打包生成的 .zip 文件
registry/external.json   托管在外部 URL 的第三方插件登记表
scripts/build.py         确定性打包并重新生成 index.json
scripts/validate.py      校验插件清单、zip 包、sha256 及索引一致性
index.json               ACAgent 面板读取的插件仓库索引
```

## 本地构建与校验

仅需 Python 3（标准库，无额外依赖）：

```bash
make build      # 打包 plugins/ 并重新生成 index.json
make validate   # 校验清单、压缩包、sha256 与可复现性
```

所有压缩包均采用固定时间戳与有序文件列表进行确定性构建，任何人拉取源码后运行 `make build` 都应得到完全一致的 `sha256`。

## 提交插件

欢迎通过 Pull Request 提交新插件或更新版本，详见 [CONTRIBUTING.md](CONTRIBUTING.md)。

## License

[Apache-2.0](LICENSE)
