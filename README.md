# acagent-plugins-store

**ACAgent 官方插件仓库。** 提供可直接接入 [ACAgent](https://github.com/AxT-Team/ACAgent) 面板的插件索引（`index.json`）、官方插件源码与确定性构建包，以及第三方插件的索引收录与自动校验。

[简体中文](README.md) · [English](README.en.md) · [贡献与收录指南](CONTRIBUTING.md) · [ACAgent 插件开发文档](https://github.com/AxT-Team/ACAgent/blob/main/docs/PLUGINS.md)

> **安全提示：** 被信任的插件会在主机上以 `acagent` 服务权限运行，没有独立沙箱；带页面的插件可读取当前用户在面板中有权查看的监控数据。安装或执行 `acagent plugin trust <sha256>` 前，请先核对源码与包内文件。

## 收录规则

- **官方插件**：由 AxT-Team 统一维护在本仓库 `plugins/` 目录，经 `scripts/build.py` 确定性打包到 `packages/` 并写入 `index.json`。
- **第三方插件**：开发者自行维护独立的 GitHub 仓库（或其他稳定 `https://` 托管地址）并发布 `.zip` 包，向本仓库 `registry/external.json` 提交 PR 申请索引收录，不把第三方插件源码合入本仓库。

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

`index.json` 中官方插件使用相对路径指向 `packages/`，第三方插件使用其外部 `https://` 下载地址；面板下载后都会核对 `sha256`。

## 仓库结构

```text
plugins/<name>/          官方插件源码（根目录包含 plugin.json）
packages/                由 scripts/build.py 确定性打包生成的官方插件 .zip
registry/external.json   第三方插件索引登记表（开发者通过 PR 提交收录）
scripts/build.py         打包官方插件并合并 registry/external.json 生成 index.json
scripts/validate.py      校验插件清单、zip 包、外部 URL、sha256 及索引一致性
index.json               ACAgent 面板读取的最终插件仓库索引
```

## 本地构建与校验

仅需 Python 3（标准库，无额外依赖）：

```bash
make build            # 打包官方插件并重新生成 index.json
make validate         # 本地校验清单、压缩包、sha256 与索引一致性
make validate-remote  # 额外下载并校验 registry/external.json 中的外部插件包
```

## 提交第三方插件收录

请先在自己的 GitHub 仓库发布插件 `.zip` 包，再按 [CONTRIBUTING.md](CONTRIBUTING.md) 向 `registry/external.json` 提交 Pull Request。

## License

[Apache-2.0](LICENSE)
