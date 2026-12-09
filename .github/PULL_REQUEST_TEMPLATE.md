## 变更说明

- 插件名称与版本：
- 变更类型（第三方插件收录 / 第三方插件版本更新 / 官方插件维护 / 仓库维护）：
- 插件源码仓库（如 GitHub URL）：
- 插件包下载地址（如 GitHub Release `.zip` URL）：
- 插件功能简述：

## 检查清单

- [ ] 第三方插件源码与发布包托管在独立仓库，本 PR 仅更新 `registry/external.json` 与 `index.json`
- [ ] `plugin.json` 与 `registry/external.json` 字段一致且符合 [ACAgent 插件规范](https://github.com/AxT-Team/ACAgent/blob/main/docs/PLUGINS.md)
- [ ] 已运行 `make build` 更新 `index.json`
- [ ] 已运行 `make validate-remote` 且校验通过（`url` 可公开访问且 `sha256`、`size` 一致）
- [ ] 未包含硬编码密钥、未将面板配置直接拼接为命令或路径执行
- [ ] 已在 ACAgent 本地或测试环境验证运行效果
