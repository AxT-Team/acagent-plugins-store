# acagent-plugins-store

**Official plugin store for [ACAgent](https://github.com/AxT-Team/ACAgent).** Hosts the plugin index (`index.json`), deterministically built plugin packages, and automated validation tooling.

[简体中文](README.md) · [English](README.en.md) · [Contributing Guide](CONTRIBUTING.md) · [ACAgent Plugin Docs](https://github.com/AxT-Team/ACAgent/blob/main/docs/PLUGINS.md)

> **Security notice:** Trusted plugins run as child processes of `acagent` without an independent sandbox, and plugin pages can read monitoring data visible to the logged-in panel user. Review source code and package contents before installing or running `acagent plugin trust <sha256>`.

## Usage in ACAgent

In the ACAgent panel, go to **Plugins → Store → Repository** and set the index URL (once the repository is public):

- **GitHub Raw**:
  ```text
  https://raw.githubusercontent.com/AxT-Team/acagent-plugins-store/main/index.json
  ```
- **jsDelivr CDN**:
  ```text
  https://cdn.jsdelivr.net/gh/AxT-Team/acagent-plugins-store@main/index.json
  ```
- **GitHub Pages** (after enabling Pages with Source = GitHub Actions and running the `pages` workflow):
  ```text
  https://axt-team.github.io/acagent-plugins-store/index.json
  ```

Relative package URLs in `index.json` resolve against the index URL, and ACAgent verifies every download against its `sha256`.

## Included Plugins

| Name | Title | Version | Kind | Description |
| --- | --- | --- | --- | --- |
| [`fleet-report`](plugins/fleet-report) | 负载报告 | `1.0.0` | Panel-only | Summarizes 24h average/peak CPU and peak memory across hosts using panel APIs |
| [`hello`](plugins/hello) | 示例插件 | `1.0.0` | Agent + Page | Reports logged-in users, 1-minute load average, and kernel version every 30s |

## Repository Layout

```text
plugins/<name>/          In-repo plugin source directories (each with plugin.json)
packages/                Deterministically built .zip packages
registry/external.json   Registry for externally hosted third-party plugins
scripts/build.py         Deterministic packager and index.json generator
scripts/validate.py      Validator matching ACAgent plugin & index rules
index.json               Plugin index consumed by ACAgent server
```

## Build & Validate Locally

Requires Python 3 (stdlib only, no extra dependencies):

```bash
make build      # Pack plugins/ into packages/ and regenerate index.json
make validate   # Validate manifests, archives, sha256 hashes, and reproducibility
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for submission guidelines and manifest requirements.

## License

[Apache-2.0](LICENSE)
