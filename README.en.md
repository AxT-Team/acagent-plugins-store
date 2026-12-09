# acagent-plugins-store

**Official plugin store for [ACAgent](https://github.com/AxT-Team/ACAgent).** Hosts the plugin index (`index.json`), official AxT-Team plugins, and community/third-party plugin index submissions with automated CI validation.

[简体中文](README.md) · [English](README.en.md) · [Contributing Guide](CONTRIBUTING.md) · [ACAgent Plugin Docs](https://github.com/AxT-Team/ACAgent/blob/main/docs/PLUGINS.md)

> **Security notice:** Trusted plugins run as child processes of `acagent` without an independent sandbox, and plugin pages can read monitoring data visible to the logged-in panel user. Review source code and package contents before installing or running `acagent plugin trust <sha256>`.

## Hosting Model

- **Official plugins**: Maintained by AxT-Team in `plugins/` within this repository and deterministically packaged into `packages/`.
- **Third-party plugins**: Maintained in the author's own GitHub repository (or other stable `https://` host) and listed in this store by opening a Pull Request to `registry/external.json`.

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

ACAgent verifies every downloaded package against the `sha256` listed in `index.json`.

## Repository Layout

```text
plugins/<name>/          Official plugin source directories (each with plugin.json)
packages/                Deterministically built official .zip packages
registry/external.json   Third-party plugin registry (submitted via PR)
scripts/build.py         Builds official packages and merges registry/external.json into index.json
scripts/validate.py      Validates manifests, archives, external URLs, sha256, and index.json
index.json               Final plugin index consumed by ACAgent server
```

## Build & Validate Locally

Requires Python 3 (stdlib only, no extra dependencies):

```bash
make build            # Pack official plugins and regenerate index.json
make validate         # Validate manifests, archives, sha256, and index consistency
make validate-remote  # Also download and verify external packages in registry/external.json
```

## Submitting a Third-Party Plugin

Host your plugin source and release `.zip` in your own repository, then open a PR adding your entry to `registry/external.json`. See [CONTRIBUTING.md](CONTRIBUTING.md) for details.

## License

[Apache-2.0](LICENSE)
