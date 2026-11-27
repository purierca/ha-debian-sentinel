# Publishing Debian Sentinel to Home Assistant Marketplace

## 1. Create the public GitHub repository

Create an **empty public repository** named `purierca/ha-debian-sentinel` using [New repository](https://github.com/new?name=ha-debian-sentinel). Do not initialize it with README/license; both are already included here.

## 2. Push this package

Commit **all** files, including `.github/workflows/validate.yml`, `hacs.json`, the `custom_components/debian_health` directory, and MIT `LICENSE` to the `main` branch. Do not upload any Home Assistant `.storage/` file, private SSH key, tokens or host-specific settings.

## 3. Run validations and test on Home Assistant

Check the repository **Actions → Validate** workflow is green. It executes `hacs/action`, `hassfest` and offline checks. Then test on a supported HA installation: install from Marketplace **Add from link**, add the integration via Devices & services, verify the SSH host key, run an audit, and check sensors/report/copy button. Report issues before production use.

## 4. Create a public GitHub release

Create tag/release `v0.3.0` through [GitHub Releases](https://github.com/purierca/ha-debian-sentinel/releases/new) when CI and real-host testing pass. Use the 0.3.0 entry in `CHANGELOG.md` as notes. If real-host testing reveals a bug, fix it and bump version first.

## 5. Marketplace distribution

- **Available by link**: a public repository with valid integration structure can be installed directly from Marketplace **Add from link**.
- **Searchable catalog**: submit the repository for review in [HACS/default](https://github.com/hacs/default), following the [official catalog inclusion guide](https://contributors.home-assistant.io/marketplace/guides/catalog/). Automated validation, public release, review and maintainer approval are required; inclusion cannot be guaranteed or instantaneous.

The GitHub repository and release URLs above will not work until you create/publish the repository.
