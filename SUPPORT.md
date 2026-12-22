# Getting help

agentsec is free, MIT-licensed and has no telemetry. Support is free too: community and best-effort, from a small maintainer team. There is no paid tier and no SLA. The targets below are what we aim for, not a promise.

| Channel | Use it for | First response (target) |
|---|---|---|
| [GitHub issue](https://github.com/DustyStudy/ai-agent-security-toolkit/issues/new/choose) | Bugs, questions, feature requests. Include your Python version, OS, agentsec version and a minimal reproduction. | 5 business days |
| [Private security advisory](https://github.com/DustyStudy/ai-agent-security-toolkit/security/advisories/new) | Vulnerabilities. Do not file these as public issues. See [SECURITY.md](SECURITY.md). | Acknowledge in 3 business days; fix timeline depends on severity |
| Pull request | Fixes and docs. See [CONTRIBUTING.md](CONTRIBUTING.md). | 10 business days |

## What we support

- The latest minor release gets bug and security fixes. The previous minor gets security fixes for 90 days after a new minor ships.
- Stable APIs follow the rules in [docs/API.md](docs/API.md). Preview features (the gateway in 1.0) may change in a minor release with a CHANGELOG note.
- Not supported: forks, unreleased branches, and agentsec behind a modified or unlisted integration.
- Releases are published only from tags on `main`, each behind a maintainer approval in a protected GitHub environment (`pypi`, `npm`, `maven-central`; see [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md)). PyPI and npm packages carry provenance pointing at this repository: check it (`npm audit signatures`) before you rely on a package.

## What helps us help you

Run `agentsec --version`, say which extras you installed, and attach the smallest policy or config that shows the problem. Remove secrets first.

agentsec is a set of defense-in-depth controls and measurement tools, not a complete defense. Read "Honest limitations" in the [README](README.md#honest-limitations) before you rely on it.
