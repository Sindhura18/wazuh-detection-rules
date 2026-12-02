# wazuh-detection-rules

![test-rules](https://github.com/Sindhura18/wazuh-detection-rules/actions/workflows/test-rules.yml/badge.svg)

Custom [Wazuh](https://wazuh.com) detection rules for Linux hosts, each with automated tests that run in CI against a real Wazuh manager.

> Work in progress. Rules are being added one at a time, each with tests that should alert and tests that should not.

## Rules

| ID | Detects | MITRE ATT&CK | Level |
|---|---|---|---|
| _coming soon_ | | | |

## Layout

```
rules/local_rules.xml        the rules
tests/*.yaml                 test cases (synthetic logs + expected result)
.github/workflows/           CI: syntax check, secret scan
```

## CI

Every push and pull request:

1. checks rule syntax with `wazuh-analysisd -t` inside the official `wazuh/wazuh-manager` image
2. scans the repo for secrets with gitleaks

## Licence

MIT
