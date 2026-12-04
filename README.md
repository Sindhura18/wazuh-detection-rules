# wazuh-detection-rules

![test-rules](https://github.com/Sindhura18/wazuh-detection-rules/actions/workflows/test-rules.yml/badge.svg)

Custom [Wazuh](https://wazuh.com) detection rules for Linux hosts, each with automated tests that run in CI against a real Wazuh manager.

> Work in progress. Rules are being added one at a time, each with tests that should alert and tests that should not.

## Rules

| ID | Detects | MITRE ATT&CK | Level |
|---|---|---|---|
| 110100 | SSH brute force: 5 failed passwords for the same account from the same IP within 5 minutes | T1110.001 | 10 |
| 110101 | Successful SSH login for an account from the IP that brute-forced it in the last 10 minutes | T1110.001, T1078 | 13 |
| 110102 | Password spray: failed passwords for 10 different existing accounts from the same IP within 10 minutes | T1110.003 | 11 |

## Layout

```
rules/local_rules.xml        the rules
tests/*.yaml                 test cases (synthetic logs + expected result)
scripts/run_tests.py         runs every test case through wazuh-logtest
.github/workflows/           CI: syntax check, rule tests, secret scan
```

## CI

Every push and pull request:

1. starts the official `wazuh/wazuh-manager` image and checks rule syntax with `wazuh-analysisd -t`
2. loads the rules and runs every test case through `wazuh-logtest`, one session per case
3. scans the repo for secrets with gitleaks

## Licence

MIT
