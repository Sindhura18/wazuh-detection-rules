# Tests

One YAML file per rule. Each case lists synthetic log lines and the expected result.

```yaml
- name: five failures for one user from one IP alerts
  logs:
    - "Dec  2 10:00:01 lab-01 sshd[1234]: Failed password for alice from 203.0.113.10 port 51234 ssh2"
  repeat: 5
  expect:
    rule_id: 110100
    level: 10

- name: failures spread across different users do not alert
  logs:
    - "Dec  2 10:00:01 lab-01 sshd[1234]: Failed password for alice from 203.0.113.10 port 51234 ssh2"
    - "Dec  2 10:00:02 lab-01 sshd[1235]: Failed password for bob from 203.0.113.10 port 51235 ssh2"
  expect:
    no_rule: 110100
```

Every rule has at least one case that should alert and one that should not.
Logs are synthetic: documentation IPs (`203.0.113.0/24`, `198.51.100.0/24`, `192.0.2.0/24`) and made-up users.
