# Rules Tracefox wrote

One Semgrep rule file each. They run beside the rules in the folder above, which come from GitLab.

Each file starts with this line, and holds nothing copied from anyone else's rules:

```yaml
# License: (c) Tracefox Consulting Pte. Ltd.
```

Each rule needs an `id` that starts with `tracefox_`, and `security-severity` under `metadata` (`Critical`, `High`,
`Medium` or `Low`). `Critical` and `High` block a merge.
