# Raw OS Skills package identity

[`package.py`](package.py) checks the release identity in the source
[`component.toml`](../../component.toml) before rewriting the raw contract.
Use a single `[component]` table with two required string fields. Set `name`
to `"os-skills"` and set `version` to the exact value passed to `--version`.
For example, a build with `--version 0.9.2` needs these entries.

```toml
[component]
name = "os-skills"
version = "0.9.2"
```

`[[component]]` declares an array even when it has only one entry. Replace
it with `[component]` if the packager prints this diagnostic.

```text
ERROR: component.toml: component must be a single table, got an array
```

For a missing field or a value of the wrong type, the diagnostic names
`component.name` or `component.version`. If the identity does not match the
requested release, check the spelling of both strings.

Identity errors produce one `ERROR:` line on stderr and exit status 1.
The packager stops before listing tracked files or writing to `--output-dir`.
