## Security

- Sandbox git: `git maintenance` is refused. `start`/`register` added an OS scheduled job that later ran git with none of the runner's config pins, timeout or network namespace.
- Sandbox git: `git for-each-repo` is refused. It ran any subcommand in repositories a config key names, past the subcommand, alias and `cwd_roots` checks.
- Sandbox git: a subsection alias (`[alias "zz"] command = !cmd`, key `alias.zz.command`) is refused like `alias.zz`.
- Sandbox git: `http-fetch`, `http-push`, `remote-http(s)`, `remote-ftp(s)`, `upload-pack`, `receive-pack` and `lfs` get the transport config check (`credential.helper`, `core.askPass`, `core.sshCommand`). `remote-ext` and `remote-fd` are refused.
- Sandbox `deny_args`: a denied `--name` also denies `-name`, `-name=value` and single-dash prefixes of three or more letters (Go's flag package, `getopt_long_only`). One- and two-letter single-dash arguments are not matched, so short-option clusters such as `-am` still work.
- Gateway: when a client disconnects from a holdback stream, the cut-stream audit, the audit write and the budget charge run on the upstream pool, not the event loop.
- Honeytokens: a generated token also matches by its random part, so a rewrite without the fixed scaffolding is flagged. Examples are `http://` for `https://`, a URL with no domain, the text code without `project `, the API key body without `sk-ht-`, or the email local part at another domain. Tokens you supply yourself still match only as the whole value.
