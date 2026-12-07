# nnm-cli

`nnm`, the **Network Network Manager**: the operator CLI for Verifiable Trust Networks,
as `pnm` is for a person and `cnm` for a community.

```sh
nnm keys generate                       # your admin DID: add it to the network's `admins`
nnm networks add whn https://whn.example.org
nnm status                              # checks the network's DID and your admin key
nnm list <did> --kind community --label "MSF" --description "…" --tag ngo
nnm profile <did> --description "…" --tag emergency
nnm directory emergency --members-only
nnm entries [<did>]
nnm suspend|reinstate|remove <did> --reason "…"
nnm graph --out graph.json
nnm audit
```

The admin key is kept in the OS credential store (macOS Keychain, Windows Credential
Manager, or the Linux Secret Service), service `nnm-admin-key`, one entry per key id
(assumption A11). `$NNM_HOME/profile.json` (default `~/.nnm/profile.json`, owner-only)
records only the admin DID, its key id and the networks. A profile from an older `nnm` that
still holds the key is moved into the credential store on the next run, and the key removed
from the file; copies of the old file in backups or sync still hold it.

A host with no credential store can keep the key in the profile file in plaintext, but only
when asked: pass `--plaintext-admin-key` (or set `VTI_SECURE_STORE=file`, as for `pnm` and
`cnm`). Every command that uses a key kept that way prints a warning. Without the opt-in, a
host whose credential store cannot be opened gets an error, not a silent fallback.

Every command is a `vtn/*` Trust Task signed with the admin key, addressed to the network DID recorded by `nnm networks add`; `nnm` refuses a service
that answers as a different DID, and the network refuses a request addressed to another.
