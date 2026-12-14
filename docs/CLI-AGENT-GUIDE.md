# CLIHelp agent discovery

Independent metadata plugin, available even before initialization. Use `python cm.py` or Windows `cm.cmd`. No discovery command grants authority or executes a listed business command.

```powershell
.\cm.cmd help --json
.\cm.cmd help list --prefix "g native" --limit 20
.\cm.cmd help describe g native read
.\cm.cmd help examples g native read
.\cm.cmd help component D
.\cm.cmd help capabilities
.\cm.cmd help doctor
.\cm.cmd help explain ACCESS_DENIED
.\cm.cmd help history g native read
.\cm.cmd help changes --since 0 --limit 20
```

List pages use next_after, history uses revision after, changes uses next_since. Inspect arguments, mutually exclusive groups, owner, advisory RWXD, requirements and availability before constructing a command. Never infer permission from metadata. The actual VU remains authoritative. ABC is owner-gated beta; A–E have no independent live CLI. F requires oneshot, Windows stream/runtime is platform-specific. Unknown errors may not yet have curated explanations. Do not automatically replay unknown outcomes, bypass owner gates, or reopen revoked sessions.

Observed lifecycle is stored under CM_HOME/clihelp/catalog.sqlite3. Initial observation revision 1; changed descriptor, removal and restoration increment revision. New path = addition, old path = removal; no inferred rename or replacement. Ledger records only versions observed on this installation; it is not a Git history, signed release registry or audit security boundary. Do not share CM_HOME. Parser is introspected from actual build_parser through Linker; ownership annotations and examples are maintained metadata, not automatically proven authorization. Metadata routes explicitly use oneshot (no fallback from business pipe). The Linker CLIManifest adapter reads published Plugin.json files, not component private business data. MainCore logs discovery when initialized; otherwise audit_state reports failure/not initialized.
