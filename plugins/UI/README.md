# UI Plugin — Stage 01
Optional, local static metadata only. No owner session, no HTTP server, no live data. The UI adapter fails closed for every unconnected capability. Do not use the prototype HTML as production data. Browser rendering via the future Gateway (ES modules require an appropriate HTTP origin; file:// is not supported).

## Developer build
Install TypeScript 5.8.3 in the development environment before going offline. Then from the repository root:
```sh
python -m plugins.UI.build
python -m plugins.UI.build --check
python -m unittest discover -s tests -p test_ui_stage01.py -v
```
No npm package download is performed by the build. Production consumes dist only. The checked-in manifest verifies local hashes, not a publisher signature or OS isolation. The production build must be reproduced in CI before acceptance.

Metadata routes are optional one-shot Linker calls with empty payload only; there is no new public HTTP, MCP or business CLI action. Existing CLIHelp component discovery reports UI if installed. Missing UI does not prevent core startup. Stage 11 will implement HTTP static serving; Stage 12+ will authenticate live data access. UI has no direct imports of other plugins, no private state or network access.
