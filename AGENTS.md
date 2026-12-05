# Notes for AI agents

- The public repository is Skwod's encryption core (`core/`), server (`server/`), host tools
  (`host/`, `deploy/`, `installer/`), push gateway (`push-gateway/`) and docs. The iPhone, iPad,
  Mac and Android apps and the skwod.io site are not part of it (`web/` holds only the icon the
  Unraid template loads), and it takes no changes to them.
- `core/skwod-core` is the surface the apps call (`docs/FFI-CHANGES.md`). Changing it changes
  every app: say so at the top of the pull request.
- If your checkout also has an `apps/` directory, it is the team's full-source repository: read
  `apps/AGENTS.md` before changing anything there (each app has its own maintainers and rules),
  and `apps/README.md` for building the apps.
- Everything else: follow `CONTRIBUTING.md`.
