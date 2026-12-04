# Notes for AI agents

- **The Android app (`apps/android/`) has its own maintainer.** Read `apps/android/AGENTS.md`
  before changing anything there. In short: server work leaves the Android app alone unless the
  server change would break the app's connection or a core Skwod feature, and then the Android
  change is the smallest one that restores compatibility, flagged at the top of the pull request.
- **The iPhone, iPad and Mac app (`apps/apple/`) has a co-maintainer.** Read `apps/apple/AGENTS.md`.
  In short: the project owner leads the design and reviews every change; the co-maintainer sends
  pull requests from a fork.
- Everything else: follow `CONTRIBUTING.md`.
