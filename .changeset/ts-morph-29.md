---
'@dudousxd/nestjs-authz-codegen': patch
---

Update `ts-morph` to 29, matching `@dudousxd/nestjs-codegen` 1.0.2, and declare it as a dependency. The extension imports it at runtime but only listed it for development, so a strict install (pnpm) could fail with a missing module.
