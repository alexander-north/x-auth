# Contributing

Run the checks in [the README](README.md) with Node 24. Include focused tests for any behavioral change. For schema changes, add a forward migration and verify both an empty database and an upgrade. Keep deployed migrations immutable.

Use reserved example domains and synthetic test accounts. Keep local configuration in ignored files. Check the staged diff for secrets, production URLs, personal details and database exports. Commit lockfile changes with dependency updates.

Describe the change, compatibility impact and test results in a pull request. Use [private reporting](SECURITY.md) for security issues.
