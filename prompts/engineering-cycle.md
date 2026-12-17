# Implement a defensive engineering cycle

Read AGENTS.md, docs/STATUS.md and docs/ROADMAP.md. Identify the first open item with satisfied dependencies. Inspect its actual entry point, callers, persisted artifacts, and existing tests. Use a small benign fixture to demonstrate the current behavior. Write the intended behavior, its boundary and an observable acceptance condition before editing.

Change the smallest coherent path through the application. Preserve source provenance, compatibility and explicit failure states. For work involving PHP, compile fixtures only through the shared lint wrapper. Test successful, rejected and incomplete input through the normal caller. Measure any claimed performance change with the same corpus and environment.

Update the affected capability row, outstanding debt and verification record. Return the changes, test command and result, remaining limitation, and next dependency. Leave project uploads, secrets and temporary build products outside version control.
