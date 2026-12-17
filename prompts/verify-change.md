# Verify a workbench change independently

Read the diff and the acceptance condition. Trace the normal user action through the worker or Flask handler to the actual output. Build the image from this checkout. Run the documented suite. For intake changes, run the real queue smoke check as well.

Choose an independently specified benign example whose expected line, target, path or error can be checked by hand. Inspect the emitted artifact and the user-visible outcome. Check failed processing, repeatability, and access from a separate session when relevant. Record the runtime versions and exact commands. Treat a skipped prerequisite or unsupported construct as a gap in coverage.

Give each material claim a verdict, supporting evidence and any counterexample. Use a failing regression test for a reproducible software defect. Update the verification record with actual observations.
