**Urgent queue (260224)**

- backend parser / edge cases                 (SH)
- graph not tracing to sink                   (SH)
- security view - multiple taints per query   (SH)


**bugs**


**The queue**

- multi import                               (Jon)
- security algo optimization                 (bryan & SH)

- fix clickable things
- dynamic security view
- mark the status of a trace
- mark sanitization function as "not sanitized" for a specific trace
- user session

**Testing**

- [Done] edge cases (classes, comments, source/sink)
- testing with vulnerable scripts to extract possible queries (tool poc)
- find source and sinks in apps with known vulns
- testing with apps with known vulns (ie. CVE xxx) - knowing source, sink -> to prove that we can trace actual vulns 
- testing with apps with known vulns (ie. CVE xxx) - without knowing source, sink -> to prove that it is possible to identify vulnerabilities from scratch 
- testing with apps with no known vulns - as metrics for the final report