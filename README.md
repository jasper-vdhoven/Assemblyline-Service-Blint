# Assemblyline Blint Service

This service adds binary parsing and linting with help of the [Blint](https://github.com/owasp-dep-scan/blint) service to the
[CCCS AssemblyLine v4](https://cybercentrecanada.github.io/assemblyline4_docs) platform.

`Blint` can add capabilities and noteworthy statistics about a given binary, such as missing features that you would
expect to be present or odd structures present within its sections. This service does not provide a conclusive decision
on a piece of malware, and is more so a general statement of what the binary might be capable of.
