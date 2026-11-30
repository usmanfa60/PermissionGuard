# Security policy

PermissionGuard processes untrusted APK archives. Use it only with files you are authorized to inspect. The parser runs in a child process but is not OS-sandboxed or memory-limited in the current release. Avoid analyzing highly sensitive packages on shared systems. Do not treat a low score or empty findings list as a safety guarantee.

Please report reproducible security issues privately to the project maintainer. Include the app version, Python version, a minimal synthetic reproducer where possible, and expected versus actual behavior. Do not send private APKs or real malware samples.
