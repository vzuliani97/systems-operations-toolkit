# Security

Personal portfolio project. The CLI only reads: `/proc`, `statvfs`, `docker inspect`/`docker logs`, and
network connections to hosts you list in `opskit-allowlist.txt` (loopback is always allowed). It never
executes text it reads, never reads process command lines, and masks common secret patterns in container
logs before printing them.

Report a vulnerability through GitHub's private vulnerability reporting on this repository.
