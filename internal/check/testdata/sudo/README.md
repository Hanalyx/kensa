# sudo_defaults fixtures

Real output captured on 2026-12-18 as root with `LC_ALL=C` in throwaway
`rockylinux:8`, `rockylinux:9`, `rockylinux/rockylinux:10`, `ubuntu:22.04` and
`ubuntu:24.04` containers (sudo 1.9.5p2, 1.9.17p2, 1.9.17p2, 1.9.9, 1.9.15p5).

Per scenario: `sudo -V` stdout (`.sudoV.stdout`), stderr (`.sudoV.err`) and exit
status (`.sudoV.rc`), and `cvtsudoers -f json /etc/sudoers` stdout (`.cvt.json`)
and exit status (`.cvt.rc`).

| Scenario | sudoers state |
| --- | --- |
| stock | the image's own sudoers |
| explicit | `zz-kensa-x`: `Defaults timestamp_timeout=0`, `Defaults use_pty`, `Defaults logfile="/var/log/sudo.log"` |
| scoped | explicit plus `Defaults:alice !use_pty, timestamp_timeout=60`, `Defaults@localhost !logfile`, `Defaults>root timestamp_timeout=30`, `Defaults!/bin/ls !use_pty`, `Defaults:%wheel logfile=/tmp/x` |
| syntaxerr | explicit plus a drop-in containing `Defaults timestamp_timeout=` |
| negated | `Defaults !use_pty`, `Defaults logfile=/var/log/a.log`, `Defaults !logfile`, `Defaults timestamp_timeout=-1` |
| fraction | `Defaults timestamp_timeout=2.5, use_pty, logfile=relative.log` |
| worldwritable | `Defaults use_pty` in a mode 0666 drop-in |
| nonroot | `sudo -V` run as an unprivileged user (stdout and status only) |
