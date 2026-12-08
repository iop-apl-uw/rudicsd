# Changelog

Notable changes to rudicsd.  The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).  rudicsd has no
version numbers yet, so entries are dated.

## 2026-12-08

### Added

- rudicsd logs the user once `/bin/login` accepts a password
  (`/dev/pts/N: user sg090 logged in (uid 1001) UnixEpoch: ...`), and the
  shutdown line gives it too (`User: sg090`, or `User: (none)` when no
  login succeeded).  It reads the user from the owner of the session's
  pty, which `/bin/login` changes before starting the shell.  With the
  pid that syslog puts on every line, this ties a connection to a glider
  on a basestation that serves several.
- The shutdown line says how the connection ended and how much it carried:
  `Ended: logout` (the shell exited), `hangup` (the client closed the
  connection), `socket error`, `timeout` (the orphan timer), `sighup` or
  `error`, then `Received: N bytes Sent: M bytes` (from and to the client).
  For example `Rudics daemon shutdown[...]: User: sg090 Ended: logout
  UnixEpoch: ... Duration: 312s Received: 48211 bytes Sent: 1702 bytes`.
- When the login process ends, the log gives its pid and exit status or
  signal (`Child 4711 exited (status 0)`, `Child 4711 killed by Hangup
  (1)`), replacing `Child signaled: Child exited (17)`, which named the
  SIGCHLD that reported it.
- The xinetd service file `rudics` logs xinetd's own START and EXIT lines
  for each connection to local0, so they reach /var/log/rudics.log:
  `START: rudics pid=4710` and `EXIT: rudics status=0 pid=4710
  duration=312(sec)`, where the pid is rudicsd's.  It needs `log_type`:
  Ubuntu's xinetd.conf sets no default, and without one xinetd logged
  nothing for the service.

### Changed

- Messages are logged at syslog priority info (`local0.info`), and only
  errors that end rudicsd at err; everything was err before.  An rsyslog
  rule for `local0.*` is unaffected.
- Command-line options are logged (`option -t`) rather than printed:
  under xinetd stdout is the client's connection, so the old echo would
  have sent `opt (116)` to the glider ahead of the login banner.
- The `launching /bin/login` line is now logged by rudicsd itself, so it
  carries the same pid as the rest of the connection's lines, and it
  gives the login process's pid as data (`(pid N)`) for matching login's
  own entries in the auth log.
- The warnings that end a connection say what happened: `WARNING -
  received SIGHUP - terminating connection` (was `WARNING - SIGHUP sent`,
  which read as if rudicsd had sent one) and `WARNING - orphan timer
  expired after 15 min - terminating connection` (was `WARNING - timeout
  reached - terminating (orphan?) iridium connection.`), giving the limit
  in force.

### Documentation

- README: make `/var/log/rudics.log` readable by all (mode 0644), so
  basestation processing can match connections to glider sessions on a
  basestation serving several gliders and groups.
- README: the suggested rsyslog rule no longer has `& stop`, so the
  messages reach /var/log/syslog as well as /var/log/rudics.log.

### Fixed

- The signal handlers (SIGCHLD, SIGALRM, SIGHUP) only set a flag; the
  relay loop does the logging, `wait` and exit.  They used to call
  syslog, `wait` and `exit` from the handler, which isn't safe and could
  hang or crash rudicsd at disconnect.  The signals are blocked except
  while waiting for input and once per pass of the loop, so none is
  missed or left waiting behind input that's ready.
- After the client hangs up, rudicsd waits for /bin/login itself and logs
  its exit status (`Child 4711 exited (status 0)`).  The SIGCHLD handler
  used to exit from inside that wait, so the status was never logged.
  The orphan timer still applies while it waits.
- When the shell exits, rudicsd stops polling the pty, which then reads as
  ready for good, instead of spinning until the SIGCHLD arrives.
- When /bin/login ends while the client is still connected, the shutdown
  line says `Ended: logout` only if someone logged in and login exited
  normally.  It says `Ended: no login` when login gave up first (wrong
  passwords, its own timeout) and `Ended: killed` when a signal ended it.
  Every such ending used to be `logout`, including a login killed by a
  ^C among stray bytes sent to its prompt.
- A hangup in the first milliseconds of a call now ends /bin/login.
  Login ignores SIGHUP briefly while it sets up the terminal, so the
  hangup was lost, and rudicsd and login waited out login's own 60 s
  timeout.  rudicsd now sends SIGHUP again each second for three seconds,
  then SIGTERM, logging each (`Login 4711 still running 1 s after SIGHUP
  - sending SIGHUP again`).
- A call no longer loses its login prompt at random.  While /bin/login
  sets up the terminal it calls `vhangup()` and reopens the pty, and for
  that moment the pty reads EIO.  rudicsd took that as the shell having
  gone: it stopped reading the pty and discarded what the client sent, so
  the client never saw `login:` and login gave up after 60 s (`User:
  (none) Ended: no login`).  About 3 calls in 100 failed this way on a test
  machine.  Before anyone has logged in, rudicsd now retries the pty after
  100 ms while login is still running, keeping the client's bytes queued,
  and logs it once (`/dev/pts/N: pty reset by login (EIO for 100 ms) -
  resumed`).  The bug came in with the 2026-12-08 change that stops
  polling a closed pty.

## 2026-12-07

### Fixed

- On disconnect, rudicsd no longer makes the session's `/dev/pts/N`
  device world-writable.  The cleanup code reset a BSD-style pty master
  (`/dev/ptyXX`), which Unix98 ptys do not have; the path it built named
  the slave instead.
- Log messages and the `%l` login banner escape now show the session's
  pty (e.g. `pts/3`).  They used `ptsname()` on stdin, which under xinetd
  is the network socket, not the pty.
- Finding the login shell no longer misreads `/proc/N/stat` when a
  process name contains spaces or `)` (e.g. `tmux: client`), and the
  name is copied only up to the size of the caller's buffer.
- Finding the login shell no longer writes to stderr.  Under xinetd
  stderr is the client socket; if the glider had already hung up, the
  write could kill rudicsd with SIGPIPE before cleanup ran.
- A directory handle leaked on each successful shell lookup is now
  closed.
- The "Sending sighup" log message now gives the pid that is actually
  signalled.
- When the connection closes normally (end of file), the logged error
  code is 0 instead of a stale `errno` from an earlier call.

### Added

- The xinetd service file `rudics` that the installation instructions
  tell you to copy to `/etc/xinetd.d`.
- README: how to make xinetd accept connections only from localhost, for
  a test machine such as a glider simulator.
- README: a Logging section.  rudicsd logs to syslog facility `local0`;
  it gives an rsyslog rule that sends this to `/var/log/rudics.log` and a
  logrotate configuration that keeps a year of logs.
- `.gitignore` for the build outputs.

## 2023-04-05

- Initial release.
