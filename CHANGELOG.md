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

### Changed

- The `launching /bin/login` line is now logged by rudicsd itself, so it
  carries the same pid as the rest of the connection's lines, and it
  gives the login process's pid as data (`(pid N)`) for matching login's
  own entries in the auth log.

### Documentation

- README: make `/var/log/rudics.log` readable by all (mode 0644), so
  basestation processing can match connections to glider sessions on a
  basestation serving several gliders and groups.
- README: the suggested rsyslog rule no longer has `& stop`, so the
  messages reach /var/log/syslog as well as /var/log/rudics.log.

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
