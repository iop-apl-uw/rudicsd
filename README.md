# RUDICS (Router-Based Unrestricted Digital Internetworking Connectivity Solutions)

## Build Instructions

make\
sudo make install

## Installation Instructions

To use Iridium RUDICS (Router-Based Unrestricted Digital
Internetworking Connectivity Solutions) you must first open a RUDICS
account with your service provider.  You will need to supply the IP
address of your basestation and specify a port number rudics should
open for its connections; port 11113 is assumed below.  RUDICS depends
on this port being open on your basestation machine server. You may
have to open that port on your firewall; see below. You will also need
to supply SIM card IDs to add to your RUDICS account.  You should
request a telnet data-only service.

The following instructions assume Iridium will initiate connections
from their servers at 12.47.179.48-52. You should confirm this IP address
with your service provider.

The service provider will provide you a 'production' RUDICS phone
number for your account that will start with the prefix 88160000.
This should be used as the TELNUM or ALT_TELNUM on the glider.  All
calls made to that phone number will be routed to your basestation's
IP and the provided port effectively as a telnet connection.  The
software below handles and logs those connections.

To install, perform the following instructions as root. This
installation has been tested on Ubuntu 22

1) Make and copy rudicsd into /usr/local/bin. This requires a C++ compiler. 

2) Add the following entry to /etc/services:
      rudics  11113/tcp         # Iridium RUDICS server 
	  
where 11113 is the port number you provided to Iridium

3) If running a firewall, allow traffic on port 11113 from 12.47.179.48-52 

4) Ensure that xinetd is installed.  Ubuntu: apt-get install xinetd
 
5) Once installed, copy the supplied 'rudics' file to /etc/xinetd.d.  
   Then restart xinetd:
       systemctl restart xinetd.service

   For a test machine that should only accept connections from itself
   (e.g. a glider simulator bridged to rudicsd over localhost), add these
   two lines to the service block in /etc/xinetd.d/rudics before
   restarting xinetd:

        bind            = 127.0.0.1
        only_from       = 127.0.0.1

6) Set up logging (see [Logging](#logging) below).

7) To test that your basestation machine will accept a RUDICS
connection, from the basestation issue the command:

	 telnet localhost 11113

You should get a login prompt, and the connection should appear in
/var/log/rudics.log.

## Logging

rudicsd does not write /var/log/rudics.log itself.  It sends its
messages to syslog with facility local0, so rsyslog needs a rule to put
them in that file.  Without the rule they end up in /var/log/syslog.

1) Create /etc/rsyslog.d/30-rudics.conf containing:

        local0.*    action(type="omfile" file="/var/log/rudics.log"
                           fileCreateMode="0644")

   The messages also still go to /var/log/syslog, next to login's and
   the rest of the system's, which helps when chasing a problem.  To keep
   them out of /var/log/syslog, add a line `& stop` after the rule; the
   file must then sort before 50-default.conf.  Either way the systemd
   journal has them (`journalctl -t rudicsd`).  Check that nothing else
   on the machine uses local0 (`grep -r local0
   /etc/rsyslog.conf /etc/rsyslog.d`).  Then restart rsyslog:

        systemctl restart rsyslog.service

   /var/log/rudics.log is created with the first message.

   fileCreateMode 0644 lets anyone read the log, so basestation
   processing, which runs as the glider users, can match connections to
   glider sessions on a basestation serving several gliders and groups.
   The log adds little to what `who` and `last` already show any user:
   each connection's address, pty, login user and times.  Leave
   fileCreateMode out to keep the system default (group `adm`, 0640).
   rsyslog sets the mode only when it creates the file (including after
   each rotation), so fix a file that already exists:

        chmod 0644 /var/log/rudics.log

2) Create /etc/logrotate.d/rudics containing:

        /var/log/rudics.log
        {
                rotate 12
                monthly
                missingok
                notifempty
                compress
                delaycompress
                postrotate
                        /usr/lib/rsyslog/rsyslog-rotate
                endscript
        }

   This keeps a year of logs.  The postrotate step tells rsyslog to
   reopen the file.  Check the file with `logrotate -d
   /etc/logrotate.d/rudics`.

3) The supplied 'rudics' xinetd file also sends xinetd's own lines for
   each connection to local0, so they land in /var/log/rudics.log too:

        xinetd[812]: START: rudics pid=4710
        xinetd[812]: EXIT: rudics status=0 pid=4710 duration=312(sec)

   The pid is rudicsd's, the same pid as on that connection's rudicsd
   lines.  status is rudicsd's exit status: 1 when the orphan timer, a
   SIGHUP or an error ended the call, 0 for every other ending.  xinetd
   needs the `log_type` line: when its defaults set none, as
   on Ubuntu, it logs nothing for the service.  After changing the
   file, reload xinetd (`systemctl reload xinetd`).

## Operation

In order to use RUDICS, the Seaglider must be configured to call the
RUDICS phone number supplied by your service provider.  Typically the
Seaglider's primary number is configured to call the RUDICS number and
the alternate number is configured to call a modem hooked up to the
same basestation to act as a backup.

RUDICS replaces the modem-to-modem call that Iridium performs from
their ground station to the Seaglider basestation.  Instead the call
initiates a TCP/IP connection to the basestation.  Once the port is
opened, rudicsd is dispatched by xinetd to handle the call like a
telnet session.

rudicsd forks - the child process execs /bin/login to perform the
authentication of the glider, and the parent process remains active to
shuttle data to and from the open port and the login shell, as well as
monitor the connection for any dropped calls. /var/log/rudics.log can
be monitored to see relevent status and diagnostics.


