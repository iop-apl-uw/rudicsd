// Copyright (C) 2007-2023 Geoff Shilling, Jason Gobat
// Copyright (C) 2006, 2007 Dana Swift
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program; if not, write to the Free Software
// Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301  USA

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <pty.h>
#include <utmp.h>
#include <stdarg.h>
#include <syslog.h>
#include <dirent.h>
#include <sys/select.h>
#include <time.h>
#include <sys/utsname.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/param.h>
#include <pwd.h>
#include "poll.h"

// STL list-based queues are used as FIFOs in rudicsd()
using namespace std;
#include <list>
#include <queue>

#define LEADER "Iridium RUDICS server [SwiftWare]"
#define VERSION "$Revision: 0.3 $ $Date: 2006/05/21 17:31:08 $"

// typedefs to improve readibility
typedef void sighandler(int);

// prototypes for functions with external linkage
sighandler *signal(int signo, sighandler *func);

// prototypes for functions with static linkage
static void cleanup(int);
static int  ClientAuthorization(void);
static void login(void);
static void metachar(unsigned char c,utsname *uts);
static void PrintUsage(void);
static void rudicsd(int mfd, int pid);
static void sigalrm(int signo);
static void sigchld(int signo);
static void sighup(int signo);
static void syserr(const char *fmt, ...);
static void sysmsg(const char *fmt, ...);
static int find_child(int ppid, char *child_name);
static void check_login_user(void);

// static data objects
static const char *logincmd = "/bin/login";
static const char *progname = "rudicsd";
static char tty[PATH_MAX];
static time_t To=0L;
static time_t RudicsdTimeout=900L;
static bool RudicsLog=true;
static struct sockaddr_in host;
static char hostaddr[128];
// who /bin/login authenticated, found from the owner of the pty slave
static char LoginUser[64] = "";
// how the connection ended, for the shutdown line; the first reason set wins
// (a hangup is followed by the shell exiting, which is not a logout)
static const char *EndReason = NULL;
// bytes relayed: received from the client (glider) and sent to it
static unsigned long BytesReceived = 0, BytesSent = 0;

static void set_end_reason(const char *reason)
{
    if (!EndReason) EndReason = reason;
}

// Set by the signal handlers, acted on by the relay loop.  A handler only
// sets its flag: syslog(), getpwuid() and exit() aren't async-signal-safe, and
// calling them from a handler can hang or crash rudicsd at disconnect.
static volatile sig_atomic_t GotSigchld = 0, GotSigalrm = 0, GotSighup = 0;

static void log_child_status(pid_t pid, int status);
static void handle_pending_signals(pid_t child_pid);
static bool child_running(pid_t pid);
static void log_pty_reset(struct timespec &since, bool &logged);

/*~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
 * $Id: rudicsd.cpp,v 0.3 2006/05/21 17:31:08 swift Exp swift $
 *~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
 * Copyright (C) 2006, 2007 Dana Swift
 * Copyright (C) 2007 Geoff Shilling, Jason Gobat
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301  USA
 *
 * RCS Log:
 *
 * $Log: rudicsd.cpp,v $
 * Revision 0.3  2006/05/21 17:31:08  swift
 * Version that is ready for start of systematic automated tests.
 *
 * Revision 0.2  2006/05/20 17:25:32  swift
 * Added command line arguments for facilitate logging and orphan-killing.
 *
 * Revision 0.1  2006/05/16 23:02:34  swift
 * Basic core that works.
 * 
*========================================================================*/
/* Server for Iridium RUDICS connections                                  */
/*========================================================================*/
int main(int argc, char **argv)
{
    int mfd; pid_t pid;
    int opt;
    char *notifier;
    
    notifier = NULL;
    
    // record the daemon name for syslog entries
    if (argv[0]) progname=argv[0];
    // circulate through the command line arguements
    for (opterr=0; (opt=getopt(argc,argv,"?hit:n:"))!=EOF;)
    {
      // not printf: under xinetd stdout is the client socket, and any bytes
      // before the login banner can upset the glider's login handshake
      sysmsg("option -%c", opt);
      switch (opt)
        {
            // check for usage query
        case '?': case 'h': {PrintUsage(); break;}
            
            // inhibit syslog-ing to /var/log/rudics.log
        case 'i': {RudicsLog=false; break;}
            
            // specify the timeout for the iridium orphan killer
        case 't':
        {
            // convert the specified timeout from minutes to seconds
            RudicsdTimeout=atol(optarg)*60L;
            
            // condition the lower end of the timeout
            if (RudicsdTimeout<600L) RudicsdTimeout=600L;
            
            // condition the upper end of the timeout
            else if (RudicsdTimeout>3600L) RudicsdTimeout=3600L;
            
            break;
        }
        
        // specify a program to run to send notification that call is online
        case 'n':
        {
            notifier = strdup(optarg);	     
            break;
        }

	// -1 - no more arguments
	case -1:
	  break;
        
        // write the usage string to the syslogx
        default: {RudicsLog=false; syserr("usage: %s -? -h -i -t[Min] -n [progname] \n",progname);}
        }
    }

    if (notifier) {
        system(notifier);
    }
    sysmsg("Starting up");
    
    // alarm signal kills orphan rudics connections
    signal(SIGALRM,sigalrm); alarm(RudicsdTimeout);
    
    signal(SIGHUP,sighup);

    // attempt to detect subterfuge by the client-host
    if (ClientAuthorization()>0)
    {
        // clean up after the login shell terminates
        signal(SIGCHLD,sigchld); 

        // establish a pseudo-tty linkage between rudics server and login-shell
        switch ((pid=forkpty(&mfd,tty,NULL,NULL)))
        {
            // handle the case where no pseudo-ttys were available
        case -1: syserr("forkpty() failed.");

           // the child process becomes the login shell
        case  0: login();

            // the parent process is the rudics server
        default: rudicsd(mfd, pid);
        }
    } else {
      sysmsg("Failed ClientAuthorization");
    }
   
    return EXIT_FAILURE;
}

/*------------------------------------------------------------------------*/
/* log the user once /bin/login has authenticated one                     */
/*------------------------------------------------------------------------*/
/* forkpty() leaves the slave owned by rudicsd's own uid (root under      */
/* xinetd).  After the password is accepted, /bin/login chowns the slave  */
/* to the user before starting the shell, so a change of owner marks the  */
/* login.  The shell's prompt follows, which wakes the relay loop that    */
/* calls this.  Logged once; cleanup() repeats the user at shutdown.      */
static void check_login_user(void)
{
    struct stat st;

    if (stat(tty,&st) < 0 || st.st_uid == getuid()) return;

    struct passwd *pw = getpwuid(st.st_uid);
    if (pw) snprintf(LoginUser,sizeof(LoginUser),"%s",pw->pw_name);
    else    snprintf(LoginUser,sizeof(LoginUser),"uid%u",(unsigned)st.st_uid);

    time_t T=time(NULL);
    sysmsg("%s: user %s logged in (uid %u) UnixEpoch: %lds",
           tty,LoginUser,(unsigned)st.st_uid,T);
}

/*------------------------------------------------------------------------*/
/* function to clean-up before shutting down the rudics server            */
/*------------------------------------------------------------------------*/
static void cleanup(int exit_code)
{
    // set a pointer to the tty (ignore the path segment)
    char *p = tty + sizeof(_PATH_DEV) - 1;

    sysmsg("Starting cleanup");

    // add the entry to the wtmp database 
    if (logout(p)) logwtmp(p,"","");

    // reset owner & modes of the slave
    chmod(tty,0600); chown(tty,0,0);

    // (A BSD-style pty master /dev/ptyXX was reset here; with Unix98 ptys
    // there is no master device node, and the old code made the /dev/pts/N
    // slave world-writable instead.)

    // get the current time
    time_t T=time(NULL);

    // make a syslog entry
    sysmsg("Rudics daemon shutdown[%s]: User: %s Ended: %s UnixEpoch: %lds "
           "Duration: %0.0fs Received: %lu bytes Sent: %lu bytes",hostaddr,
           LoginUser[0] ? LoginUser : "(none)",EndReason ? EndReason : "unknown",
           T,difftime(T,To),BytesReceived,BytesSent);

    exit(exit_code);
}

/*------------------------------------------------------------------------*/
/* authorization sieve for client connections to the rudics server        */
/*------------------------------------------------------------------------*/
int ClientAuthorization(void)
{
    int status=1;

    // disable rudics logging until after authorization is complete
    bool logstate=RudicsLog; RudicsLog=false;

    // initialize the dotted-quad host address
    strncpy(hostaddr,"???.???.???.???",sizeof(hostaddr)-1);

    // get the length of the sockaddr_in object
    socklen_t hostlen=sizeof(host);
      
    // get the IP address of the propective client
    if (getpeername(0,(struct sockaddr *)&host,&hostlen)<0)
    {
        // note the error in the syslogs
        sysmsg("getpeername() failed[errno=%d]: %s\n",
               errno,strerror(errno));

        // indicate authorization failure
        status=0; 
    }

    // convert the 32-bit address to dotted-quad notation
    else {strncpy(hostaddr,inet_ntoa(host.sin_addr),sizeof(hostaddr)-1);}

    // reset rudics syslog-ing
    RudicsLog=logstate;

    return status;
}

/*------------------------------------------------------------------------*/
/* forked (child) process to handle login and shell                       */
/*------------------------------------------------------------------------*/
void login(void)
{
    int c; FILE *fd;
    //const char *login_prompt = "login: ";
    struct pollfd fdset;

    // get host information
    struct utsname uts; uname(&uts);

    // get the host name 
    char host[128]; gethostname(host,sizeof(host)-1); host[sizeof(host)-1]=0;

   
    // open the system info file
    if ((fd=fopen("/etc/issue", "r")))
    {
        // read system info from /etc/issue 
        while ((c=getc(fd)) != EOF)
        {
            // check for metacharacters 
            if (c == '\\') metachar(getc(fd),&uts);

            // write system info
            else putchar(c);
        }
        fclose (fd);
    }

    // set for minimal terminal processing
    putenv((char *)"TERM=linux");

    // close all nonstandard descriptors 
    for (int i=getdtablesize()-1; i>2; i--) close(i);

    // It has been reported that over the iridium link, there is often a newline character in the input stream
    // that causes the first input to the login command to be missed.  This is an attemt to remove that problem.
    while(1) {
        memset((void*)&fdset, 0, sizeof(fdset));    
        fdset.fd = STDIN_FILENO;
        fdset.events = POLLIN;
        poll(&fdset, 1, 0);
        if(fdset.revents & POLLIN) {
            int ch = getchar();
            sysmsg("Waiting input:%d", ch);
        } else {
            break;
        }
    }

   
    // execute the login command 
    execl(logincmd,logincmd,(char *)NULL);

    // login failed - make a syslog entry
    sysmsg("%s: can't exec %s: %s",tty,logincmd,strerror(errno));

    // kill the child
    exit(EXIT_FAILURE);
}

/*------------------------------------------------------------------------*/
/* function to process metacharacters from /etc/issue                     */
/*------------------------------------------------------------------------*/
static void metachar(unsigned char c,utsname *uts)
{
    switch (c)
    {
    case 's': {printf("%s",uts->sysname); break;}
    case 'n': {printf("%s",uts->nodename);break;}
    case 'r': {printf("%s",uts->release); break;}
    case 'v': {printf("%s",uts->version); break;}
    case 'm': {printf("%s",uts->machine); break;}
    case 'o': {printf("%s",uts->domainname); break;}
    case 'd':
    case 't':
    {
        time_t cur_time;
        struct tm *tm;
        time(&cur_time);
        tm = localtime(&cur_time);
        if (c == 'd') printf("%d-%02d-%02d", 1900 + tm->tm_year,tm->tm_mon + 1, tm->tm_mday);
        else printf("%02d:%02d:%02d", tm->tm_hour,tm->tm_min, tm->tm_sec);
        break;
    }

    case 'l': {printf("%s",strncmp(tty,_PATH_DEV,sizeof(_PATH_DEV)-1) ? tty : tty+sizeof(_PATH_DEV)-1); break;}
    case 'u':
    case 'U':
    {
        int users = 0;
        struct utmp *ut;
        setutent();
        while ((ut = getutent())) {if (ut->ut_type == USER_PROCESS) users++;}
        endutent ();
        printf ("%d", users);
        if (c == 'U') printf(" user%s", users == 1 ? "" : "s");
        break;
    }
    default: putchar(c);
    }
}

/*------------------------------------------------------------------------*/
/* function to print the usage string                                     */
/*------------------------------------------------------------------------*/
static void PrintUsage(void)
{
    printf("%s\n%s\n",LEADER,VERSION);
    printf("usage: %s -h -? -i -t[Min]\n",progname);
    printf("        -h, -?   Print this usage summary.\n");
    printf("            -i   Inhibit syslog entries in /var/log/rudics.log.\n");
    printf("                 Note: this option inhibits an log output.\n");
    printf("       -t[Min]   This option implements a financial safety valve that\n"
           "                    will kill the RUDICS server after a specified number\n"
           "                    of minutes so that orphaned Iridium connections won't\n"
           "                    remain connected indefinitely.  The argument to this\n"
           "                    option represents the maximum number of minutes allowed\n"
           "                    for the connection.  The argument must be in the range\n"
           "                    of 5-60 minutes and the default value is 15 minutes.\n\n");
    exit(0);
}

/*------------------------------------------------------------------------*/
/* forked (parent) process to manage traffic between client and shell     */
/*------------------------------------------------------------------------*/
void rudicsd(int mfd, int child_pid)
{
    char byte,buf[1024]; int n=1; const int rfd=0;
    int save_errno; int save_ret;

    // enable nonblocking mode for stdio and the pseudo-tty
    ioctl(rfd,FIONBIO,&n); ioctl(mfd,FIONBIO,&n);

    // create 2 FIFOs to buffer the IO
    queue<char,list<char> > RemToLoc,LocToRem;

    sysmsg("Built %s %s", __DATE__, __TIME__);

    // make a syslog entry that a rudics connection is initated 
    To=time(NULL); sysmsg("Rudics connection initiated[%s]:  "
                          "UnixEpoch: %lds",hostaddr,To);

    // logged here rather than in the child so the line carries rudicsd's
    // pid like the rest of the connection; the child's pid becomes
    // /bin/login's on exec, which ties this connection to login's own
    // entries in the auth log
    sysmsg("%s: launching %s (pid %d)",tty,logincmd,child_pid);

    // The signals are blocked except while waiting in pselect() and for a
    // moment at the top of each pass.  One that arrives during the wait ends
    // it (EINTR); one that arrives while a descriptor is ready stays pending,
    // because pselect() then returns without delivering it, and is let in at
    // the top of the next pass.
    sigset_t blocked, waitmask;
    sigemptyset(&blocked);
    sigaddset(&blocked,SIGCHLD); sigaddset(&blocked,SIGALRM); sigaddset(&blocked,SIGHUP);
    sigprocmask(SIG_BLOCK,&blocked,&waitmask);

    // false once the shell side of the pty is gone (read gives EOF or EIO
    // after /bin/login has exited): it then stays "readable" for good, so it
    // is no longer polled, and the loop waits for the SIGCHLD that follows
    // instead of spinning
    bool pty_open = true;

    // true while the pty reads or writes EIO (or reads EOF) before anyone
    // has logged in and /bin/login is still running.  login calls vhangup()
    // and reopens the pty while it sets up the terminal, and the master
    // reads EIO for that moment; the pty is then left out of pselect() and
    // retried after a short timeout, with the client's bytes kept queued.
    // Treating that EIO as the end of the shell lost the login prompt and
    // the client's input for the call.
    // It is logged once, when the pty works again, with how long it read
    // EIO; an EIO followed by login exiting (e.g. its own timeout) is not.
    bool pty_wait = false, pty_reset_logged = false;
    struct timespec pty_eio_since = {0, 0};
    const struct timespec pty_retry = {0, 100000000L};   // 100 ms

    while (1)
    {
        sigprocmask(SIG_SETMASK,&waitmask,NULL);
        sigprocmask(SIG_BLOCK,&blocked,NULL);
        handle_pending_signals(child_pid);

        // initialize the controlling file-descriptor bits
        fd_set rbits,wbits; FD_ZERO(&rbits); FD_ZERO(&wbits);

        // these conditionals keep the FIFOs from becoming larger than 1024 bytes
        if (!pty_open) while (!RemToLoc.empty()) RemToLoc.pop();
        if (RemToLoc.empty()) FD_SET(rfd,&rbits); else if (!pty_wait) FD_SET(mfd,&wbits);
        if (!LocToRem.empty()) FD_SET(rfd,&wbits); else if (pty_open && !pty_wait) FD_SET(mfd,&rbits);

        // multiplexed input model
        switch (pselect(mfd+1,&rbits,&wbits,NULL,pty_wait ? &pty_retry : NULL,&waitmask))
        {
            // exceptional conditions
        case -1:
        {
            // ignore the error if select() was interrupted
            if (errno==EINTR) continue;

            // log the execption and crash out
            syserr("Exceptional condition [%d] encountered: %s\n",
                   errno,strerror(errno));
        }

        // timed out: only when waiting to retry the pty
        case  0: {if (pty_wait) pty_wait = false; else sleep(5); continue;}

        default:
        {
            // note the user once /bin/login has accepted the password
            if (!LoginUser[0]) check_login_user();

            // check if input is ready at the socket
            if (FD_ISSET(rfd,&rbits))
            {
                // read from the socket into the buffer
                n=read(rfd,buf,sizeof(buf));

                // check if no bytes were available
                if (n<0 && errno==EWOULDBLOCK) continue;

                // check for exceptions
                // Get more fine grained here: 0 is end of file
                // Negative is error - EAGAIN was seen once - retry?
                if (n<=0) {
                    // errno is only meaningful for a read error, not end of file
                    save_errno = n < 0 ? errno : 0;
                    save_ret = n;
                    set_end_reason(n < 0 ? "socket error" : "hangup");
                    goto SOCKET_READ_ERROR;
                    break;
                }

                // add the bytes to the FIFO
                BytesReceived += n;
                for (int i=0; i<n; i++) RemToLoc.push(buf[i]);

                // indicate that bytes should be written to the pseudo-tty
                FD_SET(mfd,&wbits);
            }

            // check condition for writing to the pseudo-tty
            if (FD_ISSET(mfd,&wbits))
            {
                // attempt to write the whole FIFO
                while (!RemToLoc.empty())
                {
                    // get the next byte from the FIFO
                    byte = RemToLoc.front();

                    // write the byte to the pseudo-tty; on EIO while login
                    // is still running, keep it queued and retry later
                    if (write(mfd,&byte,1)>0) {
                        RemToLoc.pop();
                        log_pty_reset(pty_eio_since, pty_reset_logged);
                        continue;
                    }
                    if (errno==EIO && !LoginUser[0] && child_running(child_pid)) {
                        if (!pty_eio_since.tv_sec) clock_gettime(CLOCK_MONOTONIC,&pty_eio_since);
                        pty_wait = true;
                    }
                    break;
                }
            }
            
            // check condition for reading from the pseudo-tty
            if (FD_ISSET(mfd,&rbits))
            {
                // read from the pseudo-tty into the buffer
                n=read(mfd,buf,sizeof(buf));
               
                // check if no bytes were available
                if (n<0 && errno==EWOULDBLOCK) continue;

                if (n<=0) {
                    // no login yet and /bin/login still running: login is
                    // resetting the pty (vhangup), so retry it shortly.
                    // After a login, EIO means the shell has exited.
                    if (!LoginUser[0] && child_running(child_pid)) {
                        if (!pty_eio_since.tv_sec) clock_gettime(CLOCK_MONOTONIC,&pty_eio_since);
                        pty_wait = true;
                    }
                    // the shell side is gone: stop polling the pty
                    else pty_open = false;
                    break;
                }

                log_pty_reset(pty_eio_since, pty_reset_logged);

                // add the bytes to the FIFO
                for (int i=0; i<n; i++) LocToRem.push(buf[i]);

                // indicate that bytes should be written to the socket
                FD_SET(rfd,&wbits);
            }

            // check condition for writing to the socket
            if (FD_ISSET(rfd,&wbits))
            {
                // attempt to write the whole FIFO
                while (!LocToRem.empty())
                {
                    // get the next byte from the FIFO
                    byte = LocToRem.front();

                    // write the byte to the socket
                    if (write(rfd,&byte,1)>0) {LocToRem.pop(); BytesSent++;} else break;
                }
            }
        }
        }
    }

SOCKET_READ_ERROR:
    time_t T=time(NULL);

    sysmsg("Rudics connection terminated[%s] %s errno (%d) %s : UnixEpoch: %lds"
           " Duration: %0.0fs",
           hostaddr, save_ret < 0 ? "Socket error" : "Socket closed",
           save_errno,strerror(save_errno),T,difftime(T,To));

    int shell_pid;
    char shell_name[64];
    int status = 0;
    pid_t ret_val;

    // The client is gone: hang up the login shell (tcsh runs .logout on
    // SIGHUP) or, if it can't be found, /bin/login itself, then wait for
    // /bin/login to exit.
    bool reaped = false;
    if((shell_pid = find_child(child_pid, shell_name)) < 0) {
        sysmsg("Could not find pid for shell from %d - sending SIGHUP to login %d", child_pid, child_pid);
        kill(child_pid, SIGHUP);
        // /bin/login ignores SIGHUP for a moment while it sets up the
        // terminal, so a hangup in the first milliseconds of a call is lost
        // and login waits out its own 60 s timeout.  Send it again each
        // second for a few seconds, then SIGTERM.
        for (int tries = 1; tries <= 4 && !reaped; tries++) {
            for (int ms = 0; ms < 1000; ms += 50) {
                pid_t r = waitpid(child_pid, &status, WNOHANG);
                if (r == child_pid) { reaped = true; break; }
                if (r < 0) break;
                usleep(50000);
            }
            if (reaped) break;
            int sig = tries < 4 ? SIGHUP : SIGTERM;
            sysmsg("Login %d still running %d s after SIGHUP - sending %s",
                   child_pid, tries, sig == SIGHUP ? "SIGHUP again" : "SIGTERM");
            kill(child_pid, sig);
        }
    } else {
        sysmsg("Sending SIGHUP to shell %d (%s)", shell_pid, shell_name);
        if(kill(shell_pid, SIGHUP) < 0) {
            sysmsg("Error sending sighup to shell pid %d errno (%d) %s - sending SIGHUP to login %d",
                   shell_pid, errno, strerror(errno), child_pid);
            kill(child_pid, SIGHUP);
        }
    }

    // Let the signals in while waiting, so the orphan timer can still end a
    // shell that ignores the hangup; SIGCHLD only interrupts the wait
    if (reaped) ret_val = child_pid;
    else {
        sigprocmask(SIG_SETMASK,&waitmask,NULL);
        while ((ret_val = waitpid(child_pid, &status, 0)) < 0 && errno == EINTR) {
            GotSigchld = 0;
            handle_pending_signals(child_pid);
        }
    }
    if (ret_val < 0)
        sysmsg("Child %d: waitpid() failed: errno (%d) %s", child_pid, errno, strerror(errno));
    else
        log_child_status(ret_val, status);

    // shutdown, clean-up and kill the server
    cleanup(0);
}

/*------------------------------------------------------------------------*/
/* interrupt handler to kill orphaned iridium connections                 */
/*------------------------------------------------------------------------*/
static void sighup(int signo)
{
    (void)signo;
    GotSighup = 1;
}

/*------------------------------------------------------------------------*/
/* interrupt handler to kill orphaned iridium connections                 */
/*------------------------------------------------------------------------*/
static void sigalrm(int signo)
{
    (void)signo;
    GotSigalrm = 1;
}

/*------------------------------------------------------------------------*/
/* interrupt handler to clean-up after the shell exists                   */
/*------------------------------------------------------------------------*/
static void sigchld(int signo)
{
    (void)signo;
    GotSigchld = 1;
}

/*------------------------------------------------------------------------*/
/* true while the login process has not exited (does not reap it)         */
/*------------------------------------------------------------------------*/
static bool child_running(pid_t pid)
{
    siginfo_t info;
    info.si_pid = 0;
    if (waitid(P_PID, pid, &info, WEXITED|WNOHANG|WNOWAIT) < 0) return false;
    return info.si_pid == 0;
}

/*------------------------------------------------------------------------*/
/* once per call, when the pty works again after reading EIO while login  */
/* reset it, log how long that lasted                                     */
/*------------------------------------------------------------------------*/
static void log_pty_reset(struct timespec &since, bool &logged)
{
    if (!since.tv_sec) return;
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC,&now);
    long ms = (now.tv_sec-since.tv_sec)*1000L + (now.tv_nsec-since.tv_nsec)/1000000L;
    if (!logged) sysmsg("%s: pty reset by login (EIO for %ld ms) - resumed",tty,ms);
    logged = true;
    since.tv_sec = since.tv_nsec = 0;
}

/*------------------------------------------------------------------------*/
/* log how the login process ended                                        */
/*------------------------------------------------------------------------*/
static void log_child_status(pid_t pid, int status)
{
    if (WIFEXITED(status))
        sysmsg("Child %d exited (status %d)", pid, WEXITSTATUS(status));
    else if (WIFSIGNALED(status))
        sysmsg("Child %d killed by %s (%d)", pid, strsignal(WTERMSIG(status)), WTERMSIG(status));
    else
        sysmsg("Child %d ended (wait status 0x%x)", pid, status);
}

/*------------------------------------------------------------------------*/
/* act on the signals the handlers noted; returns only if there were none */
/* that end the connection                                                */
/*------------------------------------------------------------------------*/
static void handle_pending_signals(pid_t child_pid)
{
    if (GotSigalrm)
    {
        set_end_reason("timeout");
        syserr("WARNING - orphan timer expired after %ld min - terminating connection",
               (long)(RudicsdTimeout/60));
    }
    if (GotSighup)
    {
        set_end_reason("sighup");
        syserr("WARNING - received SIGHUP - terminating connection");
    }
    if (GotSigchld)
    {
        GotSigchld = 0;
        int status = 0;
        pid_t pid = waitpid(child_pid, &status, WNOHANG);
        // 0: the child stopped or continued rather than ended
        if (pid == 0) return;
        // /bin/login ended while the client was still connected: a logout
        // if someone logged in, "no login" if login gave up first (wrong
        // passwords, its own timeout), "killed" if a signal ended it (e.g. a
        // stray ^C among bytes sent to the login prompt)
        if (!LoginUser[0]) check_login_user();
        if (pid > 0 && WIFSIGNALED(status)) set_end_reason("killed");
        else set_end_reason(LoginUser[0] ? "logout" : "no login");
        if (pid < 0) sysmsg("Child %d: waitpid() failed: errno (%d) %s", child_pid, errno, strerror(errno));
        else log_child_status(pid, status);
        cleanup(0);
    }
}

/*------------------------------------------------------------------------*/
/* simple interface to a complicated interrupt configuration apparatus    */
/*------------------------------------------------------------------------*/
sighandler *signal(int signo, sighandler *func)
{
    struct sigaction act, oact;
    act.sa_handler=func;
    sigemptyset(&act.sa_mask);
    act.sa_flags=0;
    if (sigaction(signo,&act,&oact)<0) return SIG_ERR;
    return oact.sa_handler;
}

/*------------------------------------------------------------------------*/
/* output error messages via the syslog facility                          */
/*------------------------------------------------------------------------*/
static void syserr(const char *fmt, ...)
{
    va_list va_alist;

    set_end_reason("error");
    if (RudicsLog)
    {
        va_start(va_alist, fmt);
        openlog(progname, LOG_PID, LOG_LOCAL0);
        vsyslog(LOG_ERR, fmt, va_alist);
        closelog();
        va_end(va_alist);
    }
    // Shutdown, clean up and kill the server
    cleanup(EXIT_FAILURE);
}

/*------------------------------------------------------------------------*/
/* output informational messages via the syslog facility                  */
/*------------------------------------------------------------------------*/
static void sysmsg(const char *fmt, ...)
{
    va_list va_alist;
 
    if (RudicsLog)
    {
        va_start(va_alist, fmt);
        openlog(progname, LOG_PID, LOG_LOCAL0);
        vsyslog(LOG_INFO, fmt, va_alist);
        closelog();
        va_end(va_alist);
    } 
}

static int 
find_child(int ppid, char *child_name)
{
    DIR           *d;
    struct dirent *dir;
    d = opendir("/proc");
    if (d)
    {
        while ((dir = readdir(d)) != NULL)
        {
            int pid;
            char *endptr;

            pid = strtol(dir->d_name, &endptr, 10);
            if(*endptr == '\0') {
                char dir_buffer[64];
                int t_ppid;
                FILE *fi;

                char line[512];

                snprintf(dir_buffer, sizeof(dir_buffer), "/proc/%d/stat", pid);

                // The command name is in parentheses and can contain spaces
                // and ')' (e.g. "(tmux: client)"), so take the name up to the
                // last ')' and read the state and ppid after it.  Never write
                // to stderr here: under xinetd it is the client socket, which
                // may already be closed (SIGPIPE would kill rudicsd).
                if((fi = fopen(dir_buffer, "r")) != NULL) {
                    char *open_p, *close_p;
                    bool got_line = fgets(line, sizeof(line), fi) != NULL;
                    fclose(fi);
                    if(got_line
                       && (open_p = strchr(line, '(')) != NULL
                       && (close_p = strrchr(line, ')')) != NULL
                       && close_p > open_p
                       && sscanf(close_p + 1, " %*c %d", &t_ppid) == 1) {
                        if(t_ppid == ppid) {
                            int len = close_p - open_p - 1;
                            if(len > 63) len = 63;
                            memcpy(child_name, open_p + 1, len);
                            child_name[len] = '\0';
                            closedir(d);
                            return pid;
                        }
                    }
                }
            }
        }
        closedir(d);
    }
    return -1;
}
