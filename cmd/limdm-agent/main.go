// limdm-agent is the LiMDM device agent for Debian, Ubuntu and Fedora.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/maltekiefer/limdm/internal/agent"
)

const usage = `usage:
  limdm-agent enroll --server https://mdm.example.com:8444 --fingerprint SHA256 --token-file FILE [--allow-scripts]
                                  (--token-file - reads standard input; LIMDM_ENROLL_TOKEN or --token work too,
                                  but --token shows the token in the process list and the sudo log)
  limdm-agent enroll --bundle FILE [--allow-scripts] [--keep-bundle]
                                  enroll through the WireGuard bootstrap tunnel of the bundle the console
                                  offers (- reads standard input); enroll.conf takes bundle=FILE too. The
                                  file is deleted after success unless --keep-bundle. A retired WireGuard
                                  device comes back only this way, with a new bundle
  limdm-agent enroll --config /etc/limdm/enroll.conf
                                  an enrolled device needs the console release, or --force-reenroll (reported to IT);
                                  a bundle of the same server enrolls a device without tunnel without it
  limdm-agent run                 run the agent (systemd service)
  limdm-agent check [--level 2]   print local compliance report, changes nothing
  limdm-agent recovery-key [--all] create and escrow LUKS recovery keys (asks for the passphrase)
  limdm-agent watchdog            used by limdm-watchdog.timer
  limdm-agent tamper-report MSG   queue a tamper event (package scripts)
  limdm-agent removal-check       may the agent be removed: 0 no release needed, 3 released from the console (package scripts)
  limdm-agent release             undo source, hold and store changes (package removal, needs the console release)
  limdm-agent pam-auth            PAM helper for desktop OIDC login (called by pam_exec)
  limdm-agent pam-account         PAM account check of the desktop login (called by pam_exec)
  limdm-agent version`

// wantsHelp: the command is help, or its options ask for it.
func wantsHelp(args []string) bool {
	if len(args) > 0 && args[0] == "help" {
		return true
	}
	for _, a := range args {
		if a == "-h" || a == "-help" || a == "--help" {
			return true
		}
	}
	return false
}

// printEnrolled ends an enrollment; the hint to start the agent only where
// its unit is not enabled yet (the packages enable it).
func printEnrolled() {
	if _, err := os.Stat("/etc/sv/limdm-agent"); err == nil { // runit (Void Linux)
		if _, err := os.Lstat("/var/service/limdm-agent"); err == nil {
			fmt.Println("enrolled")
			return
		}
		fmt.Println("enrolled. start the agent: ln -s /etc/sv/limdm-agent /etc/sv/limdm-watchdog /var/service/")
		return
	}
	if exec.CommandContext(context.Background(), "systemctl", "is-enabled", "--quiet", "limdm-agent").Run() == nil {
		fmt.Println("enrolled")
		return
	}
	// the package enabled the watchdog timer, which enables and starts the
	// agent of an enrolled device by itself
	if exec.CommandContext(context.Background(), "systemctl", "is-enabled", "--quiet", "limdm-watchdog.timer").Run() == nil {
		fmt.Println("enrolled. the watchdog starts the agent within 5 minutes, at once with: systemctl enable --now limdm-agent")
		return
	}
	fmt.Println("enrolled. start the agent: systemctl enable --now limdm-agent")
}

// stopGrace is how long the agent may take to stop after SIGTERM.
const stopGrace = 30 * time.Second

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if os.Args[1] == "pam-auth" {
		os.Exit(agent.PAMAuth())
	}
	if os.Args[1] == "pam-account" {
		os.Exit(agent.PAMAccount())
	}
	if os.Args[1] == "version" {
		fmt.Println(agent.Version)
		return
	}
	if wantsHelp(os.Args[1:]) { // help needs no root
		fmt.Println(usage)
		return
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "error: must run as root")
		os.Exit(1)
	}
	var err error
	switch os.Args[1] {
	case "enroll":
		fs := flag.NewFlagSet("enroll", flag.ExitOnError)
		server := fs.String("server", "", "agent API URL")
		token := fs.String("token", "", "enrollment token (visible in the process list: prefer --token-file)")
		tokenFile := fs.String("token-file", "", "read the enrollment token from this file, - for standard input")
		fp := fs.String("fingerprint", "", "SHA-256 fingerprint of the device CA")
		scripts := fs.Bool("allow-scripts", false, "allow remote shell scripts on this device")
		shell := fs.Bool("allow-remote-shell", false, "allow interactive remote support shells on this device")
		conf := fs.String("config", "", "enroll with a config file (server, fingerprint, token, allow_scripts, allow_remote_shell)")
		force := fs.Bool("force-reenroll", false, "enroll an enrolled device again without the console release (reported to IT)")
		bundle := fs.String("bundle", "", "enroll with the enrollment bundle of the console (WireGuard), - for standard input")
		keepBundle := fs.Bool("keep-bundle", false, "keep the bundle file after enrolling (it holds the token)")
		fs.Parse(os.Args[2:])
		// the bundle and the config file are checked once read: a bundle of
		// the same server enrolls a device without tunnel without the release
		if *bundle != "" {
			if err = agent.EnrollBundle(*bundle, os.Stdin, *scripts, *shell, *keepBundle, *force); err == nil {
				agent.RestartRunning()
				printEnrolled()
			}
			break
		}
		if *conf != "" {
			if err = agent.EnrollFromConfig(*conf, *force); err == nil {
				agent.RestartRunning()
				printEnrolled()
			}
			break
		}
		if *tokenFile != "" {
			if *token, err = readToken(*tokenFile, os.Stdin); err != nil {
				break
			}
		}
		if *token == "" {
			*token = strings.TrimSpace(os.Getenv("LIMDM_ENROLL_TOKEN"))
		}
		if *server == "" || *token == "" || *fp == "" {
			err = errors.New("--server, --fingerprint and --token-file (or --token, LIMDM_ENROLL_TOKEN) are required")
			break
		}
		if err = agent.CheckReenroll(*force); err != nil {
			break
		}
		if err = agent.Enroll(*server, *token, *fp, *scripts, *shell); err == nil {
			agent.RestartRunning()
			printEnrolled()
		}
	case "run":
		var out io.Writer = os.Stdout
		if os.Getenv("JOURNAL_STREAM") != "" { // stdout is the journal (systemd sets it)
			out = levelWriter{os.Stdout}
		}
		log := slog.New(slog.NewJSONHandler(out, nil))
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		// runit and OpenRC never escalate a stop to SIGKILL (systemd does after
		// TimeoutStopSec): a cycle waiting on a hung command (a remote that
		// does not answer) would keep the old agent running through an update.
		// Children run in their own process groups and finish on their own.
		go func() {
			<-ctx.Done()
			time.Sleep(stopGrace)
			log.Warn("stop took longer than " + stopGrace.String() + ", exiting")
			os.Exit(0)
		}()
		// a first enrollment from enroll.conf that stopped right before
		// device.pem was renamed is complete: its token is used, enroll.conf
		// and its bundle go
		if agent.TakeUpIdentity() {
			agent.RemoveEnrollConfig(agent.EnrollConfig)
		}
		if !agent.Enrolled() {
			if _, serr := os.Stat(agent.EnrollConfig); serr == nil {
				enroll := func() error {
					// an enrolled device whose key was moved away needs the release too
					return agent.EnrollFromConfig(agent.EnrollConfig, false)
				}
				if err = enrollWithBackoff(ctx, log, time.Minute, enroll); err != nil {
					break
				}
				log.Info("enrolled from " + agent.EnrollConfig)
			}
		}
		var a *agent.Agent
		if a, err = agent.New(log); err == nil {
			err = a.Run(ctx)
		}
	case "check":
		fs := flag.NewFlagSet("check", flag.ExitOnError)
		level := fs.Int("level", 0, "override compliance level (1 or 2)")
		fs.Parse(os.Args[2:])
		err = agent.Report(os.Stdout, *level)
	case "watchdog":
		err = agent.Watchdog()
	case "release":
		err = agent.ReleaseCommand()
	case "retired-release":
		// package scripts: exit 0 only when IT retired this device (marker
		// backed by the saved state); a marker without it is reported
		if !agent.RetiredRelease() {
			os.Exit(1)
		}
		return
	case "removal-check":
		// package scripts: 0 no release needed, 3 released from the console
		os.Exit(agent.RemovalCheck())
	case "tamper-report":
		err = agent.TamperReportWait(strings.Join(os.Args[2:], " "), 30*time.Second)
	case "recovery-key":
		fs := flag.NewFlagSet("recovery-key", flag.ExitOnError)
		all := fs.Bool("all", false, "also replace keys that are already escrowed")
		fs.Parse(os.Args[2:])
		err = agent.CreateRecoveryKeys(func(prompt string) (string, error) {
			fmt.Fprint(os.Stderr, prompt)
			b, err := term.ReadPassword(int(os.Stdin.Fd()))
			fmt.Fprintln(os.Stderr)
			return string(b), err
		}, *all)
	default:
		err = errors.New(usage)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// enrollWithBackoff retries a failed enrollment from enroll.conf in this
// process, waiting first and then twice as long each time (at most an
// hour): exiting would make systemd restart the agent every 10 seconds
// against the enrollment endpoint, forever with an expired token. It ends
// when the device got enrolled otherwise or the file is gone.
func enrollWithBackoff(ctx context.Context, log *slog.Logger, first time.Duration, enroll func() error) error {
	wait := first
	for {
		err := enroll()
		if err == nil || errors.Is(err, os.ErrNotExist) {
			return err
		}
		log.Error("enrollment from "+agent.EnrollConfig+" failed", "err", err, "retry_in", wait.String())
		select {
		case <-ctx.Done():
			return err
		case <-time.After(wait):
		}
		if agent.Enrolled() {
			return nil
		}
		wait = min(wait*2, time.Hour)
	}
}

// readToken reads the enrollment token from a file or, for "-", from in:
// the first line, so it stays out of the process list and the sudo log.
func readToken(path string, in io.Reader) (string, error) {
	var b []byte
	var err error
	if path == "-" { // one line: a token typed at the terminal needs no end of file
		var line string
		if line, err = bufio.NewReader(io.LimitReader(in, 4<<10)).ReadString('\n'); errors.Is(err, io.EOF) {
			err = nil
		}
		b = []byte(line)
	} else {
		b, err = os.ReadFile(path)
	}
	if err != nil {
		return "", err
	}
	line, _, _ := strings.Cut(string(b), "\n")
	if line = strings.TrimSpace(line); line == "" {
		return "", errors.New("the token file is empty")
	}
	return line, nil
}
