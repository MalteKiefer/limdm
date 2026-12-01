//go:build linux

package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/godbus/dbus/v5"
)

// ctx ends the helper's dialogs and notifications (exec.CommandContext)
// when the helper stops: they would stay behind otherwise, with nobody
// reading their answer. Programs the user keeps (the app window, the
// browser) are started with context.WithoutCancel(ctx).
var ctx, stopChildren = context.WithCancel(context.Background())

// handleSignals: SIGTERM and SIGINT end the helper with its dialogs. SIGHUP
// comes from the agent after a package upgrade replaced the binary: the
// helper runs the new one in its own process, so it stays in the login
// session (without a user service manager, as on Void Linux, nothing else
// could start it there again).
func handleSignals() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	go func() {
		sig := <-ch
		stop()
		if sig == syscall.SIGHUP {
			// os.Executable drops the " (deleted)" of a replaced binary;
			// the helper's lock is closed on exec and taken again
			if exe, err := os.Executable(); err == nil {
				_ = syscall.Exec(exe, os.Args, os.Environ()) //nolint:gosec // the helper's own binary
			}
		}
		os.Exit(0)
	}()
}

// stop ends the dialogs and notifications and gives exec a moment to kill them.
func stop() {
	stopChildren()
	time.Sleep(200 * time.Millisecond)
}

// exitWithSessionBus ends the helper when its session bus goes away: after
// a logout without a service manager to stop it (elogind keeps user
// processes by default), a stale tray would hold the lock and keep the
// next login's helper from starting.
func exitWithSessionBus() {
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		return
	}
	<-conn.Context().Done()
	stop()
	os.Exit(0)
}
