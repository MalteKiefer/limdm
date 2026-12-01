package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/maltekiefer/limdm/internal/agent"
)

// privacy prints what the device reports to IT and what IT may do on it,
// from the policy in force (the app's privacy page shows the same).
func privacy(args []string) error {
	_, asJSON := jsonFlag(args)
	resp, err := call(agent.DesktopRequest{Op: "info"})
	if err != nil {
		return err
	}
	if resp.Status == nil {
		return fmt.Errorf("%s", tr("the LiMDM agent does not answer; is it running?"))
	}
	p := resp.Status.Privacy
	if asJSON {
		return printJSON(p)
	}
	w := table()
	writePrivacy(w, p)
	return w.Flush()
}

func writePrivacy(w io.Writer, p agent.DesktopPrivacy) {
	yes := func(b bool, on, off string) string {
		if b {
			return on
		}
		return off
	}
	fmt.Fprintln(w, tr("What IT sees"))
	fmt.Fprintf(w, "  %s\t%s\n", tr("Device and software"), tr("hardware, system, installed software, compliance state"))
	fmt.Fprintf(w, "  %s\t%s\n", tr("Signed in users"), yes(p.LoggedInUsers, tr("reported"), tr("not reported")))
	fmt.Fprintf(w, "  %s\t%s\n", tr("IP addresses"), yes(p.NetworkInfo, tr("reported"), tr("not reported")))
	logs := tr("off")
	if p.Logs {
		var src []string
		if p.LogJournal {
			src = append(src, tr("system journal"))
		}
		if p.LogContainer {
			src = append(src, tr("containers"))
		}
		if len(p.LogFiles) > 0 {
			src = append(src, tr("log files: %s", strings.Join(p.LogFiles, ", ")))
		}
		logs = strings.Join(src, ", ")
	}
	fmt.Fprintf(w, "  %s\t%s\n", tr("Log shipping"), logs)
	if p.LogJournal {
		fmt.Fprintf(w, "  %s\t%s\n", tr("User session journals"), yes(p.UserJournals, tr("shipped"), tr("not shipped, only security lines such as sudo and SSH logins")))
	}
	fmt.Fprintf(w, "  %s\t%d\n", tr("Custom checks"), p.CustomChecks)
	fmt.Fprintln(w, tr("What IT can do"))
	fmt.Fprintf(w, "  %s\t%s\n", tr("Remote scripts"), yes(p.RemoteScripts, tr("allowed"), tr("not allowed")))
	fmt.Fprintf(w, "  %s\t%s\n", tr("Remote support shell"), yes(p.RemoteShell, tr("allowed"), tr("not allowed")))
	fmt.Fprintf(w, "  %s\t%s\n", tr("Containers and VMs"), yes(p.Workloads, tr("start, stop and restart"), tr("not allowed")))
	fmt.Fprintf(w, "  %s\t%s\n", tr("Lock, lost mode and wipe"), tr("always possible"))
}
