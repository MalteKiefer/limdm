package main

import (
	"cmp"
	"fmt"
	"strings"

	"github.com/maltekiefer/limdm/internal/agent"
)

// messages prints the latest messages from IT, newest first: a dialog
// closed by mistake can be read again.
func messages(args []string) error {
	_, asJSON := jsonFlag(args)
	resp, err := call(agent.DesktopRequest{Op: "info", Messages: true})
	if err != nil {
		return err
	}
	if asJSON {
		return printJSON(resp.Messages)
	}
	if len(resp.Messages) == 0 {
		fmt.Println(tr("no messages from IT"))
		return nil
	}
	for i, m := range resp.Messages {
		if i > 0 {
			fmt.Println()
		}
		at := m.At
		fmt.Printf("%s  %s\n", when(&at), cmp.Or(m.Title, tr("Message from IT")))
		for _, l := range strings.Split(m.Text, "\n") {
			fmt.Println("  " + l)
		}
	}
	return nil
}
