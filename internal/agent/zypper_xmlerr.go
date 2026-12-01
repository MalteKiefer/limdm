package agent

import (
	"html"
	"regexp"
	"strings"
)

// zypperMessage is one message element of zypper's --xmlout output.
var zypperMessage = regexp.MustCompile(`<message[^>]*>([^<]*)</message>`)

// zypperXMLError keeps the text of an error from a zypper call with
// --xmlout readable: check details and events show the message texts, not
// the XML stream.
type zypperXMLError struct {
	err error
	msg string
}

func (e *zypperXMLError) Error() string { return e.msg }
func (e *zypperXMLError) Unwrap() error { return e.err }

// plainZypperError replaces the XML in err's text by its messages.
func plainZypperError(err error) error {
	if err == nil {
		return nil
	}
	s := err.Error()
	i := strings.Index(s, "<?xml")
	if j := strings.Index(s, "<stream"); i < 0 || (j >= 0 && j < i) {
		i = j
	}
	if i < 0 {
		return err
	}
	var msgs []string
	for _, m := range zypperMessage.FindAllStringSubmatch(s[i:], -1) {
		if t := strings.TrimSpace(html.UnescapeString(m[1])); t != "" {
			msgs = append(msgs, t)
		}
	}
	head := strings.TrimRight(s[:i], " |:")
	if len(msgs) == 0 {
		return &zypperXMLError{err, head}
	}
	return &zypperXMLError{err, head + ": " + strings.Join(msgs, "; ")}
}
