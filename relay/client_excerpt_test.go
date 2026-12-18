package relay

import (
	"strings"
	"testing"
)

// A refused envelope's error names who answered: gatewayd's text or the edge's page, first line, printable, capped.
func TestAnswerExcerpt(t *testing.T) {
	for in, want := range map[string]string{
		"agentd unavailable\n":                   "agentd unavailable",
		"<!DOCTYPE html>\n<html>error code: 502": "<!DOCTYPE html>",
		"error code: 502":                        "error code: 502",
		"":                                       "no text",
		"\x00\x01ok\x7f":                         "ok",
		strings.Repeat("a", 200):                 strings.Repeat("a", 80),
	} {
		if got := answerExcerpt([]byte(in)); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
