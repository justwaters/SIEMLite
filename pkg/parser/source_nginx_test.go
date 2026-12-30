package parser

import (
	"strings"
	"testing"
)

// Someone guessing passwords can't hide their address by putting ", client: " in the request or the
// referrer, or by making the line long; nor can the user name choose the source.
func TestNginxSignInKeepsItsSource(t *testing.T) {
	const real, fake = "198.51.100.9", "8.8.8.8"
	for _, client := range []string{real, "2001:db8::9"} {
		for _, user := range []string{"admin", "", fake, "a, client " + fake, `x" was not found in "y", client ` + fake, `x" password mismatch, client=` + fake} {
			for _, why := range []string{`: password mismatch`, ` was not found in "/etc/nginx/.htpasswd"`} {
				for _, rest := range []string{`"GET /x HTTP/1.1", host: "h"`, `"GET /, client: ` + fake + `, HTTP/1.1", host: "h"`,
					`"GET /x HTTP/1.1", host: "h", referrer: "http://a/, client: ` + fake + `, server: "`,
					`"GET /` + strings.Repeat("a", 2100)} {
					l := `2026/12/21 10:00:00 [error] 7#7: *1 user "` + user + `"` + why + `, client: ` + client + `, server: _, request: ` + rest
					if got := srcOf(l); got != client {
						t.Errorf("source = %q, want %s: %.200s", got, client, l)
					}
				}
			}
		}
	}
}
