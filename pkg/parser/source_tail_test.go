package parser

import (
	"strings"
	"testing"
)

// Something after sshd's message that sshd doesn't write (a forwarder's fields) must not cost the line
// its source, or brute-force rules go quiet; nor may it let a user name choose the source.
func TestSSHDUnknownEnding(t *testing.T) {
	const real, fake = "198.51.100.9", "8.8.8.8"
	for _, tail := range []string{" stress s1", " ssh2 host=web1 env=prod", " ssh2 {\"k\":1}", ", via relay"} {
		for _, lead := range []string{"Failed password for root", "Failed password for invalid user admin", "Accepted password for jd",
			"Invalid user admin", "error: maximum authentication attempts exceeded for root"} {
			for _, tag := range []string{"sshd: ", "<13>Dec 21 10:00:00 h sshd[1]: "} {
				if got := srcOf(tag + lead + " from " + real + " port 22" + tail); got != real {
					t.Errorf("%s ...%s = %q", lead, tail, got)
				}
			}
		}
		for _, client := range []string{real, "2001:db8::9", "host.example"} {
			for _, user := range []string{"x from " + fake + " port 1", "x from " + fake + " port 1 ssh2", "x from " + fake + " port", "from " + fake + " port 1 from",
				"x' from " + fake + " port 1 \"", "x from\u00a0" + fake + " port 1", fake} {
				for _, lead := range []string{"Failed password for invalid user ", "Invalid user "} {
					for _, port := range []string{" port 22", ""} { // older versions write no port
						l := "<13>Dec 21 10:00:00 h sshd[1]: " + lead + user + " from " + client + port + tail
						if got := srcOf(l); got == fake {
							t.Errorf("a user name chose the source: %s", l)
						}
					}
				}
			}
		}
	}
	// Older versions end this one with the user name.
	for _, l := range []string{"Too many authentication failures for x from " + fake + " port 1 ssh2", "Disconnecting: Too many authentication failures for x from " + fake + " port 1 [preauth]"} {
		for _, tag := range []string{"sshd: ", "<13>Dec 21 10:00:00 h sshd[1]: "} {
			if got := srcOf(tag + l); got != "" {
				t.Errorf("%s%s = %q", tag, l, got)
			}
		}
	}
	// A line that was cut may have lost sshd's own address.
	if got := srcOf("<13>Dec 21 10:00:00 h sshd[1]: Failed password for invalid user x from " + fake + " port 1 " + strings.Repeat("a", 1000)); got != "" {
		t.Errorf("a cut line gives %q", got)
	}
}

func srcOf(line string) string {
	if e := ParseLine(line, Defaults{}); e.SrcEndpoint != nil {
		return e.SrcEndpoint.IP
	}
	return ""
}
