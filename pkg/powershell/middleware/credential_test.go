package middleware

import (
	"fmt"
	"strings"
	"testing"
)

// failingUpstream fails commands containing failOn the way the real shell
// does: the error text includes PowerShell's error record (which quotes the
// start of the failing line) and the whole command.
type failingUpstream struct {
	failOn string
	cmds   []string
}

func (f *failingUpstream) Execute(cmd string) (string, string, error) {
	f.cmds = append(f.cmds, cmd)
	if strings.Contains(cmd, f.failOn) {
		excerpt := cmd
		if len(excerpt) > 60 {
			excerpt = excerpt[:60] + " ..."
		}
		serr := "ConvertTo-SecureString : module could not be loaded.\r\nAt line:1 char:27\r\n+ " + excerpt + "\r\n"
		return "", serr, fmt.Errorf("%s: %s", serr, cmd)
	}
	return "", "", nil
}
func (f *failingUpstream) Exit() {}

// The error used to contain the PSSession password in clear text (the
// command, and PowerShell's excerpt of the failing line).
func TestUserPasswordCredential_ErrorDoesNotLeakPassword(t *testing.T) {
	const pw = "S3cr3t'Pa$$w0rd-xyz"
	up := &failingUpstream{failOn: "ConvertTo-SecureString"}
	c := &UserPasswordCredential{Username: "admin", Password: pw}
	_, err := c.prepare(up)
	if err == nil {
		t.Fatal("expected an error")
	}
	for i := 4; i <= len(pw); i++ {
		if strings.Contains(err.Error(), pw[:i]) {
			t.Fatalf("error leaks the password (prefix %q): %v", pw[:i], err)
		}
	}
	// The password must still arrive intact (single quote doubled).
	if !strings.Contains(strings.Join(up.cmds, "\n"), `'S3cr3t''Pa$$w0rd-xyz'`) {
		t.Errorf("password not passed correctly: %q", up.cmds)
	}
}
