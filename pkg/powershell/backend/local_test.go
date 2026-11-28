package backend

import (
	"reflect"
	"testing"
)

// Started from a PowerShell 7 prompt, powershell.exe inherited pwsh's
// module paths and could not load ConvertTo-SecureString, so a PSSession
// with a password could never be created.
func TestWindowsPowerShellEnv(t *testing.T) {
	in := []string{
		`PATH=C:\Windows`,
		`PSModulePath=C:\Users\me\Documents\PowerShell\Modules;C:\Program Files\PowerShell\Modules;c:\program files\powershell\7\Modules;C:\Program Files\WindowsPowerShell\Modules;C:\WINDOWS\system32\WindowsPowerShell\v1.0\Modules;C:\Program Files (x86)\Microsoft SQL Server\160\Tools\PowerShell\Modules\;D:\MyModules`,
	}
	want := []string{
		`PATH=C:\Windows`,
		`PSModulePath=C:\Program Files\WindowsPowerShell\Modules;C:\WINDOWS\system32\WindowsPowerShell\v1.0\Modules;C:\Program Files (x86)\Microsoft SQL Server\160\Tools\PowerShell\Modules\;D:\MyModules`,
	}
	if got := windowsPowerShellEnv(in); !reflect.DeepEqual(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}
