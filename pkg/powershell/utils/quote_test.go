// Copyright (c) 2017 Gorillalabs. All rights reserved.

package utils

import "testing"

func TestQuotingArguments(t *testing.T) {
	testcases := [][]string{
		{"", "''"},
		{"test", "'test'"},
		{"two words", "'two words'"},
		{"quo\"ted", "'quo\"ted'"},
		{"quo'ted", "'quo''ted'"}, // used to become quo"ted (password with ' broke)
		{"quo\\'ted", "'quo\\''ted'"},
		{"quo\"t'ed", "'quo\"t''ed'"},
		{"es\\caped", "'es\\caped'"},
		{"es`caped", "'es`caped'"},
		{"es\\`caped", "'es\\`caped'"},
		{"$(x)", "'$(x)'"},
		{"a\u2019b", "([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('YeKAmWI=')))"}, // non-ASCII: stdin is decoded with the OEM code page
		{"caf\u00e9", "([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('Y2Fmw6k=')))"},
		{"a\nb", "([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('YQpi')))"},
	}

	for i, testcase := range testcases {
		quoted := QuoteArg(testcase[0])

		if quoted != testcase[1] {
			t.Errorf("test %02d failed: input '%s', expected %s, actual %s", i+1, testcase[0], testcase[1], quoted)
		}
	}
}
