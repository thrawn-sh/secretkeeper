// SPDX-License-Identifier: AGPL-3.0-or-later

package redact

import (
	"strings"
	"testing"
)

func TestTokens(test *testing.T) {
	body := strings.Repeat("A", 43)
	cases := []struct {
		name   string
		text   string
		output string
		count  int
	}{
		{"none", "nothing to see", "nothing to see", 0},
		{"prefix alone", "the prefix skp_ alone", "the prefix skp_ alone", 0},
		{"too short", "skp_short and skp_" + body[:19], "skp_short and skp_" + body[:19], 0},
		{"whole token", "token " + TokenPrefix + body + " here", "token skp_[REDACTED] here", 1},
		{"cut off", TokenPrefix + body[:20] + ".", "skp_[REDACTED].", 1},
		{"at the end", "x=" + TokenPrefix + body, "x=skp_[REDACTED]", 1},
		{"short one, then a whole one", "skp_abc." + TokenPrefix + body, "skp_abc.skp_[REDACTED]", 1},
		{"prefix twice", "skp_" + TokenPrefix + body, "skp_[REDACTED]", 1},
		{"two tokens", TokenPrefix + body + "," + TokenPrefix + body, "skp_[REDACTED],skp_[REDACTED]", 2},
		{"other characters end it", TokenPrefix + body[:10] + "+" + body[:10], TokenPrefix + body[:10] + "+" + body[:10], 0},
		{"base64url characters", TokenPrefix + "-_" + body[:18] + "/", "skp_[REDACTED]/", 1},
	}
	for _, testCase := range cases {
		test.Run(testCase.name, func(test *testing.T) {
			if found := ContainsToken(testCase.text); found != (testCase.count > 0) {
				test.Errorf("ContainsToken = %v, want %v", found, testCase.count > 0)
			}
			output, count := MaskTokens([]byte(testCase.text))
			if string(output) != testCase.output || count != testCase.count {
				test.Errorf("MaskTokens = %q, %d; want %q, %d", output, count, testCase.output, testCase.count)
			}
		})
	}
}

// A line without a token comes back as it is, without a copy: nearly all
// log lines take this way.
func TestMaskTokensKeepsLine(test *testing.T) {
	for _, text := range []string{"no token", "skp_short only"} {
		line := []byte(text)
		output, count := MaskTokens(line)
		if count != 0 || &output[0] != &line[0] || len(output) != len(line) {
			test.Errorf("%q: line was copied or changed (count %d)", text, count)
		}
	}
	if allocations := testing.AllocsPerRun(100, func() { MaskTokens([]byte("no token in this line")) }); allocations != 0 {
		test.Errorf("a line without the prefix cost %v allocations", allocations)
	}
}
