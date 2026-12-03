package labdeploy

import (
	"strings"
	"testing"
)

// The front-hub prefix must be three canonical decimal octets (no leading zeros: bash would read 099 as a bad octal number and skip the range check).
func TestPreflightPrefixRegexRefusesLeadingZeros(t *testing.T) {
	if !strings.Contains(read(t, installPath), `^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$`) {
		t.Error("lab-install.sh does not require canonical octets for SAKURAOPS_LAB_FRONT_HUB_PREFIX")
	}
}
