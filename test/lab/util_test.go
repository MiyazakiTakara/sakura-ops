//go:build lab

package lab

import (
	"fmt"
	"strconv"
)

func fmtSscan(s string, v *int) (int, error) { return fmt.Sscan(s, v) }
func itoa(n int64) string                    { return strconv.FormatInt(n, 10) }
func trimFloat(f float64) string             { return strconv.FormatFloat(f, 'f', 0, 64) }
