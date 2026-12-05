package app

import "strconv"

// itoa formats a 64-bit integer without allocating a fmt path; the GUI's
// paint code calls it on nearly every frame.
func itoa(v int64) string { return strconv.FormatInt(v, 10) }
