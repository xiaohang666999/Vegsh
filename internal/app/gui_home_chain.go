//go:build windows

package app

import (
	"strings"

	"github.com/lxn/walk"
)

// paintWWarpChips is the carrier/inner pair, shown only for WARP-in-WARP.
func (u *natUI) paintWWarpChips(c *walk.Canvas, cx, y float64) {
	total := 190.0 + 12 + 190.0
	x := cx - total/2
	u.txt(c, x, y+4, 34, 18, tr("外层"), u.f.f8, th.dim)
	u.chainChips(c, x+38, y, "outer:", u.m.outerProto)
	x2 := x + 190 + 12
	u.txt(c, x2, y+4, 34, 18, tr("内层"), u.f.f8, th.dim)
	u.chainChips(c, x2+38, y, "inner:", u.m.innerProto)
}

func (u *natUI) chainChips(c *walk.Canvas, x, y float64, prefix, cur string) {
	for i, p := range []string{protoWG, protoAWG} {
		u.chipAt(c, prefix+p, strings.ToUpper(p), x+float64(i)*54, y, cur == p, !u.m.working && !u.m.connecting)
	}
}
