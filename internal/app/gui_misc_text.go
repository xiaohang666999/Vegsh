//go:build windows

package app

func coreSizeText(n int64) string {
	if n <= 0 {
		return tr("未知")
	}
	return sizeText(n)
}
