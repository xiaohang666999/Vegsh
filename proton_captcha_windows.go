//go:build windows

package main

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/lxn/walk"
)

// showProtonCaptchaDialog opens an in-app browser so the user can complete
// Proton's human verification. It must run on the GUI thread.
func (u *natUI) showProtonCaptchaDialog(pageURL string) (string, error) {
	origHV := ""
	if pu, err := url.Parse(pageURL); err == nil {
		origHV = pu.Query().Get("Token")
	}

	dlg, err := walk.NewDialogWithFixedSize(u.mw)
	if err != nil {
		return "", fmt.Errorf("打开人机验证窗口失败: %w", err)
	}
	bg, _ := walk.NewSolidColorBrush(dialogSurface())
	if bg != nil {
		dlg.SetBackground(bg)
	}
	icon := styleDialog(dlg)
	defer func() {
		dlg.Dispose()
		if icon != nil {
			icon.Dispose()
		}
		if bg != nil {
			bg.Dispose()
		}
	}()
	dlg.SetTitle(tr("Proton 人机验证"))
	_ = dlg.SetSize(walk.Size{Width: 520, Height: 640})

	vbox := walk.NewVBoxLayout()
	_ = vbox.SetMargins(walk.Margins{HNear: 16, VNear: 12, HFar: 16, VFar: 12})
	_ = vbox.SetSpacing(8)
	if err := dlg.SetLayout(vbox); err != nil {
		return "", err
	}

	lbl, err := walk.NewTextLabel(dlg)
	if err != nil {
		return "", err
	}
	_ = lbl.SetText(tr("请完成下面的人机验证，通过后会自动继续注册。"))

	wv, err := walk.NewWebView(dlg)
	if err != nil {
		return "", fmt.Errorf("无法创建内置浏览器: %w", err)
	}
	_ = wv.SetMinMaxSize(walk.Size{Width: 440, Height: 420}, walk.Size{})

	btn, err := walk.NewPushButton(dlg)
	if err != nil {
		return "", err
	}
	_ = btn.SetText(tr("取消"))

	var (
		accepted string
		once     sync.Once
	)
	finish := func(tok string) {
		once.Do(func() {
			accepted = tok
			dlg.Accept()
		})
	}
	btn.Clicked().Attach(func() { dlg.Cancel() })
	wv.Navigating().Attach(func(e *walk.WebViewNavigatingEventData) {
		tok, ok := extractProtonCaptchaToken(e.Url(), origHV)
		if ok {
			e.SetCanceled(true)
			finish(tok)
		}
	})
	wv.DocumentTitleChanged().Attach(func() {
		title := wv.DocumentTitle()
		if tok, ok := extractProtonCaptchaToken(title, origHV); ok {
			finish(tok)
			return
		}
		if i := strings.Index(strings.ToLower(title), "token="); i >= 0 {
			rest := title[i+6:]
			if j := strings.IndexAny(rest, " &\t"); j >= 0 {
				rest = rest[:j]
			}
			if rest != "" && rest != origHV && len(rest) >= 8 {
				finish(rest)
			}
		}
	})
	_ = wv.SetURL(pageURL)

	if dlg.Run() != walk.DlgCmdOK && accepted == "" {
		return "", fmt.Errorf("已取消人机验证")
	}
	if accepted == "" {
		return "", fmt.Errorf("人机验证未完成")
	}
	return accepted, nil
}

func (u *natUI) solveProtonCaptcha(ctx context.Context, pageURL string) (string, error) {
	type res struct {
		token string
		err   error
	}
	ch := make(chan res, 1)
	if u.mw == nil {
		return "", fmt.Errorf("图形界面尚未就绪，无法完成人机验证")
	}
	u.mw.Synchronize(func() {
		tok, err := u.showProtonCaptchaDialog(pageURL)
		ch <- res{tok, err}
	})
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case <-time.After(5 * time.Minute):
		return "", fmt.Errorf("人机验证超时")
	case r := <-ch:
		return r.token, r.err
	}
}
