package main

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"syscall/js"

	"github.com/cyberpunk042/diamondkube/internal/guard"
	"github.com/cyberpunk042/diamondkube/internal/play"
	"github.com/cyberpunk042/diamondkube/internal/web"
)

// The page believes that it talks to the program on your computer, so it needs these two.
const (
	token = "demo"
	host  = "demo"
	home  = "/home/demo"
)

// main starts everything, tells the page that it can ask, and then waits for its questions.
func main() {
	cluster, app, err := start()
	if err != nil {
		js.Global().Call("demoFailed", err.Error())
		return
	}
	// demoAsk(method, path, headers, body, answer) starts a request, and returns a function that stops it.
	// answer gets the status first, then each piece of the body, and null at the end.
	js.Global().Set("demoAsk", js.FuncOf(func(_ js.Value, a []js.Value) any {
		body := make([]byte, a[3].Length())
		js.CopyBytesToGo(body, a[3])
		ctx, stop := context.WithCancel(context.Background())
		r, err := http.NewRequestWithContext(ctx, a[0].String(), a[1].String(), bytes.NewReader(body))
		w := &answer{to: a[4], header: http.Header{}}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			w.to.Invoke(js.Null())
			stop()
			return nil
		}
		keys := js.Global().Get("Object").Call("keys", a[2])
		for i := range keys.Length() {
			k := keys.Index(i).String()
			r.Header.Set(k, a[2].Get(k).String())
		}
		r.Host = host
		go func() {
			defer stop()
			defer func() {
				if x := recover(); x != nil && x != http.ErrAbortHandler {
					fmt.Println("the demo has a bug:", x)
				}
				w.to.Invoke(js.Null())
			}()
			app.ServeHTTP(w, r)
		}()
		return js.FuncOf(func(js.Value, []js.Value) any { stop(); return nil })
	}))
	// demoRun(commands, answer) carries out commands that DiamondKube shows, and answers what a terminal would.
	js.Global().Set("demoRun", js.FuncOf(func(_ js.Value, a []js.Value) any {
		lines := a[0].String()
		go func() {
			a[1].Invoke(cluster.Run(lines, func(name string) ([]byte, error) { return os.ReadFile(home + "/" + name) }))
		}()
		return nil
	}))
	js.Global().Call("demoReady")
	select {}
}

// start brings up the pretend cluster, and the real program that looks at it.
func start() (*play.Cluster, http.Handler, error) {
	if err := os.MkdirAll(home, 0o700); err != nil {
		return nil, nil, err
	}
	c, err := play.New()
	if err != nil {
		return nil, nil, err
	}
	l, err := net.Listen("tcp", "127.0.0.1:6443") // inside this program, not on your computer
	if err != nil {
		return nil, nil, err
	}
	go func() { _ = http.Serve(l, c) }() //nolint:gosec // nobody else can reach it; the browser page is the whole lifetime
	file := home + "/kubeconfig"
	if err := os.WriteFile(file, play.Kubeconfig("http://"+l.Addr().String()), 0o600); err != nil {
		return nil, nil, err
	}
	g, err := guard.Connect(file, "")
	if err != nil {
		return nil, nil, err
	}
	return c, web.New(g, file, token, host, home+"/diamondkube.yaml"), nil
}

// answer sends what the program writes to the page, piece by piece.
type answer struct {
	to      js.Value
	header  http.Header
	started bool
}

// Header is part of http.ResponseWriter.
func (w *answer) Header() http.Header { return w.header }

// WriteHeader tells the page the status. Only the first one counts, as always in Go.
func (w *answer) WriteHeader(code int) {
	if w.started {
		return
	}
	w.started = true
	h := js.Global().Get("Object").New()
	for k, v := range w.header {
		h.Set(k, strings.Join(v, ", "))
	}
	w.to.Invoke(code, h)
}

// Write hands a copy to the page. The program's own memory can move at any time.
func (w *answer) Write(b []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	a := js.Global().Get("Uint8Array").New(len(b))
	js.CopyBytesToJS(a, b)
	w.to.Invoke(a)
	return len(b), nil
}

// Flush has nothing to do, because every piece goes to the page at once.
func (w *answer) Flush() {}
