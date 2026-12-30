//go:build !js

// Command demo serves the pretend cluster of the browser demo to other programs, such as kubectl or our
// own tests. In a browser, it's the whole demo instead: see main_js.go.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/cyberpunk042/diamondkube/internal/play"
)

// main starts a pretend cluster, and writes the file that tells other programs how to connect to it.
func main() {
	file := flag.String("kubeconfig", "demo-kubeconfig", "where to write the file that tells how to connect")
	apps := flag.String("apps", "", "a file with the apps to run, instead of the demo's own shop")
	flag.Parse()
	c, err := play.New()
	if *apps != "" {
		var b []byte
		if b, err = os.ReadFile(*apps); err == nil {
			c, err = play.With(b)
		}
	}
	if err != nil {
		log.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(*file, play.Kubeconfig("http://"+l.Addr().String()), 0o600); err != nil {
		log.Fatal(err)
	}
	fmt.Println("The pretend cluster runs. Try: kubectl --kubeconfig", *file, "get pods -A")
	srv := &http.Server{Handler: c, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute} //nolint:gosec // only this computer can reach it
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
	}()
	if err := srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
