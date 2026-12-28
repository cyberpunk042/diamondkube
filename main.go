// Command ironkube-wizard is a guided setup for Kubernetes security. It runs on your computer.
package main

import (
	"crypto/rand"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/cyberpunk042/ironkube-wizard/internal/guard"
	"github.com/cyberpunk042/ironkube-wizard/internal/web"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "ironkube-wizard:", err)
		os.Exit(1)
	}
}

func run() error {
	kubeconfig := flag.String("kubeconfig", "", "kubeconfig file (default: the usual kubectl rules)")
	kubeContext := flag.String("context", "", "cluster context (default: the current one)")
	port := flag.Int("port", 0, "local port (default: any free port)")
	flag.Parse()

	c, err := guard.Connect(*kubeconfig, *kubeContext)
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", *port))
	if err != nil {
		return err
	}
	token, host := rand.Text(), l.Addr().String()
	fmt.Printf("Cluster: %s\nOpen:    http://%s/#%s\n\nThis link gives access to your cluster. Don't share it. Press Ctrl+C to stop.\n", c.Context, host, token)
	srv := &http.Server{Handler: web.New(c, token, host), ReadHeaderTimeout: 10 * time.Second}
	return srv.Serve(l)
}
