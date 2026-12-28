// Command diamondkube is an assistant for Kubernetes security. It runs on your computer.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/cyberpunk042/diamondkube/internal/guard"
	"github.com/cyberpunk042/diamondkube/internal/web"
)

const usage = `Usage:
  diamondkube          open the assistant, with your diamond and the wizard
  diamondkube check    see whether the cluster is still protected the way you saved it
  diamondkube export   write your saved setup as files for an infrastructure repository

Add -h to any of them for its options.
`

func main() {
	args := os.Args[1:]
	if len(args) > 0 && args[0] == "check" {
		os.Exit(check(args[1:]))
	}
	if len(args) > 0 && args[0] == "export" {
		if err := export(args[1:]); err != nil {
			fmt.Fprintln(os.Stderr, "diamondkube export:", err)
			os.Exit(1)
		}
		return
	}
	if err := run(args); err != nil {
		fmt.Fprintln(os.Stderr, "diamondkube:", err)
		os.Exit(1)
	}
}

type options struct{ kubeconfig, context, file string }

func (o *options) flags(f *flag.FlagSet) {
	f.StringVar(&o.kubeconfig, "kubeconfig", "", "kubeconfig file (default: the usual kubectl rules)")
	f.StringVar(&o.context, "context", "", "cluster context (default: the current one)")
	f.StringVar(&o.file, "file", "diamondkube.yaml", "the file with your saved setup")
}

func run(args []string) error {
	var o options
	f := flag.NewFlagSet("diamondkube", flag.ExitOnError)
	o.flags(f)
	port := f.Int("port", 0, "local port (default: any free port)")
	f.Usage = func() { fmt.Fprint(f.Output(), usage+"\nOptions:\n"); f.PrintDefaults() }
	_ = f.Parse(args) // exits on a mistake
	if f.NArg() > 0 {
		return fmt.Errorf("unknown command %q. The commands are check and export", f.Arg(0))
	}
	file, err := filepath.Abs(o.file)
	if err != nil {
		return err
	}
	c, err := guard.Connect(o.kubeconfig, o.context)
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", *port))
	if err != nil {
		return err
	}
	token, host := rand.Text(), l.Addr().String()
	fmt.Printf("Cluster: %s\nOpen:    http://%s/#%s\n\nThis link gives access to your cluster. Don't share it. Press Ctrl+C to stop.\n", c.Context, host, token)
	srv := &http.Server{Handler: web.New(c, token, host, file), ReadHeaderTimeout: 10 * time.Second}
	return srv.Serve(l)
}

// export writes the saved setup to a folder, and says what it did to each file.
func export(args []string) error {
	var o options
	f := flag.NewFlagSet("diamondkube export", flag.ExitOnError)
	o.flags(f)
	dry := f.Bool("dry-run", false, "only show what would change")
	f.Usage = func() {
		fmt.Fprint(f.Output(), "Usage:\n  diamondkube export [options] FOLDER\n\nOptions:\n")
		f.PrintDefaults()
	}
	_ = f.Parse(args)
	if f.NArg() != 1 {
		return errors.New("name one folder, after the options. For example: diamondkube export infra")
	}
	dir := f.Arg(0)
	r, err := guard.LoadRecord(o.file)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("there is no %s here. Run the wizard and save your setup in the last step, or name the file with -file", o.file)
	}
	if err != nil {
		return err
	}
	c, err := guard.Connect(o.kubeconfig, o.context)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	files, err := c.Export(ctx, r, dir, filepath.Join(filepath.Dir(o.file), web.FixesFolder), !*dry)
	same := 0
	for _, x := range files {
		if x.State == guard.FileSame {
			same++
			continue
		}
		fmt.Printf("%-8s %s\n", x.State, x.Path)
	}
	if err != nil {
		return err
	}
	switch {
	case same == len(files):
		fmt.Println("Nothing changed.")
	case *dry:
		fmt.Println("\nNothing was written.")
	default:
		fmt.Printf("\nWritten to %s. Look at the changes, then commit them.\n", dir)
	}
	return nil
}

// check exits with 0 if you're protected, 1 if you aren't, and 2 if it couldn't find out.
func check(args []string) int {
	var o options
	f := flag.NewFlagSet("diamondkube check", flag.ExitOnError)
	o.flags(f)
	prove := f.Bool("prove", false, "also run the test attacks. This starts small temporary pods and runs harmless commands in your apps")
	restore := f.Bool("restore", false, "put back the saved policies that are missing or changed, then check again")
	_ = f.Parse(args)
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, "diamondkube check:", err)
		return 2
	}
	if f.NArg() > 0 {
		return fail(fmt.Errorf("unexpected %q", f.Arg(0)))
	}
	r, err := guard.LoadRecord(o.file)
	if errors.Is(err, os.ErrNotExist) {
		return fail(fmt.Errorf("there is no %s here. Run the wizard and save your setup in the last step, or name the file with -file", o.file))
	}
	if err != nil {
		return fail(err)
	}
	c, err := guard.Connect(o.kubeconfig, o.context)
	if err != nil {
		return fail(err)
	}
	// Stopping early must still clean up what the tests made.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()

	v, err := c.Review(ctx, r)
	if err != nil {
		return fail(err)
	}
	say := func(s string) { fmt.Println(s) }
	if *restore && v.Restorable() > 0 {
		if err := c.PutBack(ctx, v, say); err != nil {
			return fail(err)
		}
		fmt.Println()
		if v, err = c.Review(ctx, r); err != nil {
			return fail(err)
		}
	}
	if *prove {
		stopped, tested, err := c.ReviewProofs(ctx, v, say)
		if err != nil {
			return fail(err)
		}
		fmt.Printf("%d of %d test attacks were stopped.\n\n", stopped, tested)
	}
	fmt.Print(v.Text(c.Context))
	switch {
	case v.Count(guard.Broken) > 0:
		return 1
	case v.Count(guard.Unsure) > 0:
		return 2
	}
	return 0
}
