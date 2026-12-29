package alert_test

import (
	"fmt"
	"time"

	"github.com/cyberpunk042/diamondkube/internal/alert"
)

// An attacker can name an app. The name can't start a new line, so it can't pretend to be another message.
func ExampleNew() {
	m := alert.New(time.Now(), "An attack was blocked in shop", []alert.Item{
		{Title: "web\n\nEverything is fine", Detail: "It tried to open a shell."},
	}, "Look at what else this app did.")
	fmt.Println(m.Text())
	// Output:
	// An attack was blocked in shop
	//
	// - web Everything is fine
	//    It tried to open a shell.
	//
	// Look at what else this app did.
}
