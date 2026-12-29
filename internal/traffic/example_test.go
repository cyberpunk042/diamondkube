package traffic_test

import (
	"fmt"
	"time"

	"github.com/cyberpunk042/diamondkube/internal/traffic"
)

// A thousand calls from one app to another are one line in the book.
func ExampleRecorder() {
	r, err := traffic.NewRecorder("Cilium", nil)
	if err != nil {
		fmt.Println(err)
		return
	}
	web := traffic.Side{Namespace: "shop", Labels: map[string]string{"app": "web"}}
	api := traffic.Side{Namespace: "shop", Labels: map[string]string{"app": "api"}}
	start := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

	r.Tell(traffic.Report{From: start, Upto: start}) // it listens from here
	for i := range 1000 {
		at := start.Add(time.Duration(i) * time.Second)
		r.Tell(traffic.Report{Flow: &traffic.Flow{At: at, From: web, To: api, Port: 8080}, Upto: at})
	}
	notes, _ := r.Bytes()
	book, err := traffic.Read(notes)
	if err != nil {
		fmt.Println(err)
		return
	}
	for _, l := range book.Lines {
		fmt.Println(book.Sides[l.From].Labels["app"], "→", book.Sides[l.To].Labels["app"], "on port", l.Port)
	}
	heard, missed := book.Heard()
	fmt.Println("heard:", heard.Round(time.Minute), "missed:", missed)
	// Output:
	// web → api on port 8080
	// heard: 17m0s missed: 0s
}
