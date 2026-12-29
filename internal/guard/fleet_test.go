package guard

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestFleet(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cluster := func(uid string, levels ...int) *Standing {
			s := &Standing{uid: uid, Level: LevelZeroTrust}
			for _, n := range levels {
				s.Sides = append(s.Sides, Side{ID: "x", Level: n})
				s.Level = min(s.Level, n)
			}
			return s
		}
		all := map[string]*Standing{"strong": cluster("1", 3, 3), "weak": cluster("2", 0, 3), "weaker": cluster("3", 0, 1), "strong-too": cluster("1", 3, 3), "middle": cluster("4", 2, 2)}
		start := time.Now()
		l := fleet(t.Context(), []string{"off", "strong", "weak", "stuck", "weaker", "strong-too", "middle"}, func(ctx context.Context, name string) (*Standing, error) {
			switch name {
			case "off":
				return nil, errors.New("connection refused")
			case "stuck": // a sign-in helper that ignores us
				time.Sleep(2 * patience)
				return nil, ctx.Err()
			}
			return all[name], nil
		})
		if took := time.Since(start); took != patience {
			t.Errorf("one stuck cluster held it up for %s", took)
		}
		var names []string
		for _, s := range l {
			names = append(names, s.Context)
		}
		if got := strings.Join(names, " "); got != "weaker weak middle strong off stuck" {
			t.Errorf("the weakest must come first, and the unknown ones last: %s", got)
		}
		if len(l) == 6 && (strings.Join(l[3].Also, "") != "strong-too" || !strings.Contains(l[4].Problem, "refused") || !strings.Contains(l[5].Problem, "didn't answer")) {
			t.Errorf("%+v", l)
		}
		if s := FleetText(l); !strings.Contains(s, "The same cluster: strong-too") || !strings.Contains(s, "not known") {
			t.Error(s)
		}
		time.Sleep(3 * patience) // the stuck one ends
	})
}

func TestLevelOf(t *testing.T) {
	for name, want := range map[string]int{"baseline": 1, "Zero-Trust": 3, "zero trust": 3, "intermediary": 2} {
		if n, ok := LevelOf(name); n != want || !ok {
			t.Errorf("%s: %d", name, n)
		}
	}
	for _, name := range []string{"", "nothing yet", "best"} {
		if _, ok := LevelOf(name); ok {
			t.Errorf("%q isn't a level to ask for", name)
		}
	}
}
