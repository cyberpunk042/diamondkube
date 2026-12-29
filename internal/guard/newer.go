package guard

import (
	"cmp"
	"context"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// Finding an image without a hole. Only a scan can tell for sure, and that comes after the update.
// So we look for the smallest step to an image that was built after the hole became known.

// Newer is an image that likely doesn't have the holes any more.
type Newer struct {
	Image string `json:"image,omitempty"` // empty if we found none
	Why   string `json:"why"`
}

// version is a tag such as 1.25.1-alpine3.17, taken apart.
type version struct {
	tag    string
	n      []int  // 1, 25, 1
	family string // v#.#.#-alpine#. Only tags of the same family can replace each other
	more   []int  // the numbers after the version: 3, 17
}

var (
	versionForm = regexp.MustCompile(`^(v?)(\d{1,9}(?:\.\d{1,9}){0,3})((?:[-+_.].*)?)$`)
	numberForm  = regexp.MustCompile(`\d+`)
)

// parseVersion reads a tag such as v1.30.2-alpine3.22. Its family is v#.#.#.-alpine#.#: only tags of the same
// family can be compared. It gives up on dates and commits.
func parseVersion(tag string) (version, bool) {
	m := versionForm.FindStringSubmatch(tag)
	if m == nil {
		return version{}, false
	}
	v := version{tag: tag}
	for _, s := range strings.Split(m[2], ".") {
		i, _ := strconv.Atoi(s)
		v.n = append(v.n, i)
	}
	for _, s := range numberForm.FindAllString(m[3], -1) {
		i, err := strconv.Atoi(s)
		if err != nil || len(s) > 6 { // a date or part of a commit says nothing about what's newer
			return version{}, false
		}
		v.more = append(v.more, i)
	}
	v.family = m[1] + strings.Repeat("#.", len(v.n)) + numberForm.ReplaceAllString(m[3], "#")
	return v, true
}

// compare only means something for two versions of the same family.
func (v version) compare(o version) int {
	return cmp.Or(slices.Compare(v.n, o.n), slices.Compare(v.more, o.more))
}

// steps returns the tags to try, smallest change first: the newest fix of the same version, then
// the newest one before the next major version.
func (v version) steps(tags []string) (out []string) {
	for same := len(v.n) - 1; same >= 1; same-- {
		best := v
		for _, t := range tags {
			if x, ok := parseVersion(t); ok && x.family == v.family && slices.Equal(x.n[:same], v.n[:same]) && x.compare(best) > 0 {
				best = x
			}
		}
		if best.tag != v.tag && !slices.Contains(out, best.tag) {
			out = append(out, best.tag)
		}
	}
	return out
}

// newer looks in the registry for an image that was built after a day.
func newer(ctx context.Context, image, digest string, after time.Time, opts []remote.Option) *Newer {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	opts = append(slices.Clone(opts), remote.WithContext(ctx))
	named, _, _ := strings.Cut(image, "@")
	ref, err := name.NewTag(named, name.WeakValidation)
	if err != nil {
		return &Newer{Why: "We can't read its name."}
	}
	repo := strings.TrimSuffix(named, ":"+ref.TagStr())
	// built returns the image's digest and when it was built. A zero time means it doesn't say.
	built := func(r name.Reference) (string, time.Time, error) {
		d, err := remote.Get(r, opts...)
		if err != nil {
			return "", time.Time{}, err
		}
		i, err := d.Image()
		if err != nil {
			return "", time.Time{}, err
		}
		f, err := i.ConfigFile()
		if err != nil {
			return "", time.Time{}, err
		}
		if f.Created.Year() < 2013 { // builds that always give the same result use a fixed date
			return d.Digest.String(), time.Time{}, nil
		}
		return d.Digest.String(), f.Created.Time, nil
	}
	hasTag := named == image || strings.Contains(named[strings.LastIndex(named, "/")+1:], ":")
	if hasTag {
		d, at, err := built(ref)
		if err != nil {
			return &Newer{Why: "We couldn't ask its registry for newer versions."}
		}
		if d != digest && at.After(after) {
			return &Newer{Image: repo + "@" + d, Why: "The same version was built again on " + day0(at) + ", after this became known."}
		}
	}
	v, ok := parseVersion(ref.TagStr())
	if !hasTag || !ok {
		return &Newer{Why: "Its name has no version that we can compare, so choose a newer one yourself. If it's yours, build it again."}
	}
	tags, err := remote.List(ref.Context(), opts...)
	if err != nil {
		return &Newer{Why: "We couldn't ask its registry for newer versions."}
	}
	steps := v.steps(tags)
	for _, t := range steps {
		_, at, err := built(ref.Context().Tag(t))
		if err != nil {
			continue
		}
		if at.IsZero() {
			return &Newer{Image: repo + ":" + t, Why: "It's the newest of its line, but doesn't say when it was built."}
		}
		if at.After(after) {
			return &Newer{Image: repo + ":" + t, Why: "It was built on " + day0(at) + ", after this became known."}
		}
	}
	if len(steps) > 0 {
		return &Newer{Why: "The newest version before the next major one is " + steps[len(steps)-1] + ", and that was built before this became known. Look at the next major version, or at another image."}
	}
	return &Newer{Why: "There's no newer version of this line. If it's yours, build it again. Otherwise look for another image."}
}

// known is the day the last of these holes was put on the list.
func known(l []Hole) time.Time {
	var out time.Time
	for _, h := range l {
		if t, err := time.Parse(dateOnly, h.Added); err == nil && t.After(out) {
			out = t
		}
	}
	return out
}

// newerImages adds a suggestion to every image with a hole.
func (c *Cluster) newerImages(ctx context.Context, apps []AppRisk) error {
	by := map[string][]*AppImage{}
	for i := range apps {
		for j := range apps[i].Images {
			if x := &apps[i].Images[j]; len(x.Holes) > 0 {
				by[x.Image] = append(by[x.Image], x)
			}
		}
	}
	if len(by) == 0 {
		return nil
	}
	opts, _, err := c.registry(ctx)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	slots := make(chan struct{}, 6)
	for image, l := range by {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			n := newer(ctx, image, l[0].digest, known(l[0].Holes), opts)
			for _, x := range l {
				x.Newer = n
			}
		})
	}
	wg.Wait()
	return nil
}
