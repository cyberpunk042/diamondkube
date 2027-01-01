package play

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
)

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// digestOf makes up the digest of an image, the same for the same name.
func digestOf(image string) string {
	name, d, exact := strings.Cut(image, "@")
	if !exact {
		d = "sha256:" + strings.Repeat(short(image)+"000", 8)
	}
	if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") {
		name = name[:i]
	}
	return name + "@" + d
}

// contents says which programs an image has, by a word in its name. Any other image has nothing but its app.
var contents = []struct {
	word     string
	programs []string
}{
	{"alpine", append([]string{"/sbin/apk"}, busybox...)},
	{"busybox", busybox},
	{"postgres", debian}, {"redis", debian}, {"rabbitmq", debian}, {"python", debian},
}

var (
	busybox = []string{"/bin/sh", "/bin/ash", "/bin/echo", "/bin/mkdir", "/bin/cp", "/bin/rm", "/bin/ls", "/bin/cat", "/usr/bin/head", "/usr/bin/nc", "/usr/bin/nslookup", "/usr/bin/id", "/bin/date", "/usr/bin/find"}
	debian  = []string{"/bin/sh", "/bin/bash", "/bin/dash", "/bin/echo", "/bin/mkdir", "/bin/cp", "/bin/rm", "/bin/ls", "/bin/cat", "/usr/bin/head", "/usr/bin/id", "/bin/date", "/usr/bin/find", "/usr/bin/apt-get", "/usr/bin/dpkg"}
)

// alert is one line that KubeArmor wrote.
type alert struct {
	at   time.Time
	line []byte
}

// run starts a program in a container. It returns what the program printed, its error, and its exit code.
func (c *Cluster) run(pod object, container string, cmd []string) (out, stderr string, code int) {
	cts := list(at(pod, "spec", "containers"))
	i := max(0, slices.IndexFunc(cts, func(x any) bool { return text(x, "name") == container }))
	ct := cts[i]
	var programs []string
	for _, x := range contents {
		if strings.Contains(text(ct, "image"), x.word) {
			programs = x.programs
			break
		}
	}
	saved := place(pod) + "/" + text(ct, "name")
	prog := cmd[0]
	if !strings.HasPrefix(prog, "/") {
		if n := slices.IndexFunc(programs, func(p string) bool { return path.Base(p) == prog }); n >= 0 {
			prog = programs[n]
		}
	}
	if !slices.Contains(programs, prog) && !c.files[saved+prog] {
		return "", fmt.Sprintf("exec: %q: no such file or directory", cmd[0]), 127
	}
	if !c.armor(pod, prog, "process", prog) {
		return "", fmt.Sprintf("exec: %q: permission denied", cmd[0]), 126
	}
	args := cmd[1:]
	last := ""
	if len(args) > 0 {
		last = args[len(args)-1]
	}
	switch path.Base(prog) {
	case "sh", "ash", "bash", "dash":
		if s, ok := strings.CutPrefix(last, "echo "); ok {
			return s + "\n", "", 0
		}
		return "", "", c.command(pod, ct, last)
	case "echo":
		return strings.Join(args, " ") + "\n", "", 0
	case "apk", "apt-get", "dpkg":
		return path.Base(prog) + " 2.0\n", "", 0
	case "mkdir":
		if !writable(pod, ct, last) {
			return "", "mkdir: can't create directory: Read-only file system", 1
		}
		c.files[saved+last] = true
	case "cp":
		if !writable(pod, ct, last) {
			return "", "cp: can't create file: Read-only file system", 1
		}
		c.files[saved+last] = true
	case "rm":
		for f := range c.files {
			if strings.HasPrefix(f, saved+last) {
				delete(c.files, f)
			}
		}
	case "head", "cat":
		if len(args) == 0 {
			return "", "", 0 // like the real thing: nothing to read, nothing printed
		}
		switch args[0] {
		case "/proc/net/tcp":
			return c.sockets(pod, ct), "", 0
		case "/proc/self/uid_map": // root inside, and root on the node only without users of its own
			if at(pod, "spec", "hostUsers") == false {
				return "0 131072 65536\n", "", 0
			}
			return "0 0 4294967295\n", "", 0
		case "/proc/mounts":
			for _, m := range list(at(ct, "volumeMounts")) {
				out += "none " + text(m, "mountPath") + " tmpfs rw 0 0\n"
			}
			return "overlay / overlay rw 0 0\nproc /proc proc rw 0 0\n" + out, "", 0
		}
		if strings.Contains(last, "/serviceaccount/") {
			if !c.hasCredentials(pod) {
				return "", "head: " + last + ": No such file or directory", 1
			}
			if !c.armor(pod, prog, "file", last) {
				return "", "head: " + last + ": Permission denied", 1
			}
			return "e", "", 0 // every such token starts with this letter
		}
		return "", last + ": No such file or directory", 1
	case "nc":
		return "", "", c.dial(pod, args)
	case "nslookup":
		dns := text(c.objects["/services"]["kube-system/kube-dns"], "spec", "clusterIP")
		ip, known := c.lookup(last, pod)
		if !known || !c.reaches(pod, dns, 53, "UDP") {
			return "", "nslookup: can't resolve", 1
		}
		return "Name: " + last + "\nAddress: " + ip + "\n", "", 0
	case "id":
		user := at(ct, "securityContext", "runAsUser")
		if user == nil {
			user = at(pod, "spec", "securityContext", "runAsUser")
		}
		return itoa(number(user)) + "\n", "", 0
	case "date":
		return itoa(c.now().Unix()) + "\n", "", 0
	case "find":
		return found(ct, args), "", 0
	}
	return "", "", 0
}

var savesTo = regexp.MustCompile(`> ?(/[A-Za-z0-9._/-]+)`)

// found lists files: those that the app wrote, which its own command tells, or those that were there before.
func found(ct any, args []string) (out string) {
	if slices.Contains(args, "-mindepth") { // before
		if slices.Contains([]string{"/", "/etc", "/usr", "/var"}, args[0]) {
			return args[0] + "/from-the-image\n"
		}
		return ""
	}
	for _, x := range append(list(at(ct, "command")), list(at(ct, "args"))...) {
		for _, m := range savesTo.FindAllStringSubmatch(x.(string), -1) {
			out += m[1] + "\n"
		}
	}
	if strings.Contains(text(ct, "image"), "/postgres:") {
		out += "/var/lib/postgresql/18/docker/base/1/1259\n/var/run/postgresql/.s.PGSQL.5432\n"
	}
	return out
}

var listensOn = regexp.MustCompile(`httpd .*-p (\d+)`)

// command runs what a shell would, but only knows how to try a connection. Everything else works out.
func (c *Cluster) command(pod object, ct any, line string) int {
	words := strings.Fields(os.Expand(line, func(name string) string { return c.settings(pod, ct)[name] }))
	if len(words) > 0 && words[0] == "nc" {
		return c.dial(pod, words)
	}
	return 0
}

// dial is "nc -z": 0 if someone answers.
func (c *Cluster) dial(pod object, args []string) int {
	if len(args) >= 2 {
		port, _ := strconv.ParseInt(args[len(args)-1], 10, 64)
		if ip, ok := c.lookup(args[len(args)-2], pod); ok && c.connects(pod, ip, port) {
			return 0
		}
	}
	return 1
}

// settings reads the environment of a container, also what's kept in secrets.
func (c *Cluster) settings(pod object, ct any) map[string]string {
	out := map[string]string{}
	for _, e := range list(at(ct, "env")) {
		v := text(e, "value")
		if r := at(e, "valueFrom", "secretKeyRef"); r != nil {
			b, _ := base64.StdEncoding.DecodeString(text(c.objects["/secrets"][text(pod, "metadata", "namespace")+"/"+text(r, "name")], "data", text(r, "key")))
			v = string(b)
		}
		out[text(e, "name")] = v
	}
	return out
}

// lookup finds the address of a name, as the cluster's DNS does.
func (c *Cluster) lookup(name string, pod object) (string, bool) {
	if _, err := netip.ParseAddr(name); err == nil {
		return name, true
	}
	p := strings.Split(name, ".")
	ns := text(pod, "metadata", "namespace")
	if len(p) > 1 {
		ns = p[1]
	}
	ip := text(c.objects["/services"][ns+"/"+p[0]], "spec", "clusterIP")
	return ip, ip != ""
}

var calls = regexp.MustCompile(`\bnc ([a-z0-9][a-z0-9.-]*) (\d+)`)

var hostPort = regexp.MustCompile(`([a-z0-9][a-z0-9.-]*):([0-9]{2,5})\b`)

// sockets writes the list of open connections the way Linux does. An app here keeps one open to every address
// in its settings.
func (c *Cluster) sockets(pod object, ct any) string {
	out := "  sl  local_address rem_address   st\n"
	line := func(l, r string, lp, rp int64, state string) {
		hex := func(ip string, p int64) string {
			b := netip.MustParseAddr(ip).As4()
			return fmt.Sprintf("%02X%02X%02X%02X:%04X", b[3], b[2], b[1], b[0], p)
		}
		out += fmt.Sprintf("   0: %s %s %s\n", hex(l, lp), hex(r, rp), state)
	}
	for _, p := range list(at(ct, "ports")) {
		line("0.0.0.0", "0.0.0.0", number(at(p, "containerPort")), 0, "0A")
	}
	for _, x := range list(at(ct, "command")) {
		if m := listensOn.FindStringSubmatch(x.(string)); m != nil {
			p, _ := strconv.ParseInt(m[1], 10, 64)
			line("0.0.0.0", "0.0.0.0", p, 0, "0A")
		}
	}
	all := c.settings(pod, ct)
	for _, x := range list(at(ct, "command")) { // what it calls by itself
		if m := calls.FindStringSubmatch(os.Expand(x.(string), func(name string) string { return all[name] })); m != nil {
			all["\x00"] = m[1] + ":" + m[2]
		}
	}
	for i, k := range sorted(all) {
		for _, m := range hostPort.FindAllStringSubmatch(all[k], -1) {
			port, _ := strconv.ParseInt(m[2], 10, 64)
			if ip, ok := c.lookup(m[1], pod); ok && c.connects(pod, ip, port) {
				line(text(pod, "status", "podIP"), ip, int64(40000+i), port, "01")
			}
		}
	}
	return out
}

// writable tells whether a program can save something there.
func writable(pod object, ct any, file string) bool {
	for _, m := range list(at(ct, "volumeMounts")) {
		if strings.HasPrefix(file, text(m, "mountPath")) && at(m, "readOnly") != true {
			return true
		}
	}
	return at(ct, "securityContext", "readOnlyRootFilesystem") != true && strings.HasPrefix(file, "/tmp")
}

// hasCredentials tells whether Kubernetes puts the credentials of its account into a pod.
func (c *Cluster) hasCredentials(pod object) bool {
	if v, ok := at(pod, "spec", "automountServiceAccountToken").(bool); ok {
		return v
	}
	sa := c.objects["/serviceaccounts"][text(pod, "metadata", "namespace")+"/"+text(pod, "spec", "serviceAccountName")]
	return at(sa, "automountServiceAccountToken") != false
}

// armor is KubeArmor: it looks for a policy about this program or file, notes what it saw, and says whether
// that may go on.
func (c *Cluster) armor(pod object, prog, what, resource string) bool {
	may := true
	for _, p := range c.all("security.kubearmor.com/kubearmorpolicies") {
		if text(p, "metadata", "namespace") != text(pod, "metadata", "namespace") || !picks(at(p, "spec", "selector"), labels.Set(words(at(pod, "metadata", "labels")))) {
			continue
		}
		hit := slices.ContainsFunc(list(at(p, "spec", what, "matchPaths")), func(x any) bool {
			return text(x, "path") == resource || text(x, "execname") == path.Base(resource)
		}) || slices.ContainsFunc(list(at(p, "spec", what, "matchDirectories")), func(x any) bool {
			return strings.HasPrefix(resource, text(x, "dir"))
		})
		if !hit {
			continue
		}
		action := text(p, "spec", "action")
		may = may && action != "Block"
		b, _ := json.Marshal(object{"UpdatedTime": c.now().UTC().Format(time.RFC3339Nano), "ClusterName": "default", "HostName": text(pod, "spec", "nodeName"),
			"NamespaceName": text(pod, "metadata", "namespace"), "PodName": text(pod, "metadata", "name"), "PolicyName": text(p, "metadata", "name"),
			"Severity": itoa(number(at(p, "spec", "severity"))), "Message": text(p, "spec", "message"), "Type": "MatchedPolicy", "Operation": map[string]string{"process": "Process", "file": "File"}[what],
			"ProcessName": prog, "Resource": resource, "Action": action, "Result": map[string]string{"Block": "Permission denied"}[action], "Enforcer": "BPFLSM"})
		c.alerts = append(c.alerts, alert{c.now(), b})
	}
	return may
}

// localOrigin accepts programs, and pages of this computer. Any other web page could reach the pretend cluster from a
// browser too: a browser says in Origin which page asks, and programs such as kubectl don't send it.
func localOrigin(r *http.Request) bool {
	from := r.Header.Get("Origin")
	if from == "" {
		return true
	}
	u, err := url.Parse(from)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(u.Hostname())
	return u.Hostname() == "localhost" || err == nil && ip.IsLoopback()
}

// exec answers "kubectl exec": a WebSocket, in which the first byte of each message says what it is.
func (c *Cluster) exec(w http.ResponseWriter, r *http.Request, a asked) {
	up := websocket.Upgrader{Subprotocols: []string{"v5.channel.k8s.io", "v4.channel.k8s.io"}, CheckOrigin: localOrigin}
	s, err := up.Upgrade(w, r, nil)
	if err != nil {
		return // it already answered
	}
	defer s.Close()
	c.mu.Lock()
	pod := c.objects["/pods"][a.ns+"/"+a.name]
	stdout, stderr, code := "", "the pod isn't running", 1
	if cmd := r.URL.Query()["command"]; pod != nil && isReady(pod) && len(cmd) > 0 {
		stdout, stderr, code = c.run(pod, r.URL.Query().Get("container"), cmd)
	}
	c.mu.Unlock()
	const outStream, errStream, endStream = 1, 2, 3
	send := func(to byte, b []byte) { _ = s.WriteMessage(websocket.BinaryMessage, append([]byte{to}, b...)) }
	if stdout != "" {
		send(outStream, []byte(stdout))
	}
	if stderr != "" {
		send(errStream, []byte(stderr))
	}
	st := metav1.Status{Status: metav1.StatusSuccess}
	if code != 0 {
		st = metav1.Status{Status: metav1.StatusFailure, Reason: "NonZeroExitCode", Message: fmt.Sprintf("command terminated with non-zero exit code: exit code %d", code),
			Details: &metav1.StatusDetails{Causes: []metav1.StatusCause{{Type: "ExitCode", Message: strconv.Itoa(code)}}}}
	}
	b, _ := json.Marshal(st)
	send(endStream, b)
	_ = s.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(time.Second))
	// The other side closes the connection.
	_ = s.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		if _, _, err := s.NextReader(); err != nil {
			return
		}
	}
}
