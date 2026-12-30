package guard

import "net"

// dial connects inside the program. Without it, Go would ask the browser, which can't reach a cluster. The browser
// demo has a pretend one in the same program.
var dial = (&net.Dialer{}).DialContext
