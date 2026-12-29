// Package web serves DiamondKube's page and its API, on this computer only.
//
// # The way of a click
//
//	static/app.js ──► POST /api/plan ──► Server.plan ──► package guard ──► the cluster
//
// Nothing is decided here. A handler reads the request, calls package guard, and writes what comes back as
// JSON. [New] lists every address of the API next to what answers it.
//
// # Who may call it
//
// Whoever can call this server has your rights in the cluster. So every request must pass:
//
//   - The address: it listens on 127.0.0.1. Nobody on your network can reach it.
//   - The host: exactly the one that was printed. Otherwise a website could give its own name the address
//     127.0.0.1, and talk to us through your browser.
//   - The secret: a new one at each start, in a header. Another website can't add that header. The page reads
//     it from the part of the link behind the #, which browsers never send anywhere.
//
// The page may load nothing from other places, and no other page may show it in a frame.
//
// # Kinds of handlers
//
//   - api: reads or computes something, within a minute.
//   - slow: changes or tests something in the cluster. Only one at a time.
//   - within: like api, with its own time limit.
//   - Server.apply and Server.ask stream their progress: one JSON object on each line. If you close the
//     tab, a change still finishes, so that the cluster isn't left half changed. A question stops.
//
// Errors come back as {"error": "a sentence for people"}.
package web
