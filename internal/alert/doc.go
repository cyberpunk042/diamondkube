// Package alert sends short messages to people, through Slack or by email with Resend.
//
// [Settings] reads the addresses and keys, [Senders] turns them into the ways to send, and [New] makes a
// [Message]. The watcher in package guard decides what's worth a message, and tries again when one fails.
//
// # Two things to keep in mind here
//
//   - A message can hold text that an attacker chose, such as the name of an app. New cuts it short and
//     takes out line breaks and invisible characters. Each sender then escapes what its service would read
//     as formatting.
//   - A webhook's address is a secret, just like a key. So no error may repeat it, and a [Problem] never does.
package alert
