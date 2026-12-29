// Package traffic learns which apps really connect to each other, from what the cluster's network
// reports: Cilium through Hubble Relay, and Calico through Whisker.
//
// # The way of a connection
//
//	Source ───► Report ───► Recorder ───► Book ───► Keeper
//	Hubble or   one flow    counts it     the       a file, or a config
//	Whisker                               notes     map in the cluster
//
// A [Learner] runs all of it, until you stop it. Package guard then compares the [Book] with what the apps'
// settings say.
//
// # What a book holds
//
// Not every connection, but every kind of connection: this app to that app, on this port, on how many days.
// A million calls are one [Line]. Apps are known by their labels, because pods come and go.
//
// A book also says when nobody was listening. That matters more than it seems: "we never saw it" only means
// something for the times that we heard everything. So Watched, Lost and Deaf are kept, and shown.
//
// It says who connected to whom, but never what they said.
//
// # Files
//
//   - traffic.go: the words that all share
//   - learn.go: the loop
//   - book.go: the notes
//   - hubble.go, whisker.go: the two networks
package traffic
