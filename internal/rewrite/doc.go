// Package rewrite turns policies of Kyverno's first kind into its new kind. Kyverno 1.20 keeps the old ones,
// but no longer runs them, and says nothing when a pod breaks one.
//
//	Policy     ClusterPolicy or Policy  ──► one ValidatingPolicy for each rule, or the reason why not
//	Exception  PolicyException          ──► the new one, for the policies that took the place of the old
//	Trial      a new policy, an object  ──► would it be refused? Without a cluster
//
// # How it works
//
// The old kind says what an object must look like in three ways: patterns, conditions and loops, all of them
// with JMESPath in between. The new kind has one language, CEL. So each of the three is translated into one
// expression in CEL:
//
//	pattern    {securityContext: {privileged: "false"}}      ──► pattern.go, value.go
//	condition  {key: "{{ … }}", operator: AnyIn, value: […]}  ──► compare.go
//	JMESPath   request.object.spec.containers[].image        ──► path.go reads it, condition.go and call.go translate it
//
// The hard part is what's missing. An old pattern treats a field that isn't there in many ways, and CEL stops
// with an error. So everywhere the translation knows if a field is sure to be there, see place in value.go.
//
// # The rule for this package
//
// It never guesses. A new policy refuses exactly what the old one refused, or there's no new policy, and a
// reason that a person can read. Where a small difference can't be avoided, the rule has a note.
//
// corpus.sh proves that: it takes the hundreds of policies that Kyverno publishes, with their own examples,
// and lets Kyverno itself judge. The last version with the old kind and one with only the new kind must
// refuse the same objects.
//
// # Where things are
//
//   - rewrite.go: Policy, one rule from start to end, and the new object
//   - match.go: which objects a rule is about
//   - pattern.go, value.go: patterns, with their anchors, and what a text in a pattern means
//   - compare.go: conditions and their operators
//   - path.go: reads JMESPath
//   - condition.go, call.go: JMESPath in CEL, and its functions
//   - exception.go: Exception
//   - language.go: CEL as Kyverno has it, and Trial
//   - corpus.sh: gets Kyverno's policies and both versions, and starts corpus_test.go
package rewrite
