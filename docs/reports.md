[DiamondKube](../README.md#guides) › Reports for auditors

# Reports for auditors

An auditor asks what your cluster refuses, and how you know. This report answers with a test: it asks your real cluster to start dangerous pods, and writes down what it says.

![The report, next to the CIS Benchmark: each point with what was measured and what is still to look at](images/report.png)

On the home screen, under **Report for an auditor**, click **Make the report**. Or in a terminal:

```bash
diamondkube report
```

You get two files. `diamondkube-report.html` opens in any browser, also without a network, and prints well. `diamondkube-report.json` has the same facts for other programs. Both say where your cluster is weak, so take care who gets them.

## Which standards

| Standard | What the report covers |
|---|---|
| [CIS Kubernetes Benchmark](https://www.cisecurity.org/benchmark/kubernetes), section 5 | All 34 points about policies, from permissions to namespaces. The benchmark says to check these by hand |
| [NIST SP 800-207](https://doi.org/10.6028/NIST.SP.800-207), Zero Trust Architecture | The seven tenets, in NIST's own words |
| [NIST SP 800-53](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final), Security and Privacy Controls | 15 controls that a cluster can help with, out of about a thousand |

**What about the CIS Benchmark's other sections?** Those are about files and settings of the control plane and the nodes. [kube-bench](https://github.com/aquasecurity/kube-bench) checks them well.

**Why isn't the benchmark quoted?** It has its own license. The report uses the same numbers and our own words, so read them side by side.

## How it measures

For each dangerous setting, it does two things:

1. **It tries.** In every namespace with apps, it asks Kubernetes to start a pod that's harmless except for that one setting. Every guard judges it like a real one, but Kubernetes stores and starts nothing. This is called a dry run.
2. **It counts.** It looks at which running apps already have that setting. A rule only stops new pods, so both matter.

First it tries a pod without any fault. If even that is refused, the test would prove nothing, and the report says so.

## What the answers mean

For the CIS Benchmark:

| Answer | Meaning |
|---|---|
| Holds everywhere we looked | Refused in every namespace with apps, and nothing runs with it |
| Holds in part | Refused in some places, or something still runs with it |
| Doesn't hold | Nothing refuses it |
| You decide | The report lists the facts, such as who may read secrets. How much is too much is up to you |
| Can't be seen from here | The report says where to look instead |

For the two NIST standards, it says something weaker on purpose: **supported at** a level. A control asks for more than technology, such as written rules and people who review them. So a full diamond supports a control, but it doesn't meet it. Each point says what is still to look at.

## What it isn't

- **It isn't a certificate.** It doesn't say that you comply. Only an auditor can say that.
- **The links between the NIST controls and the diamond's sides are our choice.** NIST doesn't publish such a list for Kubernetes. Check whether you agree.
- **It doesn't test the cluster's own namespaces,** such as `kube-system`.
- **It doesn't test whether the network keeps to its rules,** because that needs two running pods. The wizard's step 6 does.
- **It's one moment, seen by one person.** If a rule makes an exception for you, others would see something else.
