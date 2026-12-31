package guard

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
)

func awsText(t *testing.T, text string) awsPolicy {
	t.Helper()
	var p awsPolicy
	if err := json.Unmarshal([]byte(text), &p); err != nil {
		t.Fatal(err)
	}
	return p
}

// Which rights on everything of a kind does a policy give? One bucket or one role isn't everything.
func TestAWSRights(t *testing.T) {
	t.Parallel()
	statements := func(l ...string) string {
		return `{"Version":"2012-10-17","Statement":[` + strings.Join(l, ",") + `]}`
	}
	const (
		all      = `{"Effect":"Allow","Action":"*","Resource":"*"}`
		power    = `{"Effect":"Allow","NotAction":["iam:*","organizations:*"],"Resource":"*"}`
		noSecret = `{"Effect":"Deny","Action":"secretsmanager:*","Resource":"*"}`
	)
	for _, x := range []struct{ name, policy, want string }{
		{"administrator", statements(all), "Do anything in your cloud account"},
		{"one statement without a list", `{"Statement":` + all + `}`, "Do anything in your cloud account"},
		{"power user", statements(power), "Do almost anything in your cloud account"},
		{"every bucket", statements(`{"Effect":"Allow","Action":["s3:Get*","s3:List*"],"Resource":"*"}`), "Read the files in every bucket"},
		{"every bucket, by its name", statements(`{"Effect":"Allow","Action":"S3:getobject","Resource":"arn:aws:s3:::*/*"}`), "Read the files in every bucket"},
		{"one bucket", statements(`{"Effect":"Allow","Action":"s3:*","Resource":["arn:aws:s3:::shop","arn:aws:s3:::shop/*"]}`), ""},
		{"every secret of one region", statements(`{"Effect":"Allow","Action":"secretsmanager:GetSecretValue","Resource":"arn:aws:secretsmanager:eu-west-1:123456789012:secret:*"}`), "Read every secret in Secrets Manager"},
		{"the secrets of one app", statements(`{"Effect":"Allow","Action":"secretsmanager:GetSecretValue","Resource":"arn:aws:secretsmanager:eu-west-1:123456789012:secret:shop/*"}`), ""},
		{"any role", statements(`{"Effect":"Allow","Action":["iam:PassRole","ec2:RunInstances"],"Resource":"*"}`), "Start things with any role, and so use that role"},
		{"rights for itself", statements(`{"Effect":"Allow","Action":"iam:*","Resource":"arn:aws:iam::123456789012:role/*"}`), "Give itself, or anyone, more rights"},
		{"refused", statements(`{"Effect":"Allow","Action":"secretsmanager:*","Resource":"*"}`, noSecret), ""},
		{"refused in its own account", statements(`{"Effect":"Allow","Action":"iam:PutRolePolicy","Resource":"*"}`, `{"Effect":"Deny","Action":"iam:*","Resource":"arn:aws:iam::123456789012:role/*"}`), ""},
		{"refused in one region only", statements(`{"Effect":"Allow","Action":"kms:Decrypt","Resource":"*"}`, `{"Effect":"Deny","Action":"kms:*","Resource":"arn:aws:kms:eu-west-1:*:key/*"}`), "Decrypt with every key"},
		{"refused under a condition", statements(`{"Effect":"Allow","Action":"kms:Decrypt","Resource":"*"}`, `{"Effect":"Deny","Action":"kms:*","Resource":"*","Condition":{"Bool":{"aws:SecureTransport":"false"}}}`), "Decrypt with every key"},
		{"allowed under a condition", statements(`{"Effect":"Allow","Action":"kms:Decrypt","Resource":"*","Condition":{"StringEquals":{"aws:RequestTag/a":"b"}}}`), "Decrypt with every key (under a condition)"},
		{"everything but some", statements(`{"Effect":"Allow","Action":"s3:GetObject","NotResource":"arn:aws:s3:::payroll/*"}`), "Read the files in every bucket"},
	} {
		_, got, _ := (&awsAccount{}).allows(&awsRole{Inline: []awsDoc{{awsText(t, x.policy)}}})
		if strings.Join(got, "; ") != x.want && !strings.Contains(strings.Join(got, "; "), x.want+";") || x.want == "" && len(got) > 0 {
			t.Errorf("%s: %q, want %q", x.name, got, x.want)
		}
	}
	// A boundary, or the policy of an association, only takes away.
	r := &awsRole{Inline: []awsDoc{{awsText(t, statements(all))}}}
	if _, got, _ := (&awsAccount{}).allows(r, awsText(t, statements(`{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}`))); !slices.Equal(got, []string{"Read the files in every bucket"}) {
		t.Errorf("behind a boundary: %q", got)
	}
	// Amazon's API writes a policy with % signs.
	if p := awsText(t, `"%7B%22Statement%22%3A%7B%22Effect%22%3A%22Allow%22%2C%22Action%22%3A%22s3%3A%2A%22%2C%22Resource%22%3A%22%2A%22%7D%7D"`); len(p) != 1 || p[0].Action[0] != "s3:*" {
		t.Errorf("%+v", p)
	}
}

const (
	issuer    = "oidc.eks.eu-west-1.amazonaws.com/id/ABC"
	trustFor  = `{"Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/` + issuer + `"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":%s}]}`
	shopTrust = `{"StringEquals":{"` + issuer + `:aud":"sts.amazonaws.com","` + issuer + `:sub":"system:serviceaccount:shop:web"}}`
)

func TestAWSTrust(t *testing.T) {
	t.Parallel()
	const web, other, away = "system:serviceaccount:shop:web", "system:serviceaccount:shop:x", "system:serviceaccount:else:x"
	for _, x := range []struct {
		name, condition    string
		web, other, anyone bool
	}{
		{"one account", shopTrust, true, false, false},
		{"a namespace", `{"StringLike":{"` + issuer + `:sub":"system:serviceaccount:shop:*"}}`, true, true, false},
		{"everyone, by a star", `{"StringLike":{"` + issuer + `:sub":"system:serviceaccount:*:*"}}`, true, true, true},
		{"everyone, because it forgot", `{"StringEquals":{"` + issuer + `:aud":"sts.amazonaws.com"}}`, true, true, true},
		{"a star that isn't one", `{"StringEquals":{"` + issuer + `:sub":"system:serviceaccount:*:*"}}`, false, false, false},
		{"two accounts", `{"ForAnyValue:StringEquals":{"` + issuer + `:sub":["system:serviceaccount:shop:web","system:serviceaccount:else:x"]}}`, true, false, false},
	} {
		r := &awsRole{Trust: awsText(t, strings.Replace(trustFor, "%s", x.condition, 1))}
		l := r.trusts(issuer)
		in := func(sub string) bool { return slices.ContainsFunc(l, func(s subject) bool { return s.takes(sub) }) }
		if in(web) != x.web || in(other) != x.other || slices.ContainsFunc(l, subject.everyone) != x.anyone {
			t.Errorf("%s: %+v, %v %v", x.name, l, in(web), in(away))
		}
		if len(r.trusts("oidc.eks.eu-west-1.amazonaws.com/id/OTHER")) > 0 {
			t.Errorf("%s: that's another cluster", x.name)
		}
	}
}

// cloudShop is a cluster with an app for each way into a cloud.
func cloudShop() *cloudFacts {
	w := func(ns, name, account string) Workload {
		return Workload{Namespace: ns, Kind: "Deployment", Name: name, Pod: map[string]any{"spec": map[string]any{"serviceAccountName": account, "containers": []any{map[string]any{"name": "c", "image": "x"}}}}}
	}
	azured := w("shop", "mail", "mail")
	azured.Labels = map[string]string{azureLabel: "true"}
	f := &cloudFacts{name: google, project: "acme", issuer: issuer, uids: map[string]string{"shop/g2": "u-2"}, reach: map[string]bool{"shop/Deployment/web": true},
		users: map[string][]Workload{}, agent: map[string]bool{"shop/pods": true}, roles: []string{"arn:aws:iam::123456789012:role/nodes"},
		notes: map[string]map[string]string{"shop/web": {awsNote: "arn:aws:iam::123456789012:role/web"}, "shop/twin": {awsNote: "arn:aws:iam::123456789012:role/web"}, "shop/g": {googleNote: "g@acme.iam.gserviceaccount.com"}, "shop/mail": {azureNote: "CLIENT-1"}}}
	for _, x := range []Workload{w("shop", "web", "web"), w("shop", "twin", "twin"), w("shop", "pods", "pods"), w("shop", "g", "g"), w("shop", "g2", "g2"), azured, w("else", "plain", "default")} {
		f.users[x.Namespace+"/"+account(x)] = []Workload{x}
	}
	return f
}

func TestCloudExports(t *testing.T) {
	t.Parallel()
	const files = `{"RoleDetailList":[
 {"RoleName":"web","Arn":"arn:aws:iam::123456789012:role/web","AssumeRolePolicyDocument":TRUST,"AttachedManagedPolicies":[{"PolicyArn":"arn:aws:iam::aws:policy/AdministratorAccess"},{"PolicyArn":"arn:aws:iam::1:policy/lost"}]},
 {"RoleName":"loose","Arn":"arn:aws:iam::123456789012:role/loose","AssumeRolePolicyDocument":LOOSE},
 {"RoleName":"pods","Arn":"arn:aws:iam::123456789012:role/team/pods","RolePolicyList":[{"PolicyDocument":{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}}]},
 {"RoleName":"nodes","Arn":"arn:aws:iam::123456789012:role/eks/nodes","RolePolicyList":[]}],
 "Policies":[{"Arn":"arn:aws:iam::aws:policy/AdministratorAccess","PolicyVersionList":[{"IsDefaultVersion":false,"Document":{"Statement":[]}},{"IsDefaultVersion":true,"Document":{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}}]}]}
{"association":{"namespace":"shop","serviceAccount":"pods","roleArn":"arn:aws:iam::123456789012:role/team/pods"}}
{"bindings":[{"role":"roles/storage.admin","members":["serviceAccount:g@acme.iam.gserviceaccount.com"]},
 {"role":"roles/secretmanager.secretAccessor","members":["principalSet://iam.googleapis.com/projects/7/locations/global/workloadIdentityPools/acme.svc.id.goog/namespace/else"],"condition":{"title":"x"}},
 {"role":"projects/acme/roles/own","members":["principal://iam.googleapis.com/projects/7/locations/global/workloadIdentityPools/acme.svc.id.goog/kubernetes.serviceaccount.uid/u-2"]},
 {"role":"roles/owner","members":["user:a@example.com","principal://iam.googleapis.com/projects/7/locations/global/workloadIdentityPools/other.svc.id.goog/subject/ns/shop/sa/g2"]}]}
[{"principalId":"o-1","principalName":"https://identity.azure.net/x","roleDefinitionName":"Contributor","scope":"/subscriptions/s/resourceGroups/shop"},{"principalId":"o-1","principalName":"","roleDefinitionName":"Key Vault Secrets User","scope":"/subscriptions/s/resourceGroups/shop/providers/Microsoft.KeyVault/vaults/own"}]
[{"clientId":"client-1","principalId":"o-1","name":"mail"}]`
	trust := strings.Replace(trustFor, "%s", shopTrust, 1)
	x, err := readCloud(strings.NewReader(strings.NewReplacer("TRUST", trust, "LOOSE", strings.Replace(trustFor, "%s", "{}", 1)).Replace(files)))
	if err != nil {
		t.Fatal(err)
	}
	c := cloudShop().judge(x)
	find := func(account string) CloudAccess {
		for _, a := range c.Access {
			if a.Account == account {
				return a
			}
		}
		t.Fatalf("no %s: %+v", account, c.Access)
		return CloudAccess{}
	}
	say := func(a CloudAccess) string { b, _ := json.Marshal(a); return string(b) }
	for account, want := range map[string][]string{
		"web":     {"Do anything in your cloud account", "It shares this identity", "policy/lost"},
		"twin":    {"doesn't let this account in"},
		"pods":    {"role/team/pods", "Read the files in every bucket"},
		"g":       {"Read, change or delete the files in every bucket"},
		"g2":      {"is a role of your own"},
		"default": {"Read every secret (under a condition)", "every app in else", `It uses the account \"default\"`},
		"mail":    {"Change almost anything in the resource group shop", "Key Vault Secrets User in own"},
	} {
		s := say(find(account))
		for _, w := range want {
			if !strings.Contains(s, w) {
				t.Errorf("%s: no %q in %s", account, w, s)
			}
		}
	}
	if s := say(find("mail")); strings.Contains(s, "Read every secret") {
		t.Error("that's one vault of its own: " + s)
	}
	if s := say(find("g2")); strings.Contains(s, "Do anything") {
		t.Error("that's another project: " + s)
	}
	if len(c.Open) != 1 || !strings.HasSuffix(c.Open[0], "role/loose") || len(c.NodeRoles) != 1 || !c.NodeRoles[0].Known || !slices.Equal(c.Node, []string{"web in shop"}) {
		t.Errorf("%+v", c)
	}
	if l := strings.Join(c.Commands, "\n"); !strings.Contains(l, "get-iam-policy acme ") || !strings.Contains(l, "get-account-authorization-details") || !strings.Contains(l, "pod-identity") || !strings.Contains(l, "az role") {
		t.Error(l)
	}
	for _, bad := range []string{"", "hello", `{"a":1}`, `[{"a":1}]`, `{"RoleDetailList":[`, `7`} {
		if _, err := readCloud(strings.NewReader(bad)); !errors.Is(err, ErrNoCloud) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// Without an export, unknown is said, and never counts as safe.
func TestCloudWithoutAnExport(t *testing.T) {
	t.Parallel()
	c := cloudShop().judge(nil)
	if c.Read || len(c.Access) != 5 || slices.ContainsFunc(c.Access, func(a CloudAccess) bool { return a.Known }) {
		t.Errorf("%+v", c)
	}
	if got := nodeRoles("- rolearn: arn:a\n  groups: [system:bootstrappers, system:nodes]\n- rolearn: arn:b\n  groups: [system:masters]\n"); !slices.Equal(got, []string{"arn:a"}) {
		t.Error(got)
	}
	for id, want := range map[string]string{"aws:///eu-west-1a/i-1": amazon + "|", "gce://acme/europe-west4-a/n": google + "|acme", "azure:///subscriptions/s-1/resourceGroups/x": azure + "|s-1", "kind://docker/x": "|", "": "|"} {
		if got := cloudOf(id) + "|" + projectOf(id); got != want {
			t.Errorf("%s: %s", id, got)
		}
	}
}

func TestCloudKeys(t *testing.T) {
	t.Parallel()
	const secret = `, volumes: [{name: k, secret: {secretName: k}}, {name: m, configMap: {name: m}}]`
	for spec, want := range map[string]string{
		`{containers: [{name: a, image: x, env: [{name: AWS_SECRET_ACCESS_KEY, valueFrom: {secretKeyRef: {name: a, key: b}}}]}]}`:                                                                      amazon,
		`{containers: [{name: a, image: x, env: [{name: GOOGLE_APPLICATION_CREDENTIALS, value: /key/key.json}], volumeMounts: [{name: k, mountPath: /key}]}]` + secret + `}`:                           google,
		`{containers: [{name: a, image: x, env: [{name: GOOGLE_APPLICATION_CREDENTIALS, value: /key/key.json}], volumeMounts: [{name: m, mountPath: /key}, {name: k, mountPath: /k}]}]` + secret + `}`: "",
		`{containers: [{name: a, image: x, volumeMounts: [{name: k, mountPath: /root/.aws/}]}]` + secret + `}`:                                                                                         amazon,
		`{containers: [{name: a, image: x, env: [{name: AWS_REGION, value: x}]}]}`:                                                                                                                     "",
	} {
		got := ""
		for _, a := range cloudKeys(aiPod(t, spec, nil)) {
			got += a.Cloud
		}
		if got != want {
			t.Errorf("%s: %q", spec, got)
		}
	}
}

// Amazon's agent answers on the node, at an address that "Deny by default" closes. Apps that use it must keep it.
func TestPodIdentityStaysOpen(t *testing.T) {
	t.Parallel()
	env := func(v string) corev1.Pod {
		return corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{{Env: []corev1.EnvVar{{Name: "AWS_CONTAINER_CREDENTIALS_FULL_URI", Value: v}}}}}}
	}
	if !usesPodIdentity(env("http://169.254.170.23/v1/credentials")) || !usesPodIdentity(env("http://[fd00:ec2::23]/v1/credentials")) || usesPodIdentity(env("http://localhost/x")) {
		t.Error("only Amazon's agent counts")
	}
	n := toolNetwork()
	n.podIdentity["shop"] = true
	for ns, want := range map[string]bool{"shop": true, "else": false} {
		for _, byApp := range []bool{false, true} {
			_, p := n.exits(ns, false, byApp)
			b, _ := json.Marshal(p)
			if strings.Contains(string(b), podIdentityAddress) != want || strings.Contains(string(b), cloudAddress+"/32\"}") {
				t.Errorf("%s: %s", ns, b)
			}
		}
	}
}
