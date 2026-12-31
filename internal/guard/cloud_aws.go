package guard

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
)

// many is a text or a list of texts. Amazon's policies allow both.
type many []string

// UnmarshalJSON reads either form.
func (m *many) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		*m = many{s}
		return nil
	}
	return json.Unmarshal(b, (*[]string)(m))
}

// awsPrincipal is who a statement is for: "*", or lists by kind, such as Federated.
type awsPrincipal map[string]many

// UnmarshalJSON reads either form.
func (p *awsPrincipal) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		*p = awsPrincipal{"AWS": {s}}
		return nil
	}
	return json.Unmarshal(b, (*map[string]many)(p))
}

// awsStatement is one rule of a policy.
type awsStatement struct {
	Effect      string
	Principal   awsPrincipal
	Action      many
	NotAction   many
	Resource    many
	NotResource many
	Condition   map[string]map[string]json.RawMessage
}

// awsPolicy is a policy's text.
type awsPolicy []awsStatement

// UnmarshalJSON reads a policy as an object, or the way Amazon's API sends it: as a text with % signs. One statement
// may stand there without a list.
func (p *awsPolicy) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		if plain, err := url.PathUnescape(s); err == nil && !strings.HasPrefix(strings.TrimSpace(s), "{") {
			s = plain
		}
		b = []byte(s)
	}
	var doc struct{ Statement json.RawMessage }
	if err := json.Unmarshal(b, &doc); err != nil {
		return err
	}
	if len(doc.Statement) == 0 {
		return nil
	}
	if doc.Statement[0] == '{' {
		var one awsStatement
		err := json.Unmarshal(doc.Statement, &one)
		*p = awsPolicy{one}
		return err
	}
	return json.Unmarshal(doc.Statement, (*[]awsStatement)(p))
}

// awsRole is a role in the export of an account.
type awsRole struct {
	Name     string    `json:"RoleName"`
	Arn      string    `json:"Arn"`
	Trust    awsPolicy `json:"AssumeRolePolicyDocument"`
	Inline   []awsDoc  `json:"RolePolicyList"`
	Attached []struct {
		Arn string `json:"PolicyArn"`
	} `json:"AttachedManagedPolicies"`
	Boundary struct {
		Arn string `json:"PermissionsBoundaryArn"`
	} `json:"PermissionsBoundary"`
}

// awsDoc is a policy inside a role.
type awsDoc struct {
	Document awsPolicy `json:"PolicyDocument"`
}

// awsAccount is what "aws iam get-account-authorization-details" writes, as far as we need it.
type awsAccount struct {
	Roles    []awsRole `json:"RoleDetailList"`
	Policies []struct {
		Arn      string `json:"Arn"`
		Versions []struct {
			Document awsPolicy `json:"Document"`
			Default  bool      `json:"IsDefaultVersion"`
		} `json:"PolicyVersionList"`
	} `json:"Policies"`
}

// awsAssociation gives a role to an account by EKS Pod Identity. It's only in Amazon's API, not in the cluster.
type awsAssociation struct {
	Namespace string `json:"namespace"`
	Account   string `json:"serviceAccount"`
	Role      string `json:"roleArn"`
	Target    string `json:"targetRoleArn"`
	Policy    string `json:"policy"`
}

// glob matches a text with a pattern of Amazon's: * is any text, and ? is any letter.
func glob(pattern, s string) bool {
	p, i, star, mark := 0, 0, -1, 0
	for i < len(s) {
		switch {
		case p < len(pattern) && pattern[p] == '*':
			star, mark = p, i
			p++
		case p < len(pattern) && (pattern[p] == '?' || pattern[p] == s[i]):
			p++
			i++
		case star >= 0:
			mark++
			p, i = star+1, mark
		default:
			return false
		}
	}
	return strings.Trim(pattern[p:], "*") == ""
}

// covers tells whether a pattern takes in a thing that nobody would have named. If so, it takes in all of that kind.
// All of one account counts as all. So does all of one region, if region says so.
func covers(pattern, thing string, region bool) bool {
	p, t := strings.SplitN(pattern, ":", 6), strings.SplitN(thing, ":", 6)
	if len(p) == 6 && len(t) == 6 {
		for _, i := range []int{1, 3, 4} {
			if (i != 3 || region) && !strings.ContainsAny(p[i], "*?") {
				t[i] = p[i]
			}
		}
		thing = strings.Join(t, ":")
	}
	return glob(pattern, thing)
}

// about tells whether a statement is about this action on this thing.
func (s awsStatement) about(action, thing string, region bool) bool {
	named := func(l many) bool {
		return slices.ContainsFunc(l, func(a string) bool { return glob(strings.ToLower(a), strings.ToLower(action)) })
	}
	if len(s.NotAction) > 0 == named(slices.Concat(s.Action, s.NotAction)) {
		return false
	}
	if len(s.NotResource) > 0 {
		return !slices.ContainsFunc(s.NotResource, func(r string) bool { return covers(r, thing, false) })
	}
	return slices.ContainsFunc(s.Resource, func(r string) bool { return covers(r, thing, region) })
}

// may tells whether a policy allows an action on a thing, and whether that's tied to a condition. A refusal wins, but
// one with a condition may not apply, so we don't count on it.
func (p awsPolicy) may(action, thing string) (ok, conditional bool) {
	conditional = true
	for _, s := range p {
		switch {
		case s.Effect == "Deny" && len(s.Condition) == 0 && s.about(action, thing, false):
			return false, false
		case s.Effect == "Allow" && s.about(action, thing, true):
			ok, conditional = true, conditional && len(s.Condition) > 0
		}
	}
	return ok, ok && conditional
}

// awsDanger is something that helps an attacker if it's allowed on everything of its kind.
type awsDanger struct {
	text    string
	actions []string
	thing   string // one that nobody would have named
}

const awsProbe = "diamondkube-looks-whether-this-is-allowed"

var awsDangers = []awsDanger{
	{"Give itself, or anyone, more rights", []string{"iam:AttachRolePolicy", "iam:PutRolePolicy", "iam:UpdateAssumeRolePolicy"}, "arn:aws:iam::1:role/" + awsProbe},
	{"Give itself, or anyone, more rights", []string{"iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"}, "arn:aws:iam::1:policy/" + awsProbe},
	{"Give itself, or anyone, more rights", []string{"iam:AttachUserPolicy", "iam:PutUserPolicy", "iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile"}, "arn:aws:iam::1:user/" + awsProbe},
	{"Start things with any role, and so use that role", []string{"iam:PassRole"}, "arn:aws:iam::1:role/" + awsProbe},
	{"Take any role that lets it in", []string{"sts:AssumeRole"}, "arn:aws:iam::1:role/" + awsProbe},
	{"Read every secret in Secrets Manager", []string{"secretsmanager:GetSecretValue"}, "arn:aws:secretsmanager:x:1:secret:" + awsProbe},
	{"Read every parameter in Systems Manager, where many keep secrets", []string{"ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath"}, "arn:aws:ssm:x:1:parameter/" + awsProbe},
	{"Decrypt with every key", []string{"kms:Decrypt"}, "arn:aws:kms:x:1:key/" + awsProbe},
	{"Read the files in every bucket", []string{"s3:GetObject"}, "arn:aws:s3:::" + awsProbe + "/" + awsProbe},
	{"Change or delete the files in every bucket", []string{"s3:PutObject", "s3:DeleteObject"}, "arn:aws:s3:::" + awsProbe + "/" + awsProbe},
	{"Read every table in DynamoDB", []string{"dynamodb:GetItem", "dynamodb:Scan", "dynamodb:Query"}, "arn:aws:dynamodb:x:1:table/" + awsProbe},
	{"Run commands on every machine", []string{"ssm:SendCommand", "ssm:StartSession"}, "arn:aws:ec2:x:1:instance/" + awsProbe},
	{"Change every function's code", []string{"lambda:UpdateFunctionCode"}, "arn:aws:lambda:x:1:function:" + awsProbe},
	{"Open Kubernetes clusters for anyone", []string{"eks:CreateAccessEntry", "eks:AssociateAccessPolicy"}, "arn:aws:eks:x:1:cluster/" + awsProbe},
}

// policy finds a managed policy's text.
func (a *awsAccount) policy(arn string) (awsPolicy, bool) {
	for _, p := range a.Policies {
		if p.Arn != arn {
			continue
		}
		for _, v := range p.Versions {
			if v.Default {
				return v.Document, true
			}
		}
	}
	return nil, false
}

// role finds a role by its ARN. The old list of nodes leaves out the path of a role.
func (a *awsAccount) role(arn string) *awsRole {
	for i, r := range a.Roles {
		if r.Arn == arn {
			return &a.Roles[i]
		}
	}
	head, name, _ := strings.Cut(arn, ":role/")
	for i, r := range a.Roles {
		if r.Name == name && strings.HasPrefix(r.Arn, head+":role/") {
			return &a.Roles[i]
		}
	}
	return nil
}

// allows says what a role may do: all of it in short, and what of that helps an attacker. limits are policies that
// must allow it too.
func (a *awsAccount) allows(r *awsRole, limits ...awsPolicy) (may, dangerous, unsure []string) {
	var all awsPolicy
	for _, p := range r.Inline {
		all = append(all, p.Document...)
	}
	for _, p := range r.Attached {
		if doc, ok := a.policy(p.Arn); ok {
			all = append(all, doc...)
		} else {
			unsure = append(unsure, "The export doesn't have the policy "+p.Arn+", so this may be incomplete.")
		}
	}
	if arn := r.Boundary.Arn; arn != "" {
		if doc, ok := a.policy(arn); ok {
			limits = append(limits, doc)
		} else {
			unsure = append(unsure, "Its rights end at the boundary "+arn+", which the export doesn't have. So it may do less than this.")
		}
	}
	can := func(action, thing string) (bool, bool) {
		ok, conditional := all.may(action, thing)
		for _, l := range limits {
			within, tied := l.may(action, thing)
			ok, conditional = ok && within, conditional || tied
		}
		return ok, conditional
	}
	for _, s := range all {
		if s.Effect == "Allow" {
			may = append(may, s.String())
		}
	}
	note := func(text string, conditional bool) {
		if conditional {
			text += " (under a condition)"
		}
		if !slices.Contains(dangerous, text) {
			dangerous = append(dangerous, text)
		}
	}
	// A service that doesn't exist: only a star can allow this.
	if ok, conditional := can("diamondkube:Look", "arn:aws:diamondkube:x:1:"+awsProbe); ok {
		if rights, _ := can("iam:PutRolePolicy", "arn:aws:iam::1:role/"+awsProbe); rights {
			note("Do anything in your cloud account", conditional)
			return may, dangerous, unsure
		}
		note("Do almost anything in your cloud account", conditional)
	}
	for _, d := range awsDangers {
		for _, action := range d.actions {
			if ok, conditional := can(action, d.thing); ok {
				note(d.text, conditional)
				break
			}
		}
	}
	return may, dangerous, unsure
}

// String says a statement in short.
func (s awsStatement) String() string {
	few := func(l many) string {
		if len(l) > 6 {
			return strings.Join(l[:6], ", ") + fmt.Sprintf(" and %d more", len(l)-6)
		}
		return strings.Join(l, ", ")
	}
	what, on := few(s.Action), few(s.Resource)
	if len(s.NotAction) > 0 {
		what = "everything except " + few(s.NotAction)
	}
	if len(s.NotResource) > 0 {
		on = "everything except " + few(s.NotResource)
	}
	if on == "*" {
		on = "everything"
	}
	if len(s.Condition) > 0 {
		on += ", under a condition"
	}
	return what + " on " + on
}

// subject is who may take a role: one account of Kubernetes, or a pattern.
type subject struct {
	text  string
	exact bool
}

// takes tells whether this lets an account in.
func (s subject) takes(sub string) bool {
	return s.exact && s.text == sub || !s.exact && glob(s.text, sub)
}

// everyone tells whether that's any account in the cluster.
func (s subject) everyone() bool {
	return s.takes("system:serviceaccount:" + awsProbe + ":" + awsProbe)
}

// trusts lists which accounts of a cluster may take a role by themselves. issuer is that cluster's own name at Amazon,
// or empty if we don't know it.
func (r *awsRole) trusts(issuer string) (out []subject) {
	for _, s := range r.Trust {
		if s.Effect != "Allow" || !slices.ContainsFunc(s.Action, func(a string) bool { return glob(strings.ToLower(a), "sts:assumerolewithwebidentity") }) {
			continue
		}
		if !slices.ContainsFunc(s.Principal["Federated"], func(p string) bool {
			_, at, ok := strings.Cut(p, ":oidc-provider/")
			return ok && (at == issuer || issuer == "" && strings.Contains(at, "/id/"))
		}) {
			continue
		}
		var named []subject
		for _, op := range slices.Sorted(maps.Keys(s.Condition)) {
			kind := strings.TrimSuffix(op[strings.LastIndex(op, ":")+1:], "IfExists")
			if kind != "StringEquals" && kind != "StringLike" {
				continue
			}
			for key, raw := range s.Condition[op] {
				var l many
				if strings.HasSuffix(key, ":sub") && json.Unmarshal(raw, &l) == nil {
					for _, x := range l {
						named = append(named, subject{x, kind == "StringEquals"})
					}
				}
			}
		}
		if named == nil {
			named = []subject{{"*", false}}
		}
		out = append(out, named...)
	}
	return out
}
