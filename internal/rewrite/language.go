package rewrite

import (
	"fmt"
	"reflect"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
	"github.com/google/cel-go/ext"
	"k8s.io/apimachinery/pkg/api/resource"
)

// amount is a quantity, such as 1Gi, in CEL.
type amount struct{ resource.Quantity }

var amountType = cel.OpaqueType("kubernetes.Quantity")

// ConvertToNative is never needed: an amount only gets compared.
func (a amount) ConvertToNative(t reflect.Type) (any, error) {
	return nil, fmt.Errorf("an amount can't become a %s", t)
}

// ConvertToType only knows what type an amount is.
func (a amount) ConvertToType(t ref.Type) ref.Val {
	if t == types.TypeType {
		return amountType
	}
	return types.NewErr("an amount can't become a %s", t.TypeName())
}

// Type tells CEL that this is an amount.
func (a amount) Type() ref.Type { return amountType }

// Value is the amount in Go.
func (a amount) Value() any { return a.Quantity }

// Equal compares by size, so 1Gi is 1024Mi.
func (a amount) Equal(v ref.Val) ref.Val {
	b, ok := v.(amount)
	return types.Bool(ok && a.Cmp(b.Quantity) == 0)
}

// Language is the part of CEL, as Kyverno has it, that rewritten policies use. With it, their expressions can
// be tried on objects without a cluster. More options can be added.
func Language(more ...cel.EnvOption) (*cel.Env, error) {
	compare := func(name string, says func(int) ref.Val, result *cel.Type) cel.EnvOption {
		return cel.Function(name, cel.MemberOverload("quantity_"+name, []*cel.Type{amountType, amountType}, result, cel.BinaryBinding(func(a, b ref.Val) ref.Val {
			x, y := a.(amount), b.(amount)
			return says(x.Cmp(y.Quantity))
		})))
	}
	dyn := cel.DynType
	return cel.NewEnv(append([]cel.EnvOption{
		cel.OptionalTypes(), ext.Strings(), ext.Lists(),
		cel.Variable("object", dyn), cel.Variable("oldObject", dyn), cel.Variable("request", dyn), cel.Variable("namespaceObject", dyn),
		cel.Variable("variables", cel.MapType(cel.StringType, dyn)),
		cel.Function("isQuantity", cel.Overload("is_quantity", []*cel.Type{cel.StringType}, cel.BoolType, cel.UnaryBinding(func(v ref.Val) ref.Val {
			return types.Bool(isQuantity(v.Value().(string)))
		}))),
		cel.Function("quantity", cel.Overload("to_quantity", []*cel.Type{cel.StringType}, amountType, cel.UnaryBinding(func(v ref.Val) ref.Val {
			q, err := resource.ParseQuantity(v.Value().(string))
			if err != nil {
				return types.WrapErr(err)
			}
			return amount{q}
		}))),
		compare("compareTo", func(i int) ref.Val { return types.Int(i) }, cel.IntType),
		compare("isGreaterThan", func(i int) ref.Val { return types.Bool(i > 0) }, cel.BoolType),
		compare("isLessThan", func(i int) ref.Val { return types.Bool(i < 0) }, cel.BoolType),
	}, more...)...)
}

// Trial tries policies on objects, the way that Kyverno would.
type Trial struct {
	env      *cel.Env
	programs map[string]cel.Program
}

// NewTrial makes one. It isn't for use by several goroutines at once.
func NewTrial() (*Trial, error) {
	env, err := Language()
	return &Trial{env, map[string]cel.Program{}}, err
}

// yes works out an expression that must be true or false. Each is prepared once.
func (t *Trial) yes(expression string, in map[string]any) (bool, error) {
	p := t.programs[expression]
	if p == nil {
		ast, iss := t.env.Compile(expression)
		if iss.Err() != nil {
			return false, iss.Err()
		}
		var err error
		if p, err = t.env.Program(ast); err != nil {
			return false, err
		}
		t.programs[expression] = p
	}
	v, _, err := p.Eval(in)
	if err != nil {
		return false, err
	}
	b, ok := v.Value().(bool)
	if !ok {
		return false, cannot("an expression that isn't true or false")
	}
	return b, nil
}

// Refuses says whether a policy would refuse a new object, and with what message. An error means that this
// can't be known here, for example because the policy asks who makes the object.
func (t *Trial) Refuses(policy, obj, namespace map[string]any) (bool, string, error) {
	spec := object(policy["spec"])
	if spec["variables"] != nil {
		return false, "", cannot("variables")
	}
	meta := object(obj["metadata"])
	in := map[string]any{"object": obj, "oldObject": nil, "namespaceObject": namespace, "variables": map[string]any{},
		"request": map[string]any{"operation": "CREATE", "name": text(meta["name"]), "namespace": text(meta["namespace"])}}
	for _, m := range anyList(spec["matchConditions"]) {
		if ok, err := t.yes(text(object(m)["expression"]), in); err != nil || !ok {
			return false, "", err
		}
	}
	for _, v := range anyList(spec["validations"]) {
		if ok, err := t.yes(text(object(v)["expression"]), in); err != nil {
			return false, "", err
		} else if !ok {
			return true, text(object(v)["message"]), nil
		}
	}
	return false, "", nil
}
