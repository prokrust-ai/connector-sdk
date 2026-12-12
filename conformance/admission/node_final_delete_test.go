package admission

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/google/cel-go/cel"
)

// Build self-contained examples. Each Pod has a distinct node, name and UID.
func finalDeleteFixture(index int) object {
	uid := func(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }
	node := fmt.Sprintf("fixture-node-%d", index)
	owner := "connector-" + uid(3) + "-abc123456"
	pod := fmt.Sprintf("%s-pod0%d", owner, index)
	request := object{
		"name": pod, "namespace": "workspace", "operation": "DELETE",
		"resource": object{"group": "", "version": "v1", "resource": "pods"},
		"options":  object{"kind": "DeleteOptions", "gracePeriodSeconds": 0, "preconditions": object{"uid": uid(10 + index)}},
		"userInfo": object{"username": "system:node:" + node, "groups": []string{"system:nodes", "system:authenticated"}},
	}
	old := object{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": object{
			"name": pod, "namespace": "workspace", "uid": uid(10 + index), "deletionTimestamp": "2026-01-01T00:00:00Z",
			"labels":          object{"prokrust.ai/connector-installation-uid": uid(1), "prokrust.ai/connector-workspace-uid": uid(2), "prokrust.ai/connector-uid": uid(3)},
			"ownerReferences": []any{object{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": owner, "uid": uid(4), "controller": true, "blockOwnerDeletion": true}},
		},
		"spec":   object{"nodeName": node},
		"status": object{"phase": "Succeeded"},
	}
	return object{"request": request, "object": nil, "oldObject": old}
}

func TestFinalDeleteFixture(t *testing.T) {
	for _, index := range []int{1, 2} {
		fixture := finalDeleteFixture(index)
		request := fixture["request"].(object)
		old := fixture["oldObject"].(object)
		options := request["options"].(object)
		if request["userInfo"].(object)["username"] != "system:node:"+old["spec"].(object)["nodeName"].(string) ||
			options["gracePeriodSeconds"] != 0 ||
			options["preconditions"].(object)["uid"] != old["metadata"].(object)["uid"] {
			t.Fatal("invalid node or Pod precondition")
		}
	}
}
func cloneFinalDelete(t *testing.T, value object) object {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var result object
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestOwnNodeFinalPodDelete(t *testing.T) {
	env, err := cel.NewEnv(cel.Variable("request", cel.DynType), cel.Variable("object", cel.DynType), cel.Variable("oldObject", cel.DynType))
	if err != nil {
		t.Fatal(err)
	}
	for _, provider := range providers(t) {
		t.Run(provider, func(t *testing.T) {
			policies := render(t, provider, "--set-string", "runtimeServiceAccountName=prokrust-connector-runtime-"+provider)
			var expression string
			for _, policy := range policies {
				if strings.HasSuffix(policy.Metadata.Name, "-roots") {
					expression = policy.Spec.Validations[0].Expression
				}
			}
			if expression == "" {
				t.Fatal("root policy missing")
			}
			ast, issues := env.Compile(expression)
			if issues.Err() != nil {
				t.Fatal(issues.Err())
			}
			program, err := env.Program(ast)
			if err != nil {
				t.Fatal(err)
			}
			verify := func(t *testing.T, activation object, want bool) {
				t.Helper()
				result, _, err := program.Eval(activation)
				allowed := err == nil && result.Value() == true
				if allowed != want {
					t.Fatalf("root allowed=%v want=%v (CEL error=%v)", allowed, want, err)
				}
			}

			for _, index := range []int{1, 2} {
				t.Run(fmt.Sprintf("pod-%d", index), func(t *testing.T) { verify(t, finalDeleteFixture(index), true) })
			}
			cases := []struct {
				name    string
				mutate  func(object)
				allowed bool
			}{
				{"failed-terminal", func(a object) { a["oldObject"].(map[string]any)["status"].(map[string]any)["phase"] = "Failed" }, true},
				{"empty-subresource", func(a object) { a["request"].(map[string]any)["subResource"] = "" }, true},
				{"wrong-node", func(a object) {
					a["request"].(map[string]any)["userInfo"].(map[string]any)["username"] = "system:node:other-node"
				}, false},
				{"empty-node", func(a object) { a["oldObject"].(map[string]any)["spec"].(map[string]any)["nodeName"] = "" }, false},
				{"spoofed-node-groups", func(a object) {
					a["request"].(map[string]any)["userInfo"].(map[string]any)["username"] = "untrusted-user"
				}, false},
				{"missing-node-group", func(a object) {
					a["request"].(map[string]any)["userInfo"].(map[string]any)["groups"] = []string{"system:authenticated"}
				}, false},
				{"missing-authenticated-group", func(a object) {
					a["request"].(map[string]any)["userInfo"].(map[string]any)["groups"] = []string{"system:nodes"}
				}, false},
				{"missing-groups", func(a object) { delete(a["request"].(map[string]any)["userInfo"].(map[string]any), "groups") }, false},
				{"active-pod", func(a object) { a["oldObject"].(map[string]any)["status"].(map[string]any)["phase"] = "Running" }, false},
				{"pending-pod", func(a object) { a["oldObject"].(map[string]any)["status"].(map[string]any)["phase"] = "Pending" }, false},
				{"not-deleting", func(a object) {
					delete(a["oldObject"].(map[string]any)["metadata"].(map[string]any), "deletionTimestamp")
				}, false},
				{"null-deletion", func(a object) {
					a["oldObject"].(map[string]any)["metadata"].(map[string]any)["deletionTimestamp"] = nil
				}, false},
				{"exec-subresource", func(a object) { a["request"].(map[string]any)["subResource"] = "exec" }, false},
				{"status-subresource", func(a object) { a["request"].(map[string]any)["subResource"] = "status" }, false},
				{"wrong-resource", func(a object) { a["request"].(map[string]any)["resource"].(map[string]any)["resource"] = "secrets" }, false},
				{"wrong-api-group", func(a object) { a["request"].(map[string]any)["resource"].(map[string]any)["group"] = "apps" }, false},
				{"wrong-api-version", func(a object) { a["request"].(map[string]any)["resource"].(map[string]any)["version"] = "v2" }, false},
				{"wrong-object-kind", func(a object) { a["oldObject"].(map[string]any)["kind"] = "Secret" }, false},
				{"wrong-object-version", func(a object) { a["oldObject"].(map[string]any)["apiVersion"] = "v2" }, false},
				{"null-old-object", func(a object) { a["oldObject"] = nil }, false},
				{"future-update", func(a object) {
					a["request"].(map[string]any)["operation"] = "UPDATE"
					a["object"] = cloneFinalDelete(t, a["oldObject"].(map[string]any))
				}, false},
				{"create", func(a object) { a["request"].(map[string]any)["operation"] = "CREATE" }, false},
				{"connect", func(a object) { a["request"].(map[string]any)["operation"] = "CONNECT" }, false},
				{"missing-managed-label", func(a object) {
					delete(a["oldObject"].(map[string]any)["metadata"].(map[string]any)["labels"].(map[string]any), "prokrust.ai/connector-workspace-uid")
				}, false},
				{"malformed-managed-uid", func(a object) {
					a["oldObject"].(map[string]any)["metadata"].(map[string]any)["labels"].(map[string]any)["prokrust.ai/connector-uid"] = "untrusted"
				}, false},
				{"request-name-substitution", func(a object) { a["request"].(map[string]any)["name"] = "connector-other" }, false},
				{"no-controller", func(a object) {
					a["oldObject"].(map[string]any)["metadata"].(map[string]any)["ownerReferences"] = []any{}
				}, false},
				{"extra-owner", func(a object) {
					m := a["oldObject"].(map[string]any)["metadata"].(map[string]any)
					owners := m["ownerReferences"].([]any)
					m["ownerReferences"] = append(owners, owners[0])
				}, false},
				{"wrong-controller-kind", func(a object) {
					a["oldObject"].(map[string]any)["metadata"].(map[string]any)["ownerReferences"].([]any)[0].(map[string]any)["kind"] = "Deployment"
				}, false},
				{"wrong-controller-uid", func(a object) {
					a["oldObject"].(map[string]any)["metadata"].(map[string]any)["ownerReferences"].([]any)[0].(map[string]any)["uid"] = "untrusted"
				}, false},
				{"noncontrolling-owner", func(a object) {
					a["oldObject"].(map[string]any)["metadata"].(map[string]any)["ownerReferences"].([]any)[0].(map[string]any)["controller"] = false
				}, false},
				{"nonblocking-owner", func(a object) {
					a["oldObject"].(map[string]any)["metadata"].(map[string]any)["ownerReferences"].([]any)[0].(map[string]any)["blockOwnerDeletion"] = false
				}, false},
				{"unrelated-owner-name", func(a object) {
					a["oldObject"].(map[string]any)["metadata"].(map[string]any)["ownerReferences"].([]any)[0].(map[string]any)["name"] = "connector-unrelated"
				}, false},
			}
			for _, test := range cases {
				t.Run(test.name, func(t *testing.T) {
					activation := finalDeleteFixture(1)
					test.mutate(activation)
					verify(t, activation, test.allowed)
				})
			}
		})
	}
}
