package admission

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/cel-go/cel"
	"gopkg.in/yaml.v3"
)

const installation = "policy-test"
const runtimeAccount = "prokrust-connector-runtime"
const tlsSecret = "connector-example-tls"
const artifactBinding = "connector-example-binding"

type resourceRule struct {
	APIGroups   []string `yaml:"apiGroups"`
	APIVersions []string `yaml:"apiVersions"`
	Operations  []string
	Resources   []string
}

type admissionPolicy struct {
	Kind     string
	Metadata struct{ Name string }
	Spec     struct {
		MatchConstraints struct {
			ResourceRules []resourceRule `yaml:"resourceRules"`
		} `yaml:"matchConstraints"`
		Variables   []struct{ Name, Expression string }
		Validations []struct{ Expression string }
	}
}

type object = map[string]any

type request struct {
	name, group, resource, operation, username string
	groups                                     []string
	new, old                                   object
	allowed                                    bool
	// AdmissionRequest omits empty optional fields in real API-server JSON.
	explicitEmptySubresource, omitSubresource bool
	omitGroups, omitUsername                  bool
}

func providers(t *testing.T) []string {
	t.Helper()
	supported := []string{"synthetic", "github", "snowflake", "databricks", "postgres", "adls", "redshift", "s3", "gcs", "bigquery", "iceberg", "paimon"}
	if provider := os.Getenv("PROKRUST_CONNECTOR_PROVIDER"); provider != "" {
		if !slices.Contains(supported, provider) {
			t.Fatalf("unsupported provider %q", provider)
		}
		return []string{provider}
	}
	return supported
}

func render(t *testing.T, provider string, overrides ...string) []admissionPolicy {
	t.Helper()
	root := os.Getenv("PROKRUST_CONNECTOR_CHARTS_ROOT")
	if root == "" {
		root = filepath.Join("..", "..", "..")
	}
	// Render the provider's actual admission templates independently of
	// image and descriptor packaging, which the provider checks separately.
	source := filepath.Join(root, "connector-"+provider, "charts", "connector-"+provider)
	chart := t.TempDir()
	if err := os.Mkdir(filepath.Join(chart, "templates"), 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Chart.yaml", "values.yaml", "values.schema.json", "templates/_helpers.tpl", "templates/protection.yaml"} {
		data, err := os.ReadFile(filepath.Join(source, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(chart, name), data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	digest := "sha256:" + strings.Repeat("1", 64)
	args := []string{
		"template", "provider", chart, "--namespace", installation,
		"--set-string", "controllerImage=registry.invalid/controller@" + digest,
		"--set-string", "runtimeImage=registry.invalid/runtime@" + digest,
		"--set-string", "descriptorDigest=" + digest,
	}
	cmd := exec.Command("helm", append(args, overrides...)...)
	manifest, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("rendering %s: %v\n%s", chart, err, manifest)
	}
	return policiesFrom(t, bytes.NewReader(manifest))
}

func policiesFrom(t *testing.T, manifest io.Reader) []admissionPolicy {
	t.Helper()
	var policies []admissionPolicy
	decoder := yaml.NewDecoder(manifest)
	for {
		var policy admissionPolicy
		err := decoder.Decode(&policy)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if policy.Kind == "ValidatingAdmissionPolicy" {
			policies = append(policies, policy)
		}
	}
	if len(policies) == 0 {
		t.Fatal("chart rendered no admission policies")
	}
	return policies
}

func evaluate(t *testing.T, env *cel.Env, expression string, activation object) any {
	t.Helper()
	ast, issues := env.Compile(expression)
	if issues.Err() != nil {
		t.Fatal(issues.Err())
	}
	program, err := env.Program(ast)
	if err != nil {
		t.Fatal(err)
	}
	value, _, err := program.Eval(activation)
	if err != nil {
		t.Fatal(err)
	}
	return value.Value()
}

func admit(t *testing.T, policies []admissionPolicy, test request) (int, bool) {
	t.Helper()
	env, err := cel.NewEnv(
		cel.Variable("request", cel.DynType),
		cel.Variable("object", cel.DynType),
		cel.Variable("oldObject", cel.DynType),
		cel.Variable("variables", cel.DynType),
	)
	if err != nil {
		t.Fatal(err)
	}
	resource, subresource, _ := strings.Cut(test.resource, "/")
	version := "v1"
	if strings.HasSuffix(resource, "connections") {
		version = "v1beta1"
	}
	info := object{
		"username": test.username,
		"groups":   append([]string{"system:authenticated"}, test.groups...),
	}
	if test.omitGroups {
		delete(info, "groups")
	}
	if test.omitUsername {
		delete(info, "username")
	}
	admission := object{
		"name":      test.name,
		"operation": test.operation,
		"resource":  object{"group": test.group, "version": version, "resource": resource},
		"userInfo":  info,
	}
	if !test.omitSubresource && (subresource != "" || test.explicitEmptySubresource) {
		admission["subResource"] = subresource
	}
	var previous any
	if test.old != nil {
		previous = test.old
	}
	matched, allowed := 0, true
	for _, policy := range policies {
		applies := slices.ContainsFunc(policy.Spec.MatchConstraints.ResourceRules,
			func(rule resourceRule) bool {
				return slices.Contains(rule.APIGroups, test.group) &&
					slices.Contains(rule.APIVersions, version) &&
					slices.Contains(rule.Resources, test.resource) &&
					slices.Contains(rule.Operations, test.operation)
			})
		if !applies {
			continue
		}
		matched++
		variables := object{}
		activation := object{"request": admission, "object": test.new, "oldObject": previous, "variables": variables}
		for _, variable := range policy.Spec.Variables {
			variables[variable.Name] = evaluate(t, env, variable.Expression, activation)
		}
		for _, validation := range policy.Spec.Validations {
			if evaluate(t, env, validation.Expression, activation) != true {
				allowed = false
			}
		}
	}
	return matched, allowed
}

func podSpec(serviceAccount string, secret string) object {
	spec := object{
		"serviceAccountName": serviceAccount,
		"containers":         []object{{"name": "app", "image": "busybox"}},
	}
	if secret != "" {
		spec["volumes"] = []object{{"name": "binding", "secret": object{"secretName": secret}}}
	}
	return spec
}

func template(spec object) object {
	return object{"metadata": object{"labels": object{"app": "fixture"}}, "spec": spec}
}

func workload(name, resource string, spec object) object {
	body := object{"template": template(spec)}
	if resource == "cronjobs" {
		body = object{"jobTemplate": object{"spec": body}}
	}
	if resource == "pods" {
		body = spec
	}
	return object{"metadata": object{"name": name}, "spec": body}
}

func verify(t *testing.T, policies []admissionPolicy, test request) {
	t.Helper()
	matched, allowed := admit(t, policies, test)
	if matched == 0 {
		t.Fatalf("%s %s matched no policy", test.operation, test.resource)
	}
	if allowed != test.allowed {
		t.Fatalf("%s %s by %s allowed = %t, want %t", test.operation, test.resource, test.username, allowed, test.allowed)
	}
}

func TestRenderedConnectorPolicies(t *testing.T) {
	for _, provider := range providers(t) {
		t.Run(provider, func(t *testing.T) {
			policies := render(t, provider)
			// All standard paths which can hand a user template to a
			// controller-manager trusted by the policy.
			workloads := map[string]string{
				"pods": "", "replicationcontrollers": "",
				"deployments": "apps", "replicasets": "apps",
				"daemonsets": "apps", "statefulsets": "apps",
				"jobs": "batch", "cronjobs": "batch",
			}
			for resource, group := range workloads {
				for _, operation := range []string{"CREATE", "UPDATE"} {
					t.Run(resource+"/"+operation, func(t *testing.T) {
						base := request{
							name: "ordinary", group: group, resource: resource,
							operation: operation, username: "workspace-user",
						}
						if operation == "UPDATE" {
							base.old = workload(base.name, resource, podSpec("default", ""))
						}
						for _, attack := range []struct{ label, account, secret string }{
							{"service account", runtimeAccount, ""},
							{"TLS Secret", "default", tlsSecret},
						} {
							t.Run(attack.label, func(t *testing.T) {
								attempt := base
								attempt.new = workload(base.name, resource, podSpec(attack.account, attack.secret))
								verify(t, policies, attempt)
							})
						}
						base.new = workload(base.name, resource, podSpec("default", "ordinary-source-credentials"))
						base.allowed = true
						verify(t, policies, base)
					})
				}
			}

			regular := workload("ordinary", "pods", podSpec("default", ""))
			for _, test := range []struct {
				field, reference, name string
				allowed                bool
			}{
				{"env", "secretKeyRef", tlsSecret, false},
				{"env", "configMapKeyRef", artifactBinding, false},
				{"envFrom", "secretRef", tlsSecret, false},
				{"envFrom", "configMapRef", artifactBinding, false},
				{"env", "secretKeyRef", "ordinary-debug-settings", true},
				{"", "", "", true},
			} {
				t.Run(fmt.Sprintf("ephemeral/%s/%s/%s", test.field, test.reference, test.name), func(t *testing.T) {
					debug := object{"name": "debug", "image": "busybox"}
					switch test.field {
					case "env":
						debug["env"] = []object{{"name": "DEBUG_INPUT", "valueFrom": object{
							test.reference: object{"name": test.name, "key": "tls.key"},
						}}}
					case "envFrom":
						debug["envFrom"] = []object{{test.reference: object{"name": test.name}}}
					}
					spec := podSpec("default", "")
					spec["ephemeralContainers"] = []object{debug}
					verify(t, policies, request{
						name: "ordinary", resource: "pods/ephemeralcontainers", operation: "UPDATE",
						username: "workspace-user", old: regular, new: workload("ordinary", "pods", spec),
						allowed: test.allowed,
					})
				})
			}

			t.Run("trusted provider Deployment", func(t *testing.T) {
				deployment := workload("connector-example", "deployments", podSpec(runtimeAccount, tlsSecret))
				verify(t, policies, request{
					name: "connector-example", group: "apps", resource: "deployments", operation: "CREATE",
					username: "system:serviceaccount:" + installation + ":provider",
					groups:   []string{"system:serviceaccounts:" + installation},
					new:      deployment, allowed: true,
				})
			})
			t.Run("trusted platform control ConfigMap", func(t *testing.T) {
				control := object{"metadata": object{"name": "connector-example"}, "data": object{"mode": "Draining"}}
				verify(t, policies, request{
					name: "connector-example", resource: "configmaps", operation: "UPDATE",
					username: "system:serviceaccount:" + installation + ":operator",
					groups:   []string{"system:serviceaccounts:" + installation},
					new:      control, old: control, allowed: true,
				})
			})
			t.Run("trusted controller-manager Pod", func(t *testing.T) {
				pod := workload("connector-example-xyz", "pods", podSpec(runtimeAccount, tlsSecret))
				verify(t, policies, request{
					name: "connector-example-xyz", resource: "pods", operation: "CREATE",
					username: "system:kube-controller-manager", new: pod, allowed: true,
				})
			})
		})
	}
}

// Evaluate the actual Helm-rendered policy. No cluster credentials, token
// requests or emulated metadata service are used by this regression.
func TestRenderedNodeTokenAdmission(t *testing.T) {
	const audience = "prokrust-test.svc.id.goog"
	const account = "prokrust-connector-runtime-fixture"
	token := func(audiences ...string) object {
		return object{"metadata": object{"name": account}, "spec": object{"audiences": audiences}}
	}
	for _, provider := range providers(t) {
		t.Run(provider, func(t *testing.T) {
			base := request{
				name: account, resource: "serviceaccounts/token", operation: "CREATE",
				username: "system:node:fixture-node", groups: []string{"system:nodes"},
				new: token(audience), allowed: true,
			}
			configuredAccount := []string{"--set-string", "runtimeServiceAccountName=" + account}
			t.Run("default denies node minting", func(t *testing.T) {
				denied := base
				denied.allowed = false
				verify(t, render(t, provider, configuredAccount...), denied)
			})
			policies := render(t, provider, append(configuredAccount,
				"--set-string", "runtimeTokenAudiences[0]="+audience)...)
			cases := []struct {
				name string
				edit func(*request)
			}{
				{"trusted node workload-pool mint", func(*request) {}},
				{"ordinary caller", func(r *request) { r.username = "workspace-user"; r.groups = nil; r.allowed = false }},
				{"node username without node group", func(r *request) { r.groups = nil; r.allowed = false }},
				{"node group without node username", func(r *request) { r.username = "workspace-user"; r.allowed = false }},
				{"empty node name", func(r *request) { r.username = "system:node:"; r.allowed = false }},
				{"omitted node groups", func(r *request) { r.omitGroups = true; r.allowed = false }},
				{"omitted node username", func(r *request) { r.omitUsername = true; r.allowed = false }},
				{"omitted token subresource", func(r *request) { r.omitSubresource = true; r.allowed = false }},
				{"wrong audience", func(r *request) { r.new = token("https://kubernetes.default.svc"); r.allowed = false }},
				{"mixed audiences", func(r *request) { r.new = token(audience, "https://kubernetes.default.svc"); r.allowed = false }},
				{"empty audiences", func(r *request) { r.new = token(); r.allowed = false }},
				{"missing audiences", func(r *request) { r.new = object{"spec": object{}}; r.allowed = false }},
				{"other protected account", func(r *request) { r.name = "connector-other"; r.allowed = false }},
				{"token update", func(r *request) { r.operation = "UPDATE"; r.allowed = false }},
				{"token delete", func(r *request) { r.operation = "DELETE"; r.allowed = false }},
				{"account create", func(r *request) { r.resource = "serviceaccounts"; r.allowed = false }},
				{"account update", func(r *request) { r.resource = "serviceaccounts"; r.operation = "UPDATE"; r.allowed = false }},
				{"account delete", func(r *request) { r.resource = "serviceaccounts"; r.operation = "DELETE"; r.allowed = false }},
				{"node cannot change runtime Secret", func(r *request) {
					r.name = "connector-example-tls"
					r.resource = "secrets"
					r.new = object{"metadata": object{"name": r.name}}
					r.allowed = false
				}},
				{"node cannot change runtime Pod", func(r *request) {
					r.name = "connector-example"
					r.resource = "pods"
					r.new = workload(r.name, "pods", podSpec(account, tlsSecret))
					r.allowed = false
				}},
			}
			for _, test := range cases {
				t.Run(test.name, func(t *testing.T) {
					candidate := base
					test.edit(&candidate)
					verify(t, policies, candidate)
				})
			}
		})
	}
}

func TestRenderedOrdinaryConnectionAdmission(t *testing.T) {
	const finalizer = "prokrust.ai/connector-runtime"
	connection := func(finalizers ...string) object {
		metadata := object{"name": "lifecycle-fixture"}
		if finalizers != nil {
			metadata["finalizers"] = finalizers
		}
		return object{"metadata": metadata, "spec": object{}}
	}
	for _, provider := range providers(t) {
		t.Run(provider, func(t *testing.T) {
			policies := render(t, provider)
			group := map[string]string{
				"synthetic": "sources.prokrust.ai", "github": "sources.prokrust.ai",
				"snowflake": "sources.prokrust.ai", "databricks": "sources.prokrust.ai",
				"postgres": "sources.prokrust.ai",
				"adls":     "azure.sources.prokrust.ai",
				"redshift": "aws.sources.prokrust.ai",
				"s3":       "aws.sources.prokrust.ai",
				"bigquery": "google.sources.prokrust.ai", "gcs": "google.sources.prokrust.ai",
				"paimon": "apache.sources.prokrust.ai", "iceberg": "apache.sources.prokrust.ai",
			}[provider]
			for _, explicitEmpty := range []bool{false, true} {
				t.Run(fmt.Sprintf("empty-subresource-present=%t", explicitEmpty), func(t *testing.T) {
					base := request{
						name: "lifecycle-fixture", group: group,
						resource: provider + "connections", operation: "CREATE", username: "ordinary-admin",
						new: connection(), allowed: true, explicitEmptySubresource: explicitEmpty,
					}
					cases := []struct {
						name string
						edit func(*request)
					}{
						{"ordinary create", func(*request) {}},
						{"ordinary update", func(r *request) { r.operation = "UPDATE"; r.old = connection() }},
						{"ordinary update keeps runtime finalizer", func(r *request) { r.operation = "UPDATE"; r.old = connection(finalizer); r.new = connection(finalizer) }},
						{"ordinary unrelated finalizer", func(r *request) { r.new = connection("example.com/cleanup") }},
						{"create adds runtime finalizer", func(r *request) { r.new = connection(finalizer); r.allowed = false }},
						{"update adds runtime finalizer", func(r *request) {
							r.operation = "UPDATE"
							r.old = connection()
							r.new = connection(finalizer)
							r.allowed = false
						}},
						{"update removes runtime finalizer", func(r *request) { r.operation = "UPDATE"; r.old = connection(finalizer); r.allowed = false }},
						{"omitted identity fields are untrusted", func(r *request) { r.omitGroups = true; r.omitUsername = true }},
						{"omitted identity cannot remove finalizer", func(r *request) {
							r.operation = "UPDATE"
							r.old = connection(finalizer)
							r.omitGroups = true
							r.omitUsername = true
							r.allowed = false
						}},
						{"trusted provider adds finalizer", func(r *request) {
							r.username = "system:serviceaccount:" + installation + ":provider"
							r.groups = []string{"system:serviceaccounts:" + installation}
							r.new = connection(finalizer)
						}},
						{"node cannot remove runtime finalizer", func(r *request) {
							r.operation = "UPDATE"
							r.old = connection(finalizer)
							r.username = "system:node:worker"
							r.groups = []string{"system:nodes"}
							r.allowed = false
						}},
					}
					for _, test := range cases {
						t.Run(test.name, func(t *testing.T) {
							candidate := base
							test.edit(&candidate)
							verify(t, policies, candidate)
						})
					}
					t.Run("ordinary delete remains outside status policy", func(t *testing.T) {
						candidate := base
						candidate.operation, candidate.new, candidate.old = "DELETE", nil, connection(finalizer)
						matched, allowed := admit(t, policies, candidate)
						if matched != 0 || !allowed {
							t.Fatalf("ordinary connection DELETE changed: matched=%d allowed=%t", matched, allowed)
						}
					})
				})
			}
			for _, test := range []struct {
				name, username string
				groups         []string
				allowed        bool
			}{
				{"ordinary status update", "ordinary-admin", nil, false},
				{"trusted provider status update", "system:serviceaccount:" + installation + ":provider", []string{"system:serviceaccounts:" + installation}, true},
				{"node status update", "system:node:worker", []string{"system:nodes"}, false},
			} {
				t.Run(test.name, func(t *testing.T) {
					verify(t, policies, request{
						name: "lifecycle-fixture", group: group,
						resource: provider + "connections/status", operation: "UPDATE", username: test.username,
						groups: test.groups, new: connection(finalizer), old: connection(finalizer), allowed: test.allowed,
					})
				})
			}
		})
	}
}

func TestRenderedOptionalArtifactProjectionIdentity(t *testing.T) {
	const secret = "prokrust-connector-runtime-artifact-fixture"
	const projector = "system:serviceaccount:artifact-system:projector"
	for _, provider := range providers(t) {
		t.Run(provider, func(t *testing.T) {
			policies := render(t, provider,
				"--set-string", "runtimeArtifactCredentialsSecretName="+secret,
				"--set-string", "runtimeArtifactCredentialsProjectionUsername="+projector)
			for _, test := range []struct {
				name, username string
				omitUsername   bool
				allowed        bool
			}{
				{"projector without optional groups", projector, false, true},
				{"ordinary caller without optional groups", "ordinary-admin", false, false},
				{"missing optional identity", "", true, false},
			} {
				t.Run(test.name, func(t *testing.T) {
					verify(t, policies, request{
						name: secret, resource: "secrets", operation: "CREATE", username: test.username,
						omitGroups: true, omitUsername: test.omitUsername,
						new: object{"metadata": object{"name": secret}}, allowed: test.allowed,
					})
				})
			}
		})
	}
}
