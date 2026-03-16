package template

import (
	"testing"
)

func TestParseSingleRef(t *testing.T) {
	exprs, err := Parse("Bearer {{ github_token@secrets }}")
	if err != nil {
		t.Fatal(err)
	}
	if len(exprs) != 1 {
		t.Fatalf("expected 1 expression, got %d", len(exprs))
	}
	if exprs[0].Ref.Key != "github_token" {
		t.Errorf("expected key github_token, got %s", exprs[0].Ref.Key)
	}
	if exprs[0].Ref.Store != "secrets" {
		t.Errorf("expected store secrets, got %s", exprs[0].Ref.Store)
	}
	if exprs[0].Transform != "" {
		t.Errorf("expected no transform, got %s", exprs[0].Transform)
	}
}

func TestParseMultipleRefs(t *testing.T) {
	input := "{{ key1@store1 }} and {{ key2@store2 }}"
	exprs, err := Parse(input)
	if err != nil {
		t.Fatal(err)
	}
	if len(exprs) != 2 {
		t.Fatalf("expected 2 expressions, got %d", len(exprs))
	}
	if exprs[0].Ref.Key != "key1" || exprs[0].Ref.Store != "store1" {
		t.Errorf("first ref incorrect: %+v", exprs[0].Ref)
	}
	if exprs[1].Ref.Key != "key2" || exprs[1].Ref.Store != "store2" {
		t.Errorf("second ref incorrect: %+v", exprs[1].Ref)
	}
}

func TestParseWithTransform(t *testing.T) {
	tests := []struct {
		input     string
		transform string
		key       string
		store     string
	}{
		{"{{ base64(token@secrets) }}", "base64", "token", "secrets"},
		{"{{ trim(key@store) }}", "trim", "key", "store"},
		{"{{ upper(val@s) }}", "upper", "val", "s"},
		{"{{ lower(val@s) }}", "lower", "val", "s"},
	}

	for _, tt := range tests {
		exprs, err := Parse(tt.input)
		if err != nil {
			t.Errorf("Parse(%q): %v", tt.input, err)
			continue
		}
		if len(exprs) != 1 {
			t.Errorf("Parse(%q): expected 1 expr, got %d", tt.input, len(exprs))
			continue
		}
		if exprs[0].Transform != tt.transform {
			t.Errorf("Parse(%q): expected transform %q, got %q", tt.input, tt.transform, exprs[0].Transform)
		}
		if exprs[0].Ref.Key != tt.key {
			t.Errorf("Parse(%q): expected key %q, got %q", tt.input, tt.key, exprs[0].Ref.Key)
		}
		if exprs[0].Ref.Store != tt.store {
			t.Errorf("Parse(%q): expected store %q, got %q", tt.input, tt.store, exprs[0].Ref.Store)
		}
	}
}

func TestParseUnknownTransform(t *testing.T) {
	_, err := Parse("{{ eval(token@secrets) }}")
	if err == nil {
		t.Fatal("expected error for unknown transform")
	}
}

func TestParseInvalidRef(t *testing.T) {
	_, err := Parse("{{ just_a_name }}")
	if err == nil {
		t.Fatal("expected error for invalid reference")
	}
}

func TestResolve(t *testing.T) {
	resolver := func(ref SecretRef) (string, error) {
		secrets := map[string]string{
			"token@secrets": "ghp_abc123",
			"key@vault":     "sk-xyz",
		}
		val, ok := secrets[ref.Key+"@"+ref.Store]
		if !ok {
			return "", ErrRefNotFound{Ref: ref}
		}
		return val, nil
	}

	input := "Bearer {{ token@secrets }}"
	result, err := Resolve(input, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if result != "Bearer ghp_abc123" {
		t.Errorf("expected 'Bearer ghp_abc123', got %q", result)
	}
}

func TestResolveWithBase64(t *testing.T) {
	resolver := func(ref SecretRef) (string, error) {
		return "hello", nil
	}

	result, err := Resolve("{{ base64(token@secrets) }}", resolver)
	if err != nil {
		t.Fatal(err)
	}
	if result != "aGVsbG8=" {
		t.Errorf("expected 'aGVsbG8=', got %q", result)
	}
}

func TestResolveWithTrim(t *testing.T) {
	resolver := func(ref SecretRef) (string, error) {
		return "  hello  ", nil
	}

	result, err := Resolve("{{ trim(token@secrets) }}", resolver)
	if err != nil {
		t.Fatal(err)
	}
	if result != "hello" {
		t.Errorf("expected 'hello', got %q", result)
	}
}

func TestResolveWithUpper(t *testing.T) {
	resolver := func(ref SecretRef) (string, error) {
		return "hello", nil
	}

	result, err := Resolve("{{ upper(token@secrets) }}", resolver)
	if err != nil {
		t.Fatal(err)
	}
	if result != "HELLO" {
		t.Errorf("expected 'HELLO', got %q", result)
	}
}

func TestResolveWithLower(t *testing.T) {
	resolver := func(ref SecretRef) (string, error) {
		return "HELLO", nil
	}

	result, err := Resolve("{{ lower(token@secrets) }}", resolver)
	if err != nil {
		t.Fatal(err)
	}
	if result != "hello" {
		t.Errorf("expected 'hello', got %q", result)
	}
}

func TestContainsTemplates(t *testing.T) {
	if !ContainsTemplates("{{ token@secrets }}") {
		t.Error("expected true for template string")
	}
	if ContainsTemplates("no templates here") {
		t.Error("expected false for non-template string")
	}
}

func TestExtractRefs(t *testing.T) {
	refs, err := ExtractRefs("{{ a@b }} and {{ c@d }}")
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 2 {
		t.Fatalf("expected 2 refs, got %d", len(refs))
	}
	if refs[0].Key != "a" || refs[0].Store != "b" {
		t.Errorf("ref 0: %+v", refs[0])
	}
	if refs[1].Key != "c" || refs[1].Store != "d" {
		t.Errorf("ref 1: %+v", refs[1])
	}
}

// ErrRefNotFound is used in tests
type ErrRefNotFound struct {
	Ref SecretRef
}

func (e ErrRefNotFound) Error() string {
	return "not found: " + e.Ref.Key + "@" + e.Ref.Store
}
