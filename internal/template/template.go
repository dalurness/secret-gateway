package template

import (
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"
)

// SecretRef represents a parsed secret reference.
type SecretRef struct {
	Key   string
	Store string
}

// Expression represents a parsed template expression.
type Expression struct {
	Raw       string    // The full {{ ... }} expression
	Ref       SecretRef // The secret reference
	Transform string    // Optional transform function name (empty if none)
}

var (
	// Match {{ ... }} expressions, non-greedy
	templateRe = regexp.MustCompile(`\{\{\s*(.+?)\s*\}\}`)
	// Match function(arg) pattern
	funcRe = regexp.MustCompile(`^(\w+)\((.+)\)$`)
	// Match name@store pattern
	refRe = regexp.MustCompile(`^([\w.\-]+)@([\w.\-]+)$`)
)

var allowedTransforms = map[string]bool{
	"base64": true,
	"trim":   true,
	"upper":  true,
	"lower":  true,
}

// Parse extracts all template expressions from a string.
func Parse(input string) ([]Expression, error) {
	matches := templateRe.FindAllStringSubmatch(input, -1)
	var exprs []Expression

	for _, m := range matches {
		full := m[0]
		inner := strings.TrimSpace(m[1])

		expr := Expression{Raw: full}

		// Check for transform function
		if funcMatch := funcRe.FindStringSubmatch(inner); funcMatch != nil {
			funcName := funcMatch[1]
			arg := strings.TrimSpace(funcMatch[2])

			if !allowedTransforms[funcName] {
				return nil, fmt.Errorf("unknown transform function: %s", funcName)
			}
			expr.Transform = funcName
			inner = arg
		}

		// Parse secret reference
		refMatch := refRe.FindStringSubmatch(inner)
		if refMatch == nil {
			return nil, fmt.Errorf("invalid secret reference: %s", inner)
		}
		expr.Ref = SecretRef{Key: refMatch[1], Store: refMatch[2]}
		exprs = append(exprs, expr)
	}

	return exprs, nil
}

// ApplyTransform applies a transform function to a value.
func ApplyTransform(name, value string) (string, error) {
	switch name {
	case "":
		return value, nil
	case "base64":
		return base64.StdEncoding.EncodeToString([]byte(value)), nil
	case "trim":
		return strings.TrimSpace(value), nil
	case "upper":
		return strings.ToUpper(value), nil
	case "lower":
		return strings.ToLower(value), nil
	default:
		return "", fmt.Errorf("unknown transform: %s", name)
	}
}

// SecretResolver is a function that resolves a secret reference to its value.
type SecretResolver func(ref SecretRef) (string, error)

// Resolve replaces all template expressions in a string with resolved values.
func Resolve(input string, resolver SecretResolver) (string, error) {
	exprs, err := Parse(input)
	if err != nil {
		return "", err
	}

	result := input
	for _, expr := range exprs {
		val, err := resolver(expr.Ref)
		if err != nil {
			return "", fmt.Errorf("resolving %s@%s: %w", expr.Ref.Key, expr.Ref.Store, err)
		}

		val, err = ApplyTransform(expr.Transform, val)
		if err != nil {
			return "", err
		}

		result = strings.Replace(result, expr.Raw, val, 1)
	}

	return result, nil
}

// ExtractRefs returns all secret references from a string without resolving them.
func ExtractRefs(input string) ([]SecretRef, error) {
	exprs, err := Parse(input)
	if err != nil {
		return nil, err
	}
	refs := make([]SecretRef, len(exprs))
	for i, e := range exprs {
		refs[i] = e.Ref
	}
	return refs, nil
}

// ContainsTemplates returns true if the input contains any template expressions.
func ContainsTemplates(input string) bool {
	return templateRe.MatchString(input)
}
