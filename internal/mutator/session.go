package mutator

import (
	"bytes"
	"fmt"
	"strings"
	"text/template"
)

const (
	minSessionNameLen = 2
	maxSessionNameLen = 64
)

type sessionTemplateData struct {
	Namespace      string
	PodName        string
	ServiceAccount string
}

// RenderSessionName evaluates a static or Go-template RoleSessionName and
// normalizes the result to satisfy STS RoleSessionName constraints
// ([a-zA-Z0-9_=,.@-], length 2..64).
func RenderSessionName(tmplStr, namespace, podName, generateName, saName string) (string, error) {
	if tmplStr == "" {
		return "", nil
	}

	effectivePod := podName
	if effectivePod == "" {
		effectivePod = strings.TrimRight(generateName, "-")
	}
	if effectivePod == "" {
		effectivePod = saName
	}

	rendered := tmplStr
	if strings.Contains(tmplStr, "{{") {
		t, err := template.New("session").Option("missingkey=error").Parse(tmplStr)
		if err != nil {
			return "", fmt.Errorf("invalid role-session-name template %q: %w", tmplStr, err)
		}
		var buf bytes.Buffer
		if err := t.Execute(&buf, sessionTemplateData{
			Namespace:      namespace,
			PodName:        effectivePod,
			ServiceAccount: saName,
		}); err != nil {
			return "", fmt.Errorf("render role-session-name template %q: %w", tmplStr, err)
		}
		rendered = buf.String()
	}

	return sanitizeSessionName(rendered), nil
}

func sanitizeSessionName(in string) string {
	var b strings.Builder
	b.Grow(len(in))
	for i := 0; i < len(in); i++ {
		c := in[i]
		if isSTSChar(c) {
			b.WriteByte(c)
		} else {
			b.WriteByte('-')
		}
	}
	out := b.String()
	if len(out) > maxSessionNameLen {
		out = out[:maxSessionNameLen]
	}
	if len(out) < minSessionNameLen {
		out += strings.Repeat("0", minSessionNameLen-len(out))
	}
	return out
}

func isSTSChar(c byte) bool {
	return (c >= 'a' && c <= 'z') ||
		(c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9') ||
		c == '_' || c == '=' || c == ',' || c == '.' || c == '@' || c == '-'
}
